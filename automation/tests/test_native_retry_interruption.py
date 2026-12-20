"""Cancellation at the registered scheduler and immutable preparation boundaries."""

from __future__ import annotations

import base64
import json
import tempfile
import unittest
from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request

import test_native_ordinary_scheduler as scheduled

from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_native_service as engine
from boxferry_ci import retry_prefix as prefix
from boxferry_ci import retry_prepare, retry_routes


class Cancelled(BaseException):
    """Stop the consumer above the accepted response and below persistence."""


class AcceptedResponse(BytesIO):
    status = 201


class InterruptionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lane = scheduled.NativeOrdinarySchedulerTests()
        self.addCleanup(self.lane.doCleanups)
        self.lane.setUp()
        # The startup and scheduler fixtures both install the same approval.
        for head in (scheduled.BASE, scheduled.SOURCE, scheduled.TESTED):
            tree = self.lane.rows[f"git/trees/{head}?recursive=1"]["tree"]
            approvals = [row for row in tree if row["path"] == engine._APPROVAL_PATH]
            self.assertTrue(approvals)
            self.assertTrue(all(row == approvals[0] for row in approvals))
            for duplicate in approvals[1:]:
                tree.remove(duplicate)
        self.lane.allow_third_slot_before_issuance()
        epoch = self.lane.rows[f"contents/{retry_prepare.EPOCH_PATH}?ref={scheduled.BASE}"]
        epoch["sha"] = core._git_blob_id(base64.b64decode(epoch["content"]))
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.staged: dict[int, bytes] = {}
        self.producer_reads: dict[int, int] = {}
        self.enterContext(patch.object(self.lane, "publish_preparation", self.publish))

    def host(self, run_id: int, intent: bytes) -> bytes:
        root = self.directory / f"p-{run_id}"
        root.mkdir()
        actor = {"id": 80, "login": "fixture-p[bot]", "type": "Bot"}
        event = root / "event.json"
        event.write_text(
            json.dumps(
                {
                    "ref": retry_prepare.REF,
                    "workflow": retry_prepare.PREPARATION_PATH,
                    "repository": {**scheduled.REPO, "default_branch": "main"},
                    "sender": actor,
                    "inputs": {"proposal": intent.decode()},
                }
            )
        )
        workflow = f"{scheduled.policy.REPO}/{retry_prepare.PREPARATION_PATH}@{retry_prepare.REF}"
        env = {
            "GITHUB_REPOSITORY": scheduled.policy.REPO,
            "GITHUB_REPOSITORY_ID": str(scheduled.policy.REPO_ID),
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_API_URL": "https://api.github.com",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": retry_prepare.REF,
            "GITHUB_REF_PROTECTED": "true",
            "GITHUB_WORKFLOW_REF": workflow,
            "GITHUB_SHA": scheduled.BASE,
            "GITHUB_WORKFLOW_SHA": scheduled.BASE,
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_RUN_ID": str(run_id),
            "GITHUB_ACTOR_ID": str(actor["id"]),
            "GITHUB_ACTOR": str(actor["login"]),
            "GITHUB_TRIGGERING_ACTOR": str(actor["login"]),
            "GITHUB_EVENT_PATH": str(event),
            "PREFIX_IMPLEMENTATION": scheduled.READER,
            "RUNNER_TEMP": str(root),
        }
        client = core.GitHub(scheduled.policy.REPO, "offline-interruption-preparation")
        self.lane.on_preparer = True
        try:
            with patch.object(retry_prepare, "datetime", self.lane.case.clock):
                retry_prepare.run(client, env)
        finally:
            self.lane.on_preparer = False
        self.producer_reads[run_id] = client.requests
        raw = (root / prefix.ARTIFACT_NAME / prefix.ARTIFACT_MEMBER).read_bytes()
        self.staged[run_id] = raw
        return raw

    def publish(self, run_id: int, intent: bytes) -> None:
        raw = self.host(run_id, intent)
        record = json.loads(raw)
        self.assertTrue(record["charged"])
        self.lane.archive_charges.append(record)
        wire = self.lane.wire_extra
        wire.publish(run_id, raw)
        archive, body = wire.archives[run_id]
        archive["workflow_run"].update(
            repository_id=scheduled.policy.REPO_ID,
            head_repository_id=scheduled.policy.REPO_ID,
            head_sha=scheduled.BASE,
        )
        self.lane.wire.archives[archive["id"]] = body
        self.lane.rows[f"actions/runs/{run_id}/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [archive],
        }
        self.expose_preparation_check(run_id)

    def expose_preparation_check(self, run_id: int) -> None:
        wire = self.lane.wire_extra
        (job,) = wire.jobs[run_id]
        self.lane.rows[f"check-runs/{job['id']}"] = {
            "id": job["id"],
            "url": job["check_run_url"],
            "html_url": job["html_url"],
            "details_url": job["html_url"],
            "name": job["name"],
            "head_sha": scheduled.BASE,
            "status": job["status"],
            "conclusion": job["conclusion"],
            "app": {"id": scheduled.recovery.ACTIONS_APP, "slug": "github-actions"},
            "check_suite": {"id": wire.runs[run_id]["check_suite_id"]},
        }

    def run_consumer(self) -> tuple[core.GitHub, dict]:
        client = core.GitHub(scheduled.policy.REPO, "offline-interruption-consumer")
        output = self.directory / "listener-state.json"
        result = core.service(
            client,
            event_name="schedule",
            event={},
            implementation=scheduled.READER,
            run_id=scheduled.CURRENT,
            run_attempt=1,
            output=output,
            now=scheduled.NOW,
        )
        self.assertEqual(json.loads(output.read_bytes()), result)
        return client, result

    def successor(
        self, proof: retry_routes.RouteProof
    ) -> tuple[core.GitHub, ledger.RunScope, prefix.Proposal]:
        lane = self.lane
        next_run = 224
        now = scheduled.NOW + timedelta(seconds=3)
        row = lane.provider.actor(
            next_run, scheduled.fixture.ACTIVE_ORDINAL + 2, now, scheduled.BASE
        )
        row["created_at"] = scheduled.policy._utc_key(now)
        lane.wire.add(row)
        lane.canonical_listener(row, 1224)
        (job,) = lane.rows[f"actions/runs/{next_run}/attempts/1/jobs?per_page=100"]["jobs"]
        job["started_at"] = row["created_at"]
        lane.rows["actions/jobs/1224"] = deepcopy(job)
        lane.rows["check-runs/1224"] = {
            **lane.rows[f"check-runs/{scheduled.stock_ordinary.C_JOB}"],
            "id": 1224,
            "url": job["check_run_url"],
            "html_url": job["html_url"],
            "details_url": job["html_url"],
            "started_at": job["started_at"],
            "check_suite": {"id": row["check_suite_id"]},
        }
        lane.case.now = now
        api = core.GitHub(scheduled.policy.REPO, "offline-independent-interruption-successor")
        return api, replace(proof.scope, run=next_run), prefix.Proposal.from_proof(proof)

    def verify_scheduled_successor_denies(self, api: core.GitHub, scope: ledger.RunScope) -> None:
        lane = self.lane
        # The intervening callback is visible as a terminal exact non-sender.
        # Neither it nor C1 provides an uploaded listener state for the charge.
        callback = lane.wire.runs[scheduled.NEXT_CALLBACK]
        callback.update(
            status="completed",
            conclusion="cancelled",
            updated_at=scheduled.policy._utc_key(scheduled.NOW + timedelta(seconds=2)),
        )
        lane.canonical_listener(callback, 1223)
        lane.refresh_writers()
        writers = lane.rows[lane.case.writers]
        writers["workflow_runs"].append(lane.wire.runs[scope.run])
        writers["total_count"] += 1
        output = self.directory / "successor.json"
        result = core.service(
            api,
            event_name="schedule",
            event={},
            implementation=scheduled.READER,
            run_id=scope.run,
            run_attempt=1,
            output=output,
            now=lane.case.now,
        )
        self.assertIn(
            "PR 17: preparation prefix already charged or used", result["infrastructure_errors"]
        )
        self.assertNotIn(scheduled.ORIGINAL, result["reruns"].values())
        self.assertEqual(json.loads(output.read_bytes()), result)
        self.assertEqual(lane.phases["preflight"][-1][1] - lane.phases["preflight"][-1][0], 21)

    def test_accepted_response_then_cancel_without_mirror_denies_exact_original(self) -> None:
        lane = self.lane
        lane.previous_charge()
        first = deepcopy(lane.rows[f"actions/runs/{scheduled.ORIGINAL}"])
        opener = lane.wire.open
        stock_post = core.GitHub._post_failed_jobs
        replies: list[int] = []

        def accept(request: Request, timeout: float) -> object:
            response = opener(request, timeout)
            if request.get_method() == "POST" and request.selector.endswith("/rerun-failed-jobs"):
                self.assertIsInstance(response, BytesIO)
                reply = AcceptedResponse(response.read())
                response.close()
                replies.append(reply.status)
                return reply
            return response

        def stop(
            api: core.GitHub, run: int, expires: datetime, authorize: Callable[[], None]
        ) -> object:
            result = stock_post(api, run, expires, authorize)
            self.assertIsNone(result)
            self.assertEqual(replies, [201])
            self.assertEqual(run, scheduled.ORIGINAL)
            lane.wire.runs[scheduled.CURRENT].update(status="completed", conclusion="cancelled")
            lane.canonical_listener(
                lane.wire.runs[scheduled.CURRENT], scheduled.stock_ordinary.C_JOB
            )
            raise Cancelled

        with (
            patch.object(lane.wire, "open", side_effect=accept),
            patch.object(core.GitHub, "_post_failed_jobs", stop),
            patch.object(engine, "charge_and_retry", wraps=engine.charge_and_retry) as priced,
            self.assertRaises(Cancelled),
        ):
            self.run_consumer()
        self.assertEqual((lane.dispatches, lane.effects), (1, 1))
        self.assertFalse((self.directory / "listener-state.json").exists())
        self.assertNotIn(f"actions/runs/{scheduled.CURRENT}/artifacts?per_page=100", lane.rows)
        self.assertEqual(lane.rows[f"actions/runs/{scheduled.ORIGINAL}"], first)
        self.assertNotIn(f"actions/runs/{scheduled.ORIGINAL}/attempts/2", lane.rows)
        self.assertEqual(lane.rows[scheduled.CENSUS]["total_count"], 2)
        priced.assert_called_once()
        api, scope, proposal = self.successor(priced.call_args.args[2])
        unrelated = {
            **first,
            "id": 62,
            "head_sha": "6" * 40,
        }
        lane.rows["actions/runs/62"] = unrelated
        lane.rows["actions/runs/62/attempts/1"] = deepcopy(unrelated)
        disjoint = replace(
            proposal, original_run=62, original=ledger.Graph(19, "6" * 40, "9" * 40, scheduled.BASE)
        )
        epoch = lane.case.epoch
        with (
            patch.object(engine, "_C_DISPATCHED", set()),
            patch.object(prefix, "_USED_CONSUMERS", set()),
        ):
            self.verify_scheduled_successor_denies(api, scope)
            successor_paid = api.requests
            with api.scheduled_work():
                writer = prefix.bind_consumer(api, epoch, scope, deadline=api.deadline)
                before = api.requests
                prefix.preflight(api, epoch, writer, disjoint, deadline=api.deadline)
                self.assertEqual(api.requests - before, 21)
                lane.register_preparation(8002, 3)
                self.publish(8002, prefix.encode_intent(writer, disjoint, "e" * 64))
        self.assertEqual([charge["slot"][1] for charge in lane.archive_charges], [1, 2, 3])
        self.assertTrue(set(lane.archive_charges[-2]["aliases"]).isdisjoint(disjoint.aliases))
        self.assertEqual(lane.effects, 1)
        print(
            json.dumps(
                {
                    "accepted_http_status": 201,
                    "consumer": scheduled.CURRENT,
                    "independent_consumer": scope.run,
                    "successor_paid": successor_paid,
                    "each_preflight": 21,
                    "producer_reads": self.producer_reads,
                    "mirror": False,
                    "effects": lane.effects,
                },
                sort_keys=True,
            )
        )

    def upload_interruption(self, outcome: str) -> None:
        lane = self.lane
        lane.previous_charge()
        selected = scheduled.P_SECOND
        route = f"actions/runs/{selected}/artifacts?per_page=100"

        def interrupt(run: int, intent: bytes) -> None:
            self.assertEqual(run, selected)
            if outcome == "before-upload":
                # Protected host finished writing its local file. No archive
                # was exposed before the provider recorded the cancellation.
                self.host(run, intent)
                lane.wire_extra.terminal(run, "cancelled")
                self.expose_preparation_check(run)
                return
            self.publish(run, intent)
            if outcome == "missing":
                lane.rows[route] = {"total_count": 0, "artifacts": []}
                return
            (archive,) = lane.rows[route]["artifacts"]
            lane.wire.archives[archive["id"]] = lane.wire.archives[archive["id"]][:16]
            if outcome == "during-upload":
                lane.wire_extra.terminal(run, "cancelled")
                self.expose_preparation_check(run)

        with (
            patch.object(lane, "publish_preparation", side_effect=interrupt),
            patch.object(engine, "charge_and_retry", wraps=engine.charge_and_retry) as priced,
        ):
            _, state = self.run_consumer()
        self.assertEqual((lane.dispatches, lane.effects), (1, 0))
        self.assertNotIn(scheduled.ORIGINAL, state["reruns"].values())
        self.assertIn(selected, self.staged)
        priced.assert_called_once()
        api, scope, proposal = self.successor(priced.call_args.args[2])
        epoch = lane.case.epoch
        before = len(lane.trace)
        with api.scheduled_work():
            writer = prefix.bind_consumer(api, epoch, scope, deadline=api.deadline)
            if outcome in {"before-upload", "during-upload"}:
                prefix.preflight(api, epoch, writer, proposal, deadline=api.deadline)
                self.assertNotIn(
                    ("GET", f"/repos/{scheduled.policy.REPO}/{route}"), lane.trace[before:]
                )
                lane.register_preparation(8002, 3)
                self.publish(8002, prefix.encode_intent(writer, proposal, "e" * 64))
                self.assertEqual(lane.archive_charges[-1]["aliases"], list(proposal.aliases))
            else:
                message = "unique immutable archive" if outcome == "missing" else "digest or size"
                with self.assertRaisesRegex((ledger.Refused, core.EligibilityError), message):
                    prefix.preflight(api, epoch, writer, proposal, deadline=api.deadline)
                self.assertEqual(lane.rows[scheduled.CENSUS]["total_count"], 2)
        print(
            json.dumps(
                {
                    "upload": outcome,
                    "effects": lane.effects,
                    "prefix_slots": lane.rows[scheduled.CENSUS]["total_count"],
                },
                sort_keys=True,
            )
        )

    def test_cancelled_preparation_before_upload_is_terminal_nonissuer(self) -> None:
        self.upload_interruption("before-upload")

    def test_cancelled_preparation_during_upload_is_terminal_nonissuer(self) -> None:
        self.upload_interruption("during-upload")

    def test_missing_successful_preparation_upload_preserves_uncertainty(self) -> None:
        self.upload_interruption("missing")

    def test_interrupted_bytes_with_successful_preparation_preserve_uncertainty(self) -> None:
        self.upload_interruption("partial")
