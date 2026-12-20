"""The healthy native retry lineage carries authenticated provider artifacts forward."""

from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timedelta
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import quote
from urllib.request import Request
from zipfile import ZipFile

import test_admission_job as admission
import test_native_ordinary_scheduler as scheduled
import test_native_retry_interruption as interruption
import test_native_retry_waiter as waiting
from native_cross_route_fixture import approved_files, protections
from native_retry_waiter_fixture import Graph
from test_retry_cutover import CutoverAPI

from boxferry_ci import (
    admission_job,
    recovery,
    retry_native_lineage,
    retry_prepare,
    retry_routes,
    retry_subject,
)
from boxferry_ci import eligibility as core
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_retained_policy as retained_policy
from boxferry_ci import retry_prefix as prefix


class HealthyHandoffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lane = scheduled.NativeOrdinarySchedulerTests()
        self.addCleanup(self.lane.doCleanups)
        self.lane.setUp()

    def first_sender(self) -> tuple[dict[str, Any], bytes]:
        lane = self.lane
        # The registered P CLI generates ordinal one from the stock C intent.
        # This fixture starts with an empty P registration, including both
        # inventories that the independent authorizer reads.
        lane.rows[scheduled.CENSUS] = {"total_count": 0, "workflow_runs": []}
        preparer = interruption.InterruptionTests()
        preparer.lane = lane
        preparer.directory = self.directory
        preparer.staged = {}
        preparer.producer_reads = {}
        opener = lane.wire.open

        def open_request(request: Request, timeout: float) -> object:
            if request.get_method() == "POST" and request.selector.endswith("/dispatches"):
                lane.dispatches += 1
                self.assertEqual(lane.dispatches, 1)
                self.assertEqual(
                    request.selector,
                    f"/repos/{policy.REPO}/actions/workflows/dependency-retry-prepare.yml/dispatches",
                )
                assert isinstance(request.data, bytes)
                intent = json.loads(request.data)["inputs"]["proposal"].encode()
                lane.register_preparation(scheduled.P_FIRST, 1)
                preparer.publish(scheduled.P_FIRST, intent)
                # Model the staged P workflow's fourteen-day retention at upload
                # time. The reusable interruption fixture otherwise uses five minutes.
                archive, _ = lane.wire_extra.archives[scheduled.P_FIRST]
                archive["expires_at"] = policy._utc_key(
                    core.utc(archive["created_at"]) + timedelta(days=14)
                )
                return scheduled.Accepted(
                    json.dumps(
                        {
                            "workflow_run_id": scheduled.P_FIRST,
                            "run_url": f"{scheduled.REST}/actions/runs/{scheduled.P_FIRST}",
                            "html_url": f"{scheduled.WEB}/actions/runs/{scheduled.P_FIRST}",
                        }
                    ).encode()
                )
            if request.get_method() == "POST" and request.selector.endswith("/rerun-failed-jobs"):
                self.assertEqual(
                    request.selector,
                    f"/repos/{policy.REPO}/actions/runs/{scheduled.ORIGINAL}/rerun-failed-jobs",
                )
                self.assertEqual(request.data, b"{}")
                self.assertEqual(len(preparer.staged), 1)
                lane.effects += 1
                return scheduled.RetryAccepted(b"")
            return opener(request, timeout)

        output = self.directory / "first-state.json"
        with patch.object(lane.wire, "open", side_effect=open_request):
            api = core.GitHub(policy.REPO, "fixture")
            state = core.service(
                api,
                event_name="schedule",
                event={},
                implementation=scheduled.READER,
                run_id=scheduled.CURRENT,
                run_attempt=1,
                output=output,
                now=scheduled.NOW,
            )
        self.assertEqual((lane.dispatches, lane.effects), (1, 1), state["infrastructure_errors"])
        self.assertEqual(json.loads(output.read_bytes()), state)
        self.assertEqual(state["reruns"], {scheduled.TESTED: scheduled.ORIGINAL})
        self.assertEqual(
            state["ordinary_subjects"],
            {recovery.ordinary_subject(lane.case.pr, scheduled.SOURCE): scheduled.ORIGINAL},
        )
        self.assertLessEqual(api.requests, 500 - core.RECEIPT_SERVICE_REQUESTS)
        self.assertLessEqual(
            lane.unresolved_gaps, set(state["recovery_frontier"]["observation_gaps"])
        )
        pending = state["recovery_frontier"]["pending"]
        self.assertLessEqual(
            lane.unresolved_pairs, {(row["run_id"], row["run_attempt"]) for row in pending}
        )
        entry = lane.rows[f"actions/runs/{scheduled.P_FIRST}/artifacts?per_page=100"]["artifacts"][
            0
        ]
        with ZipFile(BytesIO(lane.wire.archives[entry["id"]])) as upload:
            self.assertEqual(
                upload.read(prefix.ARTIFACT_MEMBER), preparer.staged[scheduled.P_FIRST]
            )
        self.assertEqual(lane.archive_charges[0]["slot"][1], 1)
        self.assertIn(f"run:{scheduled.ORIGINAL}", lane.archive_charges[0]["aliases"])
        self.assertEqual(entry["name"], prefix.ARTIFACT_NAME)
        return state, preparer.staged[scheduled.P_FIRST]

    def authority(self) -> dict[str, bytes]:
        lane = self.lane
        rows = lane.rows
        rows["rulesets/83?includes_parents=true"] = {"id": 83, "bypass_actors": []}
        ordinary_digest, retained_digest = protections(lane.case.api)
        shared = json.loads(base64.b64decode(rows[f"git/blobs/{lane.case.policy_blob}"]["content"]))
        tree = rows[f"git/trees/{scheduled.BASE}?recursive=1"]["tree"]
        catalog = {
            row["path"]: (row["mode"], row["type"], row["sha"])
            for row in tree
            if row["path"].startswith(".github/workflows/")
        }
        files = approved_files(
            shared,
            shared["epoch"],
            ordinary_protection=ordinary_digest,
            retained_policy={
                "version": 1,
                "route": "retained-original",
                "repository_id": policy.REPO_ID,
                "ci": policy.CI,
                "sender": retained_policy._SENDER,
                "reader": scheduled.READER,
                "catalog": retry_routes._digest(catalog),
                "routing_since": shared["starts"],
                "generation": shared["generation"],
                "lineage": "b" * 64,
            },
            retained_protection=retained_digest,
        )
        self.assertEqual(ordinary_digest, shared["protection"])
        for path, body in files.items():
            oid = core._git_blob_id(body)
            blob = {
                "sha": oid,
                "size": len(body),
                "encoding": "base64",
                "content": base64.b64encode(body).decode(),
            }
            rows[f"git/blobs/{oid}"] = blob
            lane.wire.blob_bodies[oid] = body
            for revision in (scheduled.BASE, scheduled.SOURCE, scheduled.TESTED):
                rows[f"contents/{path}?ref={revision}"] = {"type": "file", **blob}
                entries = rows[f"git/trees/{revision}?recursive=1"]["tree"]
                known = [row for row in entries if row["path"] == path]
                expect = {"path": path, "type": "blob", "mode": "100644", "sha": oid}
                # Some stock scheduler fixtures advertise the same approval twice.
                self.assertTrue(all(row == expect for row in known))
                entries[:] = [row for row in entries if row["path"] != path]
                entries.append(expect)
        lane.case.install_writer_chain(scheduled.fixture.REGISTERED_WRITER_DEPTH)
        pull = rows[f"pulls/{lane.case.pr}"]
        original = rows[f"actions/runs/{scheduled.ORIGINAL}"]
        (association,) = original["pull_requests"]
        association["id"] = pull["id"]
        for side in ("base", "head"):
            association[side]["ref"] = pull[side]["ref"]
            association[side]["repo"]["url"] = scheduled.REST
        rows[f"actions/runs/{scheduled.ORIGINAL}/attempts/1"] = deepcopy(original)
        return files

    def publish_first(self, state: dict[str, Any]) -> tuple[int, bytes]:
        provider = self.lane.wire
        frame = provider.runs[scheduled.CURRENT]
        frame.update(
            status="completed",
            conclusion="success",
            updated_at=policy._utc_key(scheduled.NOW + timedelta(seconds=3)),
        )
        self.lane.canonical_listener(frame, scheduled.stock_ordinary.C_JOB)
        provider.add(frame, state)
        admission.complete_enrolled_publisher(provider, scheduled.CURRENT)
        (metadata,) = provider.responses[
            f"actions/runs/{scheduled.CURRENT}/artifacts?per_page=100"
        ]["artifacts"]
        # The modeled artifact upload transports the listener file byte-for-byte.
        data = BytesIO()
        with ZipFile(data, "w") as archive:
            archive.writestr(core.STATE_FILE, (self.directory / "first-state.json").read_bytes())
        raw = data.getvalue()
        provider.archives[metadata["id"]] = raw
        identity = {
            "size_in_bytes": len(raw),
            "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
        }
        metadata.update(identity)
        provider.responses[f"actions/artifacts/{metadata['id']}"].update(identity)
        return metadata["id"], raw

    def first_queue(self, graph: Graph) -> tuple[CutoverAPI, Graph, Any]:
        lane = self.lane
        waiter = waiting.FreshWaiterTests()
        self.addCleanup(waiter.doCleanups)
        waiter.setUp()
        now = scheduled.NOW + timedelta(seconds=10)
        state = lane.rows[f"actions/runs/{graph.run}/attempts/1"]
        self.assertEqual(state, lane.rows[f"actions/runs/{graph.run}"])
        latest = {
            **state,
            "run_attempt": 2,
            "status": "in_progress",
            "conclusion": None,
        }
        lane.rows[f"actions/runs/{graph.run}"] = latest
        lane.rows[f"actions/runs/{graph.run}/attempts/2"] = latest
        code = waiter.assert_waits_on(lane.wire, graph, now, scheduled.stock_ordinary.PUBLISHER)
        waiter.assert_required_ci(lane.wire, graph, code)
        latest.update(status="completed", conclusion="success", updated_at=policy._utc_key(now))
        provider, group, publisher, finished = waiter.publish_queue(
            lane.wire,
            graph,
            scheduled.CURRENT,
            now,
            ordinal=lane.wire.runs[scheduled.CURRENT]["run_number"] + 1,
        )
        code = waiter.assert_waits_on(provider, group, finished, publisher, attempt=1)
        waiter.assert_required_ci(provider, group, code)
        snapshot = provider.responses[f"actions/runs/{group.run}"]
        snapshot.update(
            status="completed",
            conclusion="success",
            created_at=policy._utc_key(now + timedelta(seconds=1)),
            updated_at=policy._utc_key(finished + timedelta(seconds=1)),
        )
        provider.responses[f"actions/runs/{group.run}/attempts/1"] = deepcopy(snapshot)
        return provider, group, finished + timedelta(seconds=2)

    def close_first(
        self,
        provider: CutoverAPI,
        first: Graph,
        group: Graph,
        landed: datetime,
    ) -> tuple[int, dict[str, Any]]:
        rows = provider.responses
        # Model only GitHub's protected landing and its completed callback
        # event. The previous publication already passed the real queue waiter.
        self.assertEqual(rows["git/ref/heads/main"]["object"]["sha"], group.base)
        rows[f"git/commits/{group.tested}"] = {
            "sha": group.tested,
            "parents": [{"sha": group.base}],
            "tree": {"sha": group.tested},
            "verification": {"verified": True, "reason": "valid"},
        }
        rows[f"git/trees/{group.tested}?recursive=1"]["sha"] = group.tested
        rows["git/ref/heads/main"]["object"]["sha"] = group.tested
        rows["branches/main"]["commit"]["sha"] = group.tested
        provider.queue_nodes = []
        rows[f"compare/{group.base}...main"] = {"status": "ahead"}
        rows[f"compare/{group.tested}...main"] = {"status": "identical"}
        rows[f"compare/{group.tested}...{group.tested}"] = {
            "status": "identical",
            "merge_base_commit": {"sha": group.tested},
        }
        rows[f"compare/{group.base}...{group.tested}"]["merge_base_commit"] = {"sha": group.base}
        closed = rows[f"pulls/{first.number}"]
        closed.update(
            state="closed",
            merged=True,
            merged_at=policy._utc_key(landed),
            closed_at=policy._utc_key(landed),
            merge_commit_sha=group.tested,
        )
        self.assertEqual(closed["head"]["sha"], first.source)
        group_run = rows[f"actions/runs/{group.run}"]
        callback = group.run + 2
        previous = rows[f"actions/runs/{group.run + 1}"]
        now = landed + timedelta(seconds=2)
        actor = {
            **previous,
            "id": callback,
            "run_number": previous["run_number"] + 1,
            "check_suite_id": callback + 100,
            "head_sha": group.tested,
            "status": "in_progress",
            "conclusion": None,
            "created_at": policy._utc_key(now),
            "run_started_at": policy._utc_key(now),
            "updated_at": policy._utc_key(now),
        }
        provider.add(actor)
        rows[f"actions/runs/{callback}/attempts/1"] = deepcopy(actor)
        output = self.directory / "completed-callback.json"
        self.lane.case.now = now
        with patch.object(core, "build_opener", return_value=provider):
            client = core.GitHub(policy.REPO, "fixture")
            with self.assertRaises(core.QueueGroupAbsent) as absent:
                core.queue_candidate(client, group.tested, "main")
            closure = core.merged_queue_completion(
                client,
                group_run,
                first.reader,
                "main",
                now,
                absent.exception,
                listener=actor,
            )
            self.assertEqual(closure["source_run_id"], group.run)
            self.assertEqual(closure["source_head_sha"], first.source)
            state = core.service(
                client,
                event_name="workflow_run",
                event={"action": "completed", "workflow_run": {"id": group.run}},
                implementation=first.reader,
                run_id=callback,
                run_attempt=1,
                output=output,
                now=now,
            )
        self.assertEqual(state, json.loads(output.read_bytes()))
        self.assertEqual(state["reports"], {})
        self.assertEqual(
            [row["source_run_id"] for row in state["no_action_candidates"]], [group.run]
        )
        self.assertEqual(state["reruns"], {first.tested: first.run})
        self.assertEqual(
            state["ordinary_subjects"],
            {
                recovery.ordinary_subject(first.number, first.source): first.run,
            },
        )
        provider.add(
            dict(
                actor,
                status="completed",
                conclusion="success",
                updated_at=policy._utc_key(now + timedelta(seconds=1)),
            ),
            state,
        )
        admission.complete_enrolled_publisher(provider, callback)
        return callback, state

    def second_opening(
        self,
        provider: CutoverAPI,
        first: Graph,
        new: dict[str, Any],
        base: str,
        opened: datetime,
        live: str,
        writer: int,
    ) -> tuple[recovery.RetainedBinding, dict[str, Any], list[dict[str, Any]]]:
        rows = provider.responses
        source = new["head"]["sha"]
        tested = new["merge_commit_sha"]
        original_id = first.run + 1
        exact_first = rows[f"actions/runs/{first.run}/attempts/1"]
        original = {
            **deepcopy(exact_first),
            "id": original_id,
            "check_suite_id": original_id + 1000,
            "head_sha": source,
            "created_at": policy._utc_key(opened + timedelta(seconds=1)),
            "updated_at": policy._utc_key(opened + timedelta(minutes=2)),
            "pull_requests": [
                {
                    "number": new["number"],
                    "id": new["id"],
                    "head": {"ref": policy.TOPIC, "sha": source, "repo": scheduled.REPO},
                    "base": {"ref": "main", "sha": base, "repo": scheduled.REPO},
                }
            ],
        }
        rows[f"actions/runs/{original_id}"] = original
        rows[f"actions/runs/{original_id}/attempts/1"] = deepcopy(original)
        rows[f"git/commits/{tested}"] = {
            "sha": tested,
            "parents": [{"sha": base}, {"sha": source}],
        }
        rows[f"compare/{base}...{source}"] = {
            "base_commit": {"sha": base},
            "status": "ahead",
            "files": [{"filename": "Cargo.lock", "status": "modified"}],
        }
        for selector, listed in (
            (f"head_sha={source}", [original]),
            (f"head_sha={tested}", []),
            (f"branch={quote(f'gh-readonly-queue/main/pr-{new["number"]}-{base}', safe='')}", []),
            (f"branch={quote(f'gh-readonly-queue/main/pr-{new["number"]}-{live}', safe='')}", []),
        ):
            rows[f"actions/runs?{selector}&per_page={policy.MAX_LIST}"] = {
                "total_count": len(listed),
                "workflow_runs": listed,
            }
        jobs = deepcopy(rows[f"actions/runs/{first.run}/attempts/1/jobs?per_page=100"]["jobs"])
        for index, job in enumerate(jobs, 71000):
            job.update(
                id=index,
                run_id=original_id,
                head_sha=source,
                check_run_url=f"{scheduled.REST}/check-runs/{index}",
            )
        plan = next(job for job in jobs if job["name"] == admission_job.NATIVE_PLAN_JOB)
        opening_step = next(
            step for step in plan["steps"] if step["name"] == retry_subject.NATIVE_OPENING_STEP
        )
        caller = base64.b64decode(rows[f"contents/{admission_job.CALLER}?ref={base}"]["content"])
        self.assertTrue(admission_job.reviewed_caller(caller, first.reader))
        _, step = caller.decode().split(f"- name: {retry_subject.NATIVE_OPENING_STEP}\n", 1)
        inline = step.split("          python3 -I - <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0]
        producer = inline.split("\n          def record():", 1)[0]
        local: dict[str, Any] = {}
        exec(
            compile(
                "\n".join(line[10:] for line in producer.splitlines()), "native-caller", "exec"
            ),
            local,
        )
        opened_pull = deepcopy(new)
        opened_pull["base"]["sha"] = base
        event = {
            "action": "opened",
            "number": new["number"],
            "repository": new["base"]["repo"],
            "sender": new["user"],
            "pull_request": opened_pull,
        }
        marker = local["opening_marker"](
            event,
            json.dumps(event, sort_keys=True).encode(),
            policy.REPO,
            str(original_id),
            "1",
            tested,
        )
        self.assertIsInstance(marker, str)
        rows[f"actions/jobs/{plan['id']}/steps/{opening_step['number']}/logs"] = (
            policy._utc_key(opened + timedelta(seconds=2)) + " " + marker + "\n"
        ).encode()
        # The second sender's snapshot is in the protected active writer
        # census, after the first actual C and both actual queue callbacks.
        previous = rows[f"actions/runs/{writer - 1}"]
        now = self.lane.case.now
        current = {
            **previous,
            "id": writer,
            "run_number": previous["run_number"] + 1,
            "check_suite_id": writer + 100,
            "head_sha": live,
            "event": "schedule",
            "status": "in_progress",
            "conclusion": None,
            "created_at": policy._utc_key(now),
            "run_started_at": policy._utc_key(now),
            "updated_at": policy._utc_key(now),
        }
        provider.add(current)
        rows[f"actions/runs/{writer}/attempts/1"] = deepcopy(current)
        listing = rows[self.lane.case.writers]
        for identifier in (
            scheduled.CURRENT,
            writer - 2,
            writer - 1,
            writer,
        ):
            row = deepcopy(rows[f"actions/runs/{identifier}"])
            row["created_at"] = policy._utc_key(core.utc(row["created_at"]))
            listing["workflow_runs"][:] = [
                old for old in listing["workflow_runs"] if old["id"] != identifier
            ]
            listing["workflow_runs"].append(row)
        listing["total_count"] = len(listing["workflow_runs"])
        candidate = core.Candidate(
            base,
            tested,
            new["number"],
            source,
            "renovate[bot]",
            "Bot",
            "pull_request",
        )
        identity = ("main", tested, source, "renovate[bot]", "Bot")
        return (
            recovery.RetainedBinding(
                candidate, live, retry_routes._digest(identity, new["title"], policy.TOPIC)
            ),
            original,
            jobs,
        )

    def retained_lineage(
        self,
        provider: CutoverAPI,
        first: Graph,
        group: Graph,
        callback: int,
        landed: datetime,
        carried: dict[str, Any],
    ) -> None:
        rows = provider.responses
        base = group.tested
        target = "d1" * 20
        now = landed + timedelta(minutes=10)
        self.lane.case.now = now
        rows[f"git/commits/{target}"] = {
            "sha": target,
            "parents": [{"sha": base}],
            "tree": {"sha": target},
            "verification": {"verified": True, "reason": "valid"},
        }
        rows[f"git/trees/{target}?recursive=1"] = {
            **deepcopy(rows[f"git/trees/{base}?recursive=1"]),
            "sha": target,
        }
        for path, body in list(rows.items()):
            if path.startswith("contents/") and path.endswith(f"?ref={base}"):
                rows[path.removesuffix(base) + target] = deepcopy(body)
        for sha in (first.base, base, first.reader):
            rows[f"compare/{sha}...main"] = {"status": "ahead"}
        rows[f"compare/{target}...main"] = {"status": "identical"}
        rows["git/ref/heads/main"]["object"]["sha"] = target
        rows["branches/main"]["commit"]["sha"] = target
        closed = rows[f"pulls/{first.number}"]
        opened = landed + timedelta(minutes=5)
        new = deepcopy(closed)
        new.update(
            id=closed["id"] + 1,
            number=closed["number"] + 1,
            node_id="PR_Second_Cargo",
            state="open",
            merged=False,
            created_at=policy._utc_key(opened),
            closed_at=None,
            merged_at=None,
            merge_commit_sha="d3" * 20,
        )
        new["base"]["sha"] = target
        new["head"]["sha"] = "d2" * 20
        rows[f"pulls/{new['number']}"] = new
        rows[scheduled.fixture.TOPIC_PATH] = [closed, new]
        original = rows[f"actions/runs/{first.run}"]
        group_run = rows[f"actions/runs/{group.run}"]
        for key, listed in (
            (f"head_sha={first.source}", [original]),
            (f"head_sha={first.tested}", []),
            (f"branch={quote(group_run['head_branch'], safe='')}", [group_run]),
        ):
            rows[f"actions/runs?{key}&per_page={retry_native_lineage.MAX_LIST}"] = {
                "total_count": len(listed),
                "workflow_runs": listed,
            }
        timeline = deepcopy(self.lane.case.topic_timelines[first.number])
        repo = timeline["data"]["repository"]
        repo["ref"]["target"]["oid"] = target
        pr = repo["pullRequest"]
        pr["state"] = "MERGED"
        events = [
            {"__typename": "PullRequestCommit", "commit": {"oid": first.source}},
            *({"__typename": kind} for kind in retry_native_lineage._EVENTS),
        ]
        pr["timelineItems"].update(nodes=events, totalCount=len(events))

        next_timeline = deepcopy(timeline)
        current_pr = next_timeline["data"]["repository"]["pullRequest"]
        current_pr.update(
            id=new["node_id"],
            number=new["number"],
            createdAt=new["created_at"],
            headRefOid=new["head"]["sha"],
            baseRefOid=target,
            state="OPEN",
        )
        current_pr["commits"]["nodes"][0]["commit"].update(
            oid=new["head"]["sha"],
            parents={"totalCount": 1, "nodes": [{"oid": base}]},
        )
        current_pr["timelineItems"].update(
            totalCount=1,
            nodes=[{"__typename": "PullRequestCommit", "commit": {"oid": new["head"]["sha"]}}],
        )

        def transport(method: str, path: str, data: dict[str, Any] | None = None) -> object:
            self.assertEqual((method, path), ("POST", "/graphql"))
            assert data is not None
            self.assertEqual(data["query"], core._NATIVE_TIMELINE_QUERY)
            number = data["variables"]["number"]
            self.assertIn(number, (first.number, new["number"]))
            return timeline if number == first.number else next_timeline

        graph, original, jobs = self.second_opening(
            provider,
            first,
            new,
            base,
            opened,
            target,
            callback + 1,
        )
        with (
            patch.object(core, "build_opener", return_value=provider),
            patch.object(provider, "request", side_effect=transport),
            patch.object(retained_policy, "datetime", self.lane.case.clock),
        ):
            api = core.GitHub(policy.REPO, "fixture")
            chain = retained_policy._continuity(api, base, target)
            root, _, approved, _ = retained_policy._policy(api, chain[0], protections(api))
            self.assertEqual(approved.record, self.lane.case.approval.record_sha256)
            epoch = retry_prepare.load_epoch(api, target, first.reader, dispatch_actor_id=80)
            self.assertEqual(
                policy.require_epoch(
                    approved, chain[-1].tree, created_at=now, now=now, expected=epoch
                ),
                self.lane.case.epoch,
            )
            history = core.ObservationHistory()
            restored = core.previous_state(api, first.reader, "main", now, history=history)
            assert restored is not None
            self.assertEqual(restored["run_id"], callback)
            self.assertEqual(restored["ordinary_subjects"], carried["ordinary_subjects"])
            self.assertEqual(restored["reruns"], carried["reruns"])

            with api.scheduled_work():
                opening = retained_policy._opening(
                    api, graph.historical, original, jobs, first.reader
                )
            subject = retry_subject.Subject(
                policy.REPO,
                policy.REPO_ID,
                opening.number,
                opening.node,
                policy.TOPIC,
                opening.head,
                opening.base,
                opening.tested,
                opening.run,
                1,
            )

            def lineage(checkpoint: dict[str, Any]) -> str:
                with api.scheduled_work():
                    return retry_native_lineage.read_topic_lineage(
                        api,
                        approved.topic_controls,
                        subject,
                        opening,
                        routing_since=core.utc(root["routing_since"]),
                        live_base=target,
                        checkpoint=checkpoint,
                    )

            self.assertRegex(lineage(restored), "[0-9a-f]{64}")
            incomplete = core.previous_run_state(
                api, scheduled.PRIOR, first.reader, "main", now, history=None
            )
            assert incomplete is not None
            with self.assertRaisesRegex(retry_native_lineage.Refused, "prior topic spend ledger"):
                lineage(incomplete)
            substituted = deepcopy(restored)
            substituted["reruns"] = {first.tested: first.run + 5}
            with self.assertRaisesRegex(retry_native_lineage.Refused, "exact charged original"):
                lineage(substituted)

            context = recovery.ServiceContext(
                restored,
                deepcopy(restored["recovery_frontier"]),
                now,
                callback + 1,
                1,
                False,
                False,
            )
            later = core.GitHub(policy.REPO, "fixture")
            with later.scheduled_work():
                authority = retained_policy.acquire(
                    later,
                    context,
                    graph,
                    original,
                    jobs,
                    protections(later),
                    "e3" * 32,
                    later.deadline,
                )
            self.assertEqual(authority.birth, subject)
            self.assertEqual(authority.epoch_digest, epoch.digest)
            self.assertEqual(authority.cutover, approved.record)
            with later.scheduled_work():
                self.assertEqual(prefix._ordered_ids(later, epoch), [scheduled.P_FIRST])
                history_prefix = prefix._Prefix(epoch)
                debit = history_prefix.read(later, epoch, scheduled.P_FIRST, 1, later.deadline)
            assert debit is not None
            self.assertEqual(debit, self.lane.archive_charges[0])
            self.assertEqual(history_prefix.aliases, set(debit["aliases"]))
            self.assertIn(f"run:{first.run}", history_prefix.aliases)
            self.assertNotIn(f"run:{subject.run}", history_prefix.aliases)
            print(
                f"Second retained authority and earlier P1 reread: {later.requests} paid requests."
            )

    def test_healthy_ordinary_checkpoint_qualifies_the_next_retained_opening(self) -> None:
        files = self.authority()
        state, debit = self.first_sender()
        (debit_entry,) = self.lane.rows[f"actions/runs/{scheduled.P_FIRST}/artifacts?per_page=100"][
            "artifacts"
        ]
        debit_zip = self.lane.wire.archives[debit_entry["id"]]
        artifact, published = self.publish_first(state)
        first = Graph(
            scheduled.ORIGINAL,
            self.lane.case.pr,
            scheduled.BASE,
            scheduled.TESTED,
            scheduled.SOURCE,
            scheduled.READER,
        )
        provider, group, landed = self.first_queue(first)
        self.assertEqual(provider.archives[artifact], published)
        self.assertEqual(core.decode_artifact(published), state)
        for path, raw in files.items():
            self.assertEqual(
                base64.b64decode(
                    provider.responses[f"contents/{path}?ref={group.tested}"]["content"]
                ),
                raw,
            )
        self.assertEqual(json.loads(debit)["slot"][1], 1)
        callback, carried = self.close_first(provider, first, group, landed)
        self.retained_lineage(provider, first, group, callback, landed, carried)
        self.assertEqual(provider.archives[debit_entry["id"]], debit_zip)
        self.assertEqual(provider.archives[artifact], published)
