"""Scheduled retained S, R and W through the real policy and C/P boundaries."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta, tzinfo
from email.message import Message
from io import BytesIO
from pathlib import Path
from time import monotonic
from typing import Any, Self
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request

import test_admission_job as admission
import test_native_immutable_reads as immutable
import test_retry_native_retained as retained
import test_retry_prefix as prefix_fixture
from native_retry_fixtures import history_anchor

from boxferry_ci import (
    admission_job,
    eligibility_state,
    recovery,
    retry_evidence,
    retry_prepare,
    retry_routes,
)
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_retained as native
from boxferry_ci import retry_native_retained_policy as retained_policy
from boxferry_ci import retry_native_service as engine
from boxferry_ci import retry_prefix as prefix
from boxferry_ci import retry_subject as subject

P, B, C = immutable.P, immutable.B, immutable.C
S, R, W = retained.fixture.S, retained.fixture.R, retained.fixture.W
REST = f"https://api.github.com/repos/{core.PRODUCER_REPOSITORY}"
WEB = f"https://github.com/{core.PRODUCER_REPOSITORY}"
FIRST_ORDINAL = 1769
REHEARSAL = 228
REHEARSAL_TIME = datetime(2026, 12, 20, 6, 18, tzinfo=UTC)
DECEMBER_ORIGINAL = datetime(2026, 12, 24, 12, tzinfo=UTC)
OTHER = 234
ANOTHER = 235
P_RUN = 8000
P_ACTOR = 942
P_WORKFLOW = 731
SIGNED_LOG = "https://boxferry-test.invalid/native-retained-opening"


class DispatchReply(BytesIO):
    status = 200


def encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class RetainedSchedulerTests(unittest.TestCase):
    def setUp(self, *, qualify: bool | None = None) -> None:
        # The registered CLI fixture enrolls its own census after building these shared rows.
        qualify = self._testMethodName != "runTest" if qualify is None else qualify
        self.first_active_ordinal = FIRST_ORDINAL
        self.rehearsal: dict[str, Any] | None = None
        if qualify:
            self.date_original()
        harness = immutable.NativeImmutableReadsTests()
        self.case = harness.fixture()
        self.addCleanup(harness.doCleanups)
        self.harness = harness
        self.provider = self.case.provider
        self.rows = self.case.responses
        self.birth = self.case.birth
        self.rows[f"commits/{self.birth.tested}/statuses?per_page=100"] = []
        self.rows[f"actions/workflows/{P_WORKFLOW}/runs?per_page=100"] = {
            "total_count": 0,
            "workflow_runs": [],
        }
        self.now = self.case.fixture.observed_at(W)
        self.dispatches = self.effects = 0
        self.timeline_reads: list[int] = []
        self.preparation_requests: int | None = None
        self.charges: list[ledger.Binding] = []
        self.clock_modules()
        self.enterContext(patch.object(prefix, "_USED_CONSUMERS", set()))
        self.enterContext(patch.object(engine, "_C_DISPATCHED", set()))
        self.install_policy()
        self.install_original()
        if qualify:
            self.install_current_policy()
        self.install_provider()

    def date_original(self) -> None:
        source_fixture = retained.fixture.fixture
        self.enterContext(patch.object(source_fixture, "CREATED", DECEMBER_ORIGINAL))
        self.enterContext(patch.object(admission, "CREATED", policy._utc_key(DECEMBER_ORIGINAL)))
        self.enterContext(
            patch.object(
                admission, "END", policy._utc_key(DECEMBER_ORIGINAL + timedelta(minutes=4))
            )
        )
        redirect = retained.NativeRetainedTests.redirect_original_logs

        def dated_redirect(case: retained.NativeRetainedTests) -> None:
            for path, body in case.responses.items():
                if path.endswith("/logs") and isinstance(body, bytes):
                    case.responses[path] = body.replace(b"2026-11-04T", b"2026-12-24T")
            redirect(case)

        self.enterContext(
            patch.object(retained.NativeRetainedTests, "redirect_original_logs", dated_redirect)
        )

    def install_current_policy(self) -> None:
        # Use the same signed-tree and enrolled-policy fixture builders as the registered CLI.
        # This fixture still exercises the separately metered S/R/W adapter entry points.
        from test_native_retained_service import RetainedServiceTests

        registered = RetainedServiceTests()
        self.addCleanup(registered.doCleanups)
        registered.fixture = self
        registered.rows = self.rows
        registered.provider = self.provider
        registered.birth = self.birth
        registered.actors = {}
        registered.preactivation = True
        registered.original_created = DECEMBER_ORIGINAL
        registered.first_active_ordinal = FIRST_ORDINAL
        registered.move_original_job_clocks_to_december()
        registered.install_sources()
        registered.install_joined_policy()
        self.rehearsal = registered.actors[REHEARSAL]
        self.first_active_ordinal = registered.first_active_ordinal
        self.writer_route = (
            f"actions/workflows/{policy.C}/runs?created="
            + quote(">=" + policy._utc_key(REHEARSAL_TIME), safe="")
            + f"&per_page={policy.WRITER_PAGE}&page=1"
        )

    def clock_modules(self) -> None:
        now = self.now

        class Clock(datetime):
            @classmethod
            def now(cls, tz: tzinfo | None = None) -> Self:
                return cls.fromtimestamp(now.timestamp(), tz)

        for module in (native, policy, retained_policy, engine, retry_evidence, eligibility_state):
            self.enterContext(patch.object(module, "datetime", Clock))

    def blob(self, content: bytes) -> str:
        oid = core._git_blob_id(content)
        self.rows[f"git/blobs/{oid}"] = {
            "sha": oid,
            "size": len(content),
            "encoding": "base64",
            "content": base64.b64encode(content).decode(),
        }
        return oid

    def install_policy(self) -> None:
        base_tree = self.rows[f"git/trees/{P}?recursive=1"]["tree"]
        catalog = {
            row["path"]: (row["mode"], row["type"], row["sha"])
            for row in base_tree
            if row["path"].startswith(".github/workflows/")
        }
        self.assertEqual(len(catalog), 32)
        original = self.rows[f"actions/runs/{self.birth.run}"]
        created = core.utc(original["created_at"])
        self.opened = created - timedelta(seconds=1)
        self.starts = self.opened - timedelta(days=1)
        expires = self.now + timedelta(hours=1)
        generation, enforcement, previous = "2" * 64, "3" * 64, "4" * 40
        consumer_blob = catalog[core.WORKFLOW_PATH][2]
        prepare_blob = catalog[retry_prepare.PREPARATION_PATH][2]
        anchored = history_anchor()
        historical = json.loads(anchored)["recovery_frontier"]
        slots = {f"gap:{run}" for run in historical["observation_gaps"]}
        slots.update(
            f"pending:{row['run_id']}:{row['run_attempt']}" for row in historical["pending"]
        )
        slots.update(f"unattributed:{slot}" for slot in policy.UNATTRIBUTED)
        protection = self.case.authority.protection
        inventory = policy._digest({name: row[2] for name, row in catalog.items()})
        shared = {
            "schema": "boxferry.native-retry-policy.v1",
            "repository_id": self.birth.repository_id,
            "topic": self.birth.ref,
            "reader": C,
            "generation": generation,
            "route_baseline": previous,
            "starts": policy._utc_key(self.starts),
            "expires": policy._utc_key(expires),
            "protection": protection,
            "caller_digest": admission_job.NATIVE_CALLER_SHA256,
            "source_inventory": inventory,
            "consumer": {
                "workflow": policy.C,
                "path": core.WORKFLOW_PATH,
                "blob": consumer_blob,
                "job": retained.PUBLISHER_JOB,
                "first_ordinal": FIRST_ORDINAL,
                "protocol": "opaque-prefix-only-scheduled-v1",
            },
            "preparation": {
                "workflow": P_WORKFLOW,
                "path": policy.PREPARE,
                "blob": prepare_blob,
                "job": retry_prepare.PREPARATION_JOB,
            },
            "issuers": {
                "scheduled": {
                    "principal": P_ACTOR,
                    "source": C,
                    "selector": "scheduled-c",
                    "callers": [],
                    "workflow": policy.C,
                    "enforcement": enforcement,
                    "aliases": [],
                },
                "legacy": {
                    "principal": 2,
                    "source": previous,
                    "selector": "legacy-failed-job",
                    "callers": [previous],
                    "workflow": policy.C,
                    "enforcement": enforcement,
                    "aliases": [],
                },
            },
            "history": {
                slot: {
                    "issuer": "legacy",
                    "source": previous,
                    "caller": previous,
                    "workflow": policy.C,
                    "run": int(slot.split(":")[1]),
                    "attempt": int(slot.split(":")[2]) if slot.startswith("pending:") else 1,
                    "evidence": enforcement,
                    "outcome": "unresolved",
                    "aliases": [],
                }
                for slot in slots
            },
            "anchor": base64.b64encode(anchored).decode(),
        }
        owner = policy._digest(shared)
        shared_raw = encode({**shared, "owner_evidence": owner})
        shared_hash = hashlib.sha256(shared_raw).hexdigest()
        retained_raw = encode(
            {
                "version": 1,
                "route": "retained-original",
                "repository_id": self.birth.repository_id,
                "ci": policy.CI,
                "sender": retained_policy._SENDER,
                "reader": C,
                "catalog": retry_routes._digest(catalog),
                "protection": protection,
                "routing_since": policy._utc_key(self.starts),
                "generation": generation,
                "cutover": shared_hash,
                "lineage": "5" * 64,
                "shared_history": {
                    "owner_evidence": owner,
                    "source_inventory": inventory,
                    "record": shared_hash,
                },
            }
        )
        epoch = self.rows[f"contents/{retry_prepare.EPOCH_PATH}?ref={B}"]
        evidence = {
            policy.PATH: shared_raw,
            retained_policy.POLICY_PATH: retained_raw,
            retry_prepare.EPOCH_PATH: base64.b64decode(epoch["content"]),
            "automation/data/retry-native-approval.json": encode(
                {
                    "schema": "boxferry.native-retry-approval.v1",
                    "owner_evidence": owner,
                    "source_inventory": inventory,
                    "record": shared_hash,
                }
            ),
        }
        for data in evidence.values():
            self.blob(data)
        manifest = self.rows[f"contents/{recovery.MANIFEST_PATH}?ref={P}"]
        self.blob(base64.b64decode(manifest["content"]))
        for head, parent in ((P, previous), (B, P)):
            self.harness.add_files(self.case, head, evidence)
            tree_id = ("6" if head == P else "8") * 40
            tree = deepcopy(self.rows[f"git/trees/{head}?recursive=1"])
            self.rows[f"git/trees/{tree_id}?recursive=1"] = {**tree, "sha": tree_id}
            self.rows[f"git/commits/{head}"] = {
                "sha": head,
                "tree": {"sha": tree_id},
                "parents": [{"sha": parent}],
                "verification": {"verified": True, "reason": "valid"},
            }
        self.harness.add_files(
            self.case,
            C,
            {
                path: (Path(core.__file__).resolve().parents[3] / path).read_bytes()
                for path in (
                    *native._POLICY_MODULES,
                    "automation/src/boxferry_ci/retry_native_service.py",
                )
            },
        )
        self.writer_route = (
            f"actions/workflows/{policy.C}/runs?created="
            + quote(">=" + policy._utc_key(self.starts), safe="")
            + f"&per_page={policy.WRITER_PAGE}&page=1"
        )

    def install_original(self) -> None:
        birth = self.birth
        original_path = f"actions/runs/{birth.run}"
        original = self.rows[original_path]
        original.update(
            run_number=88,
            actor={"id": subject.NATIVE_RENOVATE_ID, "login": "renovate[bot]", "type": "Bot"},
        )
        self.rows[f"{original_path}/attempts/1"] = deepcopy(original)
        self.rows[
            f"actions/workflows/{policy.CI}/runs?head_sha={birth.head}&event=pull_request&per_page=20"
        ] = {
            "total_count": 1,
            "workflow_runs": [original],
        }
        self.rows[f"actions/runs?head_sha={birth.head}&per_page={policy.MAX_LIST}"] = {
            "total_count": 1,
            "workflow_runs": [original],
        }
        for query in (
            f"head_sha={birth.tested}",
            *(f"branch=gh-readonly-queue%2Fmain%2Fpr-{birth.pr}-{sha}" for sha in (P, B)),
        ):
            self.rows[f"actions/runs?{query}&per_page={policy.MAX_LIST}"] = {
                "total_count": 0,
                "workflow_runs": [],
            }
        pull = self.rows[f"pulls/{birth.pr}"]
        pull.update(id=829, created_at=policy._utc_key(self.opened))
        pull["user"] = original["actor"]
        pull["base"]["sha"] = B
        jobs = self.rows[f"{original_path}/attempts/1/jobs?per_page=100"]["jobs"]
        plan = next(job for job in jobs if job["name"] == admission_job.NATIVE_PLAN_JOB)
        mark = {
            "name": subject.NATIVE_OPENING_STEP,
            "number": 99,
            "status": "completed",
            "conclusion": "success",
        }
        plan["steps"].append(mark)
        self.rows[f"actions/jobs/{plan['id']}"]["steps"] = deepcopy(plan["steps"])
        self.marker_endpoint = f"{REST}/actions/jobs/{plan['id']}/steps/99/logs"
        self.marker = (
            policy._utc_key(self.opened).encode()
            + b" "
            + subject.NATIVE_EVENT_MARKER
            + encode(
                [
                    birth.repository_id,
                    subject.NATIVE_RENOVATE_ID,
                    pull["id"],
                    birth.pr,
                    birth.node,
                    birth.head,
                    birth.base,
                    policy._utc_key(self.opened),
                    birth.run,
                    birth.tested,
                    "a" * 64,
                ]
            )
            + b"\n"
        )
        self.timeline = {
            "data": {
                "repository": {
                    "nameWithOwner": birth.repository,
                    "databaseId": birth.repository_id,
                    "ref": {"target": {"oid": B}},
                    "pullRequest": {
                        "id": birth.node,
                        "databaseId": pull["id"],
                        "number": birth.pr,
                        "state": "OPEN",
                        "headRefName": birth.ref,
                        "headRefOid": birth.head,
                        "baseRefName": "main",
                        "baseRefOid": B,
                        "createdAt": policy._utc_key(self.opened),
                        "isCrossRepository": False,
                        "mergeQueueEntry": None,
                        "commits": {
                            "totalCount": 1,
                            "pageInfo": {"hasNextPage": False},
                            "nodes": [
                                {
                                    "commit": {
                                        "oid": birth.head,
                                        "parents": {"totalCount": 1, "nodes": [{"oid": P}]},
                                    }
                                }
                            ],
                        },
                        "timelineItems": {
                            "nodes": [],
                            "totalCount": 0,
                            "pageInfo": {"hasPreviousPage": False, "hasNextPage": False},
                        },
                    },
                }
            }
        }

    def install_provider(self) -> None:
        opener = self.provider.open

        def open_request(request: Request, timeout: float) -> object:
            if request.full_url == SIGNED_LOG:
                self.assertIsNone(request.get_header("Authorization"))
                return BytesIO(self.marker)
            if request.full_url == self.marker_endpoint:
                headers = Message()
                headers["Location"] = SIGNED_LOG
                raise HTTPError(
                    request.full_url, 302, "fixture signed native opening", headers, None
                )
            if request.selector == "/graphql":
                assert isinstance(request.data, bytes)
                value = json.loads(request.data)
                if value.get("query") == core._NATIVE_TIMELINE_QUERY:
                    self.assertEqual(value["variables"], {"number": self.birth.pr})
                    self.timeline_reads.append(self.active)
                    return BytesIO(encode(self.timeline))
            if request.get_method() == "POST" and request.full_url.endswith("/dispatches"):
                return self.dispatch(request)
            if request.get_method() == "POST" and request.full_url.endswith("/rerun-failed-jobs"):
                self.assertEqual(
                    request.full_url, f"{REST}/actions/runs/{self.birth.run}/rerun-failed-jobs"
                )
                self.assertEqual(request.data, b"{}")
                self.effects += 1
                return BytesIO(b"{}")
            return opener(request, timeout)

        self.enterContext(patch.object(self.provider, "open", side_effect=open_request))

    def dispatch(self, request: Request) -> BytesIO:
        self.dispatches += 1
        self.assertEqual(
            request.full_url, f"{REST}/actions/workflows/dependency-retry-prepare.yml/dispatches"
        )
        assert isinstance(request.data, bytes)
        value = json.loads(request.data)
        host = self.case.client()
        wire = prefix_fixture.Wire()
        epoch = self.ready.epoch
        wire.epoch = epoch
        wire.now = self.now - timedelta(seconds=1)
        wire.registered(P_RUN, epoch.preparation, 1)
        row = wire.runs[P_RUN]
        repo = {"id": self.birth.repository_id, "full_name": self.birth.repository}
        row.update(
            head_sha=B,
            repository=repo,
            head_repository=repo,
            actor={"id": P_ACTOR},
            triggering_actor={"id": P_ACTOR},
        )
        job = wire.jobs[P_RUN][0]
        job["head_sha"] = B
        check = {
            "id": job["id"],
            "url": job["check_run_url"],
            "html_url": job["html_url"],
            "details_url": job["html_url"],
            "name": job["name"],
            "head_sha": B,
            "status": "completed",
            "conclusion": "success",
            "app": {"id": 15368, "slug": "github-actions"},
            "check_suite": {"id": row["check_suite_id"]},
        }
        self.rows[f"actions/runs/{P_RUN}"] = row
        self.rows[f"actions/runs/{P_RUN}/attempts/1"] = row
        self.rows[f"actions/runs/{P_RUN}/attempts/1/jobs?per_page=100"] = {
            "total_count": 1,
            "jobs": [job],
        }
        self.rows[f"check-runs/{job['id']}"] = check
        self.rows[f"actions/workflows/{P_WORKFLOW}/runs?per_page=100"] = {
            "total_count": 1,
            "workflow_runs": [row],
        }
        self.rows[f"actions/workflows/{P_WORKFLOW}"] = {
            "id": P_WORKFLOW,
            "path": retry_prepare.PREPARATION_PATH,
            "state": "active",
        }
        reread, retained_policy_present = retry_prepare._load_epoch(host, B, C, P_ACTOR, None)
        self.assertEqual(reread, epoch)
        raw = prefix.prepare(
            host,
            reread,
            P_RUN,
            value["inputs"]["proposal"].encode(),
            source_sha=B,
            deadline=host.deadline,
            retained_policy_present=retained_policy_present,
        )
        self.preparation_requests = host.requests
        wire.publish(P_RUN, raw)
        artifact, content = wire.archives[P_RUN]
        artifact["workflow_run"].update(
            repository_id=self.birth.repository_id,
            head_repository_id=self.birth.repository_id,
            head_sha=B,
        )
        self.rows[f"actions/runs/{P_RUN}/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [artifact],
        }
        self.provider.archives[artifact["id"]] = content
        return DispatchReply(
            encode(
                {
                    "workflow_run_id": P_RUN,
                    "run_url": f"{REST}/actions/runs/{P_RUN}",
                    "html_url": f"{WEB}/actions/runs/{P_RUN}",
                }
            )
        )

    def visit(
        self, run: int, api: core.GitHub, prior: dict[str, Any] | None = None
    ) -> native.Publication | native.RetainedRetry | None:
        self.active = run
        order = (S, OTHER, R, ANOTHER, W)
        for callback, earlier, later in ((OTHER, S, R), (ANOTHER, R, W)):
            if order.index(run) >= order.index(later):
                created = self.case.fixture.starts[earlier] + timedelta(minutes=10)
                unrelated = {
                    **self.rows[f"actions/runs/{earlier}"],
                    "id": callback,
                    "event": "workflow_run",
                    "created_at": policy._utc_key(created),
                    "run_started_at": policy._utc_key(created),
                    "updated_at": policy._utc_key(created + timedelta(seconds=2)),
                }
                self.rows[f"actions/runs/{callback}"] = unrelated
        writers = [self.rehearsal] if self.rehearsal is not None else []
        for offset, identifier in enumerate(order[: order.index(run) + 1]):
            row = self.rows[f"actions/runs/{identifier}"]
            row["run_number"] = self.first_active_ordinal + offset
            if identifier not in (OTHER, ANOTHER):
                exact = self.rows[f"actions/runs/{identifier}/attempts/1"]
                exact["run_number"] = row["run_number"]
            writers.append({**row, "created_at": policy._utc_key(core.utc(row["created_at"]))})
        self.rows[self.writer_route] = {"total_count": len(writers), "workflow_runs": writers}
        ctx = replace(
            self.case.contexts[run],
            previous=prior
            or {
                "recovery_frontier": self.case.contexts[run].frontier,
                "reruns": {},
                "ordinary_subjects": {},
                "recoveries": {},
            },
        )
        locator = native.preparation_hint(prior, self.birth.pr, self.birth.run, B)
        listener, source = recovery.native_listener(api, C, B, retained=True)
        self.assertIs(listener, engine)
        try:
            return native.prepared_retained_visit(
                api,
                ctx,
                self.birth.pr,
                C,
                self.case.fixture.observed_at(run),
                self.case.state,
                caller=B,
                deadline=api.deadline,
                preparation_run=locator,
                source_proof=source,
            )
        finally:
            source.close()

    def reprove(self, api: core.GitHub, result: native.RetainedRetry) -> retry_routes.RouteProof:
        return result.reprove()

    def artifacts(self) -> dict[str, Any]:
        api = self.case.client()
        with api.scheduled_work():
            s = self.visit(S, api)
            self.assertIsInstance(s, native.Publication)
            assert isinstance(s, native.Publication)
            self.case.complete(S, s)
        carried = core.decode_artifact(self.provider.archives[S + 10000])
        carried.pop(native.prep.ARCHIVE_FIELD)
        carried["run_id"] = OTHER
        api = self.case.client()
        with api.scheduled_work():
            r = self.visit(R, api, carried)
            self.assertIsInstance(r, native.Publication)
            assert isinstance(r, native.Publication)
            self.assertEqual(r.preparation_run, S)
            self.case.complete(R, r)
        following = core.decode_artifact(self.provider.archives[R + 10000])
        following.pop(native.prep.ARCHIVE_FIELD)
        following.update(run_id=ANOTHER, reports={})
        self.assertIsNone(native.preparation_hint(following, self.birth.pr, self.birth.run, B))
        return following

    def test_real_policy_stages_and_single_charged_opener(self) -> None:
        carried = self.artifacts()
        api = self.case.client()
        with api.scheduled_work():
            result = self.visit(W, api, carried)
            self.assertIsInstance(result, native.RetainedRetry)
            assert isinstance(result, native.RetainedRetry)
            self.ready = result
            upper = api.requests
            started = monotonic()
            final_cost = {}

            def reprove() -> retry_routes.RouteProof:
                before, clock = api.requests, monotonic()
                proof = self.reprove(api, result)
                final_cost.update(requests=api.requests - before, seconds=monotonic() - clock)
                return proof

            def charge() -> None:
                engine.charge_and_retry(
                    api,
                    result.epoch,
                    result.initial,
                    reprove,
                    self.charges.append,
                    caller=B,
                    deadline=api.deadline,
                    authority_expires=result.authority_expires,
                    reproof_cost=result.reproof_cost,
                    preparation_wait=ledger.Cost(4, 100),
                    authorize_seconds=55,
                    cutoff_seconds=30,
                )

            charge()
            measured = api.requests
            with self.assertRaisesRegex(
                (recovery.RecoveryRefused, core.EligibilityError), "already attempted|headroom"
            ):
                charge()
            with self.assertRaisesRegex(recovery.RecoveryRefused, "already been attempted"):
                self.reprove(api, result)
            print(
                json.dumps(
                    {
                        "adapter_initial": result.initial_cost.requests,
                        "initial_seconds": result.initial_cost.seconds,
                        "W_before_charge_engine": upper,
                        "final": final_cost,
                        "total_C": measured,
                        "C_replay_readback": api.requests - measured,
                        "P": self.preparation_requests,
                        "charge_and_cutoff_seconds": monotonic() - started,
                        "timelines": self.timeline_reads,
                    },
                    sort_keys=True,
                )
            )
        self.assertEqual((self.dispatches, self.effects, len(self.charges)), (1, 1, 1))
        self.assertEqual(self.timeline_reads.count(W), 2)
        self.assertLessEqual(api.requests, 500 - core.RECEIPT_SERVICE_REQUESTS)

    def test_retained_selector_cannot_skip_a_denied_earliest_original(self) -> None:
        api = self.case.client()
        route = (
            f"actions/workflows/{policy.CI}/runs?head_sha={self.birth.head}"
            "&event=pull_request&per_page=20"
        )
        actual = self.rows[route]["workflow_runs"][0]
        predecessor = {
            **actual,
            "id": self.birth.run - 1,
            "run_number": actual["run_number"] - 1,
            "created_at": policy._utc_key(self.opened),
            "conclusion": "cancelled",
        }
        self.rows[route] = {"total_count": 2, "workflow_runs": [actual, predecessor]}
        with api.scheduled_work(), self.assertRaisesRegex(core.EligibilityError, "exact failed"):
            self.visit(S, api)
        self.assertEqual(self.timeline_reads, [])
        self.assertEqual((self.dispatches, self.effects), (0, 0))

    def test_changed_protection_after_debit_keeps_charge_without_opener(self) -> None:
        carried = self.artifacts()
        api = self.case.client()
        with api.scheduled_work():
            result = self.visit(W, api, carried)
            assert isinstance(result, native.RetainedRetry)
            self.ready = result

            def revoke(binding: ledger.Binding) -> None:
                self.charges.append(binding)
                self.rows["branches/main"]["protected"] = False

            with self.assertRaisesRegex(recovery.RecoveryRefused, "protected main changed"):
                engine.charge_and_retry(
                    api,
                    result.epoch,
                    result.initial,
                    lambda: self.reprove(api, result),
                    revoke,
                    caller=B,
                    deadline=api.deadline,
                    authority_expires=result.authority_expires,
                    reproof_cost=result.reproof_cost,
                    preparation_wait=ledger.Cost(4, 100),
                    authorize_seconds=55,
                    cutoff_seconds=30,
                )
        self.assertEqual((self.dispatches, self.effects, len(self.charges)), (1, 0, 1))
        self.assertIn(P_RUN + 1000, self.provider.archives)

    def test_real_policy_rejects_superseded_holder_before_send(self) -> None:
        carried = self.artifacts()
        api = self.case.client()
        with api.scheduled_work():
            result = self.visit(W, api, carried)
            assert isinstance(result, native.RetainedRetry)
            self.rows[f"actions/runs/{W}/attempts/1"]["status"] = "completed"
            with self.assertRaisesRegex(recovery.RecoveryRefused, "exact live publisher"):
                self.reprove(api, result)
        self.assertEqual((self.dispatches, self.effects), (0, 0))

    def test_real_policy_rejects_moved_target_before_final(self) -> None:
        carried = self.artifacts()
        api = self.case.client()
        with api.scheduled_work():
            result = self.visit(W, api, carried)
            assert isinstance(result, native.RetainedRetry)
            self.rows["branches/main"]["commit"]["sha"] = P
            with self.assertRaisesRegex(recovery.RecoveryRefused, "protected main changed"):
                self.reprove(api, result)
            with self.assertRaisesRegex(recovery.RecoveryRefused, "already been attempted"):
                self.reprove(api, result)
        self.assertEqual((self.dispatches, self.effects), (0, 0))
