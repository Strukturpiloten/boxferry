"""Exercise the native reader through real guarded HTTP calls on the detached provider."""

from __future__ import annotations

import json
import unittest
from collections import Counter
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, tzinfo
from pathlib import Path
from typing import Self
from unittest.mock import patch

import test_retry_native_retained as retained

from boxferry_ci import admission_job, recovery, retry_prefix, retry_prepare, retry_selection
from boxferry_ci import eligibility as core
from boxferry_ci.retry_accounting import Refused, Writer
from boxferry_ci.retry_native_retained import Evidence

FIXTURE = Path(__file__).parent / "fixtures/native-immutable"
C = retained.fixture.fixture.C
B = retained.fixture.fixture.B
P = retained.fixture.fixture.P
W = retained.fixture.W
HEAD = "8" * 40


class NativeImmutableReadsTests(unittest.TestCase):
    def fixture(self) -> retained.NativeRetainedTests:
        case = retained.NativeRetainedTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        caller = (
            (FIXTURE / "ci-native.yml.txt")
            .read_bytes()
            .replace(b"ef1554bedf673b56e395b88a4876c0437cf9d0d6", C.encode())
        )
        preparation = (
            (FIXTURE / "prepare.yml.txt")
            .read_bytes()
            .replace(b"__SIGNED_DISTRIBUTED_PRODUCER_SHA__", C.encode())
        )
        self.assertTrue(admission_job.reviewed_caller(caller, C))
        workflows = {admission_job.CALLER: caller, retry_prepare.PREPARATION_PATH: preparation}
        for head in (P, B, retained.fixture.fixture.H, retained.fixture.fixture.ORIGINAL_MERGE):
            self.add_files(case, head, workflows)
        module_root = Path(core.__file__).resolve().parents[3]
        module_paths = (
            *recovery._RETRY_PREFIX_READER_CLOSURE,
            "automation/src/boxferry_ci/retry_native_retained.py",
        )
        self.add_files(case, C, {path: (module_root / path).read_bytes() for path in module_paths})
        self.assertEqual(
            len(
                [
                    row
                    for row in case.responses[f"git/trees/{P}?recursive=1"]["tree"]
                    if row["path"].startswith(".github/workflows/")
                ]
            ),
            32,
        )
        run = case.responses[f"actions/runs/{W}"]
        epoch = {
            "schema": "boxferry.retry-prefix-epoch.v1",
            "repository_id": run["repository"]["id"],
            "implementation": C,
            "dispatch_actor_id": 942,
            "opens_at": (case.fixture.starts[W] - timedelta(hours=1)).isoformat(),
            "expires_at": (case.fixture.starts[W] + timedelta(hours=1)).isoformat(),
            "last_ordinal": 1,
            "preparation": {
                "workflow_id": 731,
                "path": retry_prepare.PREPARATION_PATH,
                "blob": core._git_blob_id(preparation),
                "job": retry_prepare.PREPARATION_JOB,
            },
            "consumer": {
                "workflow_id": run["workflow_id"],
                "path": core.WORKFLOW_PATH,
                "blob": self.contents_blob(case, B, core.WORKFLOW_PATH),
                "job": retained.PUBLISHER_JOB,
            },
        }
        raw_epoch = json.dumps(epoch).encode()
        self.add_files(case, B, {retry_prepare.EPOCH_PATH: raw_epoch})
        rows = case.responses[f"git/trees/{B}?recursive=1"]["tree"]
        parsed_epoch = retry_prepare.parse_epoch(
            raw_epoch,
            epoch["repository_id"],
            C,
            {row["path"]: row["sha"] for row in rows},
            {row["path"]: row["mode"] for row in rows},
            now=case.fixture.observed_at(W),
        )
        case.authority = replace(case.authority, epoch_digest=parsed_epoch.digest)
        case.responses[f"git/trees/{HEAD}?recursive=1"] = deepcopy(
            case.responses[f"git/trees/{B}?recursive=1"]
        )
        case.responses[f"git/trees/{HEAD}?recursive=1"]["sha"] = HEAD
        case.responses[f"git/commits/{B}"] = {
            "sha": B,
            "tree": {"sha": HEAD},
            "verification": {"verified": True, "reason": "valid"},
        }
        case.responses["branches/main"] = {"name": "main", "protected": True, "commit": {"sha": B}}
        rest = f"https://api.github.com/repos/{case.provider.repository}"
        web = f"https://github.com/{case.provider.repository}"
        for route in (f"actions/runs/{W}", f"actions/runs/{W}/attempts/1"):
            case.responses[route].update(
                actor={"id": 942},
                triggering_actor={"id": 942},
                url=f"{rest}/actions/runs/{W}",
                html_url=f"{web}/actions/runs/{W}",
                workflow_url=f"{rest}/actions/workflows/{run['workflow_id']}",
                check_suite_url=f"{rest}/check-suites/{run['check_suite_id']}",
            )
        (job,) = case.responses[f"actions/runs/{W}/attempts/1/jobs?per_page=100"]["jobs"]
        job_id = job["id"]
        location = f"{web}/actions/runs/{W}/job/{job_id}"
        job.update(url=f"{rest}/actions/jobs/{job_id}", html_url=location, run_url=run["url"])
        case.responses[f"actions/jobs/{job_id}"].update(job)
        case.responses[f"check-runs/{job_id}"].update(url=job["check_run_url"], html_url=location)
        safe_now = case.fixture.observed_at(W)

        class ProviderClock(datetime):
            @classmethod
            def now(cls, tz: tzinfo | None = None) -> Self:
                return cls.fromtimestamp(safe_now.timestamp(), tz)

        for module in (retry_prefix, retry_prepare, core):
            self.enterContext(patch.object(module, "datetime", ProviderClock))
        self.enterContext(
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.NATIVE_PREFIX
            )
        )
        return case

    def add_files(
        self, case: retained.NativeRetainedTests, head: str, files: dict[str, bytes]
    ) -> None:
        key = f"git/trees/{head}?recursive=1"
        prior = case.responses[key]["tree"]
        case.provider.files(head, files)
        case.responses[key]["tree"].extend(row for row in prior if row["path"] not in files)
        for path, body in files.items():
            case.responses[f"contents/{path}?ref={head}"]["sha"] = core._git_blob_id(body)

    def contents_blob(self, case: retained.NativeRetainedTests, head: str, path: str) -> str:
        (row,) = [
            row
            for row in case.responses[f"git/trees/{head}?recursive=1"]["tree"]
            if row["path"] == path
        ]
        case.responses[f"contents/{path}?ref={head}"]["sha"] = row["sha"]
        return row["sha"]

    def prepare(self, case: retained.NativeRetainedTests) -> None:
        case.preparation(retained.fixture.S)
        case.preparation(retained.fixture.R, earlier=retained.fixture.S)

    def initial(
        self, case: retained.NativeRetainedTests, api: core.GitHub
    ) -> tuple[retry_prefix.Epoch, Writer, Evidence]:
        return recovery.native_retained_initial(
            *case.options(api, W),
            caller=B,
            publisher_job=retained.PUBLISHER_JOB,
            deadline=api.deadline,
        )

    def test_native_32_workflows_initial_and_unbatched_final(self) -> None:
        case = self.fixture()
        self.prepare(case)
        baseline = case.client()
        wire = case.fixture.harness.requests_seen
        with baseline.scheduled_work():
            previous = case.writer(baseline)
            preceding = baseline.requests
            baseline_final_start = len(wire)
            self.assertEqual(case.writer(baseline, prior=previous).proof, previous.proof)
        baseline_final = Counter(wire[baseline_final_start:])
        self.assertEqual(case.provider.immutable_batches, [])
        api = case.client()
        start = len(wire)
        posts = deepcopy(case.provider.posts)
        with api.scheduled_work():
            epoch, writer, evidence = self.initial(case, api)
            self.assertEqual(
                (writer.scope.run, writer.scope.caller_sha, writer.scope.implementation), (W, B, C)
            )
            self.assertEqual(epoch.consumer.job, retained.PUBLISHER_JOB)
            self.assertEqual(evidence.proof, previous.proof)
            initial_paid, initial_wire = api.requests, wire[start:]
            self.assertEqual(initial_paid, len(initial_wire) + 1)
            self.assertEqual(
                Counter((m, p) for m, p, _ in initial_wire if m == "POST"),
                {("POST", "/graphql"): 2},
            )
            self.assertEqual(len(case.provider.immutable_batches[0]), 28)
            self.assertIn(
                core._git_blob_id(
                    (FIXTURE / "prepare.yml.txt")
                    .read_bytes()
                    .replace(b"__SIGNED_DISTRIBUTED_PRODUCER_SHA__", C.encode())
                ),
                {row["sha"] for row in case.responses[f"git/trees/{P}?recursive=1"]["tree"]},
            )
            self.assertIsNone(core._NATIVE_RETAINED_READS.get())
            with self.assertRaisesRegex(recovery.RecoveryRefused, "single observation-only"):
                self.initial(case, api)
            self.assertEqual(api.requests, initial_paid)
            second = len(wire)
            final = case.writer(api, prior=evidence)
            self.assertEqual(final.proof, evidence.proof)
            self.assertFalse(any(m == "POST" for m, _, _ in wire[second:]))
            self.assertEqual(Counter(wire[second:]), baseline_final)
        self.assertEqual(case.provider.posts, posts)
        print(
            json.dumps(
                {
                    "unbatched_initial": preceding,
                    "unbatched_final": baseline.requests - preceding,
                    "native_initial": initial_paid,
                    "native_final": api.requests - initial_paid,
                    "batch_sizes": [len(x) for x in case.provider.immutable_batches],
                    "openers": 0,
                },
                sort_keys=True,
            )
        )

    def test_replaced_request_or_credential_never_reaches_transport(self) -> None:
        for fault in ("query", "variables", "client", "credential"):
            with self.subTest(fault=fault):
                self.assert_refused_request(fault)

    def assert_refused_request(self, fault: str) -> None:
        case = self.fixture()
        self.prepare(case)
        api = case.client()
        original = core.GitHub._native_outbound_guard
        start = len(case.fixture.harness.requests_seen)
        posts = deepcopy(case.provider.posts)

        def changed(
            client: core.GitHub, method: str, path: str, data: dict | None, *, consume: bool
        ) -> None:
            if method == "POST" and path == "/graphql" and client is api:
                assert data is not None
                if fault == "query":
                    data["query"] = "query Unbound{viewer{login}}"
                elif fault == "variables":
                    data["variables"]["oid0"] = "7" * 40
                elif fault == "client":
                    client = case.client()
                else:
                    client.token = "inert-replacement"
            original(client, method, path, data, consume=consume)

        with (
            api.scheduled_work(),
            patch.object(core.GitHub, "_native_outbound_guard", changed),
            self.assertRaisesRegex(core.EligibilityError, "lookup (request changed|lost its)"),
        ):
            self.initial(case, api)
        wire = case.fixture.harness.requests_seen[start:]
        self.assertEqual(api.requests, len(wire))
        self.assertFalse(any(method == "POST" for method, _, _ in wire))
        self.assertEqual(case.provider.posts, posts)
        self.assertIsNone(core._NATIVE_RETAINED_READS.get())

    def test_failed_or_late_reply_is_paid_once_and_closes_the_visit(self) -> None:
        for fault in ("partial", "replaced", "lost", "expired"):
            with self.subTest(fault=fault):
                self.assert_refused_reply(fault)

    def assert_refused_reply(self, fault: str) -> None:
        case = self.fixture()
        self.prepare(case)
        api = case.client()
        original = case.provider.immutable_reply
        start = len(case.fixture.harness.requests_seen)
        posts = deepcopy(case.provider.posts)

        def damaged(payload: dict) -> bytes:
            raw = original(payload)
            if fault == "lost":
                raise OSError("synthetic loss while reading immutable objects")
            if fault == "expired":
                api.deadline = 0
                return raw
            reply = json.loads(raw)
            blobs = reply["data"]["repository"]
            if fault == "partial":
                del blobs["blob0"]
            else:
                blobs["blob0"]["text"] += "x"
                blobs["blob0"]["byteSize"] += 1
            return json.dumps(reply).encode()

        with api.scheduled_work(), patch.object(case.provider, "immutable_reply", damaged):
            with self.assertRaises(core.EligibilityError):
                self.initial(case, api)
            paid = api.requests
            with self.assertRaisesRegex(recovery.RecoveryRefused, "single observation-only"):
                self.initial(case, api)
            self.assertEqual(api.requests, paid)
        self.assertEqual([len(batch) for batch in case.provider.immutable_batches], [28])
        wire = case.fixture.harness.requests_seen[start:]
        self.assertEqual(api.requests, len(wire))
        self.assertEqual([(m, p) for m, p, _ in wire if m == "POST"], [("POST", "/graphql")])
        self.assertEqual(case.provider.posts, posts)
        self.assertIsNone(core._NATIVE_RETAINED_READS.get())

    def test_absent_epoch_and_unappointed_query_are_fenced(self) -> None:
        case = self.fixture()
        api = case.client()
        before = len(case.fixture.harness.requests_seen)
        with api.scheduled_work(), self.assertRaisesRegex(core.EligibilityError, "outbound effect"):
            api.request(
                "POST",
                "/graphql",
                core._immutable_blob_query(
                    {(api.repository, C, "arbitrary"): ("100644", "1" * 40)}
                )[0],
            )
        self.assertEqual((api.requests, len(case.fixture.harness.requests_seen)), (0, before))
        case.responses[f"git/trees/{HEAD}?recursive=1"]["tree"] = [
            row
            for row in case.responses[f"git/trees/{HEAD}?recursive=1"]["tree"]
            if row["path"] != retry_prepare.EPOCH_PATH
        ]
        with api.scheduled_work(), self.assertRaisesRegex(Refused, "epoch"):
            self.initial(case, api)
        self.assertEqual(case.provider.immutable_batches, [])
        self.assertIsNone(core._NATIVE_RETAINED_READS.get())
