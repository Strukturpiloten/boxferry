"""Price and fail-closed controls for the native listener's bounded startup reads."""

from __future__ import annotations

import base64
import unittest
from io import BytesIO
from pathlib import Path
from time import monotonic
from typing import Any
from unittest.mock import patch
from urllib.request import Request

import test_native_ordinary_scheduler as scheduled
from test_retry_cutover import CutoverAPI

from boxferry_ci import eligibility as core
from boxferry_ci import recovery


class StartupTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = core.GitHub(core.PRODUCER_REPOSITORY, "detached-startup")
        self.foreign = core.GitHub(core.PRODUCER_REPOSITORY, "detached-foreign")
        self.enterContext(self.api.scheduled_work())
        self.wire = CutoverAPI()
        self.wire.repository = core.PRODUCER_REPOSITORY
        self.wire.responses[""] = {"id": scheduled.policy.REPO_ID}
        self.head = scheduled.READER
        self.path = ".github/workflows/metadata.yml"
        self.body = b"name: Metadata\n"
        self.wire.files(self.head, {self.path: self.body})
        row = self.wire.responses[f"git/trees/{self.head}?recursive=1"]["tree"][0]
        self.entries = {self.path: (row["mode"], row["sha"])}
        self.enterContext(patch.object(core, "build_opener", return_value=self.wire))

    def read(self, deadline: float | None = None) -> dict[str, bytes]:
        return core._read_native_immutable_blobs(
            self.api,
            self.head,
            self.entries,
            deadline=self.api.deadline if deadline is None else deadline,
        )

    def test_exact_reply_only_and_no_unscoped_replay(self) -> None:
        opened = self.wire.open

        def check(request: Request, timeout: float) -> BytesIO:
            frame = core._NATIVE_IMMUTABLE_REQUEST.get()
            assert frame is not None
            for api, method, path, body in (
                (self.foreign, "POST", "/graphql", frame.payload),
                (self.api, "POST", "/graphql", frame.payload),
                (self.api, "POST", "/graphql", dict(frame.payload)),
                (self.api, "POST", "/repos/Strukturpiloten/boxferry/statuses/" + self.head, {}),
                (self.api, "GET", "/repos/Strukturpiloten/boxferry", None),
            ):
                with self.assertRaises(core.EligibilityError):
                    api.request(method, path, body)
            return opened(request, timeout)

        with patch.object(self.wire, "open", side_effect=check):
            self.assertEqual(self.read(), {self.path: self.body})
        self.assertEqual((self.api.requests, self.foreign.requests), (1, 0))
        self.assertIsNone(core._NATIVE_IMMUTABLE_REQUEST.get())
        with self.assertRaises(core.EligibilityError):
            self.api.request(
                "POST", "/graphql", {"query": "query ImmutableBlobs { viewer { login } }"}
            )

    def test_malformed_reply_does_not_retry_or_return_partial_bodies(self) -> None:
        replies = (
            b'{"data": {}, "data": {}}',
            b'{"data": {"repository": null}}',
            b'{"data": {"repository": {}}, "errors": [{}]}',
        )
        with patch.object(self.wire, "open", side_effect=[BytesIO(reply) for reply in replies]):
            for count, reply in enumerate(replies, 1):
                with self.subTest(reply=reply), self.assertRaises(core.EligibilityError):
                    self.read()
                self.assertEqual(self.api.requests, count)
                self.assertIsNone(core._NATIVE_IMMUTABLE_REQUEST.get())

    def test_deadline_crossed_in_flight_discards_the_valid_reply(self) -> None:
        opened = self.wire.open
        clock = [monotonic()]
        deadline = clock[0] + 1

        def late(request: Request, timeout: float) -> BytesIO:
            self.assertLessEqual(timeout, 1)
            reply = opened(request, timeout)
            clock[0] = deadline
            return reply

        with (
            patch.object(core.time, "monotonic", side_effect=lambda: clock[0]),
            patch.object(self.wire, "open", side_effect=late),
            self.assertRaises(core.ProofDeadline),
        ):
            self.read(deadline)
        self.assertEqual(self.api.requests, 1)
        self.assertIsNone(core._NATIVE_IMMUTABLE_REQUEST.get())

    def test_expired_or_reserved_read_never_reaches_opener(self) -> None:
        with patch.object(self.wire, "open", wraps=self.wire.open) as opener:
            with self.assertRaises(core.ProofDeadline):
                self.read(monotonic() - 1)
            self.api.requests = self.api.request_limit - core.RECEIPT_SERVICE_REQUESTS
            with self.assertRaises(core.EligibilityError):
                self.read()
        opener.assert_not_called()
        self.assertEqual(self.api.requests, self.api.request_limit - core.RECEIPT_SERVICE_REQUESTS)


class RegisteredStartupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scheduler = scheduled.NativeOrdinarySchedulerTests()
        self.addCleanup(self.scheduler.doCleanups)
        self.scheduler.setUp()

    def test_exact_startup_physical_counts_preserve_ordinary_report(self) -> None:
        fixture = self.scheduler
        result, paid = fixture.visit()
        fixture.assert_one_charged_opener(result, paid)
        self.assertEqual(result["reports"][scheduled.TESTED]["status"], "pass")
        [(start, end)] = fixture.phases["source"]
        self.assertEqual(end - start, 3)
        self.assertEqual(tuple(map(len, fixture.wire.immutable_batches)), (32, 17, 28, 28))

    def test_unavailable_epoch_keeps_ordinary_report(self) -> None:
        with patch.object(
            core, "_native_epoch_source", side_effect=core.EligibilityError("fixture")
        ) as lookup:
            result, _ = self.scheduler.visit()
        self.assertEqual(lookup.call_count, 1)
        self.assertEqual(result["reports"][scheduled.TESTED]["status"], "pass")
        self.assertEqual(self.scheduler.wire.immutable_batches, [])
        self.assertNotIn("proof", self.scheduler.phases)
        self.assertEqual((self.scheduler.dispatches, self.scheduler.effects), (0, 0))

    def test_unrelated_pr_does_not_read_optional_epoch(self) -> None:
        self.scheduler.case.stock.provider.pr["head"]["ref"] = "renovate/unrelated-lock"
        with patch.object(core, "_native_epoch_source", wraps=core._native_epoch_source) as lookup:
            result, _ = self.scheduler.visit()
        lookup.assert_not_called()
        self.assertEqual(result["reports"][scheduled.TESTED]["status"], "pass")
        self.assertEqual(self.scheduler.wire.immutable_batches, [])
        self.assertNotIn("proof", self.scheduler.phases)
        self.assertEqual((self.scheduler.dispatches, self.scheduler.effects), (0, 0))

    def test_conflicting_discovery_ref_leaves_ordinary_proof_to_live_pr(self) -> None:
        read = core.scheduled_pr_page

        def conflicting(
            api: core.GitHub, after: str | None, last: int
        ) -> tuple[list[tuple[str, dict[str, Any]]], bool]:
            entries, more = read(api, after, last)
            for _, row in entries:
                row["head"]["ref"] = "renovate/conflicting-ref"
            return entries, more

        with (
            patch.object(core, "scheduled_pr_page", side_effect=conflicting),
            patch.object(recovery, "probe_retained", wraps=recovery.probe_retained) as probe,
        ):
            result, paid = self.scheduler.visit()

        probe.assert_not_called()
        self.scheduler.assert_one_charged_opener(result, paid)

    def test_malformed_epoch_keeps_ordinary_report_and_never_uses_batch(self) -> None:
        lookup = core._native_epoch_source

        def malformed(
            api: core.GitHub,
            current: dict[str, Any],
            context: recovery.ServiceContext,
            implementation: str,
        ) -> str | None:
            with patch.object(
                core, "file_bytes", return_value=b'{"schema":"bad","schema":"duplicate"}'
            ):
                return lookup(api, current, context, implementation)

        with patch.object(core, "_native_epoch_source", side_effect=malformed) as queried:
            result, _ = self.scheduler.visit()
        self.assertEqual(queried.call_count, 1)
        self.assertEqual(result["reports"][scheduled.TESTED]["status"], "pass")
        self.assertEqual(self.scheduler.wire.immutable_batches, [])
        self.assertNotIn("proof", self.scheduler.phases)
        self.assertEqual((self.scheduler.dispatches, self.scheduler.effects), (0, 0))

    def test_retained_startup_uses_same_three_paid_hops(self) -> None:
        names = ("retry_native_retained", "retry_native_retained_policy", "retry_native_lineage")
        root = Path(recovery.__file__).resolve().parents[3]
        rows = self.scheduler.rows[f"git/trees/{scheduled.READER}?recursive=1"]["tree"]
        for name in names:
            path = f"automation/src/boxferry_ci/{name}.py"
            raw = (root / path).read_bytes()
            if not any(row["path"] == path for row in rows):
                oid = core._git_blob_id(raw)
                rows.append({"path": path, "type": "blob", "mode": "100644", "sha": oid})
                self.scheduler.wire.blob_bodies[oid] = raw
                self.scheduler.rows[f"contents/{path}?ref={scheduled.READER}"] = {
                    "type": "file",
                    "encoding": "base64",
                    "size": len(raw),
                    "content": base64.b64encode(raw).decode(),
                }
        api = core.GitHub(core.PRODUCER_REPOSITORY, "detached-retained-startup")
        with api.scheduled_work():
            _, receipt = recovery.native_listener(
                api, scheduled.READER, scheduled.BASE, retained=True
            )
            self.assertEqual(api.requests, 3)
            self.assertEqual(len(self.scheduler.wire.immutable_batches[-1]), 18)
            receipt.close()
            before = api.requests
            recovery.native_final_reader_closure(api, scheduled.READER, scheduled.BASE)
            self.assertEqual(api.requests - before, 5)
            self.assertEqual(len(self.scheduler.wire.immutable_batches), 1)
            path = recovery._NATIVE_LINEAGE_SOURCE
            key = f"contents/{path}?ref={scheduled.READER}"
            self.scheduler.rows[key]["size"] += 1
            with self.assertRaises((core.EligibilityError, recovery.RecoveryRefused)):
                recovery.native_final_reader_closure(api, scheduled.READER, scheduled.BASE)
            self.assertEqual(len(self.scheduler.wire.immutable_batches), 1)
