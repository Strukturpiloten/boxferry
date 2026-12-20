from __future__ import annotations

import io
import json
import unittest
from dataclasses import replace
from datetime import timedelta
from unittest.mock import patch
from urllib.request import Request

import test_retry_prefix as fixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_routes
from boxferry_ci import retry_accounting as accounting
from boxferry_ci import retry_native_service as engine
from boxferry_ci import retry_prefix as prefix


class Stream(io.BytesIO):
    status = 200


class Wire(fixture.Wire):
    def __init__(self) -> None:
        super().__init__()
        self.epoch = replace(self.epoch, last_ordinal=1)
        self.clock = 100.0
        self.ready_at = 165.0
        self.paid_polls: list[float] = []
        self.preparation_requests: list[str] = []
        self.pending_archive: bytes | None = None

    def advance(self, seconds: float) -> None:
        self.clock += seconds

    def open(self, request: Request, timeout: float) -> io.BytesIO:
        url = request.full_url
        if url.endswith("/dispatches"):
            self.preparation_requests.append(url)
            self.registered(200, self.epoch.preparation, 1)
            raw = request.data
            assert isinstance(raw, bytes)
            payload = json.loads(raw)
            assert payload["ref"] == "main"
            p = core.GitHub(fixture.REPO, "preparation-fixture")
            self.pending_archive = prefix.prepare(
                p,
                self.epoch,
                200,
                payload["inputs"]["proposal"].encode(),
                source_sha=fixture.HEAD,
                deadline=self.clock + 100,
            )
            return Stream(
                json.dumps(
                    {
                        "workflow_run_id": 200,
                        "run_url": f"https://api.github.com/repos/{fixture.REPO}/actions/runs/200",
                        "html_url": f"https://github.com/{fixture.REPO}/actions/runs/200",
                    }
                ).encode()
            )
        if url.endswith("/branches/main"):
            self.paths.append(url)
            return io.BytesIO(b"{}")
        if url.endswith("/actions/runs/200") and self.pending_archive is not None:
            self.paid_polls.append(self.clock)
            if self.clock >= self.ready_at:
                self.publish(200, self.pending_archive)
                self.pending_archive = None
        return super().open(request, timeout)


class NativeScheduledEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.wire = Wire()
        self.api = core.GitHub(fixture.REPO, "consumer-fixture")
        self.enterContext(patch.object(core, "build_opener", return_value=self.wire))
        self.enterContext(patch.object(core.time, "monotonic", side_effect=lambda: self.wire.clock))
        self.enterContext(patch.object(core.time, "sleep", side_effect=self.wire.advance))
        self.enterContext(patch.object(prefix, "_USED_CONSUMERS", set()))
        self.enterContext(patch.object(engine, "_C_DISPATCHED", set()))
        self.api.deadline = 400.0
        self.mirrors: list[accounting.Binding] = []
        sample = fixture.RetryPrefixTests()
        sample.wire = self.wire
        sample.epoch = self.wire.epoch
        _, initial = sample.subject()
        original = replace(initial.binding.original, base=fixture.HEAD)
        self.proof = replace(
            initial,
            binding=replace(
                initial.binding,
                original=original,
                live_base=fixture.HEAD,
                receipts=(replace(initial.binding.receipts[0], graph=original),),
            ),
        )
        self.final_proof = self.proof
        self.reproofs = 0

        def paid_closure(client: core.GitHub, implementation: str, caller: str) -> None:
            self.assertIs(client, self.api)
            self.assertEqual((implementation, caller), (fixture.IMPLEMENTATION, fixture.HEAD))
            for _ in range(recovery.RETRY_PREFIX_SOURCE_REQUESTS):
                client.get("branches/main")

        self.enterContext(
            patch.object(recovery, "retry_prefix_reader_closure", side_effect=paid_closure)
        )

        def paid_final_closure(client: core.GitHub, implementation: str, caller: str) -> None:
            paid_closure(client, implementation, caller)
            for _ in range(
                recovery.NATIVE_FINAL_SOURCE_REQUESTS - recovery.RETRY_PREFIX_SOURCE_REQUESTS
            ):
                client.get("branches/main")

        self.enterContext(
            patch.object(recovery, "native_final_reader_closure", side_effect=paid_final_closure)
        )

    def reprove(self) -> retry_routes.RouteProof:
        self.reproofs += 1
        self.api.get("branches/main")
        return self.final_proof

    def run_route(self) -> None:
        with self.api.scheduled_work():
            engine.charge_and_retry(
                self.api,
                self.wire.epoch,
                self.proof,
                self.reprove,
                self.mirrors.append,
                caller=fixture.HEAD,
                deadline=300.0,
                authority_expires=self.wire.now + timedelta(minutes=5),
                reproof_cost=accounting.Cost(1, 25.0),
                preparation_wait=accounting.Cost(3, 90.0),
                authorize_seconds=30.0,
                cutoff_seconds=20.0,
            )

    def test_late_preparation_still_uses_one_final_reproof_and_one_opener(self) -> None:
        self.run_route()
        self.assertEqual(self.wire.paid_polls, [100.0, 135.0, 170.0])
        self.assertEqual(len(self.wire.preparation_requests), 1)
        self.assertEqual(self.reproofs, 1)
        self.assertEqual(self.mirrors, [self.proof.binding])
        self.assertEqual(self.wire.posts, ["actions/runs/700/rerun-failed-jobs"])
        # Authorizing a terminal P also authenticates its exact provider Check.
        self.assertEqual(
            [path for path in self.wire.paths if "/check-runs/" in path],
            [f"https://api.github.com/repos/{fixture.REPO}/check-runs/5200"],
        )
        self.assertEqual(self.api.requests, 44)

    def test_poll_timeout_does_not_open_or_repeat_dispatch(self) -> None:
        self.wire.ready_at = 250.0
        with self.assertRaisesRegex(recovery.RecoveryRefused, "paid window"):
            self.run_route()
        self.assertEqual(self.wire.paid_polls, [100.0, 135.0, 170.0])
        self.assertEqual(self.wire.posts, [])
        self.assertEqual(self.mirrors, [])
        with (
            self.api.scheduled_work(),
            core._native_effect_request(self.api, 300.0, intent=b"second"),
            self.assertRaisesRegex(core.EligibilityError, "already attempted"),
        ):
            self.api._dispatch_retry_preparation(
                b"second",
                caller=fixture.HEAD,
                implementation=fixture.IMPLEMENTATION,
                deadline=300.0,
                reserve_requests=1,
            )
        self.assertEqual(len(self.wire.preparation_requests), 1)

    def test_graph_drift_after_durable_charge_keeps_mirror_and_refuses_send(self) -> None:
        self.final_proof = replace(
            self.proof, binding=replace(self.proof.binding, history_proof="d" * 64)
        )
        with self.assertRaisesRegex(recovery.RecoveryRefused, "changed after debit"):
            self.run_route()
        self.assertEqual(self.reproofs, 1)
        self.assertEqual(self.mirrors, [self.proof.binding])
        self.assertEqual(len(self.wire.preparation_requests), 1)
        self.assertEqual(self.wire.posts, [])

    def test_effect_frame_denies_altered_body_and_another_original(self) -> None:
        with core._native_effect_request(self.api, 250.0, intent=b"original"):
            with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
                self.api._request(
                    "POST",
                    core._RETRY_PREPARATION_PATH,
                    {"ref": "main", "inputs": {"proposal": "changed"}},
                    preparation_dispatch=True,
                )
        with core._native_effect_request(self.api, 250.0, original_run=700):
            with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
                self.api.scoped_retry_post(701, lambda: None)(self.wire.now + timedelta(minutes=1))
        self.assertEqual(self.api.requests, 0)
        self.assertEqual(self.wire.posts, [])

    def test_ambiguous_failed_jobs_reply_preserves_spend_and_cannot_replay(self) -> None:
        self.wire.uncertain = True
        with self.assertRaisesRegex(core.EligibilityError, "transport failed"):
            self.run_route()
        self.assertEqual(self.mirrors, [self.proof.binding])
        self.assertEqual(self.wire.posts, ["actions/runs/700/rerun-failed-jobs"])
        with (
            self.api.scheduled_work(),
            core._native_effect_request(self.api, 300.0, intent=b"second"),
            self.assertRaisesRegex(core.EligibilityError, "already attempted"),
        ):
            self.api._dispatch_retry_preparation(
                b"second",
                caller=fixture.HEAD,
                implementation=fixture.IMPLEMENTATION,
                deadline=300.0,
                reserve_requests=1,
            )
        self.assertEqual(len(self.wire.posts), 1)
