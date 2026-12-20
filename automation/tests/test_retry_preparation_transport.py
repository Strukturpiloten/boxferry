from __future__ import annotations

import base64
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError
from urllib.request import Request

from boxferry_ci import eligibility as core
from boxferry_ci import recovery

REPO = "Strukturpiloten/boxferry"
CALLER = "a" * 40
IMPLEMENTATION = "b" * 40
RUN = 89
DISPATCH = f"/repos/{REPO}/actions/workflows/dependency-retry-prepare.yml/dispatches"
REPLY = {
    "workflow_run_id": RUN,
    "run_url": f"https://api.github.com/repos/{REPO}/actions/runs/{RUN}",
    "html_url": f"https://github.com/{REPO}/actions/runs/{RUN}",
}
SOURCE = (
    "automation/src/boxferry_ci/retry_prefix.py",
    "automation/src/boxferry_ci/retry_prepare.py",
)
BODY = b"# inert test bytes\n"
BLOB = hashlib.sha1(b"blob 19\0" + BODY, usedforsecurity=False).hexdigest()


class PreparationReply(io.BytesIO):
    def __init__(self, raw: bytes, status: int) -> None:
        super().__init__(raw)
        self.status = status


class StockPreparationTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        for path in SOURCE:
            local = self.root / path
            local.parent.mkdir(parents=True, exist_ok=True)
            local.write_bytes(BODY)
        local_recovery = self.root / "automation/src/boxferry_ci/recovery.py"
        self.enterContext(patch.object(recovery, "__file__", str(local_recovery)))
        self.clock = self.enterContext(patch.object(core.time, "monotonic", return_value=200.0))
        self.now_after_send: float | None = None
        self.api = core.GitHub(REPO, "inert-fixture")
        self.paths: list[tuple[str, str, str | None]] = []
        self.post_response = json.dumps(REPLY).encode()
        self.post_status = 200
        self.lost_reply = False
        self.current = CALLER
        self.mode = "100644"
        self.protected = True
        self.assertEqual(len(BODY), 19)
        self.enterContext(patch.object(core, "build_opener", return_value=self))

    def open(self, request: Request, *, timeout: float) -> io.BytesIO:
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, core.MAX_API_SOCKET_SECONDS)
        path = request.full_url.removeprefix("https://api.github.com")
        method = request.get_method()
        self.paths.append((method, path, request.get_header("X-github-api-version")))
        base = f"/repos/{REPO}/"
        if path == base + f"git/trees/{IMPLEMENTATION}?recursive=1":
            raw = json.dumps(
                {
                    "truncated": False,
                    "tree": [
                        {"path": path, "type": "blob", "mode": self.mode, "sha": BLOB}
                        for path in SOURCE
                    ],
                }
            ).encode()
        elif path in [base + f"contents/{name}?ref={IMPLEMENTATION}" for name in SOURCE]:
            raw = json.dumps(
                {
                    "type": "file",
                    "size": len(BODY),
                    "encoding": "base64",
                    "content": base64.b64encode(BODY).decode(),
                }
            ).encode()
        elif path == base + "branches/main":
            raw = json.dumps(
                {"name": "main", "protected": self.protected, "commit": {"sha": self.current}}
            ).encode()
        else:
            self.assertEqual((method, path), ("POST", DISPATCH))
            payload = request.data
            assert isinstance(payload, bytes)
            self.assertEqual(
                json.loads(payload),
                {"ref": "main", "inputs": {"proposal": "inert proposal"}},
            )
            if self.now_after_send is not None:
                self.clock.return_value = self.now_after_send
            if self.lost_reply:
                raise URLError(TimeoutError("fixture reply lost"))
            return PreparationReply(self.post_response, self.post_status)
        return io.BytesIO(raw)

    def dispatch(self, *, reserve: int = 1, deadline: float = 240.0) -> int:
        with core._native_effect_request(self.api, self.api.deadline, intent=b"inert proposal"):
            return self.api._dispatch_retry_preparation(
                b"inert proposal",
                caller=CALLER,
                implementation=IMPLEMENTATION,
                deadline=deadline,
                reserve_requests=reserve,
            )

    def test_exact_preparation_route_pays_five_and_preserves_receipt_headroom(self) -> None:
        # Leave stock setup/final proof, the late closure, one P ordinal and two polls.
        reserve = 13 + 115 + 4 + 16 + 2
        self.api.requests = 313
        with self.api.scheduled_work():
            self.assertEqual(self.dispatch(reserve=reserve), RUN)
            with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
                self.dispatch()
        self.assertEqual(self.api.requests, 318)
        self.assertEqual(self.api.requests + reserve + core.RECEIPT_SERVICE_REQUESTS, 500)
        self.assertEqual(self.paths[-1], ("POST", DISPATCH, "2026-03-10"))
        self.assertTrue(
            all(
                method == "GET" and version == "2022-11-28"
                for method, _, version in self.paths[:-1]
            )
        )

    def test_one_request_over_the_price_refuses_before_resolution_or_dispatch(self) -> None:
        self.api.requests = 314
        with self.api.scheduled_work():
            with self.assertRaises(core.ScheduledBudgetDeferred):
                self.dispatch(reserve=150)
            with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
                self.dispatch()
        self.assertEqual(self.api.requests, 314)
        self.assertEqual(self.paths, [])

    def test_lost_reply_is_paid_once_and_never_redispatched(self) -> None:
        self.lost_reply = True
        with self.api.scheduled_work():
            with self.assertRaisesRegex(core.EligibilityError, "transport failed"):
                self.dispatch()
            with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
                self.dispatch()
        self.assertEqual(len(self.paths), 5)
        self.assertEqual(self.api.requests, 5)

    def test_nominal_success_at_the_deadline_cannot_name_an_adopted_run(self) -> None:
        self.now_after_send = 240.0
        with self.api.scheduled_work():
            with self.assertRaises(core.ProofDeadline):
                self.dispatch()
            with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
                self.dispatch()
        self.assertEqual(self.api.requests, 5)

    def test_status_204_and_malformed_200_have_no_run_identity(self) -> None:
        rows = (
            (204, b""),
            (
                200,
                self.post_response.replace(
                    b'"workflow_run_id": 89', b'"workflow_run_id": 88, "workflow_run_id": 89'
                ),
            ),
            (200, json.dumps({**REPLY, "workflow_run_id": False}).encode()),
            (200, json.dumps({**REPLY, "html_url": "https://github.com/not-boxferry"}).encode()),
        )
        for status, body in rows:
            with self.subTest(status=status, body=body):
                self.api = core.GitHub(REPO, "inert-fixture")
                self.post_status, self.post_response = status, body
                with self.api.scheduled_work():
                    with self.assertRaises(core.EligibilityError):
                        self.dispatch()
                    with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
                        self.dispatch()
                self.assertEqual(self.api.requests, 5)

    def test_late_protected_source_change_refuses_before_dispatch(self) -> None:
        self.current = "c" * 40
        with self.api.scheduled_work():
            with self.assertRaisesRegex(recovery.RecoveryRefused, "protected main changed"):
                self.dispatch()
        self.assertEqual(self.api.requests, 4)
        self.assertTrue(all(method == "GET" for method, _, _ in self.paths))

    def test_post_preparation_reproof_observes_new_protected_source_and_never_redispatches(
        self,
    ) -> None:
        with self.api.scheduled_work():
            self.assertEqual(self.dispatch(), RUN)
            self.current = "d" * 40
            with self.assertRaisesRegex(recovery.RecoveryRefused, "protected main changed"):
                recovery.retry_prefix_reader_closure(self.api, IMPLEMENTATION, CALLER)
            with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
                self.dispatch()
        self.assertEqual(self.api.requests, 9)
        self.assertEqual([path for method, path, _ in self.paths if method == "POST"], [DISPATCH])

    def test_missing_visit_or_changed_local_reader_or_mode_refuses(self) -> None:
        with self.assertRaisesRegex(core.EligibilityError, "bounded producer visit"):
            self.dispatch()
        self.assertEqual(self.paths, [])
        with self.api.scheduled_work():
            (self.root / SOURCE[1]).write_bytes(b"# drift\n")
            with self.assertRaisesRegex(recovery.RecoveryRefused, "differs"):
                self.dispatch()
        self.api = core.GitHub(REPO, "inert-fixture")
        self.mode = "100755"
        with self.api.scheduled_work():
            with self.assertRaisesRegex(recovery.RecoveryRefused, "regular tracked file"):
                self.dispatch()
        self.assertTrue(all(method == "GET" for method, _, _ in self.paths))

    def test_isolated_transport_mode_cannot_open_another_endpoint(self) -> None:
        with self.assertRaisesRegex(core.EligibilityError, "fixed workflow dispatch route"):
            self.api._request(
                "POST",
                f"/repos/{REPO}/actions/runs/99/rerun-failed-jobs",
                {},
                preparation_dispatch=True,
            )
        self.assertEqual(self.api.requests, 0)
        self.assertEqual(self.paths, [])
