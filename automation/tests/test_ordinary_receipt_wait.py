"""Exercise the hosted ordinary receipt CLI with a deterministic provider clock."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from email.message import Message
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import Request

import test_eligibility as fixtures
from test_admission_job import held_files
from test_retry_cutover import CutoverAPI

from boxferry_ci import admission_job, retry_cutover, retry_evidence
from boxferry_ci import eligibility as core

RUN = 10
RUN_PATH = f"actions/runs/{RUN}"
ARCHIVE_LIST = f"{RUN_PATH}/artifacts?per_page=100"
ARCHIVE_ENDPOINT = f"/actions/artifacts/{RUN + 10000}/zip"
SIGNED_ENDPOINT = f"/archive/{RUN + 10000}"
STATUS_PATH = f"commits/{fixtures.HEAD}/statuses?per_page=100"
REPO_PATH = f"/repos/{fixtures.REPOSITORY}"
CUTOVER_PATH = f"{REPO_PATH}/contents/{retry_cutover.PATH}"
CALLER_PATH = f"{REPO_PATH}/contents/{admission_job.CALLER}"
CALLER_QUERY = f"contents/{admission_job.CALLER}?ref={fixtures.BASE}"
TIMEOUT_LINE = "No trusted exact-candidate receipt was returned before the wait timed out."


class OrdinaryReceiptWaitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = CutoverAPI()
        # The inherited recovery fixture defaults to ComposeLens. Its HTTP
        # router and the caller, run and archive rows all need the same owner.
        self.api.repository = fixtures.REPOSITORY
        self.api.responses[""] = {
            "default_branch": "main",
            "id": 891,
            "full_name": fixtures.REPOSITORY,
        }
        self.api.responses[f"compare/{fixtures.BASE}...main"] = {"status": "identical"}
        # This event base models an unmarked caller even after consumer adoption.
        self.caller = held_files()[admission_job.CALLER]
        self.api.files(fixtures.BASE, {admission_job.CALLER: self.caller})
        self.elapsed = 0.0
        self.opens: list[tuple[str, float, float]] = []
        self.polls: list[tuple[float, str]] = []
        self.body_returns: list[float] = []

    def publish(
        self,
        *,
        report: dict[str, Any] | None = None,
        empty: bool = False,
        base: str = fixtures.BASE,
        candidate: str = fixtures.HEAD,
        implementation: str = fixtures.IMPLEMENTATION,
        conclusion: str = "success",
        run_id: int = RUN,
        context: str = core.STATUS_CONTEXT,
    ) -> None:
        if report is None:
            report = {
                "scope": "pull_request",
                "pull_request": 17,
                "source_head_sha": fixtures.SOURCE,
                "candidate_sha": candidate,
                "base_sha": base,
                "status": "pass",
                "results": [],
            }
        observed = fixtures.NOW - timedelta(seconds=RUN - run_id)
        stamped = observed.isoformat()
        run = dict(
            fixtures.run_metadata(run_id, implementation),
            event="workflow_run",
            created_at=(observed - timedelta(seconds=1)).isoformat(),
            updated_at=stamped,
            conclusion=conclusion,
        )
        self.api.add(
            run,
            dict(
                fixtures.state_payload(run_id),
                implementation_revision=implementation,
                observed_at=stamped,
                reports={} if empty else {fixtures.HEAD: report},
            ),
        )
        self.api.responses.setdefault(STATUS_PATH, []).insert(
            0,
            {
                "id": run_id,
                "context": context,
                "state": "pending" if report["status"] == "waiting" else "success",
                "creator": {"login": "github-actions[bot]"},
                "target_url": f"https://github.com/{fixtures.REPOSITORY}/actions/runs/{run_id}",
                "created_at": stamped,
            },
        )

    def read(
        self,
        *,
        hosted: str = "true",
        event: str = "pull_request",
        timeout: int | None = None,
        ready_at: float = 0,
        body_delay: float = 0,
        caller_delay: float = 0,
        caller_error: int | None = None,
    ) -> tuple[int, str]:
        output = io.StringIO()
        get, opened = self.api.get, self.api.open

        def get_at_clock(path: str) -> dict[str, Any]:
            if path == CALLER_QUERY and caller_error is not None:
                raise HTTPError(
                    "https://api.github.com" + CALLER_PATH, caller_error, "fixture", Message(), None
                )
            value = get(path)
            if path == RUN_PATH:
                if self.elapsed < ready_at:
                    value = {**value, "status": "in_progress", "conclusion": None}
                else:
                    value["updated_at"] = (fixtures.NOW + timedelta(seconds=ready_at)).isoformat()
                status = value["status"]
                assert isinstance(status, str)
                self.polls.append((self.elapsed, status))
            return value

        class SignedBody(io.BytesIO):
            def read(stream, size: int | None = -1) -> bytes:
                result = super().read(size)
                self.elapsed += body_delay
                self.body_returns.append(self.elapsed)
                return result

        def open_at_clock(request: Request, timeout: float) -> io.BytesIO:
            self.assertEqual(request.get_method(), "GET")
            uri = urlparse(request.full_url)
            path = uri.path
            self.assertEqual(uri.scheme, "https")
            if uri.netloc == "boxferry-test.invalid":
                self.assertEqual(path, SIGNED_ENDPOINT)
            else:
                self.assertEqual(uri.netloc, "api.github.com")
                self.assertTrue(path == REPO_PATH or path.startswith(f"{REPO_PATH}/"), path)
            self.opens.append((path, self.elapsed, timeout))
            if path in (CUTOVER_PATH, CALLER_PATH):
                self.assertEqual(uri.query, f"ref={fixtures.BASE}")
            if path == REPO_PATH:
                # The outer CLI budget must include setup before the first poll.
                self.elapsed += 1
            body = opened(request, timeout)
            if path == CALLER_PATH:
                self.elapsed += caller_delay
            if path == SIGNED_ENDPOINT:
                with body:
                    return SignedBody(body.getvalue())
            return body

        def sleep(seconds: float) -> None:
            self.elapsed += seconds

        with tempfile.TemporaryDirectory() as temporary:
            event_path = Path(temporary) / "event.json"
            event_path.write_text(
                json.dumps({"pull_request": {"number": 17, "base": {"sha": fixtures.BASE}}})
            )
            with (
                patch.dict(
                    os.environ,
                    {
                        "GH_TOKEN": "fixture",
                        "GITHUB_ACTIONS": hosted,
                        "GITHUB_EVENT_NAME": event,
                        "GITHUB_EVENT_PATH": str(event_path),
                        "GITHUB_REPOSITORY": fixtures.REPOSITORY,
                        "GITHUB_SHA": fixtures.HEAD,
                        "GITHUB_RUN_ID": "50",
                        "GITHUB_RUN_ATTEMPT": "1",
                    },
                    clear=True,
                ),
                patch.object(self.api, "get", side_effect=get_at_clock),
                patch.object(self.api, "open", side_effect=open_at_clock),
                patch.object(core, "build_opener", return_value=self.api),
                patch.object(core, "datetime", wraps=datetime) as wall_clock,
                patch.object(core, "time") as clock,
                redirect_stdout(output),
            ):
                wall_clock.now.side_effect = lambda _tz: (
                    fixtures.NOW + timedelta(seconds=self.elapsed)
                )
                clock.monotonic.side_effect = lambda: self.elapsed
                clock.sleep.side_effect = sleep
                client = core.GitHub(fixtures.REPOSITORY, "fixture")
                with patch.object(core, "GitHub", return_value=client):
                    code = core.main(
                        [
                            "wait",
                            "--repository",
                            fixtures.REPOSITORY,
                            "--candidate-sha",
                            fixtures.HEAD,
                            "--implementation-revision",
                            fixtures.IMPLEMENTATION,
                            "--expected-base-sha",
                            fixtures.BASE,
                            *(["--timeout", str(timeout)] if timeout is not None else []),
                        ]
                    )
        self.assertEqual(client.requests, len(self.opens))
        self.assertEqual(len(self.api.timeouts), len(self.opens))
        self.assertEqual(self.api.posts, [])
        first_path = CUTOVER_PATH if event == "pull_request" else REPO_PATH
        if hosted == "true" and event == "pull_request":
            self.assertEqual(self.opens[0][:2], (CALLER_PATH, 0))
            self.assertEqual([path for path, _, _ in self.opens].count(CALLER_PATH), 1)
            self.assertLessEqual(self.opens[0][2], min(20, 120 if timeout is None else timeout))
        else:
            self.assertEqual(self.opens[0][:2], (first_path, 0))
            self.assertNotIn(CALLER_PATH, [path for path, _, _ in self.opens])
        return code, output.getvalue()

    def assert_timeout(self, result: tuple[int, str], seconds: int) -> None:
        code, stdout = result
        self.assertEqual(code, 1, stdout)
        self.assertIn(TIMEOUT_LINE, stdout)
        self.assertNotIn(retry_evidence.HOLD_MARKER, stdout)
        self.assertEqual(self.elapsed, seconds)
        self.assertTrue(all(at < seconds for _, at, _ in self.opens))

    def test_hosted_ordinary_default_can_use_a_late_completed_receipt(self) -> None:
        self.publish()
        code, stdout = self.read(ready_at=95)
        self.assertEqual(
            code, 0, f"hosted ordinary default missed the late exact receipt\n{stdout}"
        )
        self.assertIn("Dependency eligibility: pass", stdout)
        self.assertEqual(self.elapsed, 101)
        self.assertIn((81, "in_progress"), self.polls)
        self.assertEqual(self.polls[-1], (101, "completed"))
        self.assertEqual(
            [at for path, at, _ in self.opens if path.endswith(ARCHIVE_ENDPOINT)], [101]
        )
        self.assertEqual([at for path, at, _ in self.opens if path == SIGNED_ENDPOINT], [101])
        self.assertEqual(self.body_returns, [101])
        self.assertTrue(all(at < 120 for _, at, _ in self.opens))
        self.assertNotIn(retry_evidence.HOLD_MARKER, stdout)

    def test_hosted_ordinary_explicit_90_times_out_on_the_same_receipt(self) -> None:
        self.publish()
        self.assert_timeout(self.read(timeout=90, ready_at=95), 90)
        self.assertEqual(self.polls[-1], (81, "in_progress"))
        self.assertEqual(self.api.redirects, 0)

    def test_hosted_ordinary_uses_an_early_exact_receipt_without_waiting(self) -> None:
        self.publish()
        code, stdout = self.read()
        self.assertEqual(code, 0, stdout)
        self.assertEqual(self.elapsed, 1)
        self.assertEqual(self.api.redirects, 1)

    def test_unmarked_protected_caller_keeps_the_existing_ordinary_scope(self) -> None:
        context = core.ordinary_status_name(fixtures.IMPLEMENTATION, 17)
        record = {
            "schema": 2,
            "repository": fixtures.REPOSITORY,
            "mode": "continuing",
        }
        self.api.files(
            fixtures.BASE,
            {
                admission_job.CALLER: self.caller,
                retry_cutover.PATH: json.dumps(record).encode(),
            },
        )
        self.publish(
            report={
                "scope": "pull_request",
                "pull_request": 17,
                "source_head_sha": fixtures.SOURCE,
                "candidate_sha": fixtures.HEAD,
                "base_sha": fixtures.BASE,
                "status": "pass",
                "results": [],
                "ordinary_receipt_context": context,
            },
            context=context,
        )
        code, stdout = self.read(caller_delay=2)
        self.assertEqual(code, 0, stdout)
        self.assertEqual(self.opens[2][:2], (REPO_PATH, 2))
        self.assertEqual(self.polls, [(3, "completed")])

    def test_protected_caller_probe_cannot_extend_the_wait(self) -> None:
        self.publish()
        self.assert_timeout(self.read(timeout=1, caller_delay=1), 1)
        self.assertEqual([path for path, _, _ in self.opens], [CALLER_PATH])
        self.assertEqual(self.polls, [])
        self.assertEqual(self.api.redirects, 0)

    def test_bad_legacy_cutover_fails_after_legacy_route_selection(self) -> None:
        self.api.files(
            fixtures.BASE,
            {
                admission_job.CALLER: self.caller,
                retry_cutover.PATH: b"{",
            },
        )
        self.publish()
        code, stdout = self.read()
        self.assertEqual(code, 2, stdout)
        self.assertIn("protected ordinary receipt scope is malformed", stdout)
        self.assertEqual([path for path, _, _ in self.opens], [CALLER_PATH, CUTOVER_PATH])
        self.assertEqual(self.polls, [])

    def test_ambiguous_protected_caller_never_falls_back_to_the_legacy_receipt(self) -> None:
        for fault in (403, 503, "malformed", "unreviewed"):
            with self.subTest(fault=fault):
                self.setUp()
                self.publish()
                if fault == "malformed":
                    self.api.responses[CALLER_QUERY] = {
                        "type": "file",
                        "size": 1,
                        "encoding": "base64",
                        "content": "@",
                    }
                elif fault == "unreviewed":
                    self.api.files(
                        fixtures.BASE,
                        {
                            admission_job.CALLER: self.caller + b"\n# boxferry_admission_v2\n",
                        },
                    )
                code, stdout = self.read(caller_error=fault if isinstance(fault, int) else None)
                self.assertEqual(code, 2, stdout)
                self.assertIn("Dependency eligibility infrastructure failure", stdout)
                self.assertEqual([path for path, _, _ in self.opens], [CALLER_PATH])
                self.assertEqual(self.polls, [])

    def test_absent_caller_retains_the_legacy_contents_contract(self) -> None:
        del self.api.responses[CALLER_QUERY]
        self.api.files(fixtures.BASE, {})
        self.publish()
        code, stdout = self.read()
        self.assertEqual(code, 0, stdout)
        self.assertEqual(self.polls, [(1, "completed")])

    def test_nonhosted_and_other_hosted_event_defaults_remain_90(self) -> None:
        for hosted, event in (("false", "pull_request"), ("true", "pull_request_target")):
            with self.subTest(hosted=hosted, event=event):
                self.setUp()
                self.publish()
                self.assert_timeout(self.read(hosted=hosted, event=event, ready_at=95), 90)

    def test_hosted_ordinary_extra_time_requires_a_usable_exact_receipt(self) -> None:
        for obstruction in (
            "active",
            "failed",
            "empty-776",
            "missing",
            "base",
            "candidate",
            "reader",
        ):
            with self.subTest(obstruction=obstruction):
                self.setUp()
                self.publish(
                    empty=obstruction == "empty-776",
                    base="8" * 40 if obstruction == "base" else fixtures.BASE,
                    candidate="7" * 40 if obstruction == "candidate" else fixtures.HEAD,
                    conclusion="failure" if obstruction == "failed" else "success",
                    implementation="9" * 40 if obstruction == "reader" else fixtures.IMPLEMENTATION,
                )
                if obstruction == "missing":
                    self.api.responses[ARCHIVE_LIST] = {"total_count": 0, "artifacts": []}
                self.assert_timeout(self.read(ready_at=200 if obstruction == "active" else 95), 120)
                self.assertEqual(
                    self.api.redirects > 0, obstruction in {"empty-776", "base", "candidate"}
                )

    def test_hosted_ordinary_rejects_receipt_body_at_or_after_outer_deadline(self) -> None:
        for delay in (9, 9.25):
            with self.subTest(delay=delay):
                self.setUp()
                self.publish()
                code, stdout = self.read(ready_at=105, body_delay=delay)
                self.assertEqual(code, 1, stdout)
                self.assertIn(TIMEOUT_LINE, stdout)
                self.assertNotIn(retry_evidence.HOLD_MARKER, stdout)
                self.assertEqual(
                    [entry for entry in self.opens if entry[0] == SIGNED_ENDPOINT],
                    [(SIGNED_ENDPOINT, 111, 9)],
                )
                self.assertEqual(self.body_returns, [111 + delay])
                self.assertEqual(self.elapsed, 111 + delay)
                self.assertTrue(all(at < 120 for _, at, _ in self.opens))

    def test_returned_age_hold_supersedes_older_pass_and_emits_causal_marker(self) -> None:
        self.publish(run_id=9)
        first = fixtures.NOW - timedelta(hours=4)
        retry = (first + timedelta(hours=72)).isoformat()
        report = {
            "scope": "pull_request",
            "pull_request": 17,
            "source_head_sha": fixtures.SOURCE,
            "candidate_sha": fixtures.HEAD,
            "base_sha": fixtures.BASE,
            "status": "waiting",
            "retry_at": retry,
            "results": [
                {
                    "status": "waiting",
                    "retry_eligible": True,
                    "reason": "72-hour publication or artifact observation hold",
                    "age_evidence": "registry-publication",
                    "evidence_at": first.isoformat(),
                    "retry_at": retry,
                }
            ],
        }
        self.publish(report=report)
        code, stdout = self.read()
        self.assertEqual(code, 1, stdout)
        self.assertEqual(self.elapsed, 1)
        self.assertNotIn(TIMEOUT_LINE, stdout)
        self.assertFalse(any(path.endswith("/actions/runs/9") for path, _, _ in self.opens))
        (marker,) = [
            json.loads(line.removeprefix(retry_evidence.HOLD_MARKER))
            for line in stdout.splitlines()
            if line.startswith(retry_evidence.HOLD_MARKER)
        ]
        self.assertEqual(marker["digest"], retry_evidence.report_digest(report))
        self.assertEqual((marker["run_id"], marker["service_run_id"]), (50, RUN))
