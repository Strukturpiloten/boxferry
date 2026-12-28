"""Exercise both BoxFerry receipt roles through the offline service and waiter."""

from __future__ import annotations

import hashlib
import io
import json
import os
import tempfile
import unittest
from collections.abc import Callable, Iterator
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from contextvars import copy_context
from copy import copy, deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, tzinfo
from functools import partial
from pathlib import Path
from typing import Any, Concatenate, Self
from unittest.mock import patch
from urllib.request import Request

import test_recovery as authored
import test_retry_cutover as cutover
from test_admission_job import (
    PAIRED_PIN,
    PATH_ONLY_PIN,
    SIDE,
    A,
    B,
    C,
    H,
    N,
    complete_enrolled_publisher,
    enrolled_files,
    focused_enrollment_catalogs,
    held_files,
)
from test_dependencies import cargo_metadata, cargo_record

from boxferry_ci import (
    admission,
    admission_job,
    fresh_binding,
    queue_tree,
    recovery,
    retry_evidence,
)
from boxferry_ci import eligibility as core


@dataclass(frozen=True)
class QueuePollTrace:
    routes: tuple[tuple[str, ...], ...]
    deadlines: tuple[float, ...] = (1,)
    refusals: tuple[tuple[type[core.EligibilityError], str], ...] = ()
    absent: int = 0
    elapsed: float = 0
    direct_zip: bool = False


@dataclass(frozen=True)
class OrdinaryWaitTrace:
    code: int
    stdout: str
    stderr: str
    summary: str
    calls: tuple[tuple[str, int, float, float], ...]
    sleeps: tuple[float, ...]


_REJECTED_PAIR = "At least one poll rejected a completed publisher pair"
_TIMEOUT_NOTES = {
    "created_at": f"{_REJECTED_PAIR} with different `created_at` values.",
    "updated_at": f"{_REJECTED_PAIR} with different `updated_at` values.",
    "both": (
        "Across the rejected completed publisher pairs, polls observed differences "
        "in `created_at` and `updated_at`."
    ),
    "generic": f"{_REJECTED_PAIR} because its records disagreed.",
}


class AdmissionReceiptContextTests(unittest.TestCase):
    # Shared waiters that inject an API skip setUp().
    implementation = C

    def setUp(self) -> None:
        self.implementation = C
        self.lane = cutover.CutoverTests()
        self.lane.setUp()
        self.api = self.lane.api
        self.api.repository = admission_job.REPOSITORY
        self.api.responses[""] = {
            **SIDE,
            "owner": {"id": fresh_binding.OWNER_ID},
            "default_branch": "main",
        }
        self.api.files(B, enrolled_files(C))
        self.api.responses["rules/branches/main?per_page=100&page=1"] = [
            {
                "type": "merge_queue",
                "parameters": {
                    "max_entries_to_build": 1,
                    "max_entries_to_merge": 1,
                },
            },
        ]
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
            "workflow_runs": [],
        }

    def install_live_graph(self) -> None:
        self.api.responses["pulls/17"] = {
            "number": 17,
            "state": "open",
            "mergeable": True,
            "merge_commit_sha": N,
            "title": "Lock file maintenance",
            "base": {"ref": "main", "repo": SIDE},
            "head": {"sha": H, "repo": SIDE},
            "user": {"login": "renovate[bot]", "type": "Bot"},
        }
        for parent in (B, H):
            self.api.responses[f"compare/{parent}...{N}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": parent},
            }
        self.api.queue_nodes = [
            {
                "baseCommit": {"oid": B},
                "headCommit": {"oid": N},
                "pullRequest": {"number": 17, "headRefOid": H},
            }
        ]

    def visit(
        self, seq: int, role: str, decision: str | None = "pass", *, live_graph: bool = False
    ) -> dict[str, Any]:
        candidate = core.Candidate(B, N, 17, H, "renovate[bot]", "Bot", role)
        page = [("Y3Vyc29y", {"number": 17, "head": {"sha": H}})]
        if live_graph:
            self.install_live_graph()

        def evaluate(
            _api: core.GitHub, actual: core.Candidate, state: dict[str, Any], _now: datetime
        ) -> dict[str, Any]:
            self.assertEqual(actual, candidate)
            return {
                **authored.passing(actual),
                "scope": role,
                "status": decision,
                "state": state,
                "results": [],
            }

        with (
            patch.object(
                core,
                "scheduled_pr_page",
                return_value=(page if role == "pull_request" else [], False),
            ),
            patch.object(
                core, "scheduled_queue_heads", return_value=[N] if role == "merge_group" else []
            ),
            nullcontext()
            if live_graph
            else patch.object(core, "pr_candidate", return_value=candidate),
            nullcontext()
            if live_graph
            else patch.object(core, "queue_candidate", return_value=candidate),
            nullcontext() if live_graph else patch.object(core, "still_current", return_value=True),
            patch.object(queue_tree, "verify_queue_tree") as verify_tree,
            patch.object(fresh_binding, "scheduled", return_value=None),
            patch.object(recovery, "probe_retained", return_value=None),
            patch.object(core, "evaluate", side_effect=evaluate) if decision else nullcontext(),
            patch.object(core, "rerun_ready") as rerun,
        ):
            result = self.lane.visit(seq, source=self.implementation)
        if live_graph and role == "merge_group":
            self.assertEqual(verify_tree.call_args.args, (self.api.repository, B, H, N))
        rerun.assert_not_called()
        complete_enrolled_publisher(self.api, 2000 + seq)
        self.assertFalse(result["recovery_frontier"]["authority"])
        self.assertTrue(all(path.startswith("statuses/") for path, _ in self.api.posts))
        return result

    def context(self, role: str) -> str:
        return core.admission_status_name(
            self.implementation, role, 17 if role == "pull_request" else None
        )

    def receipt(self, role: str, *, selected: bool = True) -> core.VerifiedCandidateReceipt | None:
        return core.verified_candidate_receipt(
            self.api,
            N,
            self.implementation,
            "main",
            self.api.status_clock,
            expected_base_sha=B,
            admission_context=self.context(role) if selected else None,
            admission_source=(17, H) if selected else None,
            require_queue_scope=role == "merge_group",
        )

    def hosted_read(
        self,
        role: str,
        expected: str,
        *,
        attempt: int = 1,
        source: str = H,
        number: int = 17,
        denial: str | None = None,
        timeout: int = 1,
        queue_reads: int = 1,
        older_base: bool = False,
        publisher: int | None = None,
        pair_poll: tuple[int, str | None] | None = None,
        available_requests: int | None = None,
        wall: list[datetime] | None = None,
        after_read: Callable[[str], float | None] | None = None,
        pair_trace: QueuePollTrace | None = None,
        delivery: tuple[int, str] | None = None,
        prefix_reads: int = 0,
        preparation_catalog: bool = False,
    ) -> None:
        graph = (
            {
                "pull_request": {
                    "number": number,
                    "base": {"ref": "main", "sha": B},
                    "head": {"sha": source},
                }
            }
            if role == "pull_request"
            else {
                "merge_group": {
                    "base_ref": "refs/heads/main",
                    "base_sha": B,
                    "head_sha": N,
                    "head_ref": f"refs/heads/gh-readonly-queue/main/pr-{number}-{B}",
                }
            }
        )
        self.api.queue_nodes = [
            {
                "baseCommit": {"oid": B},
                "headCommit": {"oid": N},
                "pullRequest": {"number": number, "headRefOid": source},
            },
        ]
        client = core.GitHub(self.api.repository, "fixture")
        console = io.StringIO()
        posts = deepcopy(self.api.posts)
        completed: list[core.VerifiedCandidateReceipt | None] = []
        refused: list[str] = []
        elapsed = 0.0
        pair_passes = 0
        provider_open = self.api.open
        paid: list[tuple[int, float, float, float]] = []
        refused_types: list[type[core.EligibilityError]] = []

        class PollClock:
            @staticmethod
            def now(tz: tzinfo | None = None) -> datetime:
                if wall is None:
                    return datetime.now(tz)
                return wall[0] + timedelta(seconds=elapsed if pair_trace is not None else 0)

        def open_response(request: Request, timeout: float) -> io.BytesIO:
            nonlocal elapsed
            if pair_trace is not None:
                paid.append((client.requests, client.deadline, elapsed, timeout))
            if (
                pair_trace is not None
                and pair_trace.direct_zip
                and request.full_url.endswith("/actions/artifacts/12001/zip")
            ):
                self.assertEqual(request.get_method(), "GET")
                response = io.BytesIO(self.api.artifact(12001))
            else:
                response = provider_open(request, timeout)
            if after_read is not None:
                advance = after_read(request.full_url)
                if advance is not None:
                    elapsed += advance
            return response

        if available_requests is not None:
            # Leave exactly this much of the shared budget after queue startup.
            self.assertEqual((role, queue_reads, older_base), ("merge_group", 1, False))
            client.request_limit = 16 + core.RECEIPT_SERVICE_REQUESTS + available_requests

        def trace_verification[**P](
            verified: Callable[P, core.VerifiedCandidateReceipt | None],
        ) -> Callable[P, core.VerifiedCandidateReceipt | None]:
            def observe(*args: P.args, **kwargs: P.kwargs) -> core.VerifiedCandidateReceipt | None:
                nonlocal pair_passes
                try:
                    result = verified(*args, **kwargs)
                except core._QueueWaitPass:
                    pair_passes += 1
                    raise
                except core.EligibilityError as error:
                    refused.append(str(error))
                    if pair_trace is not None:
                        refused_types.append(type(error))
                    raise
                completed.append(result)
                return result

            return observe

        def sleep(seconds: float) -> None:
            nonlocal elapsed
            elapsed += seconds

        with tempfile.TemporaryDirectory() as temporary:
            event = Path(temporary) / "event.json"
            summary = Path(temporary) / "summary.md"
            event.write_text(json.dumps(graph))
            with (
                patch.dict(
                    os.environ,
                    {
                        "GITHUB_ACTIONS": "true",
                        "GITHUB_EVENT_NAME": role,
                        "GITHUB_REPOSITORY": self.api.repository,
                        "GITHUB_SHA": N,
                        "GITHUB_EVENT_PATH": str(event),
                        "GITHUB_RUN_ATTEMPT": str(attempt),
                        "GH_TOKEN": "fixture",
                    },
                    clear=True,
                ),
                patch.object(core, "GitHub", return_value=client),
                patch.object(core, "time") as clock,
                patch.object(core, "datetime", PollClock) if wall is not None else nullcontext(),
                patch.object(core, "build_opener", return_value=self.api),
                patch.object(self.api, "open", side_effect=open_response) as open_provider,
                patch.object(
                    core,
                    "verified_candidate_receipt",
                    side_effect=trace_verification(core.verified_candidate_receipt),
                ) as verification,
                redirect_stdout(console),
            ):
                clock.monotonic.side_effect = lambda: elapsed
                clock.sleep.side_effect = sleep
                self.assertEqual(
                    core.main(
                        [
                            "wait",
                            "--repository",
                            self.api.repository,
                            "--implementation-revision",
                            self.implementation,
                            "--candidate-sha",
                            N,
                            "--expected-base-sha",
                            B,
                            "--timeout",
                            str(timeout),
                            "--summary",
                            str(summary),
                        ]
                    ),
                    {"pass": 0, "infrastructure": 2}.get(expected, 1),
                )
            text = summary.read_text()
            if role == "merge_group":
                self.assertTrue(all(note not in text for note in _TIMEOUT_NOTES.values()))
            self.assertEqual(self.api.posts, posts)
            urls = [entry.args[0].full_url for entry in open_provider.call_args_list]
            self.assertEqual(client.requests, len(urls))
            self.assertEqual(
                sum(url.endswith("/graphql") for url in urls),
                queue_reads if role == "merge_group" else 0,
            )
            if expected in ("infrastructure", "queue timeout"):
                verification.assert_not_called()
                self.assertFalse(any("/statuses?" in url for url in urls))
                self.assertFalse(any(url.endswith("/zip") for url in urls))
                self.assertFalse(any("dependency-eligibility-cutover.json" in url for url in urls))
                if expected == "infrastructure":
                    assert denial is not None
                    self.assertIn(denial, console.getvalue())
                    self.assertIn("Dependency evidence unavailable", text)
                else:
                    self.assertEqual(elapsed, timeout)
                    self.assertIn("No trusted exact-candidate receipt", console.getvalue())
                    self.assertIn("before the waiter deadline", text)
                return
            if pair_trace is not None:
                self.assertIsNone(pair_poll)
                self.assertEqual(role, "merge_group")
                verification_count = len(pair_trace.routes)
                self.assertEqual(verification.call_count, verification_count)
                for call in verification.call_args_list:
                    self.assertEqual(call.kwargs["admission_source"], (number, source))
                    self.assertEqual(call.kwargs["admission_context"], self.context(role))
                self.assertEqual(next(i for i, url in enumerate(urls) if "/statuses?" in url), 16)
                self.assertEqual(urls[16:], [route for poll in pair_trace.routes for route in poll])
                self.assertEqual(
                    [charge for charge, _, _, _ in paid], list(range(1, len(urls) + 1))
                )
                self.assertEqual(
                    [deadline for _, deadline, _, _ in paid[16:]],
                    [
                        deadline
                        for routes, deadline in zip(
                            pair_trace.routes, pair_trace.deadlines, strict=True
                        )
                        for _ in routes
                    ],
                )
                for _, deadline, opened, socket_timeout in paid[16:]:
                    self.assertEqual(
                        socket_timeout, min(core.MAX_API_SOCKET_SECONDS, deadline - opened)
                    )
                self.assertTrue(
                    all(
                        call.args[0].get_method() == ("POST" if url.endswith("/graphql") else "GET")
                        for call, url in zip(open_provider.call_args_list, urls, strict=True)
                    )
                )
                self.assertEqual(
                    list(zip(refused_types, refused, strict=True)), list(pair_trace.refusals)
                )
                self.assertEqual(completed, [None] * pair_trace.absent)
                self.assertIsNone(client._candidate_archive)
                self.assertNotIn("boxferry-dependency-age-hold-v1 ", console.getvalue())
                self.assertEqual(pair_passes, int(expected == "pass"))
                self.assertEqual(elapsed, pair_trace.elapsed)
                self.assertEqual("Eligibility receipt returned." in text, expected == "pass")
                return
            verification.assert_called_once()
            self.assertEqual(verification.call_args.kwargs["admission_source"], (number, source))
            self.assertEqual(
                verification.call_args.kwargs["admission_context"],
                core.admission_status_name(
                    self.implementation, role, number if role == "pull_request" else None
                ),
            )
            if pair_poll is not None:
                reads, reason = pair_poll
                first_poll = next(i for i, url in enumerate(urls) if "/statuses?" in url)
                self.assertEqual(first_poll, 16 if role == "merge_group" else 13)
                poll_urls = urls[first_poll:]
                self.assertEqual(len(poll_urls), reads)
                self.assertEqual(completed, [])
                self.assertIsNone(client._candidate_archive)
                self.assertNotIn("boxferry-dependency-age-hold-v1 ", console.getvalue())
                self.assertEqual(pair_passes, int(expected == "pass"))
                if reason is None:
                    self.assertEqual(refused, [])
                    self.assertIn("Eligibility receipt returned.", text)
                    self.assertIn("Dependency eligibility: pass", console.getvalue())
                    self.assertEqual(elapsed, 0)
                else:
                    self.assertEqual(len(refused), 1)
                    self.assertIn(reason, refused[0])
                    self.assertEqual(elapsed, timeout)
                    self.assertNotIn("Eligibility receipt returned.", text)
                if reads >= 9:
                    self.assertTrue(poll_urls[7].endswith("/zip"))
                    self.assertIn("boxferry-test.invalid/archive/", poll_urls[8])
                followup = (
                    "/actions/runs/2001/attempts/1",
                    "/actions/runs/2001",
                    f"/commits/{N}/statuses?per_page=100",
                )
                for url, suffix in zip(poll_urls[9:], followup, strict=False):
                    self.assertTrue(url.endswith(suffix), url)
                return
            if delivery is not None:
                reads, reason = delivery
                first_poll = next(i for i, url in enumerate(urls) if "/statuses?" in url)
                self.assertEqual(len(urls) - first_poll, reads)
                self.assertEqual(elapsed, timeout)
                self.assertIn("No trusted exact-candidate receipt", console.getvalue())
                self.assertNotIn("Eligibility receipt returned.", text)
                self.assertIn(reason, text)
                if reads == 6:
                    self.assertFalse(any(url.endswith("/zip") for url in urls))
                    if reason == "did not establish a trusted exact receipt":
                        self.assertEqual(completed, [])
                        self.assertEqual(
                            refused,
                            ["BoxFerry admission receipt lacks an authenticated digest or size"],
                        )
                    else:
                        self.assertEqual(completed, [None])
                        self.assertEqual(refused, [])
                else:
                    self.assertEqual(completed, [])
                    self.assertEqual(len(refused), 1)
                    self.assertEqual(urls[-1], urls[first_poll])
                return
            if expected == "timeout":
                self.assertEqual(elapsed, timeout)
                self.assertIn(
                    "No trusted exact-candidate receipt was returned before the wait timed out.",
                    console.getvalue(),
                )
                disposition = (
                    "no matching receipt was found in the bounded lookup"
                    if denial == "PR namespace"
                    else "visible evidence did not establish a trusted exact receipt"
                )
                self.assertIn(f"Receipt evidence: {disposition} before the waiter deadline.", text)
                self.assertNotIn("Eligibility receipt returned.", text)
                if denial == "event source":
                    self.assertEqual(
                        refused, ["BoxFerry admission receipt identifies a different event source"]
                    )
                    self.assertEqual(completed, [])
                else:
                    self.assertIn(denial, ("PR namespace", "first-attempt role"))
                    self.assertEqual(refused, [])
                    self.assertEqual(completed, [None])
                    if denial == "first-attempt role":
                        self.assertFalse(verification.call_args.kwargs["allow_retained"])
            else:
                self.assertEqual(refused, [])
                (receipt,) = completed
                assert receipt is not None
                self.assertEqual(receipt.report["status"], expected)
                if publisher is not None:
                    self.assertEqual(receipt.run_id, publisher)
                self.assertIn("Eligibility receipt returned.", text)
                self.assertIn(f"Dependency eligibility: {expected}", text)
            origin = f"https://api.github.com/repos/{self.api.repository}/contents/"
            caller = f"{origin}{admission_job.CALLER}?ref={B}"
            self.assertEqual(urls[0], caller)
            self.assertEqual(urls.count(caller), 2)
            self.assertFalse(any("dependency-eligibility-cutover.json" in url for url in urls))
            first_poll = next(i for i, url in enumerate(urls) if "/statuses?" in url)
            self.assertEqual(
                first_poll,
                13
                + older_base
                + preparation_catalog
                + (3 * queue_reads if role == "merge_group" else 0),
            )
            if expected == "pass":
                self.assertEqual(elapsed, (queue_reads - 1) * 10)
            if denial == "PR namespace":
                self.assertEqual(len(urls) - first_poll, 1)
            else:
                poll = urls[first_poll:]
                self.assertEqual(len(poll), (9 if expected == "timeout" else 10) + prefix_reads)
                self.assertTrue(poll[7 + prefix_reads].endswith("/zip"))
                self.assertIn("boxferry-test.invalid/archive/", poll[8 + prefix_reads])
                if expected != "timeout":
                    self.assertEqual(poll[-1], poll[0])
            if expected == "pass":
                print(f"cold {role}: startup={first_poll - 1} default_branch=1 poll=10")
            if denial is not None:
                print(
                    f"denied {role}: attempt={attempt} cause={denial} poll={len(urls) - first_poll}"
                )

    def writer_waiter_reuse(self, role: str, *, preparation_catalog: bool = False) -> None:
        for seq, decision in enumerate(("waiting", "failure", "pass"), start=1):
            state = self.visit(seq, role, decision)
            receipt = self.receipt(role)
            self.assertIsNotNone(receipt, state.get("infrastructure_errors"))
            assert receipt is not None
            self.assertEqual((receipt.run_id, receipt.report["status"]), (2000 + seq, decision))
            self.assertEqual(receipt.report[core.ADMISSION_RECEIPT_CONTEXT], self.context(role))
            (_, pub) = self.api.posts[-1]
            self.assertEqual(pub["context"], self.context(role))
            self.hosted_read(role, decision, preparation_catalog=preparation_catalog)
        state = self.visit(4, role)
        self.assertEqual(state["reports"][N]["status"], "pass")
        self.assertEqual(len(self.api.posts), 3)
        prior = self.receipt(role)
        self.assertIsNotNone(prior)
        assert prior is not None
        self.assertEqual(prior.run_id, 2003)
        self.assertTrue(core.live_candidate_receipts(self.api, prior))

    def test_exact_focused_enrollment_ordinary_receipt_transitions(self) -> None:
        current, path_only, paired = focused_enrollment_catalogs(C, PATH_ONLY_PIN, PAIRED_PIN)
        for role in ("pull_request", "merge_group"):
            for label, authority, base, candidate in (
                ("current", C, current, current),
                ("current-to-path-only", C, current, path_only),
                ("path-only", PATH_ONLY_PIN, path_only, path_only),
                ("path-only-to-paired", PATH_ONLY_PIN, path_only, paired),
                ("paired", PAIRED_PIN, paired, paired),
            ):
                with self.subTest(role=role, rollout=label):
                    self.setUp()
                    self.implementation = authority
                    if base == candidate:
                        candidate = {
                            **candidate,
                            "docs/guide.md": b"Ordinary documentation change.\n",
                        }
                    self.api.files(B, base)
                    self.api.files(N, candidate)
                    self.api.responses[f"compare/{B}...{N}?per_page=100"] = {
                        "merge_base_commit": {"sha": B},
                        "files": [
                            {"filename": path}
                            for path in sorted(base.keys() | candidate.keys())
                            if base.get(path) != candidate.get(path)
                        ],
                    }
                    with patch.object(core, "registry_fetch") as registry:
                        state = self.visit(1, role, decision=None, live_graph=True)
                    registry.assert_not_called()
                    published = state["reports"][N]
                    self.assertEqual(state["implementation_revision"], authority)
                    self.assertEqual(published["status"], "pass", published)
                    self.assertEqual(published[core.ADMISSION_RECEIPT_CONTEXT], self.context(role))
                    self.assertEqual(published["base_sha"], B)
                    self.assertEqual(published["source_head_sha"], H)
                    self.assertEqual((published["candidate_sha"], published["scope"]), (N, role))
                    self.assertEqual(len(self.api.posts), 1)
                    receipt = self.receipt(role)
                    self.assertIsNotNone(receipt)
                    opposite = "merge_group" if role == "pull_request" else "pull_request"
                    self.assertIsNone(self.receipt(opposite))
                    self.hosted_read(role, "pass", preparation_catalog=True)

    def test_invalid_paired_protected_base_cannot_publish_or_poll(self) -> None:
        _, path_only, paired = focused_enrollment_catalogs(C, PATH_ONLY_PIN, PAIRED_PIN)
        for role in ("pull_request", "merge_group"):
            for files, authority, denial in (
                (paired, PATH_ONLY_PIN, "enrollment is not the reviewed caller"),
                (
                    {**paired, admission.MANIFEST_PATH: path_only[admission.MANIFEST_PATH]},
                    PAIRED_PIN,
                    "authority or policy differs",
                ),
                (
                    {**paired, admission_job.POLICY: path_only[admission_job.POLICY]},
                    PAIRED_PIN,
                    "no exact reviewed identity",
                ),
            ):
                with self.subTest(role=role, denial=denial):
                    self.setUp()
                    self.implementation = authority
                    self.api.files(B, files)
                    with self.assertRaisesRegex(core.EligibilityError, denial):
                        admission_job.enrolled_receipt_base(self.api, B, authority)
                    self.assertEqual(
                        self.visit(1, role, decision=None, live_graph=True)["reports"], {}
                    )
                    self.assertEqual(self.api.posts, [])
                    self.hosted_read(role, "infrastructure", denial=denial, queue_reads=0)

    def test_pr_statuses_hosted_wait_and_completed_receipt_reuse(self) -> None:
        self.writer_waiter_reuse("pull_request")

    def ordinary_timeout_read(
        self,
        polls: tuple[str, ...],
        *,
        with_summary: bool = True,
        attempt: int = 1,
        expire_after_render: bool = False,
        expire_after_refusal: bool = False,
        timeout: int = 11,
        final_read_delay: float = 0,
    ) -> OrdinaryWaitTrace:
        prefix = self.queue_poll_routes()[:9]
        routes = (*prefix, prefix[0])
        latest = self.api.responses["actions/runs/2001"]
        exact = self.api.responses["actions/runs/2001/attempts/1"]
        start = core.utc(latest["updated_at"]) + timedelta(seconds=2)
        client = core.GitHub(self.api.repository, "fixture")
        outgoing = self.api.open
        renderer = core.summary
        stdout, stderr = io.StringIO(), io.StringIO()
        calls: list[tuple[str, int, float, float]] = []
        sleeps: list[float] = []
        posts = self.api.posts.copy()
        elapsed = 0.0
        requested = -1
        after_archive = False

        class Wall(datetime):
            @classmethod
            def now(cls, tz: tzinfo | None = None) -> Self:
                instant = (start + timedelta(seconds=elapsed)).astimezone(tz)
                return cls.combine(instant.date(), instant.timetz())

        def sleep(seconds: float) -> None:
            nonlocal elapsed
            sleeps.append(seconds)
            elapsed += seconds

        def open_response(request: Request, timeout: float) -> io.BytesIO:
            nonlocal requested, after_archive, elapsed
            url = request.full_url
            self.assertEqual(request.get_method(), "GET")
            calls.append((url, client.requests, elapsed, timeout))
            if after_archive:
                self.assertEqual(url, routes[-1])
                after_archive = False
                elapsed += final_read_delay
                return outgoing(request, timeout)
            if url == routes[8]:
                after_archive = True
            if url == routes[0]:
                requested += 1
                if polls[requested] == "missing":
                    return io.BytesIO(b"[]")
            if url == routes[4]:
                response = exact.copy()
                change = polls[requested]
                if change in {"created_at", "updated_at"}:
                    response[change] = (core.utc(latest[change]) + timedelta(seconds=1)).isoformat()
                elif change == "generic":
                    response["run_number"] += 1
                elif change == "unfinished":
                    response.update(status="in_progress", conclusion=None)
                else:
                    self.assertEqual(change, "exact")
                return io.BytesIO(json.dumps(response).encode())
            return outgoing(request, timeout)

        def render(report: dict[str, Any]) -> str:
            nonlocal elapsed
            text = renderer(report)
            if expire_after_render and "results" in report:
                self.assertLess(elapsed, timeout)
                elapsed = float(timeout)
            return text

        def finish_refusal[**P](
            read: Callable[P, dict[str, Any] | None],
        ) -> Callable[P, dict[str, Any] | None]:
            def at_poll_end(*args: P.args, **kwargs: P.kwargs) -> dict[str, Any] | None:
                nonlocal elapsed
                try:
                    return read(*args, **kwargs)
                except core.EligibilityError:
                    self.assertEqual(requested, len(polls) - 1)
                    self.assertLess(elapsed, timeout)
                    elapsed = float(timeout)
                    raise

            return at_poll_end

        with tempfile.TemporaryDirectory() as temporary:
            event = Path(temporary) / "event.json"
            summary_path = Path(temporary) / "summary.md"
            event.write_text(
                json.dumps(
                    {
                        "pull_request": {
                            "number": 17,
                            "base": {"ref": "main", "sha": B},
                            "head": {"sha": H},
                        }
                    }
                )
            )
            args = [
                "wait",
                "--repository",
                self.api.repository,
                "--implementation-revision",
                C,
                "--candidate-sha",
                N,
                "--expected-base-sha",
                B,
                "--timeout",
                str(timeout),
            ]
            if with_summary:
                args.extend(("--summary", str(summary_path)))
            with (
                patch.dict(
                    os.environ,
                    {
                        "GITHUB_ACTIONS": "true",
                        "GITHUB_EVENT_NAME": "pull_request",
                        "GITHUB_REPOSITORY": self.api.repository,
                        "GITHUB_SHA": N,
                        "GITHUB_EVENT_PATH": str(event),
                        "GITHUB_RUN_ATTEMPT": str(attempt),
                        "GITHUB_RUN_ID": "50",
                        "GH_TOKEN": "fixture",
                    },
                    clear=True,
                ),
                patch.object(core, "GitHub", return_value=client),
                patch.object(core, "build_opener", return_value=self.api),
                patch.object(self.api, "open", side_effect=open_response),
                patch.object(core, "time", monotonic=lambda: elapsed, sleep=sleep),
                patch.object(core, "datetime", Wall),
                patch.object(core, "summary", side_effect=render)
                if expire_after_render
                else nullcontext(),
                patch.object(
                    core, "candidate_receipt", side_effect=finish_refusal(core.candidate_receipt)
                )
                if expire_after_refusal
                else nullcontext(),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                code = core.main(args)
            self.assertEqual(summary_path.is_file(), with_summary)
            human = summary_path.read_text() if with_summary else ""

        self.assertEqual(self.api.posts, posts)
        self.assertEqual(client.requests, len(calls))
        self.assertEqual([charge for _, charge, _, _ in calls], list(range(1, len(calls) + 1)))
        self.assertEqual(requested + 1, len(polls))
        if polls:
            self.assertEqual(next(i for i, row in enumerate(calls) if row[0] == routes[0]), 13)
            lengths = {"missing": 1, "exact": 10}
            expected = [url for poll in polls for url in routes[: lengths.get(poll, 5)]]
            self.assertEqual([url for url, _, _, _ in calls[13:]], expected)
        else:
            self.assertEqual(calls, [])
        return OrdinaryWaitTrace(
            code, stdout.getvalue(), stderr.getvalue(), human, tuple(calls), tuple(sleeps)
        )

    def assert_ordinary_timeout_note(
        self, trace: OrdinaryWaitTrace, note: str | None, sleeps: tuple[float, ...]
    ) -> None:
        self.assertEqual(trace.code, 1)
        self.assertEqual(trace.stdout, core.summary(core.receipt_timeout(N, B, None)))
        self.assertEqual(trace.stderr, "")
        self.assertNotIn(retry_evidence.HOLD_MARKER, trace.stdout)
        self.assertEqual(trace.sleeps, sleeps)
        for label, sentence in _TIMEOUT_NOTES.items():
            self.assertEqual(trace.summary.count(sentence), int(label == note))
        latest = self.api.responses["actions/runs/2001"]
        for field in ("created_at", "updated_at"):
            self.assertNotIn(latest[field], trace.summary)
            self.assertNotIn(
                (core.utc(latest[field]) + timedelta(seconds=1)).isoformat(), trace.summary
            )
        self.assertNotIn(self.api.repository, trace.summary)
        self.assertNotIn(
            "BoxFerry admission receipt exact publisher attempt changed", trace.summary
        )

    def test_ordinary_timeout_reports_only_observed_completed_pair_disagreements(self) -> None:
        self.visit(1, "pull_request")
        for polls, note, sleeps in (
            (("created_at",), "created_at", (1,)),
            (("updated_at",), "updated_at", (1,)),
            (("generic",), "generic", (1,)),
            (("unfinished",), None, (1,)),
            (("missing",), None, (1,)),
            (("missing", "created_at"), "created_at", (10, 1)),
            (("updated_at", "missing"), "updated_at", (10, 1)),
            (("created_at", "updated_at"), "both", (10, 1)),
            ((), None, ()),
        ):
            with self.subTest(polls=polls):
                timeout = 11 if len(polls) == 2 else len(polls)
                trace = self.ordinary_timeout_read(polls, timeout=timeout)
                self.assert_ordinary_timeout_note(trace, note, sleeps)
                silent = self.ordinary_timeout_read(polls, timeout=timeout, with_summary=False)
                self.assertEqual(
                    trace,
                    OrdinaryWaitTrace(
                        silent.code,
                        silent.stdout,
                        silent.stderr,
                        trace.summary,
                        silent.calls,
                        silent.sleeps,
                    ),
                )
        final = self.ordinary_timeout_read(("missing", "created_at"), expire_after_refusal=True)
        self.assert_ordinary_timeout_note(final, "created_at", (10,))

    def test_ordinary_timeout_diagnostic_excludes_later_attempts(self) -> None:
        self.visit(1, "pull_request")
        ordinary = self.ordinary_timeout_read(("updated_at",), timeout=1)
        later = self.ordinary_timeout_read(("updated_at",), attempt=2, timeout=1)
        self.assert_ordinary_timeout_note(ordinary, "updated_at", (1,))
        self.assert_ordinary_timeout_note(later, None, (1,))
        self.assertEqual(later.calls, ordinary.calls)

    def test_ordinary_timeout_witness_is_hidden_by_any_timely_authentic_report(self) -> None:
        for status in ("pass", "waiting", "failure"):
            with self.subTest(status=status):
                self.setUp()
                state = self.visit(1, "pull_request", status)
                if status == "waiting":
                    report = state["reports"][N]
                    first = core.utc(state["observed_at"]) - timedelta(hours=1)
                    retry = (first + timedelta(hours=72)).isoformat()
                    report.update(
                        retry_at=retry,
                        retry_eligible=True,
                        results=[
                            {
                                "name": "example",
                                "version": "1.2.3",
                                "path": "Cargo.lock",
                                "status": "waiting",
                                "retry_eligible": True,
                                "retry_at": retry,
                                "evidence_at": first.isoformat(),
                                "age_evidence": "registry-publication",
                                "reason": "72-hour publication or artifact observation hold",
                            }
                        ],
                    )
                    raw = authored.archive(state, core.STATE_FILE)
                    self.api.archives[12001] = raw
                    (artifact,) = self.api.responses["actions/runs/2001/artifacts?per_page=100"][
                        "artifacts"
                    ]
                    artifact.update(
                        size_in_bytes=len(raw), digest=f"sha256:{hashlib.sha256(raw).hexdigest()}"
                    )
                    complete_enrolled_publisher(self.api, 2001)
                exact = self.ordinary_timeout_read(("exact",))
                recovered = self.ordinary_timeout_read(("created_at", "exact"))
                self.assertEqual(
                    (recovered.code, recovered.stdout, recovered.stderr, recovered.summary),
                    (exact.code, exact.stdout, exact.stderr, exact.summary),
                )
                self.assertEqual(recovered.code, 0 if status == "pass" else 1)
                self.assertIn(f"Dependency eligibility: {status}", recovered.stdout)
                self.assertIn("Eligibility receipt returned.", recovered.summary)
                self.assertEqual(recovered.sleeps, (10,))
                markers = [
                    line
                    for line in recovered.stdout.splitlines()
                    if line.startswith(retry_evidence.HOLD_MARKER)
                ]
                if status == "waiting":
                    (marker,) = markers
                    observed = json.loads(marker.removeprefix(retry_evidence.HOLD_MARKER))
                    self.assertEqual(
                        observed["digest"], retry_evidence.report_digest(state["reports"][N])
                    )
                else:
                    self.assertEqual(markers, [])

    def test_ordinary_timeout_diagnostic_survives_cli_deadline_demotion(self) -> None:
        self.visit(1, "pull_request")
        polls = ("updated_at", "exact")
        late = self.ordinary_timeout_read(polls, expire_after_render=True)
        self.assert_ordinary_timeout_note(late, "updated_at", (10,))
        self.assertNotIn("Eligibility receipt returned.", late.summary)
        silent = self.ordinary_timeout_read(polls, with_summary=False, expire_after_render=True)
        self.assertEqual(
            (late.code, late.stdout, late.stderr), (silent.code, silent.stdout, silent.stderr)
        )
        self.assertEqual((late.calls, late.sleeps), (silent.calls, silent.sleeps))
        unmarked = self.ordinary_timeout_read(("exact",), expire_after_render=True)
        self.assert_ordinary_timeout_note(unmarked, None, ())

    def test_exact_delivery_stays_inside_poll_and_hosted_deadlines(self) -> None:
        self.visit(1, "pull_request")
        late = self.ordinary_timeout_read(
            ("exact",) * 6, attempt=2, timeout=120, final_read_delay=10
        )
        self.assert_ordinary_timeout_note(late, None, (10,) * 6)
        for poll, final in enumerate(late.calls[22::10]):
            self.assertEqual(final[2:], (20 * poll, 10))
        timely = self.ordinary_timeout_read(
            ("missing",) * 11 + ("exact",), attempt=2, timeout=120, final_read_delay=9
        )
        self.assertEqual(timely.code, 0)
        self.assertEqual(timely.sleeps, (10,) * 11)
        self.assertIn("Dependency eligibility: pass", timely.stdout)

    def publish_delivery_fixture(self, role: str, *, retained: bool) -> None:
        state = self.visit(1, role)
        if retained:
            state["reports"][N].update(
                evidence_kind=recovery.HISTORICAL_REPORT, protected_queue_required=True
            )
            archive = authored.archive(state, core.STATE_FILE)
            self.api.archives[12001] = archive
            (entry,) = self.api.responses["actions/runs/2001/artifacts?per_page=100"]["artifacts"]
            entry.update(
                size_in_bytes=len(archive), digest=f"sha256:{hashlib.sha256(archive).hexdigest()}"
            )
            complete_enrolled_publisher(self.api, 2001)

    def test_hosted_newer_unavailable_non_success_blocks_old_pass(self) -> None:
        for role, retained in (
            ("pull_request", False),
            ("pull_request", True),
            ("merge_group", False),
        ):
            for decision in ("waiting", "failure"):
                for unavailable in ("missing", "expired", "bad-digest"):
                    with self.subTest(
                        role=role, retained=retained, decision=decision, unavailable=unavailable
                    ):
                        self.setUp()
                        self.publish_delivery_fixture(role, retained=retained)
                        self.visit(2, role, decision)
                        listing = self.api.responses["actions/runs/2002/artifacts?per_page=100"]
                        if unavailable == "missing":
                            listing.update(total_count=0, artifacts=[])
                        elif unavailable == "expired":
                            listing["artifacts"][0]["expired"] = True
                        else:
                            listing["artifacts"][0].pop("digest")
                        description = {
                            "missing": "no matching receipt",
                            "expired": "expired",
                            "bad-digest": "did not establish a trusted exact receipt",
                        }
                        self.hosted_read(
                            role, "timeout", attempt=2, delivery=(6, description[unavailable])
                        )

    def test_hosted_exact_publisher_rechecks_scoped_page_and_expiry_after_zip(self) -> None:
        for role, retained in (
            ("pull_request", False),
            ("pull_request", True),
            ("merge_group", False),
        ):
            for change in ("pending", "failure", "expiry"):
                with self.subTest(role=role, retained=retained, change=change):
                    self.setUp()
                    self.publish_delivery_fixture(role, retained=retained)
                    route = f"commits/{N}/statuses?per_page=100"
                    statuses = self.api.responses[route]
                    newer = None
                    if change != "expiry":
                        self.visit(2, role, "waiting" if change == "pending" else "failure")
                        statuses = self.api.responses[route]
                        newer = statuses.pop(0)
                        self.assertEqual(newer["state"], change)
                    wall = [self.api.status_clock + timedelta(seconds=2)]
                    expiry = wall[0] + timedelta(seconds=1)
                    entry = self.api.responses["actions/runs/2001/artifacts?per_page=100"][
                        "artifacts"
                    ][0]
                    entry["expires_at"] = expiry.isoformat()
                    self.api.responses["actions/artifacts/12001"]["expires_at"] = expiry.isoformat()

                    def after_read(
                        url: str,
                        *,
                        newer: dict[str, Any] | None = newer,
                        statuses: list[dict[str, Any]] = statuses,
                        wall: list[datetime] = wall,
                        expiry: datetime = expiry,
                    ) -> None:
                        if url.endswith("/archive/12001"):
                            if newer is None:
                                wall[0] = expiry
                            else:
                                statuses.insert(0, newer)

                    self.hosted_read(
                        role,
                        "timeout",
                        attempt=2,
                        wall=wall,
                        after_read=after_read,
                        delivery=(
                            10,
                            "expired"
                            if change == "expiry"
                            else "did not establish a trusted exact receipt",
                        ),
                    )

    def test_hosted_exact_delivery_keeps_unfinished_success_and_other_context_separate(
        self,
    ) -> None:
        self.visit(1, "pull_request")
        self.terminal_shadows((B, B))
        self.api.responses["actions/runs/2003"].update(status="in_progress", conclusion=None)
        statuses = self.api.responses[f"commits/{N}/statuses?per_page=100"]

        def after_read(url: str) -> None:
            if url.endswith("/archive/12001"):
                statuses.insert(
                    0,
                    {
                        **statuses[0],
                        "context": self.context("merge_group"),
                        "state": "failure",
                        "id": 99501,
                    },
                )

        self.hosted_read(
            "pull_request", "pass", attempt=2, publisher=2001, prefix_reads=2, after_read=after_read
        )

    def test_hosted_attempt_two_with_only_missing_retained_archive_stays_fenced(self) -> None:
        self.publish_delivery_fixture("pull_request", retained=True)
        self.api.responses["actions/runs/2001/artifacts?per_page=100"].update(
            total_count=0, artifacts=[]
        )
        self.hosted_read("pull_request", "timeout", attempt=2, delivery=(6, "no matching receipt"))

    def test_queue_statuses_hosted_wait_and_completed_receipt_reuse(self) -> None:
        self.writer_waiter_reuse("merge_group")

    def test_contexts_are_canonical_disjoint_and_do_not_route_other_consumers(self) -> None:
        self.assertEqual(self.context("pull_request"), f"boxferry admission v2/pr/{C}/17")
        self.assertEqual(self.context("merge_group"), f"boxferry admission v2/queue/{C}")
        self.assertEqual(
            len(
                {
                    self.context("pull_request").casefold(),
                    self.context("merge_group").casefold(),
                    core.STATUS_CONTEXT.casefold(),
                    core.ordinary_status_name(C, 17).casefold(),
                    fresh_binding.status_context(
                        {"source_run_id": 17, "source_run_attempt": 1}
                    ).casefold(),
                }
            ),
            5,
        )
        for value in ("017", False, 0, 2**31):
            with self.subTest(value=value), self.assertRaises(core.EligibilityError):
                core.admission_status_name(C, "pull_request", value)
        with self.assertRaises(core.EligibilityError):
            core.admission_status_name(C.upper(), "merge_group")
        self.api.repository = "Strukturpiloten/compose-lens"
        with patch.object(self.api, "get") as get:
            self.assertFalse(admission_job.enrolled_receipt_base(self.api, B, C))
        get.assert_not_called()

    def test_adoption_candidate_cannot_select_new_scope_on_legacy_base(self) -> None:
        self.api.files(B, {admission_job.CALLER: held_files()[admission_job.CALLER]})
        self.api.files(N, enrolled_files(C))
        state = self.visit(1, "pull_request")
        self.assertNotIn(core.ADMISSION_RECEIPT_CONTEXT, state["reports"][N])
        self.assertEqual(self.api.posts[-1][1]["context"], core.STATUS_CONTEXT)
        self.assertFalse(admission_job.enrolled_receipt_base(self.api, B, A))

    def test_hosted_queue_rejects_a_mismatched_event_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            event = Path(temporary) / "event.json"
            event.write_text(
                json.dumps(
                    {
                        "merge_group": {
                            "base_ref": "refs/heads/main",
                            "base_sha": B,
                            "head_sha": H,
                        },
                    }
                )
            )
            with (
                patch.dict(
                    os.environ,
                    {
                        "GITHUB_EVENT_NAME": "merge_group",
                        "GITHUB_REPOSITORY": self.api.repository,
                        "GITHUB_SHA": N,
                        "GITHUB_EVENT_PATH": str(event),
                        "GITHUB_RUN_ATTEMPT": "1",
                    },
                ),
                self.assertRaisesRegex(core.EligibilityError, "another queue graph"),
            ):
                core.hosted_admission_binding(self.api, N, B, C)

    def test_marked_wrong_caller_manifest_or_catalog_fails_before_publication(self) -> None:
        original = enrolled_files(C)
        for field in ("caller", "manifest", "companion"):
            with self.subTest(field=field):
                files = dict(original)
                if field == "caller":
                    files[admission_job.CALLER] = files[admission_job.CALLER].replace(
                        b"boxferry_admission_v2: true", b"boxferry_admission_v2: false"
                    )
                elif field == "manifest":
                    files[".github/automation.json"] = files[".github/automation.json"].replace(
                        C.encode(), A.encode()
                    )
                else:
                    files[".github/workflows/release-binaries.yml"] += b"\n# drift\n"
                self.api.files(B, files)
                with self.assertRaises(core.EligibilityError):
                    admission_job.enrolled_receipt_base(self.api, B, C)
        with self.assertRaises(core.EligibilityError):
            admission_job.enrolled_receipt_base(self.api, B, A)
        state = self.visit(1, "pull_request")
        self.assertEqual(state["reports"], {})
        self.assertEqual(self.api.posts, [])

    def test_old_status_wrong_route_wrong_authority_and_stale_artifact_refuse(self) -> None:
        self.visit(1, "pull_request")
        page = self.api.responses[f"commits/{N}/statuses?per_page=100"]
        status = page[0]
        self.assertIsNone(self.receipt("merge_group"))
        status["context"] = core.STATUS_CONTEXT
        self.assertIsNone(self.receipt("pull_request"))
        self.assertIsNone(self.receipt("pull_request", selected=False))
        status["context"] = self.context("pull_request")
        publisher = self.api.responses["actions/runs/2001"]
        refs = publisher["referenced_workflows"]
        publisher["referenced_workflows"] = [{"path": f"{core.SHARED_WORKFLOW_PATH}@{A}", "sha": A}]
        with self.assertRaisesRegex(core.EligibilityError, "not the exact authority"):
            self.receipt("pull_request")
        publisher["referenced_workflows"] = refs
        (artifact,) = self.api.responses["actions/runs/2001/artifacts?per_page=100"]["artifacts"]
        artifact["expired"] = True
        self.assertIsNone(self.receipt("pull_request"))

    def test_case_collision_and_moved_status_refuse_final_proof_and_writes(self) -> None:
        self.visit(1, "pull_request")
        selected = self.receipt("pull_request")
        self.assertIsNotNone(selected)
        assert selected is not None
        path = f"commits/{N}/statuses?per_page=100"
        status = self.api.responses[path][0]
        self.api.responses[path].append(
            {
                **status,
                "id": status["id"] + 100,
                "context": status["context"].upper(),
            }
        )
        self.assertFalse(core.live_candidate_receipts(self.api, selected))
        with self.assertRaisesRegex(core.EligibilityError, "case collision"):
            self.receipt("pull_request")
        self.visit(2, "pull_request", "waiting")
        self.visit(3, "pull_request")
        self.assertEqual(len(self.api.posts), 1)

    def test_historical_pr_publisher_and_waiter_share_only_exact_receipt(self) -> None:
        self.visit(1, "pull_request")
        run_id = 2001
        route = f"commits/{N}/statuses?per_page=100"
        (status,) = self.api.responses[route]
        old = core.decode_artifact(self.api.archives[12001])
        evaluated = dict(old["reports"][N])
        del evaluated[core.ADMISSION_RECEIPT_CONTEXT]
        candidate = core.Candidate(B, N, 17, H, "renovate[bot]", "Bot", "pull_request")
        later = self.api.status_clock + timedelta(seconds=5)
        status_page = core.receipt_status_page(self.api.items(route))
        self.assertEqual(
            recovery.historical_status_run(
                self.api,
                candidate,
                dict(evaluated),
                run_id + 1,
                later,
                C,
                C,
                "main",
                protected_queue_required=True,
                before=status_page,
                boxferry_admission=True,
            ),
            (run_id + 1, None),
        )
        self.api.responses.pop(route)
        self.assertEqual(
            recovery.publish_historical_report(
                self.api,
                candidate,
                evaluated,
                run_id,
                self.api.status_clock,
                C,
                C,
                "main",
                protected_queue_required=True,
                before=(),
                boxferry_admission=True,
            ),
            (True, None),
        )
        (new_status,) = self.api.responses[route]
        self.assertNotEqual(new_status["id"], status["id"])
        self.assertEqual(new_status["context"], self.context("pull_request"))
        (artifact,) = self.api.responses[f"actions/runs/{run_id}/artifacts?per_page=100"][
            "artifacts"
        ]

        def update_archive(report: dict[str, Any]) -> None:
            archive = authored.archive({**old, "reports": {N: report}}, core.STATE_FILE)
            self.api.archives[12001] = archive
            artifact.update(
                size_in_bytes=len(archive), digest=f"sha256:{hashlib.sha256(archive).hexdigest()}"
            )
            complete_enrolled_publisher(self.api, run_id)

        update_archive(evaluated)
        receipt = self.receipt("pull_request")
        assert receipt is not None
        self.assertEqual(receipt.report, evaluated)
        self.assertTrue(core.live_candidate_receipts(self.api, receipt))
        self.assertIsNone(self.receipt("merge_group"))
        self.assertIsNone(
            core.verified_candidate_receipt(
                self.api,
                N,
                C,
                "main",
                self.api.status_clock,
                expected_base_sha=B,
                admission_context=self.context("pull_request"),
                admission_source=(17, H),
                allow_retained=False,
            )
        )
        self.hosted_read("pull_request", "timeout", denial="first-attempt role")
        self.hosted_read("pull_request", "pass", attempt=2)
        update_archive({**evaluated, "protected_queue_required": False})
        with self.assertRaisesRegex(core.EligibilityError, "ambiguous evidence roles"):
            self.receipt("pull_request")
        self.assertTrue(all(path == f"statuses/{N}" for path, _ in self.api.posts))

    def test_cold_receipt_and_live_readback_charge_each_read(self) -> None:
        self.visit(1, "pull_request")
        client = core.GitHub(self.api.repository, "fixture")
        with patch.object(core, "build_opener", return_value=self.api):
            self.assertTrue(admission_job.enrolled_receipt_base(client, B, C))
            self.assertEqual(client.requests, 12)

            def verify(source: tuple[int, str] = (17, H)) -> core.VerifiedCandidateReceipt | None:
                with client.receipt_budget():
                    return core.verified_candidate_receipt(
                        client,
                        N,
                        C,
                        "main",
                        self.api.status_clock,
                        expected_base_sha=B,
                        admission_context=self.context("pull_request"),
                        admission_source=source,
                    )

            with patch.object(self.api, "open", wraps=self.api.open) as wire:
                receipt = verify()
                assert receipt is not None
                self.assertEqual((client.requests - 12, wire.call_count), (9, 9))
                wire.reset_mock()
                before = client.requests
                with client.receipt_budget():
                    self.assertTrue(core.live_candidate_receipts(client, receipt))
                self.assertEqual((client.requests - before, wire.call_count), (6, 6))
                print("cold receipt=9 live=6")
                wire.reset_mock()
                before = client.requests
                with self.assertRaisesRegex(core.EligibilityError, "different event source"):
                    verify((17, "7" * 40))
                self.assertEqual((client.requests - before, wire.call_count), (7, 7))

                (entry,) = self.api.responses["actions/runs/2001/artifacts?per_page=100"][
                    "artifacts"
                ]
                entry["workflow_run"]["id"] = 2002
                with self.assertRaisesRegex(core.EligibilityError, "archive owner changed"):
                    verify()
                with client.receipt_budget():
                    self.assertFalse(core.live_candidate_receipts(client, receipt))
                entry["workflow_run"]["id"] = 2001
                detail = self.api.responses[f"actions/artifacts/{entry['id']}"]
                detail["workflow_run"]["head_repository_id"] += 1
                with self.assertRaisesRegex(core.EligibilityError, "archive detail or owner"):
                    verify()
                with client.receipt_budget():
                    self.assertFalse(core.live_candidate_receipts(client, receipt))
                detail["workflow_run"]["head_repository_id"] -= 1
                registration = self.api.responses[f"actions/workflows/{admission_job.LISTENER_ID}"]
                registration["id"] += 1
                with self.assertRaisesRegex(core.EligibilityError, "listener registration changed"):
                    verify()
                registration["id"] -= 1
                exact = self.api.responses["actions/runs/2001/attempts/1"]
                exact["check_suite_id"] += 1
                with self.assertRaisesRegex(
                    core.EligibilityError, "exact publisher attempt changed"
                ):
                    verify()
                exact["check_suite_id"] -= 1

                client._candidate_archive = None
                before = client.requests
                client.request_limit = before + core.RECEIPT_SERVICE_REQUESTS + 8
                wire.reset_mock()
                posts = list(self.api.posts)
                with self.assertRaisesRegex(core.EligibilityError, "request/time budget exhausted"):
                    verify()
                self.assertEqual((client.requests - before, wire.call_count), (8, 8))
                self.assertTrue(wire.call_args.args[0].full_url.endswith("/zip"))
                self.assertEqual(self.api.posts, posts)

    def test_hosted_rejects_wrong_event_source_on_pr_and_queue(self) -> None:
        for role in ("pull_request", "merge_group"):
            with self.subTest(role=role):
                self.setUp()
                self.visit(1, role)
                self.hosted_read(role, "timeout", source="7" * 40, denial="event source")
                denial = "PR namespace" if role == "pull_request" else "event source"
                self.hosted_read(role, "timeout", number=18, denial=denial)
                self.hosted_read(role, "pass")

    def test_enrolled_hosted_wait_ignores_malformed_legacy_record(self) -> None:
        self.visit(1, "pull_request")
        files = enrolled_files(C)
        files[".github/dependency-eligibility-cutover.json"] = b"{"
        self.api.files(B, files)
        self.hosted_read("pull_request", "pass")

    def test_retained_nonpass_requires_an_exact_unchanged_snapshot(self) -> None:
        for decision in ("waiting", "failure"):
            with self.subTest(decision=decision):
                self.setUp()
                self.visit(1, "pull_request")
                candidate = core.Candidate(B, N, 17, H, "renovate[bot]", "Bot", "pull_request")
                route = f"commits/{N}/statuses?per_page=100"
                before = core.receipt_status_page(self.api.items(route))

                def publish(
                    snapshot: core.ReceiptStatusSnapshot, candidate: core.Candidate, decision: str
                ) -> bool:
                    accepted, receipt = recovery.publish_historical_report(
                        self.api,
                        candidate,
                        {**authored.passing(candidate), "status": decision},
                        2002,
                        self.api.status_clock,
                        C,
                        C,
                        "main",
                        protected_queue_required=True,
                        before=snapshot,
                        boxferry_admission=True,
                    )
                    self.assertIsNone(receipt)
                    return accepted

                self.assertFalse(publish(None, candidate, decision))
                self.api.responses[route][0]["id"] += 1
                self.assertFalse(publish(before, candidate, decision))
                self.api.responses[route][0]["context"] = self.context("pull_request").upper()
                collision = core.receipt_status_page(self.api.items(route))
                self.assertFalse(publish(collision, candidate, decision))
                self.assertEqual(len(self.api.posts), 1)
                self.api.responses[route][0]["context"] = self.context("pull_request")
                current = core.receipt_status_page(self.api.items(route))
                self.assertTrue(publish(current, candidate, decision))
                self.assertEqual(len(self.api.posts), 2)
                self.assertEqual(self.api.posts[-1][1]["context"], self.context("pull_request"))

    def terminal_shadows(self, heads: tuple[str, str]) -> None:
        older = self.api.responses["actions/runs/2001"]
        initial = self.api.status_clock
        for seq, head in enumerate(heads, start=2):
            stamp = initial + timedelta(seconds=2 * seq)
            opened = stamp - timedelta(seconds=1)
            run_id = 2000 + seq
            publisher = {
                **deepcopy(older),
                "id": run_id,
                "run_number": seq,
                "check_suite_id": run_id + 100,
                "head_sha": head,
                "created_at": opened.isoformat(),
                "run_started_at": opened.isoformat(),
                "updated_at": stamp.isoformat(),
                "conclusion": "failure",
            }
            self.api.responses[f"actions/runs/{run_id}"] = publisher
            self.api.responses[f"actions/runs/{run_id}/attempts/1"] = deepcopy(publisher)
            self.api.responses[f"compare/{head}...main"] = {"status": "ahead"}
            self.api.status_clock = stamp
            self.api.post(
                f"statuses/{N}",
                {
                    "context": self.context("pull_request"),
                    "state": "success",
                    "target_url": f"https://github.com/{self.api.repository}/actions/runs/{run_id}",
                },
            )
        self.api.status_clock += timedelta(seconds=1)

    def test_two_terminal_statuses_allow_bounded_reader_and_fresh_writer(self) -> None:
        self.visit(1, "pull_request")
        self.terminal_shadows((B, B))
        self.hosted_read("pull_request", "pass", attempt=2, publisher=2001, prefix_reads=2)
        path = f"commits/{N}/statuses?per_page=100"
        before = core.receipt_status_page(self.api.items(path))
        client = core.GitHub(self.api.repository, "fixture")
        with patch.object(core, "build_opener", return_value=self.api):
            self.assertTrue(admission_job.enrolled_receipt_base(client, B, C))

            def lookup(*, writer: bool = False) -> core.VerifiedCandidateReceipt | None:
                with client.receipt_budget():
                    return core.verified_candidate_receipt(
                        client,
                        N,
                        C,
                        "main",
                        self.api.status_clock,
                        expected_base_sha=B,
                        admission_source=(17, H),
                        admission_context=self.context("pull_request"),
                        allow_incomplete_pass_fallback=True,
                        strict_discovery=writer,
                        expected_status_page=before if writer else None,
                        publication_run_id=2009 if writer else None,
                    )

            with patch.object(self.api, "open", wraps=self.api.open) as wire:
                receipt = lookup()
                assert receipt is not None
                self.assertEqual((receipt.run_id, wire.call_count), (2001, 11))
                urls = [call.args[0].full_url for call in wire.call_args_list]
                self.assertEqual(sum(f"/compare/{B}...main" in url for url in urls), 1)
                self.assertEqual(sum(url.endswith("/zip") for url in urls), 1)
                self.assertTrue(urls[-1].endswith("/archive/12001"))
                client._candidate_archive = None
                wire.reset_mock()
                self.assertIsNone(lookup(writer=True))
                self.assertEqual(wire.call_count, 11)
                urls = [call.args[0].full_url for call in wire.call_args_list]
                for run_id in (2003, 2002, 2001):
                    self.assertTrue(
                        any(url.endswith(f"/actions/runs/{run_id}/attempts/1") for url in urls)
                    )
                self.assertFalse(any(url.endswith("/zip") for url in urls))
                self.assertEqual(len(self.api.posts), 3)
                original = self.api.responses[path][0]
                original["id"] += 100
                self.assertEqual(
                    core.confirm_or_publish_candidate_pass(
                        client, receipt.report, 2009, before, None
                    ),
                    (False, None),
                )
                self.assertEqual(len(self.api.posts), 3)
                original["id"] -= 100
                # The actual service re-evaluates and publishes its own URL.
                result = self.visit(9, "pull_request")
                self.assertEqual(result["reports"][N]["status"], "pass")
                self.assertEqual(len(self.api.posts), 4)
                self.assertTrue(self.api.posts[-1][1]["target_url"].endswith("/2009"))
                print("terminal shadows: reader=11 fresh writer discovery=11")

    def advance_main(self) -> str:
        target = "9" * 40
        self.lane.target = target
        self.api.responses["git/ref/heads/main"]["object"]["sha"] = target
        self.api.responses[f"compare/{B}...{target}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": B},
        }
        self.api.responses[f"compare/{target}...main"] = {"status": "identical"}
        return target

    def test_distinct_heads_allow_fresh_ordinary_publication(self) -> None:
        self.exercise_distinct_head_publication(retained=False)

    def test_distinct_heads_allow_fresh_retained_publication(self) -> None:
        self.exercise_distinct_head_publication(retained=True)

    def evaluate_retained_report(
        self, client: core.GitHub, candidate: core.Candidate, dependency_state: dict[str, Any]
    ) -> dict[str, Any]:
        versions = {candidate.base: "1.0.219", candidate.head: "1.0.228"}

        def snapshot(
            api: core.GitHub, sha: str, dest: Path, paths: list[str], _cache: object
        ) -> None:
            self.assertIs(api, client)
            self.assertEqual(paths, ["Cargo.lock"])
            (dest / "Cargo.lock").write_text("version = 4\n" + cargo_record("serde", versions[sha]))

        def registry(api: core.GitHub, url: str, headers: dict[str, str] | None = None) -> bytes:
            self.assertIs(api, client)
            self.assertEqual(url, "https://crates.io/api/v1/crates/serde/1.0.228")
            self.assertIsNone(headers)
            return cargo_metadata("serde", "1.0.228")

        with (
            patch.object(core, "changed_paths", return_value=["Cargo.lock"]) as changes,
            patch.object(core, "snapshot", side_effect=snapshot) as snapshots,
            patch.object(core, "registry_fetch", side_effect=registry) as metadata,
        ):
            report = core.evaluate(
                client, candidate, dependency_state, self.api.status_clock, historical=True
            )
        changes.assert_called_once_with(client, candidate)
        self.assertEqual([call.args[1] for call in snapshots.call_args_list], [B, N])
        metadata.assert_called_once()
        self.assertEqual(report["status"], "pass")
        self.assertEqual(
            [(row["name"], row["version"], row["status"]) for row in report["results"]],
            [("serde", "1.0.228", "pass")],
        )
        return report

    def exercise_distinct_head_publication(self, *, retained: bool) -> None:
        state = self.visit(1, "pull_request")
        self.assertIn(N, state["reports"])
        self.assertEqual(state["reports"][N]["status"], "pass")
        self.assertEqual(len(self.api.posts), 1)
        self.assertTrue(self.api.posts[0][1]["target_url"].endswith("/2001"))
        if retained:
            state["reports"][N].update(
                evidence_kind=recovery.HISTORICAL_REPORT,
                protected_queue_required=True,
            )
            self.api.add(self.api.responses["actions/runs/2001"], state)
            complete_enrolled_publisher(self.api, 2001)
        original = self.receipt("pull_request")
        assert original is not None
        self.assertEqual(original.run_id, 2001)
        self.assertEqual(original.report, state["reports"][N])
        self.terminal_shadows(("7" * 40, "8" * 40))
        target = self.advance_main() if retained else B
        path = f"commits/{N}/statuses?per_page=100"
        client = core.GitHub(self.api.repository, "fixture")
        with patch.object(core, "build_opener", return_value=self.api):
            self.assertTrue(admission_job.enrolled_receipt_base(client, B, C))
            start = client.requests
            with (
                client.receipt_budget(),
                self.assertRaisesRegex(core.EligibilityError, "request/time budget exhausted"),
            ):
                core.verified_candidate_receipt(
                    client,
                    N,
                    C,
                    "main",
                    self.api.status_clock,
                    expected_base_sha=B,
                    admission_source=(17, H),
                    admission_context=self.context("pull_request"),
                    allow_incomplete_pass_fallback=True,
                )
            self.assertEqual(client.requests - start, 12)
            self.assertEqual(len(self.api.posts), 3)

            discovery: list[tuple[int, list[str]]] = []

            def meter[**P](
                verify: Callable[Concatenate[core.GitHub, P], core.VerifiedCandidateReceipt | None],
            ) -> Callable[Concatenate[core.GitHub, P], core.VerifiedCandidateReceipt | None]:
                def count(
                    caller: core.GitHub, /, *args: P.args, **kwargs: P.kwargs
                ) -> core.VerifiedCandidateReceipt | None:
                    self.assertEqual(kwargs.get("publication_run_id"), 2009)
                    before = caller.requests
                    with patch.object(self.api, "open", wraps=self.api.open) as wire:
                        receipt = verify(caller, *args, **kwargs)
                    discovery.append(
                        (
                            caller.requests - before,
                            [call.args[0].full_url for call in wire.call_args_list],
                        )
                    )
                    self.assertIsNone(receipt)
                    return receipt

                return count

            with patch.object(
                core,
                "verified_candidate_receipt",
                side_effect=meter(core.verified_candidate_receipt),
            ):
                if retained:
                    candidate = core.Candidate(B, N, 17, H, "renovate[bot]", "Bot", "pull_request")
                    snapshot = core.receipt_status_page(self.api.items(path))
                    started = self.api.status_clock
                    self.api.status_clock = started + timedelta(seconds=2)
                    new_report = self.evaluate_retained_report(
                        client, candidate, state["dependency_state"]
                    )
                    dependency_state = new_report.pop("state")
                    self.assertEqual(
                        recovery.publish_historical_report(
                            client,
                            candidate,
                            new_report,
                            2009,
                            self.api.status_clock,
                            C,
                            C,
                            "main",
                            protected_queue_required=True,
                            before=snapshot,
                            boxferry_admission=True,
                        ),
                        (True, None),
                    )
                    new_run = {
                        **self.api.responses["actions/runs/2001"],
                        "id": 2009,
                        "run_number": 9,
                        "check_suite_id": 2109,
                        "head_sha": target,
                        "created_at": started.isoformat(),
                        "run_started_at": started.isoformat(),
                        "updated_at": self.api.status_clock.isoformat(),
                    }
                    self.api.add(
                        new_run,
                        {
                            **state,
                            "run_id": 2009,
                            "observed_at": self.api.status_clock.isoformat(),
                            "dependency_state": dependency_state,
                            "reports": {N: new_report},
                        },
                    )
                    complete_enrolled_publisher(self.api, 2009)
                    archive = self.api.archives[12009]
                    (artifact,) = self.api.responses["actions/runs/2009/artifacts?per_page=100"][
                        "artifacts"
                    ]
                    self.assertEqual(
                        artifact["digest"], f"sha256:{hashlib.sha256(archive).hexdigest()}"
                    )
                    self.assertEqual(core.decode_artifact(archive)["reports"], {N: new_report})
                    self.assertEqual((new_report["candidate_sha"], new_report["base_sha"]), (N, B))
                    self.assertEqual(new_report["evidence_kind"], recovery.HISTORICAL_REPORT)
                else:
                    new = self.visit(9, "pull_request")
                    self.assertEqual(new["reports"][N]["status"], "pass")
            self.assertEqual(len(discovery), 1)
            ((cost, urls),) = discovery
            self.assertEqual((cost, len(urls)), (12, 12))
            self.assertTrue(urls[-1].endswith("/actions/runs/2001/artifacts?per_page=100"))
            for run_id in (2003, 2002, 2001):
                self.assertTrue(
                    any(url.endswith(f"/actions/runs/{run_id}/attempts/1") for url in urls)
                )
            self.assertEqual(sum("/compare/" in url for url in urls), 3)
            self.assertFalse(any("/actions/artifacts/" in url for url in urls))
            self.assertEqual(len(self.api.posts), 4)
            self.assertTrue(self.api.posts[-1][1]["target_url"].endswith("/2009"))
            print(f"distinct heads: reader cap=12 writer discovery={cost} retained={retained}")
        if retained:
            self.hosted_read(
                "pull_request", "timeout", older_base=True, denial="first-attempt role"
            )
        self.hosted_read(
            "pull_request",
            "pass",
            attempt=2 if retained else 1,
            older_base=retained,
            publisher=2009,
        )

    def test_same_head_terminal_shadow_refuses_wrong_publisher_newer_hold_and_bad_attempt(
        self,
    ) -> None:
        for case in ("wrong publisher", "newer hold", "bad exact prefix"):
            with self.subTest(case=case):
                self.setUp()
                self.visit(1, "pull_request")
                self.terminal_shadows((B, B))
                path = f"commits/{N}/statuses?per_page=100"
                if case == "wrong publisher":
                    self.api.responses["actions/runs/2003"]["workflow_id"] += 1
                    client = core.GitHub(self.api.repository, "fixture")
                    with patch.object(core, "build_opener", return_value=self.api):
                        self.assertTrue(admission_job.enrolled_receipt_base(client, B, C))
                        before = client.requests
                        with (
                            client.receipt_budget(),
                            patch.object(self.api, "open", wraps=self.api.open) as wire,
                            self.assertRaisesRegex(
                                core.EligibilityError, "wrong publisher registration"
                            ),
                        ):
                            core.verified_candidate_receipt(
                                client,
                                N,
                                C,
                                "main",
                                self.api.status_clock,
                                expected_base_sha=B,
                                admission_source=(17, H),
                                admission_context=self.context("pull_request"),
                                allow_incomplete_pass_fallback=True,
                            )
                        self.assertEqual((client.requests - before, wire.call_count), (3, 3))
                        self.assertTrue(
                            wire.call_args_list[1].args[0].full_url.endswith("/actions/runs/2003")
                        )
                        print("same-head reader rejected wrong publisher after 3 requests")
                elif case == "newer hold":
                    self.api.responses[path][1]["state"] = "pending"
                else:
                    self.api.responses["actions/runs/2003/attempts/1"]["check_suite_id"] += 1
                before_count = len(self.api.posts)
                self.visit(9, "pull_request")
                self.assertEqual(len(self.api.posts), before_count)
                self.assertTrue(self.api.responses[path][0]["target_url"].endswith("/2003"))

    def test_same_head_pass_is_not_republished_on_publisher_timestamp_disagreement(self) -> None:
        self.visit(1, "pull_request")
        route = f"commits/{N}/statuses?per_page=100"
        original_page = deepcopy(self.api.items(route))
        (status,) = original_page
        self.assertEqual(
            (status["context"], status["state"]), (self.context("pull_request"), "success")
        )
        original_posts = deepcopy(self.api.posts)
        exact = self.api.responses["actions/runs/2001/attempts/1"]
        later = core.utc(exact["updated_at"]) + timedelta(seconds=1)

        with patch.dict(exact, updated_at=later.isoformat()):
            with self.assertRaisesRegex(core.EligibilityError, "exact publisher attempt changed"):
                self.receipt("pull_request")
            refused = self.visit(2, "pull_request")

        self.assertNotIn(N, refused["reports"])
        self.assertEqual(self.api.posts, original_posts)
        self.assertEqual(self.api.items(route), original_page)

        # Matching provider clocks let normal evaluation reuse the original receipt.
        confirmed = self.visit(3, "pull_request")
        self.assertEqual(confirmed["reports"][N]["status"], "pass")
        self.assertEqual(self.api.posts, original_posts)
        self.assertEqual(self.api.items(route), original_page)
        self.hosted_read("pull_request", "pass", publisher=2001)

    def test_distinct_head_writer_refuses_unknown_publishers_and_ambiguous_evidence(self) -> None:
        for case in (
            "wrong publisher",
            "newer hold",
            "bad exact prefix",
            "unknown prefix",
            "unknown tail",
            "wrong listing owner",
            "bad listing chronology",
            "stale snapshot",
        ):
            with self.subTest(case=case):
                self.setUp()
                self.visit(1, "pull_request")
                self.terminal_shadows(("7" * 40, "8" * 40))
                path = f"commits/{N}/statuses?per_page=100"
                statuses = self.api.responses[path]
                (archive,) = self.api.responses["actions/runs/2001/artifacts?per_page=100"][
                    "artifacts"
                ]
                if case == "wrong publisher":
                    self.api.responses["actions/runs/2003"]["workflow_id"] += 1
                elif case == "newer hold":
                    statuses[1]["state"] = "pending"
                elif case == "bad exact prefix":
                    self.api.responses["actions/runs/2003/attempts/1"]["check_suite_id"] += 1
                elif case == "unknown prefix":
                    del self.api.responses["actions/runs/2003"]
                elif case == "unknown tail":
                    statuses.append(
                        {
                            **statuses[-1],
                            "id": 777,
                            "target_url": f"https://github.com/{self.api.repository}/actions/runs/2099",
                        }
                    )
                elif case == "wrong listing owner":
                    archive["workflow_run"]["head_repository_id"] += 1
                elif case == "bad listing chronology":
                    archive["updated_at"] = "2098-01-01T00:00:00Z"
                before_count = len(self.api.posts)
                self.run_refused_distinct_writer(case)
                self.assertEqual(len(self.api.posts), before_count)
                self.assertTrue(statuses[0]["target_url"].endswith("/2003"))

    def run_refused_distinct_writer(self, case: str) -> None:
        if case != "stale snapshot":
            self.visit(9, "pull_request")
            return
        confirm = core.confirm_or_publish_candidate_pass

        def race(
            api: core.GitHub,
            report: dict[str, Any],
            service_run: int,
            before: tuple[core.StatusIdentity, ...],
            receipt: core.VerifiedCandidateReceipt | None,
        ) -> tuple[bool, core.VerifiedCandidateReceipt | None]:
            self.assertIsNone(receipt)
            self.api.responses[f"commits/{N}/statuses?per_page=100"][0]["id"] += 100
            return confirm(api, report, service_run, before, receipt)

        with patch.object(
            core, "confirm_or_publish_candidate_pass", side_effect=race
        ) as publication:
            self.visit(9, "pull_request")
        publication.assert_called_once()

    def test_enrolled_receipt_requires_typed_source_and_status_time_inside_publisher(self) -> None:
        self.visit(1, "merge_group")
        status = self.api.responses[f"commits/{N}/statuses?per_page=100"][0]
        run = self.api.responses["actions/runs/2001"]
        valid_time = status["created_at"]

        def read(source: tuple[int, str] | None) -> core.VerifiedCandidateReceipt | None:
            return core.verified_candidate_receipt(
                self.api,
                N,
                C,
                "main",
                self.api.status_clock + timedelta(seconds=3),
                expected_base_sha=B,
                admission_source=source,
                admission_context=self.context("merge_group"),
                require_queue_scope=True,
            )

        for source in (None, (True, H), (17, H[:-1])):
            with self.subTest(source=source), self.assertRaises(core.EligibilityError):
                read(source)
        for field, offset in (("run_started_at", -1), ("updated_at", 1)):
            with self.subTest(field=field):
                status["created_at"] = (
                    core.utc(run[field]) + timedelta(seconds=offset)
                ).isoformat()
                with self.assertRaisesRegex(
                    core.EligibilityError, "outside its publisher execution"
                ):
                    read((17, H))
        status["created_at"] = valid_time
        self.assertIsNotNone(read((17, H)))

    def test_hosted_queue_waits_on_delayed_exact_row_with_one_deadline(self) -> None:
        self.visit(1, "merge_group")
        exact = {
            "baseCommit": {"oid": B},
            "headCommit": {"oid": N},
            "pullRequest": {"number": 17, "headRefOid": H},
        }
        original = self.api.request
        for initial in ([], [{**exact, "headCommit": {"oid": H}}]):
            with self.subTest(initial=initial):
                views = iter((initial, [exact]))

                def request(
                    method: str,
                    path: str,
                    data: dict[str, Any] | None = None,
                    *,
                    views: Iterator[list[dict[str, Any]]] = views,
                ) -> object:
                    if path == "/graphql":
                        self.api.queue_nodes = next(views)
                    return original(method, path, data)

                with patch.object(self.api, "request", side_effect=request):
                    self.hosted_read("merge_group", "pass", timeout=11, queue_reads=2)
                self.assertEqual(list(views), [])

    def test_hosted_queue_refuses_malformed_duplicate_or_moved_binding(self) -> None:
        exact = {
            "baseCommit": {"oid": B},
            "headCommit": {"oid": N},
            "pullRequest": {"number": 17, "headRefOid": H},
        }
        for case, reason in (
            ("malformed", "queue entry is incomplete"),
            ("duplicate", "queue has multiple relevant entries"),
            ("wrong PR", "queue has a contradictory source"),
            ("source drift", "queue source changed while waiting"),
            ("target drift", "queue target changed"),
            ("deadline", None),
        ):
            with self.subTest(case=case):
                self.setUp()
                self.visit(1, "merge_group")
                request = self.api.request
                rounds = 2 if case in ("source drift", "target drift") else 1
                if case == "malformed":
                    views = [{}]
                elif case == "duplicate":
                    views = [exact, exact]
                elif case == "wrong PR":
                    views = [{**exact, "pullRequest": {"number": 18, "headRefOid": H}}]
                else:
                    views = [{**exact, "headCommit": {"oid": H}}] if case == "source drift" else []
                second = {**exact, "pullRequest": {"number": 17, "headRefOid": "7" * 40}}
                replies = iter((views, [second] if case == "source drift" else [exact]))

                def transport(
                    method: str,
                    path: str,
                    data: dict[str, Any] | None = None,
                    *,
                    case: str = case,
                    replies: Iterator[list[dict[str, Any]]] = replies,
                    request: Callable[[str, str, dict[str, Any] | None], object] = request,
                ) -> object:
                    if path == "/graphql":
                        self.api.queue_nodes = next(replies)
                        if case == "target drift" and self.api.queue_nodes:
                            self.api.responses["git/ref/heads/main"]["object"]["sha"] = "8" * 40
                    return request(method, path, data)

                with patch.object(self.api, "request", side_effect=transport):
                    self.hosted_read(
                        "merge_group",
                        "infrastructure" if reason else "queue timeout",
                        denial=reason,
                        timeout=11 if rounds == 2 else 1,
                        queue_reads=rounds,
                    )

    def queue_timestamp_pair(self, *, role: str = "merge_group") -> list[datetime]:
        self.visit(1, role)
        latest = self.api.responses["actions/runs/2001"]
        attempt = self.api.responses["actions/runs/2001/attempts/1"]
        attempt["updated_at"] = (core.utc(latest["updated_at"]) + timedelta(seconds=2)).isoformat()
        return [core.utc(attempt["updated_at"]) + timedelta(seconds=2)]

    def test_hosted_queue_timestamp_pair_accepts_both_directions_at_exact_budget(self) -> None:
        for later in ("attempt", "run"):
            with self.subTest(later=later):
                self.setUp()
                wall = self.queue_timestamp_pair()
                run = self.api.responses["actions/runs/2001"]
                attempt = self.api.responses["actions/runs/2001/attempts/1"]
                if later == "run":
                    run["updated_at"], attempt["updated_at"] = (
                        attempt["updated_at"],
                        run["updated_at"],
                    )
                self.hosted_read(
                    "merge_group", "pass", pair_poll=(12, None), available_requests=12, wall=wall
                )
                with self.assertRaisesRegex(
                    core.EligibilityError, "exact publisher attempt changed"
                ):
                    self.receipt("merge_group")

    def test_hosted_queue_timestamp_pair_requires_both_chronology_bounds(self) -> None:
        for case, reads, reason in (
            ("status", 5, "status is outside its publisher execution"),
            ("fractional status", 5, "status is outside its publisher execution"),
            ("archive", 6, "archive chronology disagrees"),
            ("future attempt", 5, "completion is after the poll cutoff"),
            ("future run", 5, "completion is after the poll cutoff"),
            ("fractional", 5, "whole-second provider timestamps"),
            ("malformed", 5, "whole-second provider timestamps"),
            ("missing time", 5, "persisted time"),
            ("missing attempt", 5, "metadata resource is absent"),
            ("drift", 5, "exact publisher attempt changed"),
            ("typed drift", 5, "exact publisher attempt changed"),
        ):
            with self.subTest(case=case):
                self.setUp()
                wall = self.queue_timestamp_pair()
                run = self.api.responses["actions/runs/2001"]
                attempt = self.api.responses["actions/runs/2001/attempts/1"]
                if case == "status":
                    run["updated_at"], attempt["updated_at"] = (
                        attempt["updated_at"],
                        (self.api.status_clock - timedelta(seconds=1)).isoformat(),
                    )
                elif case == "fractional status":
                    statuses = self.api.responses[f"commits/{N}/statuses?per_page=100"]
                    statuses[0]["created_at"] = (
                        self.api.status_clock + timedelta(microseconds=1)
                    ).isoformat()
                elif case == "archive":
                    listing = self.api.responses["actions/runs/2001/artifacts?per_page=100"]
                    listing["artifacts"][0]["updated_at"] = attempt["updated_at"]
                elif case in ("future attempt", "future run"):
                    row = attempt if case == "future attempt" else run
                    row["updated_at"] = (wall[0] + timedelta(seconds=1)).isoformat()
                elif case == "fractional":
                    stamp = core.utc(attempt["updated_at"])
                    attempt["updated_at"] = stamp.replace(microsecond=1).isoformat()
                elif case == "malformed":
                    attempt["updated_at"] = "not-a-provider-time"
                elif case == "missing time":
                    del attempt["updated_at"]
                elif case == "missing attempt":
                    del self.api.responses["actions/runs/2001/attempts/1"]
                elif case == "drift":
                    attempt["check_suite_id"] += 1
                elif case == "typed drift":
                    run["repository"] = {**run["repository"], "private": False}
                    attempt["repository"] = {**attempt["repository"], "private": 0}
                self.hosted_read("merge_group", "timeout", pair_poll=(reads, reason), wall=wall)

    def test_hosted_queue_timestamp_pair_requires_the_same_live_archive(self) -> None:
        for case, reads, reason in (
            ("inventory", 6, "artifact listing is incomplete"),
            ("expired detail", 7, "archive detail or owner changed"),
            ("ZIP missing", 8, "download failed with HTTP 404"),
            ("ZIP digest", 9, "authenticated digest"),
        ):
            with self.subTest(case=case):
                self.setUp()
                wall = self.queue_timestamp_pair()
                if case == "inventory":
                    self.api.responses["actions/runs/2001/artifacts?per_page=100"][
                        "total_count"
                    ] = 2
                elif case == "expired detail":
                    self.api.responses["actions/artifacts/12001"]["expired"] = True
                elif case == "ZIP missing":
                    del self.api.archives[12001]
                elif case == "ZIP digest":
                    self.api.archives[12001] += b"modified archive"
                self.hosted_read("merge_group", "timeout", pair_poll=(reads, reason), wall=wall)

    def test_hosted_queue_timestamp_pair_detects_changes_after_download(self) -> None:
        for case, reads, reason in (
            ("attempt time", 10, "attempt changed during receipt"),
            ("latest attempt", 11, "run changed during receipt"),
            ("run time", 11, "run changed during receipt"),
            ("reorder", 12, "status inventory changed during receipt"),
            ("supersede", 12, "status inventory changed during receipt"),
            ("withdraw", 12, "status inventory changed during receipt"),
            ("expiry", 12, "expired during verification"),
        ):
            with self.subTest(case=case):
                self.setUp()
                wall = self.queue_timestamp_pair()
                route = f"commits/{N}/statuses?per_page=100"
                statuses = self.api.responses[route]
                selected = statuses[0]
                unrelated = {**selected, "id": 99, "context": "unrelated"}
                statuses.append(unrelated)
                run = self.api.responses["actions/runs/2001"]
                attempt = self.api.responses["actions/runs/2001/attempts/1"]
                if case == "expiry":
                    expiry = wall[0] + timedelta(seconds=1)
                    listing = self.api.responses["actions/runs/2001/artifacts?per_page=100"]
                    listing["artifacts"][0]["expires_at"] = expiry.isoformat()
                    self.api.responses["actions/artifacts/12001"]["expires_at"] = expiry.isoformat()

                def after_read(
                    url: str,
                    *,
                    case: str = case,
                    wall: list[datetime] = wall,
                    run: dict[str, Any] = run,
                    attempt: dict[str, Any] = attempt,
                    statuses: list[dict[str, Any]] = statuses,
                    selected: dict[str, Any] = selected,
                ) -> None:
                    if "boxferry-test.invalid/archive/" not in url:
                        return
                    if case == "attempt time":
                        attempt["updated_at"] = run["updated_at"]
                    elif case == "latest attempt":
                        run.update(run_attempt=2, status="in_progress", conclusion=None)
                    elif case == "run time":
                        run["updated_at"] = attempt["updated_at"]
                    elif case == "reorder":
                        statuses.reverse()
                    elif case == "supersede":
                        statuses.insert(0, {**selected, "id": 100, "state": "pending"})
                    elif case == "withdraw":
                        statuses.remove(selected)
                    elif case == "expiry":
                        wall[0] += timedelta(seconds=1)

                self.hosted_read(
                    "merge_group",
                    "timeout",
                    pair_poll=(reads, reason),
                    wall=wall,
                    after_read=after_read,
                )

    def test_hosted_queue_timestamp_pair_stays_within_request_and_deadline_limits(self) -> None:
        for case, reads in (("one short", 11), ("ZIP deadline", 9), ("last read deadline", 12)):
            with self.subTest(case=case):
                self.setUp()
                wall = self.queue_timestamp_pair()
                status_reads = 0

                def after_read(url: str, *, case: str = case) -> float | None:
                    nonlocal status_reads
                    if "/statuses?" in url:
                        status_reads += 1
                    if case == "ZIP deadline" and "boxferry-test.invalid/archive/" in url:
                        return 1
                    if case == "last read deadline" and status_reads == 2:
                        return 1
                    return None

                self.hosted_read(
                    "merge_group",
                    "timeout",
                    pair_poll=(reads, "request/time budget exhausted"),
                    available_requests=11 if case == "one short" else 12,
                    wall=wall,
                    after_read=after_read,
                )

    def test_hosted_queue_timestamp_pair_rejects_copied_and_ended_reads(self) -> None:
        wall = self.queue_timestamp_pair()
        verify = core.verified_candidate_receipt
        saved: list[Callable[[], core.VerifiedCandidateReceipt | None]] = []

        def with_verifier[**P](
            original: Callable[P, core.VerifiedCandidateReceipt | None],
        ) -> Callable[P, core.VerifiedCandidateReceipt | None]:
            def intercept(
                *args: P.args, **kwargs: P.kwargs
            ) -> core.VerifiedCandidateReceipt | None:
                with self.assertRaisesRegex(core.EligibilityError, "copied binding"):
                    copy_context().run(original, *args, **kwargs)
                read = kwargs["_queue_read"]
                assert isinstance(read, core._HostedQueueRead)
                with self.assertRaisesRegex(core.EligibilityError, "no live hosted binding"):
                    copy(read).require_owner(read.api, N, B, C)
                saved.append(partial(original, *args, **kwargs))
                return original(*args, **kwargs)

            return intercept

        with patch.object(core, "verified_candidate_receipt", side_effect=with_verifier(verify)):
            self.hosted_read("merge_group", "pass", pair_poll=(12, None), wall=wall)
        (ended,) = saved
        with self.assertRaisesRegex(core.EligibilityError, "no live hosted binding"):
            ended()

    def test_hosted_queue_timestamp_pair_cannot_reach_pr_or_prefix_paths(self) -> None:
        for original_attempt in (1, 2):
            with self.subTest(original_attempt=original_attempt):
                self.setUp()
                wall = self.queue_timestamp_pair(role="pull_request")
                self.hosted_read(
                    "pull_request",
                    "timeout",
                    attempt=original_attempt,
                    pair_poll=(5, "exact publisher attempt changed"),
                    wall=wall,
                )
        self.setUp()
        wall = self.queue_timestamp_pair()
        # A newer unfinished success does not make the older mismatch eligible.
        prior = self.api.responses["actions/runs/2001"]
        self.api.responses["actions/runs/2002"] = {
            **prior,
            "id": 2002,
            "status": "in_progress",
            "conclusion": None,
        }
        statuses = self.api.responses[f"commits/{N}/statuses?per_page=100"]
        newest = statuses[0]
        statuses.insert(
            0,
            {
                **newest,
                "id": 99,
                "target_url": newest["target_url"].replace("/2001", "/2002"),
            },
        )
        self.hosted_read(
            "merge_group", "timeout", pair_poll=(6, "exact publisher attempt changed"), wall=wall
        )

        self.setUp()
        wall = self.queue_timestamp_pair()
        statuses = self.api.responses[f"commits/{N}/statuses?per_page=100"]
        newest = statuses[0]
        statuses.extend(
            {**newest, "id": 100 + index, "context": f"other-{index}"} for index in range(99)
        )
        self.hosted_read(
            "merge_group", "timeout", pair_poll=(5, "exact publisher attempt changed"), wall=wall
        )

    def queue_poll_routes(self, *, direct: bool = False) -> tuple[str, ...]:
        """Expected stock charge order for one cold mismatch proof."""
        run = self.api.responses["actions/runs/2001"]
        status = f"commits/{N}/statuses?per_page=100"
        prefix = f"https://api.github.com/repos/{self.api.repository}/"
        before_body = (
            status,
            "actions/runs/2001",
            f"compare/{run['head_sha']}...main",
            f"actions/workflows/{admission_job.LISTENER_ID}",
            "actions/runs/2001/attempts/1",
            "actions/runs/2001/artifacts?per_page=100",
            "actions/artifacts/12001",
            "actions/artifacts/12001/zip",
        )
        end = ("actions/runs/2001/attempts/1", "actions/runs/2001", status)
        return (
            *(prefix + path for path in before_body),
            *(() if direct else ("https://boxferry-test.invalid/archive/12001",)),
            *(prefix + path for path in end),
        )

    def test_hosted_queue_timestamp_pair_direct_zip_fits_eleven_reads(self) -> None:
        wall = self.queue_timestamp_pair()
        redirects_before = self.api.redirects
        self.hosted_read(
            "merge_group",
            "pass",
            wall=wall,
            available_requests=11,
            pair_trace=QueuePollTrace((self.queue_poll_routes(direct=True),), direct_zip=True),
        )
        self.assertEqual(self.api.redirects, redirects_before)

    def test_hosted_queue_timestamp_pair_reloads_zip_after_inner_poll_deadline(self) -> None:
        wall = self.queue_timestamp_pair()
        redirects_before = self.api.redirects
        routes = self.queue_poll_routes()
        status_reads = 0

        def after_read(url: str) -> float | None:
            nonlocal status_reads
            if url == routes[0]:
                status_reads += 1
                if status_reads == 2:
                    # Complete the wire read at the first poll cut, with 110 seconds
                    # remaining on the waiter. The final status must not authorize it.
                    return 10
            return None

        self.hosted_read(
            "merge_group",
            "pass",
            timeout=120,
            wall=wall,
            after_read=after_read,
            available_requests=24,
            pair_trace=QueuePollTrace(
                (routes, routes),
                deadlines=(10, 30),
                refusals=((core.ProofDeadline, "GitHub metadata request/time budget exhausted"),),
                elapsed=20,
            ),
        )
        self.assertEqual((status_reads, self.api.redirects - redirects_before), (4, 2))

    def test_hosted_queue_timestamp_pair_rejects_retained_and_mixed_archives(self) -> None:
        for role in ("retained", "mixed"):
            with self.subTest(role=role):
                self.setUp()
                wall = self.queue_timestamp_pair()
                state = core.decode_artifact(self.api.archives[12001])
                report = state["reports"][N]
                if role == "retained":
                    report.update(
                        scope="pull_request",
                        evidence_kind=recovery.HISTORICAL_REPORT,
                        protected_queue_required=True,
                    )
                    report[core.ADMISSION_RECEIPT_CONTEXT] = self.context("pull_request")
                    # An internally valid retained PR archive is still the wrong graph role
                    # for the scoped queue status that points to it.
                    core.validate_state(
                        state,
                        repository=self.api.repository,
                        run_id=2001,
                        implementation=C,
                        now=wall[0],
                    )
                else:
                    report["ordinary_receipt_context"] = core.ordinary_status_name(C, 17)
                raw = authored.archive(state, core.STATE_FILE)
                self.api.archives[12001] = raw
                metadata = {
                    "size_in_bytes": len(raw),
                    "digest": f"sha256:{hashlib.sha256(raw).hexdigest()}",
                }
                inventory = self.api.responses["actions/runs/2001/artifacts?per_page=100"]
                inventory["artifacts"][0].update(metadata)
                self.api.responses["actions/artifacts/12001"].update(metadata)
                self.hosted_read(
                    "merge_group",
                    "timeout",
                    wall=wall,
                    pair_trace=QueuePollTrace(
                        (self.queue_poll_routes()[:9],),
                        absent=int(role == "retained"),
                        refusals=()
                        if role == "retained"
                        else (
                            (
                                core.EligibilityError,
                                "BoxFerry admission receipt has ambiguous evidence roles",
                            ),
                        ),
                        elapsed=1,
                    ),
                )

    def test_hosted_queue_timestamp_pair_keeps_older_hold_boundary(self) -> None:
        for age in (0, 1):
            with self.subTest(seconds_before_observation=age):
                self.setUp()
                wall = self.queue_timestamp_pair()
                state = core.decode_artifact(self.api.archives[12001])
                observed = core.utc(state["observed_at"]).replace(microsecond=0)
                status_time = (observed + timedelta(seconds=1)).isoformat()
                self.api.responses["actions/runs/2001"]["updated_at"] = status_time
                statuses = self.api.responses[f"commits/{N}/statuses?per_page=100"]
                statuses[0]["created_at"] = status_time
                statuses.append(
                    {
                        **statuses[0],
                        "id": 99,
                        "state": "pending",
                        "created_at": (observed - timedelta(seconds=age)).isoformat(),
                    }
                )
                routes = self.queue_poll_routes()
                self.hosted_read(
                    "merge_group",
                    "pass" if age else "timeout",
                    wall=wall,
                    pair_trace=QueuePollTrace(
                        (routes if age else routes[:9],),
                        refusals=()
                        if age
                        else (
                            (
                                core.EligibilityError,
                                "candidate pass does not supersede a competing status",
                            ),
                        ),
                        elapsed=0 if age else 1,
                    ),
                )

    def test_mixed_archive_roles_and_missing_digest_refuse(self) -> None:
        self.visit(1, "merge_group")
        (artifact,) = self.api.responses["actions/runs/2001/artifacts?per_page=100"]["artifacts"]
        original_digest = artifact.pop("digest")
        with self.assertRaisesRegex(core.EligibilityError, "authenticated digest"):
            self.receipt("merge_group")
        artifact["digest"] = original_digest
        archive = self.api.archives[artifact["id"]]
        payload = core.decode_artifact(archive)
        payload["reports"][N]["ordinary_receipt_context"] = core.ordinary_status_name(C, 17)
        mixed = authored.archive(payload, core.STATE_FILE)
        self.api.archives[artifact["id"]] = mixed
        artifact.update(
            size_in_bytes=len(mixed), digest=f"sha256:{hashlib.sha256(mixed).hexdigest()}"
        )
        complete_enrolled_publisher(self.api, 2001)
        with self.assertRaisesRegex(core.EligibilityError, "ambiguous evidence roles"):
            self.receipt("merge_group")
