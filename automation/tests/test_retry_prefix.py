"""Finite prerequisite checks using the stock metered client and synthetic HTTP replies."""

from __future__ import annotations

import hashlib
import io
import json
import time
import unittest
import zipfile
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email.message import Message
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as accounting
from boxferry_ci import retry_prefix as prefix
from boxferry_ci import retry_routes

REPO = "Strukturpiloten/boxferry"
HEAD = "a" * 40
IMPLEMENTATION = "b" * 40
NONCE = "c" * 64
BRANCH = "main"
PROTECTED_STEPS = (
    "Require an immutable producer pin",
    "Check out the pinned producer",
    "Verify the executing producer revision",
    "Install locked shared Python tooling",
    "Prepare the exact first-attempt reservation",
    "Retain the completed preparation result",
)


class Wire:
    def __init__(self) -> None:
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.runs: dict[int, dict] = {}
        self.jobs: dict[int, list[dict]] = {}
        self.exact: dict[int, dict] = {}
        self.latest_jobs: dict[int, list[dict]] = {}
        self.check_overrides: dict[int, dict] = {}
        self.archives: dict[int, tuple[dict, bytes]] = {}
        self.published: list[int] = []
        self.posts: list[str] = []
        self.expire_on_download: int | None = None
        self.uncertain = False
        self.paths: list[str] = []
        self.epoch = prefix.Epoch(
            REPO,
            41,
            BRANCH,
            prefix.Workflow(
                51, ".github/workflows/dependency-retry-prepare.yml", "d" * 40, "Prepare"
            ),
            prefix.Workflow(52, core.WORKFLOW_PATH, "e" * 40, "Eligibility"),
            IMPLEMENTATION,
            self.now - timedelta(hours=1),
            self.now + timedelta(hours=1),
            12,
            81,
        )

    def registered(self, number: int, role: prefix.Workflow, ordinal: int) -> None:
        prep = role == self.epoch.preparation
        self.runs[number] = self.record(
            number,
            role.workflow_id,
            ordinal,
            HEAD,
            "workflow_dispatch" if prep else "schedule",
            role.path,
            "in_progress",
            None,
            []
            if prep
            else [{"path": f"{core.SHARED_WORKFLOW_PATH}@{IMPLEMENTATION}", "sha": IMPLEMENTATION}],
        )
        self.jobs[number] = [
            {
                "id": number + 5000,
                "run_id": number,
                "run_attempt": 1,
                "head_sha": HEAD,
                "name": role.job,
                "status": "in_progress",
                "conclusion": None,
            }
        ]
        job = self.jobs[number][0]
        rest = f"https://api.github.com/repos/{REPO}"
        job.update(
            url=f"{rest}/actions/jobs/{job['id']}",
            html_url=f"https://github.com/{REPO}/actions/runs/{number}/job/{job['id']}",
            run_url=f"{rest}/actions/runs/{number}",
            check_run_url=f"{rest}/check-runs/{job['id']}",
        )
        if prep:
            self.published.append(number)

    def record(
        self,
        number: int,
        workflow_id: int,
        ordinal: int,
        head: str,
        event: str,
        path: str,
        status: str,
        conclusion: str | None,
        refs: list[dict],
    ) -> dict:
        repo = {"id": 41, "full_name": REPO}
        rest = f"https://api.github.com/repos/{REPO}"
        return {
            "id": number,
            "url": f"{rest}/actions/runs/{number}",
            "html_url": f"https://github.com/{REPO}/actions/runs/{number}",
            "workflow_url": f"{rest}/actions/workflows/{workflow_id}",
            "check_suite_url": f"{rest}/check-suites/{number + 2000}",
            "workflow_id": workflow_id,
            "run_number": ordinal,
            "run_attempt": 1,
            "check_suite_id": number + 2000,
            "head_sha": head,
            "head_branch": BRANCH,
            "path": path,
            "status": status,
            "conclusion": conclusion,
            "event": event,
            "created_at": (self.now - timedelta(seconds=2)).isoformat(),
            "updated_at": self.now.isoformat(),
            "referenced_workflows": refs,
            "repository": repo,
            "head_repository": repo,
            "pull_requests": [],
            "actor": {"id": 81},
            "triggering_actor": {"id": 81},
        }

    def terminal(self, number: int, conclusion: str) -> None:
        self.runs[number].update(status="completed", conclusion=conclusion)
        for job in self.jobs[number]:
            job.update(status="completed", conclusion=conclusion)

    def fail_preparation(self, run: int) -> None:
        self.terminal(run, "failure")
        self.jobs[run][0]["steps"] = [
            {"number": i, "name": name, "status": "completed", "conclusion": conclusion}
            for i, (name, conclusion) in enumerate(
                zip(PROTECTED_STEPS, ("success",) * 4 + ("failure", "skipped"), strict=True), 2
            )
        ]

    def publish(self, run: int, payload: bytes, *, conclusion: str = "success") -> None:
        zip_bytes = io.BytesIO()
        with zipfile.ZipFile(zip_bytes, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(prefix.ARTIFACT_MEMBER, payload)
        raw = zip_bytes.getvalue()
        item = {
            "id": run + 1000,
            "name": prefix.ARTIFACT_NAME,
            "expired": False,
            "size_in_bytes": len(raw),
            "digest": f"sha256:{hashlib.sha256(raw).hexdigest()}",
            "created_at": self.now.isoformat(),
            "expires_at": (self.now + timedelta(minutes=5)).isoformat(),
            "workflow_run": {
                "id": run,
                "repository_id": 41,
                "head_repository_id": 41,
                "head_sha": HEAD,
                "head_branch": BRANCH,
            },
        }
        self.archives[run] = item, raw
        self.terminal(run, conclusion)

    def open(self, request: Request, timeout: float) -> io.BytesIO:
        self.paths.append(request.full_url)
        if request.host == "signed.invalid":
            run = int(request.full_url.rsplit("/", 1)[-1])
            if self.expire_on_download == run:
                raise HTTPError(request.full_url, 410, "gone", Message(), None)
            if request.has_header("Authorization"):
                raise AssertionError("bearer sent to archive redirect")
            return io.BytesIO(self.archives[run][1])
        suffix = request.full_url.split(f"/repos/{REPO}/", 1)[1]
        parts = suffix.split("?", 1)[0].split("/")
        if request.get_method() == "POST":
            if parts[-1] != "rerun-failed-jobs":
                raise AssertionError(f"unexpected POST {suffix}")
            self.posts.append(suffix)
            if self.uncertain:
                raise TimeoutError("synthetic lost POST reply")
            return io.BytesIO(b"{}")
        if parts[0] == "compare":
            value = {"status": "ahead"}
        elif parts[0] == "contents":
            role = (
                self.epoch.preparation
                if suffix.startswith(f"contents/{self.epoch.preparation.path}?")
                else self.epoch.consumer
            )
            value = {"sha": role.blob}
        elif parts[0] == "check-runs":
            job_id = int(parts[1])
            run = job_id - 5000
            job = self.jobs[run][0]
            value = {
                "id": job_id,
                "url": job["check_run_url"],
                "html_url": job["html_url"],
                "details_url": job["html_url"],
                "head_sha": job["head_sha"],
                "name": job["name"],
                "status": job["status"],
                "conclusion": job["conclusion"],
                "app": {"id": 15368, "slug": "github-actions"},
                "check_suite": {"id": self.runs[run]["check_suite_id"]},
            }
            value.update(self.check_overrides.get(job_id, {}))
        elif parts[1] == "workflows":
            runs = [self.runs[run] for run in reversed(self.published)]
            value = {"total_count": len(runs), "workflow_runs": runs}
        elif parts[1] == "artifacts":
            run = int(parts[2]) - 1000
            headers = Message()
            headers["Location"] = f"https://signed.invalid/{run}"
            raise HTTPError(request.full_url, 302, "signed", headers, None)
        else:
            run = int(parts[2])
            if parts[-1] == "artifacts":
                rows = [self.archives[run][0]] if run in self.archives else []
                value = {"total_count": len(rows), "artifacts": rows}
            elif parts[-1] == "jobs":
                jobs = self.jobs[run]
                if len(parts) == 4:
                    jobs = self.latest_jobs.get(run, jobs)
                value = {"total_count": len(jobs), "jobs": jobs}
            elif parts[-1] == "1":
                value = self.exact.get(run, self.runs[run])
            else:
                value = self.runs[run]
        return io.BytesIO(json.dumps(value).encode())


class RetryPrefixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.wire = Wire()
        self.epoch = self.wire.epoch
        self.api = core.GitHub(REPO, "synthetic-only")
        self.deadline = time.monotonic() + 50
        self.enterContext(patch.object(core, "build_opener", return_value=self.wire))
        self.enterContext(patch.object(prefix, "_USED_CONSUMERS", set()))

    def subject(
        self,
        consumer: int = 100,
        original: int = 700,
        *,
        live: bool = False,
    ) -> tuple[accounting.Writer, retry_routes.RouteProof]:
        self.wire.registered(consumer, self.epoch.consumer, consumer)
        self.wire.runs[original] = self.wire.record(
            original,
            61,
            original,
            "f" * 40,
            "pull_request",
            ".github/workflows/ci.yml",
            "completed",
            "failure",
            [],
        )
        scope = accounting.RunScope(
            REPO, 41, core.WORKFLOW_PATH, 52, HEAD, IMPLEMENTATION, consumer, 1
        )
        writer = accounting.Writer(scope, consumer + 5000)
        graph = accounting.Graph(original, "f" * 40, f"{original:040x}", "1" * 40)
        current = replace(graph, tested="9" * 40, base="2" * 40) if live else None
        leaves = tuple(
            accounting.ReceiptBinding(g, "3" * 40, 4, 1, 5, NONCE, NONCE)
            for g in ((graph, current) if current else (graph,))
        )
        failed = retry_routes.attempt_digest(self.wire.runs[original])
        binding = accounting.Binding(
            accounting.Route.RETAINED_GRAPH if live else accounting.Route.ORDINARY,
            original,
            1,
            61,
            graph,
            current.base if current else graph.base,
            BRANCH,
            current,
            leaves,
            failed,
            NONCE,
            NONCE,
            NONCE,
            NONCE,
            NONCE if live else None,
        )
        proof = retry_routes.RouteProof(scope, binding, NONCE, failed)
        return writer, proof

    def preparation(
        self,
        run: int,
        ordinal: int,
        writer: accounting.Writer,
        proof: retry_routes.RouteProof,
        *,
        publish: bool = True,
    ) -> bytes:
        self.wire.registered(run, self.epoch.preparation, ordinal)
        intent = prefix.encode_intent(writer, prefix.Proposal.from_proof(proof), NONCE)
        payload = prefix.prepare(
            self.api,
            self.epoch,
            run,
            intent,
            source_sha=HEAD,
            deadline=self.deadline,
            retained_policy_present=True,
        )
        if publish:
            self.wire.publish(run, payload)
        return payload

    def authorize(
        self,
        run: int,
        writer: accounting.Writer,
        proof: retry_routes.RouteProof,
        *,
        nonce: str = NONCE,
    ) -> prefix.Permit:
        return prefix.authorize(
            self.api, self.epoch, run, writer, proof, nonce=nonce, deadline=self.deadline
        )

    def opener(self, permit: prefix.Permit, proof: retry_routes.RouteProof) -> None:
        original = proof.binding.original_run
        latest = self.api.get(f"actions/runs/{original}")
        post = self.api.scoped_retry_post(original, lambda: permit.consume(self.api, proof, latest))
        with core._native_effect_request(self.api, self.deadline, original_run=original):
            post(permit.expires_at)

    def trial_epoch(self) -> prefix.Epoch:
        opens = self.wire.now - timedelta(days=10, hours=1)
        return replace(self.epoch, opens_at=opens, expires_at=opens + timedelta(days=12))

    def test_epoch_allows_upfront_twelve_days_and_rejects_one_second_more(self) -> None:
        short = self.epoch
        short_digest = short.digest
        trial = self.trial_epoch()
        self.assertEqual(trial.expires_at - trial.opens_at, timedelta(days=12))
        self.epoch = self.wire.epoch = trial
        writer, proof = self.subject()
        payload = self.preparation(200, 1, writer, proof)
        self.assertTrue(json.loads(payload)["charged"])
        permit = self.authorize(200, writer, proof)
        expiry = self.wire.now + timedelta(minutes=5)
        self.assertLess(expiry, trial.expires_at)
        self.assertEqual(permit.expires_at, expiry)
        self.assertEqual(short.expires_at - short.opens_at, timedelta(hours=2))
        self.assertEqual(short.digest, short_digest)
        with self.assertRaisesRegex(accounting.Refused, "invalid finite retry epoch"):
            replace(trial, expires_at=trial.expires_at + timedelta(seconds=1))
        self.assertEqual(self.wire.posts, [])

    def test_changing_used_epoch_cannot_extend_the_protected_archive_identity(self) -> None:
        writer, proof = self.subject()
        payload = self.preparation(200, 1, writer, proof)
        self.assertTrue(json.loads(payload)["charged"])
        other, disjoint = self.subject(101, 701)
        proposal = prefix.Proposal.from_proof(disjoint)
        with self.api.scheduled_work():
            for shift in (-1, 1):
                with self.subTest(shift=shift):
                    changed = replace(
                        self.epoch, expires_at=self.epoch.expires_at + timedelta(seconds=shift)
                    )
                    self.assertNotEqual(changed.digest, self.epoch.digest)
                    with self.assertRaisesRegex(
                        accounting.Refused, "does not extend the exact charged prefix"
                    ):
                        prefix.preflight(self.api, changed, other, proposal, deadline=self.deadline)
            prefix.preflight(self.api, self.epoch, other, proposal, deadline=self.deadline)
        self.assertEqual(json.loads(payload)["epoch"], self.epoch.digest)
        self.assertEqual(self.wire.published, [200])
        self.assertEqual(self.wire.posts, [])

    def test_long_epoch_cannot_refund_charge_with_expired_or_missing_archive(self) -> None:
        self.epoch = self.wire.epoch = self.trial_epoch()
        for outcome in ("expired", "missing"):
            with self.subTest(outcome=outcome):
                self.setUp_subcase()
                writer, proof = self.subject()
                payload = self.preparation(200, 1, writer, proof)
                self.assertTrue(json.loads(payload)["charged"])
                if outcome == "expired":
                    self.wire.archives[200][0]["expires_at"] = self.wire.now.isoformat()
                    reason = "archive identity, age or ownership differs"
                else:
                    del self.wire.archives[200]
                    reason = "preparation lacks its unique immutable archive"
                other, same_original = self.subject(101, 700)
                with self.api.scheduled_work(), self.assertRaisesRegex(accounting.Refused, reason):
                    prefix.preflight(
                        self.api,
                        self.epoch,
                        other,
                        prefix.Proposal.from_proof(same_original),
                        deadline=self.deadline,
                    )
                self.assertEqual(self.wire.published, [200])
                self.assertEqual(self.wire.posts, [])

    def test_exact_charge_cost_and_one_opener_even_on_lost_reply(self) -> None:
        writer, proof = self.subject()
        self.preparation(200, 1, writer, proof)
        self.assertEqual(self.api.requests, 13)
        permit = self.authorize(200, writer, proof)
        self.assertEqual(self.api.requests, 30)
        self.wire.uncertain = True
        with self.assertRaises(core.EligibilityError):
            self.opener(permit, proof)
        with self.assertRaisesRegex(accounting.Refused, "already consumed"):
            self.opener(permit, proof)
        with self.assertRaisesRegex(accounting.Refused, "already attempted"):
            self.authorize(200, writer, proof)
        self.assertEqual(len(self.wire.posts), 1)

    def test_spent_cancelled_consumer_refuses_retained_alias_and_allows_disjoint_successor(
        self,
    ) -> None:
        first, ordinary = self.subject(100)
        self.preparation(200, 1, first, ordinary)
        self.wire.terminal(100, "cancelled")
        self.wire.jobs[100] = []
        retained, proof = self.subject(101, live=True)
        self.assertEqual(
            len(set(ordinary.binding.allowance_keys) & set(proof.binding.allowance_keys)), 3
        )
        record = self.preparation(201, 2, retained, proof)
        self.assertFalse(json.loads(record)["charged"])
        with self.assertRaisesRegex(accounting.Refused, "did not charge"):
            self.authorize(201, retained, proof)
        successor, disjoint = self.subject(102, 701)
        self.assertTrue(json.loads(self.preparation(202, 3, successor, disjoint))["charged"])
        self.opener(self.authorize(202, successor, disjoint), disjoint)
        self.assertEqual(self.wire.posts, ["actions/runs/701/rerun-failed-jobs"])

    def test_cancelled_preparation_is_nonissuing_even_after_staged_bytes(self) -> None:
        first, proof = self.subject(100)
        staged = self.preparation(200, 1, first, proof, publish=False)
        self.wire.publish(200, staged, conclusion="cancelled")
        self.wire.jobs[200] = []
        with self.assertRaisesRegex(accounting.Refused, "did not charge"):
            self.authorize(200, first, proof)
        other, proof = self.subject(101)
        self.assertTrue(json.loads(self.preparation(201, 2, other, proof))["charged"])
        self.assertIsInstance(self.authorize(201, other, proof), prefix.Permit)
        self.assertEqual(self.wire.posts, [])

    def test_lost_or_expired_archive_cannot_reissue(self) -> None:
        for outcome in ("absent", "expired", "redirect-loss", "digest", "duplicate"):
            with self.subTest(outcome=outcome):
                self.setUp_subcase()
                first, proof = self.subject(100)
                self.preparation(200, 1, first, proof)
                item, _ = self.wire.archives[200]
                if outcome == "absent":
                    del self.wire.archives[200]
                elif outcome == "expired":
                    item["expires_at"] = self.wire.now.isoformat()
                elif outcome == "redirect-loss":
                    self.wire.expire_on_download = 200
                elif outcome == "digest":
                    item["digest"] = "sha256:" + NONCE
                else:
                    duplicate = deepcopy(self.wire.runs[200])
                    duplicate["id"] = 199
                    self.wire.runs[199] = duplicate
                    self.wire.published.append(199)
                second, proof = self.subject(101)
                with self.assertRaises((accounting.Refused, core.EligibilityError)):
                    self.preparation(201, 2, second, proof)
                self.assertEqual(self.wire.posts, [])

    def setUp_subcase(self) -> None:
        self.wire.runs.clear()
        self.wire.jobs.clear()
        self.wire.archives.clear()
        self.wire.latest_jobs.clear()
        self.wire.check_overrides.clear()
        self.wire.paths.clear()
        self.wire.epoch = self.epoch
        self.wire.published.clear()
        self.wire.expire_on_download = None

    def test_gap_active_and_failed_predecessors_remain_ineligible(self) -> None:
        for outcome in ("missing", "active", "failure", "rerun", "wrong-registration"):
            with self.subTest(outcome=outcome):
                self.setUp_subcase()
                writer, proof = self.subject()
                if outcome != "missing":
                    self.wire.registered(200, self.epoch.preparation, 1)
                    if outcome == "failure":
                        self.wire.terminal(200, "failure")
                    elif outcome == "rerun":
                        self.wire.runs[200]["run_attempt"] = 2
                    elif outcome == "wrong-registration":
                        self.wire.terminal(200, "cancelled")
                        self.wire.runs[200]["workflow_id"] = 99
                with self.assertRaises(accounting.Refused):
                    self.preparation(201, 2, writer, proof)
        self.assertEqual(self.wire.archives, {})
        self.assertEqual(self.wire.posts, [])

    def test_failed_preparation_requires_exact_attempt_job_step_check_and_final_run(self) -> None:
        original = self.api.get
        for case in ("wrapper", "latest-job", "source", "check", "final-run", "extra-job"):
            with self.subTest(case=case):
                self.setUp_subcase()
                # Evidence of charge in staged bytes cannot authorize a failed P.
                first, proof = self.subject()
                staged = self.preparation(200, 1, first, proof, publish=False)
                self.wire.publish(200, staged, conclusion="failure")
                self.wire.fail_preparation(200)
                if case == "wrapper":
                    steps = self.wire.jobs[200][0]["steps"]
                    steps[3]["conclusion"], steps[4]["conclusion"] = "failure", "skipped"
                elif case == "latest-job":
                    self.wire.latest_jobs[200] = deepcopy(self.wire.jobs[200])
                    self.wire.latest_jobs[200][0]["check_run_url"] += "0"
                elif case == "source":
                    self.wire.epoch = replace(
                        self.epoch, preparation=replace(self.epoch.preparation, blob="7" * 40)
                    )
                elif case == "check":
                    self.wire.check_overrides[5200] = {"check_suite": {"id": 9}}
                elif case == "extra-job":
                    self.wire.jobs[200].append(deepcopy(self.wire.jobs[200][0]))

                def get(suffix: str, *, change: bool = case == "final-run") -> dict:
                    result = original(suffix)
                    if change and suffix == "check-runs/5200":
                        self.wire.runs[200]["updated_at"] = self.wire.runs[200]["created_at"]
                    return result

                second, disjoint = self.subject(101, 701)
                with patch.object(self.api, "get", side_effect=get):
                    with self.assertRaises(accounting.Refused):
                        prefix.preflight(
                            self.api,
                            self.epoch,
                            second,
                            prefix.Proposal.from_proof(disjoint),
                            deadline=self.deadline,
                        )
                self.assertEqual(self.wire.posts, [])
                self.assertNotIn(
                    f"https://api.github.com/repos/{REPO}/actions/runs/200/artifacts",
                    self.wire.paths,
                )

    def test_verified_failed_preparation_cannot_authorize_from_staged_charge(self) -> None:
        first, proof = self.subject()
        staged = self.preparation(200, 1, first, proof, publish=False)
        self.assertTrue(json.loads(staged)["charged"])
        self.wire.publish(200, staged, conclusion="failure")
        self.wire.fail_preparation(200)
        with self.assertRaisesRegex(accounting.Refused, "did not charge"):
            self.authorize(200, first, proof)
        second, proof = self.subject(101)
        self.assertTrue(json.loads(self.preparation(201, 2, second, proof))["charged"])
        permit = self.authorize(201, second, proof)
        self.opener(permit, proof)
        self.assertNotIn(
            f"https://api.github.com/repos/{REPO}/actions/runs/200/artifacts",
            self.wire.paths,
        )
        self.assertEqual(self.wire.posts, ["actions/runs/700/rerun-failed-jobs"])

    def test_preflight_zero_active_charged_exhausted_and_short_headroom(self) -> None:
        epoch = replace(self.epoch, last_ordinal=2)
        writer, proof = self.subject()
        proposal = prefix.Proposal.from_proof(proof)

        def preflight() -> None:
            prefix.preflight(self.api, epoch, writer, proposal, deadline=self.deadline)

        writer = prefix.bind_consumer(self.api, epoch, proof.scope, deadline=self.deadline)
        start = self.api.requests
        preflight()
        self.assertEqual(self.api.requests - start, 1)
        self.assertEqual(prefix.preflight_requests(epoch), 11)
        self.assertEqual(
            self.wire.paths[-1],
            f"https://api.github.com/repos/{REPO}/actions/workflows/51/runs?per_page=100",
        )
        self.api.request_limit = self.api.requests + core.RECEIPT_SERVICE_REQUESTS + 10
        with self.assertRaisesRegex(accounting.Refused, "insufficient.*headroom"):
            preflight()
        self.assertEqual(self.api.requests - start, 1)
        self.api.request_limit = 500
        self.wire.registered(200, epoch.preparation, 1)
        with self.assertRaisesRegex(accounting.Refused, "required state"):
            preflight()
        charge = prefix.prepare(
            self.api,
            epoch,
            200,
            prefix.encode_intent(writer, proposal, NONCE),
            source_sha=HEAD,
            deadline=self.deadline,
        )
        self.wire.publish(200, charge)
        start = self.api.requests
        with self.assertRaisesRegex(accounting.Refused, "already charged or used"):
            preflight()
        self.assertEqual(self.api.requests - start, 11)
        self.wire.registered(201, epoch.preparation, 2)
        start = self.api.requests
        with self.assertRaisesRegex(accounting.Refused, "exhausted"):
            preflight()
        self.assertEqual(self.api.requests - start, 1)
        self.assertEqual(self.wire.posts, [])

    def test_wrong_nonce_fences_same_live_consumer_without_rebind(self) -> None:
        writer, proof = self.subject()
        self.preparation(200, 1, writer, proof)
        with self.assertRaisesRegex(accounting.Refused, "did not charge"):
            self.authorize(200, writer, proof, nonce="0" * 64)
        with self.assertRaisesRegex(accounting.Refused, "already attempted"):
            self.authorize(200, writer, proof)

    def test_cancelled_consumer_with_no_jobs_never_reserves(self) -> None:
        writer, proof = self.subject()
        self.wire.terminal(100, "cancelled")
        self.wire.jobs[100] = []
        with self.assertRaisesRegex(accounting.Refused, "required state"):
            self.preparation(200, 1, writer, proof)
        self.assertEqual(self.wire.archives, {})

    def test_changed_original_fences_the_stock_opener(self) -> None:
        writer, proof = self.subject()
        self.preparation(200, 1, writer, proof)
        permit = self.authorize(200, writer, proof)
        self.wire.runs[700]["run_attempt"] = 2
        with self.assertRaisesRegex(accounting.Refused, "original failed PR attempt changed"):
            self.opener(permit, proof)
        self.wire.runs[700]["run_attempt"] = 1
        with self.assertRaises(accounting.Refused):
            self.opener(permit, proof)
        self.assertEqual(self.wire.posts, [])

    def test_archive_expiry_clips_exact_opener(self) -> None:
        writer, proof = self.subject()
        self.preparation(200, 1, writer, proof)
        permit = self.authorize(200, writer, proof)
        self.assertEqual(permit.expires_at, self.wire.now + timedelta(minutes=5))
        with patch.object(prefix, "datetime", wraps=datetime) as clock:
            clock.now.return_value = permit.expires_at
            with self.assertRaisesRegex(accounting.Refused, "expired"):
                self.opener(permit, proof)
        self.assertEqual(self.wire.posts, [])

    def test_selected_active_attempt_cannot_rebind_after_late_success(self) -> None:
        writer, proof = self.subject()
        staged = self.preparation(200, 1, writer, proof, publish=False)
        with self.assertRaisesRegex(accounting.Refused, "required state"):
            self.authorize(200, writer, proof)
        self.wire.publish(200, staged)
        with self.assertRaisesRegex(accounting.Refused, "already attempted"):
            self.authorize(200, writer, proof)

    def test_dense_prefix_cost_and_receipt_reserve(self) -> None:
        for index in range(prefix.MAX_SLOTS):
            self.api = core.GitHub(REPO, "synthetic-only")
            writer, proof = self.subject(100 + index, 700 + index)
            self.preparation(200 + index, index + 1, writer, proof)
        self.assertEqual(self.api.requests, 112)
        self.api = core.GitHub(REPO, "synthetic-only")
        self.api.request_limit = 127 + core.RECEIPT_SERVICE_REQUESTS
        permit = self.authorize(211, writer, proof)
        self.assertIsInstance(permit, prefix.Permit)
        self.assertEqual(self.api.requests, 127)
        self.assertEqual(self.api.request_limit, 127 + core.RECEIPT_SERVICE_REQUESTS)
        self.assertEqual(self.wire.posts, [])

    def test_changed_dispatch_actor_cannot_be_substituted(self) -> None:
        writer, proof = self.subject()
        self.preparation(200, 1, writer, proof)
        for key in ("actor", "triggering_actor"):
            self.wire.runs[200][key] = {"id": 82}
        with self.assertRaisesRegex(accounting.Refused, "dispatch actor"):
            second, disjoint = self.subject(101, 701)
            self.preparation(201, 2, second, disjoint)
        self.wire.published.remove(201)
        changed = replace(self.epoch, dispatch_actor_id=82)
        self.assertNotEqual(changed.digest, self.epoch.digest)
        with self.assertRaisesRegex(accounting.Refused, "does not extend the exact charged prefix"):
            prefix.authorize(
                self.api,
                changed,
                200,
                writer,
                proof,
                nonce=NONCE,
                deadline=self.deadline,
            )

    def test_policy_and_authority_commitments_survive_final_authorization(self) -> None:
        writer, proof = self.subject()
        payload = self.preparation(200, 1, writer, proof)
        projection = json.loads(payload)["intent"]["proposal"]
        self.assertEqual(projection["binding_digest"], proof.binding.digest)
        self.assertEqual(projection["policy_proof"], proof.binding.policy_proof)
        self.assertEqual(projection["authority"], proof.cutover)
        permit = self.authorize(200, writer, proof)
        changed = replace(proof, binding=replace(proof.binding, policy_proof="4" * 64))
        self.assertEqual(changed.binding.allowance_keys, proof.binding.allowance_keys)
        with self.assertRaisesRegex(accounting.Refused, "expired, changed or was already consumed"):
            self.opener(permit, changed)
        with self.assertRaises(accounting.Refused):
            self.opener(permit, proof)
        self.assertEqual(self.wire.posts, [])

    def test_bind_consumer_requires_the_live_scoped_job_and_charges_five_reads(self) -> None:
        writer, _ = self.subject()
        actual = prefix.bind_consumer(self.api, self.epoch, writer.scope, deadline=self.deadline)
        self.assertEqual(actual, writer)
        self.assertEqual(self.api.requests, 5)
        wrong = replace(writer.scope, caller_sha="b" * 40)
        with self.assertRaisesRegex(accounting.Refused, "job or source differs"):
            prefix.bind_consumer(self.api, self.epoch, wrong, deadline=self.deadline)
        self.wire.terminal(100, "cancelled")
        self.wire.jobs[100] = []
        with self.assertRaisesRegex(accounting.Refused, "required state"):
            prefix.bind_consumer(self.api, self.epoch, writer.scope, deadline=self.deadline)

    def test_p_and_c_reject_wrong_action_job_or_run_links(self) -> None:
        writer, proof = self.subject()
        self.wire.registered(200, self.epoch.preparation, 1)
        intent = prefix.encode_intent(writer, prefix.Proposal.from_proof(proof), NONCE)
        job = self.wire.jobs[200][0]
        for field in ("run_url", "html_url", "url", "check_run_url"):
            with self.subTest(field=field):
                old = job.pop(field)
                with self.assertRaisesRegex(accounting.Refused, "job or Check links"):
                    prefix.prepare(
                        self.api, self.epoch, 200, intent, source_sha=HEAD, deadline=self.deadline
                    )
                job[field] = old
        run = self.wire.runs[200]
        old = run["check_suite_url"]
        run["check_suite_url"] = "https://api.github.com/repos/other/repo/check-suites/2200"
        with self.assertRaisesRegex(accounting.Refused, "run links"):
            prefix.prepare(
                self.api, self.epoch, 200, intent, source_sha=HEAD, deadline=self.deadline
            )
        run["check_suite_url"] = old
        self.assertFalse(any("/check-runs/" in url for url in self.wire.paths))
        payload = prefix.prepare(
            self.api, self.epoch, 200, intent, source_sha=HEAD, deadline=self.deadline
        )
        self.wire.publish(200, payload)
        job["check_run_url"] = job["check_run_url"].replace("5200", "5201")
        with self.assertRaisesRegex(accounting.Refused, "job or Check links"):
            self.authorize(200, writer, proof)
        self.assertFalse(any("/check-runs/" in url for url in self.wire.paths))

    def test_successful_earlier_and_current_preparations_both_require_exact_actions_checks(
        self,
    ) -> None:
        cases = (
            (5200, {"app": {"id": 7, "slug": "other"}}),
            (5200, {"details_url": "https://github.com/other/repo/actions/runs/200/job/5200"}),
            (5201, {"check_suite": {"id": 2200}}),
            (5201, {"head_sha": "b" * 40}),
            (5201, {"status": "in_progress", "conclusion": None}),
        )
        for job, override in cases:
            with self.subTest(job=job, override=override):
                self.setUp_subcase()
                self.wire.check_overrides.clear()
                self.api = core.GitHub(REPO, "synthetic-only")
                with patch.object(prefix, "_USED_CONSUMERS", set()):
                    first, old = self.subject(100)
                    self.preparation(200, 1, first, old)
                    writer, proof = self.subject(101, 701)
                    self.preparation(201, 2, writer, proof)
                    self.wire.check_overrides[job] = override
                    with self.assertRaisesRegex(accounting.Refused, "exact GitHub Actions Check"):
                        self.authorize(201, writer, proof)
        self.assertEqual(self.wire.posts, [])
