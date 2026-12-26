"""Provider-shaped, metered tests for grant-free ordinary evidence extraction."""

from __future__ import annotations

import io
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from email.message import Message
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

import test_admission_job as admission
import test_scoped_retry_service as stock
from native_retry_fixtures import native_caller, original_job_names, preparation_workflow

from boxferry_ci import admission_job, fresh_retry, recovery, retry_routes, scoped_retry
from boxferry_ci import eligibility as core

P, H, TESTED, IMPLEMENTATION = stock.P, stock.H, stock.ORIGINAL_MERGE, stock.C
C = stock.WRITER
C_JOB = 1122
PRODUCT_JOB = 9891
PUBLISHER = 218
CENSUS = (
    f"actions/workflows/{admission.WORKFLOW_ID}/runs?head_sha={H}&event=pull_request&per_page=20"
)
O_RUN = f"actions/runs/{admission.RUN}"

# Job names from the complete signed #803 protected CI attempt 50562365026/1.
FANOUT = (
    "Canonical tool artifact integrity",
    "Shared automation package",
    "Compose provider artifact integrity",
    "Kubernetes tool artifact integrity",
    "Release metadata and changelog",
    "Rust quality / Shared Rust task",
    "Repository files and documentation",
    "Offline migration readiness",
    "MSRV / Shared Rust task",
    "Coverage ratchet / Shared Rust task",
    "Dependency and license policy / Dependency and license policy",
    "Build and verify release binaries / CLI armv7-unknown-linux-musleabihf",
    "SemVer release type",
    "Dev Container qualification / Resolve held workspace sources once",
    "Build and verify release binaries / CLI x86_64-apple-darwin",
    "Build and verify release binaries / CLI aarch64-apple-darwin",
    "Build and verify release binaries / CLI aarch64-unknown-linux-musl",
    "Build and verify release binaries / CLI i686-unknown-linux-musl",
    "Build and verify release binaries / CLI x86_64-unknown-linux-musl",
    "Dev Container qualification / Native arm64 candidate image",
    "Dev Container qualification / Native amd64 candidate image",
    "SemVer (boxferry-quadlet) / Public API compatibility",
    "SemVer (boxferry-engine) / Public API compatibility",
    "SemVer (boxferry-model) / Public API compatibility",
    "SemVer (boxferry) / Public API compatibility",
    "SemVer (boxferry-compose) / Public API compatibility",
    "SemVer (boxferry-podman) / Public API compatibility",
    "Build and verify release binaries / Verify complete CLI archive set",
    "Dev Container qualification / Both native Dev Container lanes",
)


class NativeOrdinaryEvidenceTests(unittest.TestCase):
    preparation = True

    def setUp(self) -> None:
        provider = stock.ScopedServiceTests()
        self.addCleanup(provider.doCleanups)
        provider.setUp()
        # The other fixture isolates graph resolution. This test pays every reread.
        self.enterContext(patch.object(core, "still_current", side_effect=stock.STILL_CURRENT))
        self.provider = provider
        self.original = provider.graph
        self.wire = provider.api
        self.install_catalog()
        provider.pr["id"] = 17000
        provider.pr["user"]["id"] = 29139614
        run = dict(provider.original_run, run_number=12)
        self.wire.responses[O_RUN] = run
        self.wire.responses[f"{O_RUN}/attempts/1"] = deepcopy(run)
        later = {**run, "id": run["id"] + 1, "run_number": run["run_number"] + 1}
        self.wire.responses[CENSUS] = {
            "total_count": 2,
            "workflow_runs": [later, deepcopy(run)],
        }

        actor = provider.actor(C, 8, stock.WRITER_AT, P)
        self.wire.add(actor)
        self.wire.responses[f"actions/runs/{C}/attempts/1"] = deepcopy(actor)
        job = {
            "id": C_JOB,
            "name": fresh_retry.LISTENER_JOB,
            "run_id": C,
            "run_attempt": 1,
            "workflow_name": actor["name"],
            "head_sha": P,
            "check_run_url": f"https://api.github.com/repos/{self.wire.repository}/check-runs/{C_JOB}",
            "status": "in_progress",
            "conclusion": None,
        }
        self.wire.responses[f"actions/runs/{C}/attempts/1/jobs?per_page=100"] = {
            "total_count": 1,
            "jobs": [job],
        }
        self.wire.responses[f"actions/jobs/{C_JOB}"] = deepcopy(job)
        self.wire.responses[f"check-runs/{C_JOB}"] = {
            "id": C_JOB,
            "name": fresh_retry.LISTENER_JOB,
            "head_sha": P,
            "status": "in_progress",
            "conclusion": None,
            "completed_at": None,
            "app": {"id": recovery.ACTIONS_APP, "slug": "github-actions"},
            "check_suite": {"id": actor["check_suite_id"]},
            "details_url": f"https://github.com/{self.wire.repository}/actions/runs/{C}/job/{C_JOB}",
        }
        self.context = recovery.ServiceContext(None, {}, stock.WRITER_AT, C, 1, False, False)
        inventory = self.wire.responses[f"{O_RUN}/attempts/1/jobs?per_page=100"]
        for identifier, name in enumerate(FANOUT, PRODUCT_JOB):
            job = {
                "id": identifier,
                "run_id": admission.RUN,
                "run_attempt": 1,
                "name": name,
                "head_sha": H,
                "workflow_name": "CI",
                "status": "completed",
                "conclusion": "success",
                "check_run_url": (
                    f"https://api.github.com/repos/{self.wire.repository}/check-runs/{identifier}"
                ),
                "steps": [],
            }
            self.wire.responses[f"actions/jobs/{identifier}"] = deepcopy(job)
            self.wire.responses[f"check-runs/{identifier}"] = {
                "id": identifier,
                "name": name,
                "head_sha": H,
                "status": "completed",
                "conclusion": "success",
                "app": {"id": recovery.ACTIONS_APP, "slug": "github-actions"},
                "check_suite": {"id": run["check_suite_id"]},
                "details_url": (
                    f"https://github.com/{self.wire.repository}/{O_RUN}/job/{identifier}"
                ),
            }
            inventory["jobs"].append(job)
        inventory["total_count"] = len(inventory["jobs"])
        self.assertEqual(inventory["total_count"], 32)
        self.assertEqual({job["name"] for job in inventory["jobs"]}, set(original_job_names()))
        for job in inventory["jobs"]:
            self.wire.responses[f"actions/jobs/{job['id']}"] = deepcopy(job)
        self.suite_route = (
            f"check-suites/{run['check_suite_id']}/check-runs?filter=all&per_page=50&page=1"
        )
        self.wire.responses[self.suite_route] = {
            "total_count": len(inventory["jobs"]),
            "check_runs": [
                deepcopy(self.wire.responses[f"check-runs/{job['id']}"])
                for job in reversed(inventory["jobs"])
            ],
        }

        at = stock.WRITER_AT - timedelta(hours=1)
        report = {
            **stock.passing(self.original),
            core.ADMISSION_RECEIPT_CONTEXT: core.admission_status_name(
                IMPLEMENTATION, "pull_request", self.original.number
            ),
        }
        provider.complete(provider.actor(PUBLISHER, 5, at, P), {TESTED: report})
        self.wire.status_clock = at
        core.report_status(self.wire, report, PUBLISHER)
        for run_id in (219, 220):
            unrelated = {**report, "candidate_sha": "8" * 40, "pull_request": 18}
            provider.complete(
                provider.actor(run_id, run_id - 213, at + timedelta(minutes=run_id - 218), P),
                {"8" * 40: unrelated},
            )
        self.wire.posts.clear()
        self.client = core.GitHub(self.wire.repository, "inert-native-test")
        self.assertTrue(admission_job.enrolled_receipt_base(self.client, P, IMPLEMENTATION))
        with self.client.receipt_budget():
            prior = core.verified_candidate_receipt(
                self.client,
                TESTED,
                IMPLEMENTATION,
                "main",
                stock.WRITER_AT,
                expected_base_sha=P,
                require_explicit_live_artifact=True,
                require_exact_attempt=True,
                strict_discovery=True,
                allow_retained=False,
                admission_context=report[core.ADMISSION_RECEIPT_CONTEXT],
                admission_source=(self.original.number, H),
            )
        assert prior is not None
        self.receipt = prior
        self.trace_start = len(self.provider.requests_seen)

    def install_catalog(self) -> None:
        templates = admission.historical_checkout_files()
        distributed, _ = admission.admission.parse_manifest(
            templates[admission.admission.MANIFEST_PATH]
        )
        templates.pop(admission_job.PREPARATION_WORKFLOW, None)
        templates[admission_job.CALLER] = native_caller(distributed)
        protected = admission.fixture_files(templates, IMPLEMENTATION)
        if self.preparation:
            protected[admission_job.PREPARATION_WORKFLOW] = preparation_workflow(IMPLEMENTATION)
        self.assertEqual(
            sum(path.startswith(".github/workflows/") for path in protected), 31 + self.preparation
        )
        for head in (P, H, TESTED):
            self.wire.files(
                head,
                {
                    **protected,
                    "Cargo.toml": b'[workspace.dependencies]\nserde = "1"\n',
                    "Cargo.lock": (
                        "version = 4\n"
                        + stock.cargo_record("serde", "1.0.219" if head == P else "1.0.228")
                    ).encode(),
                },
            )

    def proof(self) -> scoped_retry.OrdinaryEvidence:
        with retry_routes.scoped_proof_window(self.client, self.client.deadline):
            return scoped_retry.authenticate_ordinary(
                self.client, self.context, self.original, self.receipt, IMPLEMENTATION, "main"
            )

    def assert_refused(self, message: str) -> None:
        with self.assertRaisesRegex((recovery.RecoveryRefused, core.EligibilityError), message):
            self.proof()
        self.assertFalse(self.wire.posts)

    def test_complete_native_first_attempt_has_exact_paid_evidence(self) -> None:
        before = self.client.requests
        evidence = self.proof()
        trace = self.provider.requests_seen[self.trace_start :]
        self.assertEqual(self.client.requests - before, 134 + self.preparation)
        self.assertEqual(self.client.requests - before, len(trace))
        self.assertEqual(evidence.original_run, admission.RUN)
        self.assertEqual(evidence.original_workflow_id, admission.WORKFLOW_ID)
        self.assertEqual((evidence.writer.run, evidence.writer_job), (C, C_JOB))
        self.assertEqual(evidence.original, self.original)
        self.assertEqual(evidence.pr_id, 17000)
        self.assertEqual(evidence.receipt.publisher_run, PUBLISHER)
        self.assertEqual(
            evidence.original_attempt_digest, retry_routes.attempt_digest(evidence.run)
        )
        self.assertEqual(
            evidence.jobs, self.wire.responses[f"{O_RUN}/attempts/1/jobs?per_page=100"]["jobs"]
        )
        assert self.receipt.observed_at is not None
        self.assertLessEqual(evidence.mature_at, self.receipt.observed_at)
        self.assertTrue(all(method == "GET" for method, _, _ in trace))
        self.assertEqual(sum(status == 302 for _, _, status in trace), 3)
        self.assertEqual(sum("/steps/" in path for _, path, _ in trace), 2)
        self.assertEqual(sum(path.endswith(self.suite_route) for _, path, _ in trace), 1)
        self.assertEqual(
            sum(path.endswith(f"{O_RUN}/attempts/1/jobs?per_page=100") for _, path, _ in trace),
            2,
        )
        self.assertFalse(any(path.endswith(f"actions/jobs/{PRODUCT_JOB}") for _, path, _ in trace))
        self.assertFalse(self.wire.posts)

    def test_signed_step_logs_use_the_same_budget_without_forwarding_token(self) -> None:
        opener = self.wire.open
        redirects: list[str] = []
        paid: list[str] = []
        blobs: dict[str, bytes] = {}

        def signed(request: Request, timeout: float) -> io.BytesIO:
            paid.append(request.selector)
            if request.selector in blobs:
                self.assertIsNone(request.get_header("Authorization"))
                return io.BytesIO(blobs[request.selector])
            if "/steps/" in request.selector:
                path = f"/signed-step/{len(blobs)}"
                blobs[path] = opener(request, timeout).read()
                redirects.append(path)
                headers = Message()
                headers["Location"] = f"https://boxferry-test.invalid{path}"
                raise HTTPError(request.full_url, 302, "fixture signed step", headers, None)
            return opener(request, timeout)

        before = self.client.requests
        with patch.object(self.wire, "open", side_effect=signed):
            self.proof()
        self.assertEqual(self.client.requests - before, 136 + self.preparation)
        self.assertEqual(self.client.requests - before, len(paid))
        self.assertEqual(len(redirects), 2)
        self.assertEqual([path for path in paid if path in redirects], redirects)
        self.assertFalse(self.wire.posts)

    def test_missing_or_substituted_first_attempt_refuses(self) -> None:
        page = self.wire.responses[CENSUS]
        page["total_count"] += 1
        self.assert_refused("census is incomplete")
        page["total_count"] -= 1
        page["workflow_runs"][1]["pull_requests"][0]["number"] = 99
        self.assert_refused("ambiguous event, registration or PR")

    def test_fresh_later_failed_run_cannot_replace_the_rerun_earliest(self) -> None:
        self.wire.responses[O_RUN]["run_attempt"] = 2
        self.assert_refused("not an exact failed first attempt")

    def test_expired_hint_cannot_be_treated_as_complete_absence(self) -> None:
        route = f"{O_RUN}/artifacts?per_page=100"
        self.wire.responses[route]["artifacts"][0]["expired"] = True
        self.assert_refused("candidate hint artifact is expired")

    def test_stale_graph_and_non_pr_scope_refuse(self) -> None:
        original = self.original
        self.original = replace(original, scope="merge_group")
        self.assert_refused("fenced first BoxFerry PR")
        self.original = original
        self.wire.responses["git/ref/heads/main"]["object"]["sha"] = H
        self.assert_refused("selected ordinary graph changed")

    def test_additional_failed_test_refuses(self) -> None:
        listing = self.wire.responses[f"{O_RUN}/attempts/1/jobs?per_page=100"]
        listing["jobs"][-1]["conclusion"] = "failure"
        self.assert_refused("additional failing job")

    def test_substituted_pass_receipt_body_and_newer_hold_refuse(self) -> None:
        prior = self.receipt
        self.receipt = replace(
            self.receipt, report={**self.receipt.report, "summary": "substituted"}
        )
        self.assert_refused("body differs from its authenticated archive")
        self.receipt = prior
        self.wire.status_clock = stock.WRITER_AT - timedelta(seconds=1)
        core.report_status(self.wire, {**self.receipt.report, "status": "waiting"}, PUBLISHER + 1)
        self.wire.posts.clear()
        self.assert_refused("selected completed receipt moved")

    def test_substituted_product_check_refuses(self) -> None:
        for check in self.wire.responses[self.suite_route]["check_runs"]:
            if check["id"] == PRODUCT_JOB:
                check["check_suite"]["id"] = 444
        self.assert_refused("exact GitHub Actions provider provenance")

    def test_suite_join_accepts_an_exact_skipped_job_in_the_full_fanout(self) -> None:
        inventory = self.wire.responses[f"{O_RUN}/attempts/1/jobs?per_page=100"]["jobs"]
        job = next(item for item in inventory if item["id"] == PRODUCT_JOB)
        job.update(conclusion="skipped", steps=[], started_at=None, completed_at=None)
        self.wire.responses[f"actions/jobs/{PRODUCT_JOB}"] = deepcopy(job)
        for check in self.wire.responses[self.suite_route]["check_runs"]:
            if check["id"] == PRODUCT_JOB:
                check.update(conclusion="skipped", started_at=None, completed_at=None)
        self.assertEqual(len(self.proof().jobs), 32)

    def test_suite_refuses_missing_and_duplicate_checks(self) -> None:
        checks = self.wire.responses[self.suite_route]["check_runs"]
        dropped = checks.pop()
        self.assert_refused("suite page is incomplete")
        checks.append(deepcopy(checks[0]))
        self.assert_refused("wrong or duplicate job")
        checks[-1] = dropped

    def test_complete_second_page_and_cross_page_duplicate(self) -> None:
        run = self.wire.responses[O_RUN]
        first = self.wire.responses[self.suite_route]
        rows = deepcopy(first["check_runs"])
        rows.extend({**rows[0], "id": 20_000 + i} for i in range(20))
        self.wire.responses[self.suite_route] = {"total_count": 52, "check_runs": rows[:50]}
        second_route = self.suite_route.removesuffix("page=1") + "page=2"
        self.wire.responses[second_route] = {"total_count": 52, "check_runs": rows[50:]}
        jobs = [{"id": row["id"]} for row in rows]
        before = self.client.requests
        self.assertEqual(len(admission_job._suite_checks(self.client, run, jobs)), 52)
        self.assertEqual(self.client.requests - before, 2)
        self.wire.responses[second_route]["check_runs"][0] = rows[0]
        with self.assertRaisesRegex(core.EligibilityError, "wrong or duplicate job"):
            admission_job._suite_checks(self.client, run, jobs)

    def test_suite_check_details_must_bind_the_original_job(self) -> None:
        for check in self.wire.responses[self.suite_route]["check_runs"]:
            if check["id"] == PRODUCT_JOB:
                check["details_url"] += "0"
        self.assert_refused("exact GitHub Actions provider provenance")

    def test_changed_noncritical_steps_in_second_exact_inventory_refuse(self) -> None:
        opener = self.wire.open
        original_jobs = f"{O_RUN}/attempts/1/jobs?per_page=100"

        def moved(request: Request, timeout: float) -> io.BytesIO:
            reply = opener(request, timeout)
            if request.selector.endswith(self.suite_route):
                jobs = self.wire.responses[original_jobs]["jobs"]
                job = next(item for item in jobs if item["id"] == PRODUCT_JOB)
                job["steps"] = [{"name": "substituted"}]
            return reply

        with patch.object(self.wire, "open", side_effect=moved):
            self.assert_refused("evidence changed during verification")

    def test_latest_attempt_moved_after_suite_listing(self) -> None:
        opener = self.wire.open

        def moved(request: Request, timeout: float) -> io.BytesIO:
            reply = opener(request, timeout)
            if request.selector.endswith(self.suite_route):
                self.wire.responses[O_RUN]["run_attempt"] = 2
            return reply

        with patch.object(self.wire, "open", side_effect=moved):
            self.assert_refused("evidence changed during verification")

    def test_wrong_listener_check_provider_refuses(self) -> None:
        self.wire.responses[f"check-runs/{C_JOB}"]["app"]["id"] = 444
        self.assert_refused("exact GitHub Actions provider provenance")


class ReaderFirstNativeProofTests(unittest.TestCase):
    def test_old_caller_cannot_satisfy_paid_native_acquisition(self) -> None:
        fixture = admission.AdmissionJobTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        historical = admission.enrolled_files(IMPLEMENTATION)
        historical[admission_job.CALLER] = admission.pre_native_caller(
            historical[admission_job.CALLER], IMPLEMENTATION
        )
        for sha in (fixture.candidate.base, fixture.candidate.head):
            fixture.api.files(sha, historical)
        with self.assertRaisesRegex(core.EligibilityError, "requires the protected marker caller"):
            admission_job.prove_failed_attempt(
                fixture.api,
                fixture.candidate,
                admission.RUN,
                IMPLEMENTATION,
                require_native_caller=True,
                require_all_checks=True,
            )


class NativeOrdinaryMarkerCatalogTests(unittest.TestCase):
    def test_marker_only_catalog_has_the_same_exact_paid_evidence(self) -> None:
        case = NativeOrdinaryEvidenceTests()
        case.preparation = False
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.test_complete_native_first_attempt_has_exact_paid_evidence()


if __name__ == "__main__":
    unittest.main()
