"""Provider-shaped C preparation, receipt and fresh W reproof after main moves."""

from __future__ import annotations

import base64
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email.message import Message
from io import BytesIO
from time import monotonic
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

import test_admission_job as admission
import test_scoped_preparation as fixture
from native_retry_fixtures import native_caller, original_job_names, preparation_workflow

from boxferry_ci import admission_job, recovery, retry_routes
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_native_retained as native
from boxferry_ci import scoped_preparation as prep

ACTORS = fixture.S, fixture.R, fixture.W
PUBLISHER_JOB = "Trusted dependency metadata / Trusted dependency metadata"


class NativeRetainedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixture.ScopedPreparationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.provider = self.fixture.provider
        self.responses = self.provider.responses
        self.birth = replace(self.fixture.birth, ref="renovate/cargo-lock-file-maintenance")
        self.responses[f"pulls/{self.birth.pr}"]["head"]["ref"] = self.birth.ref
        for path in (f"actions/runs/{self.birth.run}", f"actions/runs/{self.birth.run}/attempts/1"):
            self.responses[path]["head_branch"] = self.birth.ref
        self.authority = native.RetainedAuthority(
            self.birth,
            fixture.fixture.B,
            fixture.fixture.C,
            self.fixture.port.protection,
            "1" * 64,
            "2" * 64,
            "3" * 64,
            "4" * 64,
            "5" * 64,
            "unused",
            datetime.now(UTC) + timedelta(days=1),
        )
        self.original_jobs()
        self.redirect_original_logs()
        self.add_native_caller()
        self.contexts = {run: self.fixture.context(run) for run in ACTORS}
        self.state = {"schema_version": 1, "first_seen": {}}
        self.costs: dict[str, int] = {}
        for run in ACTORS:
            self.publisher_job(run, completed=False)

    def redirect_original_logs(self) -> None:
        logs = {
            path: make
            for path, make in self.responses.items()
            if isinstance(make, bytes)
            and path.endswith("/logs")
            and any(
                phrase in make
                for phrase in (
                    b"boxferry-dependency-age-hold-v1",
                    b"selected lockfile-release-age concluded failure",
                )
            )
        }
        self.assertEqual(len(logs), 2)
        prefix = f"/repos/{self.provider.repository}/"
        signed = "https://boxferry-test.invalid/exact-step/"
        opener = self.provider.open
        wire = self.fixture.harness.requests_seen

        def open_log(request: Request, timeout: float) -> object:
            suffix = request.selector.removeprefix(prefix)
            if request.full_url.startswith(signed):
                self.assertIsNone(request.get_header("Authorization"))
                wire.append(("GET", request.full_url, 200))
                return BytesIO(logs[request.full_url.removeprefix(signed)])
            if suffix in logs:
                headers = Message()
                headers["Location"] = signed + suffix
                wire.append(("GET", request.selector, 302))
                raise HTTPError(request.full_url, 302, "fixture signed step", headers, None)
            return opener(request, timeout)

        self.enterContext(patch.object(self.provider, "open", side_effect=open_log))

    def add_native_caller(self) -> None:
        caller = native_caller(fixture.fixture.C)
        self.assertTrue(admission_job.reviewed_caller(caller, fixture.fixture.C))
        preparation = preparation_workflow(fixture.fixture.C)
        for head in (self.birth.base, self.birth.head, self.birth.tested, fixture.fixture.B):
            for path, body in (
                (admission_job.CALLER, caller),
                (admission_job.PREPARATION_WORKFLOW, preparation),
            ):
                rows = self.responses[f"git/trees/{head}?recursive=1"]["tree"]
                rows[:] = [row for row in rows if row["path"] != path]
                oid = core._git_blob_id(body)
                rows.append(dict(path=path, mode="100644", type="blob", sha=oid))
                self.responses[f"contents/{path}?ref={head}"] = {
                    "type": "file",
                    "sha": oid,
                    "size": len(body),
                    "encoding": "base64",
                    "content": base64.b64encode(body).decode(),
                }

    def original_jobs(self) -> None:
        run = self.responses[f"actions/runs/{self.birth.run}"]
        suite = run["check_suite_id"]
        path = f"actions/runs/{self.birth.run}/attempts/1/jobs?per_page=100"
        jobs = self.responses[path]["jobs"]
        trusted = {job["name"]: job for job in jobs}
        order = original_job_names()
        self.assertEqual(len(order), 32)
        self.assertEqual(len(set(order)), 32)
        self.assertTrue(trusted.keys() <= set(order))
        shaped = []
        checks = []
        for index, name in enumerate(order):
            if name in trusted:
                job = trusted[name]
                check = self.responses[f"check-runs/{job['id']}"]
            else:
                identifier = 49000 + index
                job = {
                    "id": identifier,
                    "name": name,
                    "run_id": self.birth.run,
                    "run_attempt": 1,
                    "head_sha": run["head_sha"],
                    "workflow_name": run["name"],
                    "status": "completed",
                    "conclusion": "success",
                    "check_run_url": f"https://api.github.com/repos/{self.provider.repository}/check-runs/{identifier}",
                    "steps": [],
                }
                check = {
                    "id": identifier,
                    "name": name,
                    "head_sha": run["head_sha"],
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": 15368, "slug": "github-actions"},
                    "check_suite": {"id": suite},
                    "details_url": f"https://github.com/{self.provider.repository}/actions/runs/{self.birth.run}/job/{identifier}",
                }
                self.responses[f"actions/jobs/{identifier}"] = job
            shaped.append(deepcopy(job))
            checks.append(deepcopy(check))
        self.responses[path] = {"total_count": len(shaped), "jobs": shaped}
        self.responses[f"check-suites/{suite}/check-runs?filter=all&per_page=50&page=1"] = {
            "total_count": len(checks),
            "check_runs": checks,
        }

    def acquire(
        self,
        api: core.GitHub,
        context: recovery.ServiceContext,
        graph: recovery.RetainedBinding,
        original: dict[str, Any],
        jobs: list[dict[str, Any]],
        protection: native.ProtectionInput,
        challenge: str,
        deadline: float,
    ) -> native.RetainedAuthority:
        # The real acquisition adapter is composed independently. This
        # fixture models its authoritative output with one real metered PR read.
        self.assertIn(context.run_id, ACTORS)
        self.assertEqual(graph.target, fixture.fixture.B)
        self.assertEqual(graph.historical.base, self.birth.base)
        self.assertEqual(graph.historical.head, self.birth.tested)
        self.assertEqual(original["id"], self.birth.run)
        self.assertIn("Validation plan", {job["name"] for job in jobs})
        self.assertEqual(len(challenge), 64)
        self.assertLess(monotonic(), deadline)
        pull = api.get(f"pulls/{self.birth.pr}")
        self.assertEqual(pull["node_id"], self.birth.node)
        observed = protection if isinstance(protection, tuple) else protection(None)
        self.assertEqual(observed[1], self.authority.protection)
        return replace(self.authority, challenge=challenge)

    def publisher_job(self, run: int, *, completed: bool) -> None:
        actor = self.responses[f"actions/runs/{run}"]
        job_id = run + 50000
        start = actor["run_started_at"]
        end = actor["updated_at"] if completed else None
        status = "completed" if completed else "in_progress"
        result = "success" if completed else None
        job = {
            "id": job_id,
            "run_id": run,
            "run_attempt": 1,
            "head_sha": actor["head_sha"],
            "workflow_name": actor["name"],
            "name": PUBLISHER_JOB,
            "status": status,
            "conclusion": result,
            "started_at": start,
            "completed_at": end,
            "check_run_url": f"https://api.github.com/repos/{self.provider.repository}/check-runs/{job_id}",
            "steps": [
                {"name": name, "number": index, "status": "completed", "conclusion": "success"}
                for index, name in enumerate((native._EVALUATE, native._UPLOAD), 1)
            ]
            if completed
            else [],
        }
        check = {
            "id": job_id,
            "name": PUBLISHER_JOB,
            "head_sha": actor["head_sha"],
            "status": status,
            "conclusion": result,
            "started_at": start,
            "completed_at": end,
            "app": {"id": 15368, "slug": "github-actions"},
            "check_suite": {"id": actor["check_suite_id"]},
            "details_url": f"https://github.com/{self.provider.repository}/actions/runs/{run}/job/{job_id}",
        }
        self.responses[f"actions/runs/{run}/attempts/1/jobs?per_page=100"] = {
            "total_count": 1,
            "jobs": [deepcopy(job)],
        }
        self.responses[f"actions/jobs/{job_id}"] = job
        self.responses[f"check-runs/{job_id}"] = check

    def complete(self, run: int, pending: native.Publication, *, publish: bool = True) -> None:
        current = self.fixture.context(run)
        payload = pending.apply(
            {
                "schema": 1,
                "repository": self.provider.repository,
                "workflow_path": core.WORKFLOW_PATH,
                "implementation_revision": fixture.fixture.C,
                "run_id": run,
                "run_attempt": 1,
                "observed_at": self.fixture.observed_at(run).isoformat(),
                "recovery_frontier": current.frontier,
                "reports": {},
                "reruns": {},
                "ordinary_subjects": {},
                "recoveries": {},
            }
        )
        self.provider.status_clock = self.fixture.observed_at(run)
        if publish:
            pending.publish()
        self.provider.add(
            dict(
                self.fixture.actors[run],
                status="completed",
                conclusion="success",
                updated_at=(self.fixture.starts[run] + timedelta(seconds=2)).isoformat(),
            ),
            payload,
        )
        admission.complete_enrolled_publisher(self.provider, run)
        self.publisher_job(run, completed=True)
        self.assertEqual(prep.read_observation(payload), pending.observation)
        self.state = pending.dependency_state

    def client(self) -> core.GitHub:
        return core.GitHub(self.provider.repository, "inert")

    def options(self, client: core.GitHub, run: int) -> tuple:
        return (
            client,
            self.contexts[run],
            self.birth.pr,
            self.birth.run,
            fixture.fixture.C,
            self.fixture.observed_at(run),
            self.state,
            self.acquire,
        )

    def preparation(self, run: int, *, earlier: int | None = None) -> native.Publication:
        api = self.client()
        wire = len(self.fixture.harness.requests_seen)
        prepared = native.prepare_visit(
            *self.options(api, run),
            publisher_job=PUBLISHER_JOB,
            deadline=api.deadline,
            preparation_run=earlier,
        )
        before = api.requests
        self.complete(run, prepared)
        self.costs[f"{run}-prepare"] = before
        self.costs[f"{run}-publish"] = api.requests - before
        physical = len(self.fixture.harness.requests_seen) - wire
        self.costs[f"{run}-transport"] = physical
        # The real evaluator charges one registry request that the fixture
        # answers with synthetic Cargo metadata outside the GitHub opener.
        self.assertEqual(api.requests, physical + (earlier is not None))
        return prepared

    def writer(self, api: core.GitHub, *, prior: native.Evidence | None = None) -> native.Evidence:
        before = api.requests
        wire = len(self.fixture.harness.requests_seen)
        result = native.authenticate(
            *self.options(api, fixture.W),
            publisher_job=PUBLISHER_JOB,
            deadline=api.deadline,
            prior=prior,
        )
        key = "W-initial" if prior is None else "W-final"
        self.costs[key] = api.requests - before
        self.costs[f"{key}-transport"] = len(self.fixture.harness.requests_seen) - wire
        self.assertEqual(self.costs[key], self.costs[f"{key}-transport"] + 1)
        return result

    def test_completed_native_preparation_and_receipt_then_fresh_reproof(self) -> None:
        s = self.preparation(fixture.S)
        self.assertIsNone(s.report)
        self.assertEqual(self.provider.posts, [])
        previous = core.decode_artifact(self.provider.archives[fixture.S + 10000])
        self.assertIsNone(
            native.preparation_hint(previous, self.birth.pr, self.birth.run, self.birth.base)
        )
        earlier = native.preparation_hint(
            previous, self.birth.pr, self.birth.run, fixture.fixture.B
        )
        self.assertEqual(earlier, fixture.S)
        r = self.preparation(fixture.R, earlier=earlier)
        self.assertEqual(r.observation.binding, s.observation.binding)
        assert r.report is not None
        self.assertTrue(r.report["protected_queue_required"])
        self.assertEqual(r.report["evidence_kind"], recovery.HISTORICAL_REPORT)
        self.assertEqual(
            self.provider.posts,
            [(f"statuses/{self.birth.tested}", self.provider.posts[0][1])],
        )
        self.assertEqual(
            self.provider.posts[0][1]["context"],
            core.admission_status_name(fixture.fixture.C, "pull_request", self.birth.pr),
        )
        api = self.client()
        w = self.writer(api)
        self.assertEqual(w.proof.binding.route, ledger.Route.RETAINED_ORIGINAL)
        self.assertEqual(w.proof.binding.original.tested, self.birth.tested)
        self.assertEqual(w.proof.binding.live_base, fixture.fixture.B)
        self.assertEqual(w.proof.binding.receipts[0].publisher_run, fixture.R)
        self.assertEqual(w.proof.retained_archive_expires_at, self.authority.lease_expires_at)
        self.assertEqual(
            w.proof.binding.allowance_keys,
            (
                f"run:{self.birth.run}",
                f"subject:{ledger.ordinary_subject(self.birth.pr, self.birth.head)}",
                f"tested:{self.birth.tested}",
            ),
        )
        self.assertEqual(self.writer(api, prior=w).proof, w.proof)
        self.assertEqual(len(self.provider.posts), 1)
        print(f"Native retained physical requests {self.costs}")

    def test_missing_bypass_or_alternate_alias_refuses_before_publication(self) -> None:
        api = self.client()
        with self.subTest("bypass metadata hidden"):
            original = self.responses["rulesets/83?includes_parents=true"]
            self.responses["rulesets/83?includes_parents=true"] = {"id": 83}
            with self.assertRaisesRegex(recovery.RecoveryRefused, "bypass"):
                native.prepare_visit(
                    *self.options(api, fixture.S),
                    publisher_job=PUBLISHER_JOB,
                    deadline=api.deadline,
                )
            self.responses["rulesets/83?includes_parents=true"] = original
        with self.subTest("untallied alternate"):
            self.authority = replace(self.authority, alternate_tested=("1" * 40,))
            with self.assertRaisesRegex(recovery.RecoveryRefused, "alternate tested alias"):
                native.prepare_visit(
                    *self.options(api, fixture.S),
                    publisher_job=PUBLISHER_JOB,
                    deadline=api.deadline,
                )
        self.assertEqual(self.provider.posts, [])

    def test_declines_wrong_preparation_digest_and_substituted_publisher_job(self) -> None:
        self.preparation(fixture.S)
        for substitute in ("archive", "job"):
            with self.subTest(substitute):
                api = self.client()
                archive = self.provider.archives[fixture.S + 10000]
                if substitute == "archive":
                    self.provider.archives[fixture.S + 10000] = archive + b"substitution"
                else:
                    self.responses[f"check-runs/{fixture.S + 50000}"]["app"]["id"] = 1
                with self.assertRaisesRegex(ValueError, "authenticated digest|provider provenance"):
                    native.prepare_visit(
                        *self.options(api, fixture.R),
                        publisher_job=PUBLISHER_JOB,
                        deadline=api.deadline,
                        preparation_run=fixture.S,
                    )
                self.provider.archives[fixture.S + 10000] = archive
        self.assertEqual(self.provider.posts, [])

    def test_policy_change_between_state_and_status_refuses(self) -> None:
        self.preparation(fixture.S)
        api = self.client()
        pending = native.prepare_visit(
            *self.options(api, fixture.R),
            publisher_job=PUBLISHER_JOB,
            deadline=api.deadline,
            preparation_run=fixture.S,
        )
        self.authority = replace(self.authority, history=retry_routes._digest("changed history"))
        with self.assertRaisesRegex(recovery.RecoveryRefused, "publication authority changed"):
            self.complete(fixture.R, pending)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "has been attempted"):
            pending.publish()
        self.assertEqual(self.provider.posts, [])

    def test_original_merge_or_protected_workflow_catalog_cannot_change(self) -> None:
        api = self.client()
        commit = self.responses[f"git/commits/{self.birth.tested}"]
        commit["parents"].reverse()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "direct parents"):
            native.prepare_visit(
                *self.options(api, fixture.S), publisher_job=PUBLISHER_JOB, deadline=api.deadline
            )
        commit["parents"].reverse()
        target_tree = self.responses[f"git/trees/{fixture.fixture.B}?recursive=1"]["tree"]
        for entry in target_tree:
            if entry["path"] == ".github/workflows/ci.yml":
                entry["sha"] = "1" * 40
                break
        with self.assertRaisesRegex(recovery.RecoveryRefused, "workflow catalogs changed"):
            native.prepare_visit(
                *self.options(api, fixture.S), publisher_job=PUBLISHER_JOB, deadline=api.deadline
            )
        self.assertEqual(self.provider.posts, [])

    def test_final_rejects_another_client_and_proves_current_job_inventory(self) -> None:
        self.preparation(fixture.S)
        self.preparation(fixture.R, earlier=fixture.S)
        api = self.client()
        first = self.writer(api)
        substitute = self.client()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "another scheduled visit"):
            self.writer(substitute, prior=first)
        self.assertEqual(substitute.requests, 0)
        suite = self.responses[f"actions/runs/{self.birth.run}"]["check_suite_id"]
        key = f"check-suites/{suite}/check-runs?filter=all&per_page=50&page=1"
        self.responses[key]["check_runs"][-1]["conclusion"] = "success"
        with self.assertRaisesRegex(ValueError, "suite Check"):
            self.writer(api, prior=first)

    def test_carried_locator_needs_exact_preparation_archive(self) -> None:
        original = self.preparation(fixture.S).observation
        locator = native.PreparationLocator.from_observation(original)
        carried = {
            native.RETAINED_PREPARATION_LOCATOR: locator.wire(),
            "run_id": fixture.R,
            "implementation_revision": fixture.fixture.C,
        }
        self.assertEqual(
            native.preparation_hint(carried, self.birth.pr, self.birth.run, fixture.fixture.B),
            fixture.S,
        )
        invalid = {**locator.wire(), "attempt": True}
        with self.assertRaisesRegex(recovery.RecoveryRefused, "invalid native retained"):
            native.PreparationLocator.read(invalid)
        api = self.client()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "earlier preparation"):
            native.prepare_visit(
                *self.options(api, fixture.R),
                publisher_job=PUBLISHER_JOB,
                deadline=api.deadline,
                preparation_run=carried["run_id"],
            )

    def test_expired_authority_or_active_historical_publisher_refuses(self) -> None:
        self.preparation(fixture.S)
        self.preparation(fixture.R, earlier=fixture.S)
        holds = self.authority
        self.authority = replace(holds, lease_expires_at=datetime.now(UTC) - timedelta(seconds=1))
        with self.assertRaisesRegex(recovery.RecoveryRefused, "retained policy is unavailable"):
            self.writer(self.client())
        self.authority = holds
        # A visible success status is insufficient until its first publisher
        # attempt completes successfully.
        actor = self.responses[f"actions/runs/{fixture.R}"]
        actor.update(status="in_progress", conclusion=None)
        self.responses[f"actions/runs/{fixture.R}/attempts/1"] = deepcopy(actor)
        with self.assertRaisesRegex(
            recovery.RecoveryRefused, "completed scoped historical receipt"
        ):
            self.writer(self.client())
        self.assertEqual(len(self.provider.posts), 1)

    def test_non_success_or_ordinary_receipt_has_no_retained_effect(self) -> None:
        self.preparation(fixture.S)
        with self.assertRaisesRegex(ValueError, "receipt|publication"):
            self.writer(self.client())
        self.assertEqual(self.provider.posts, [])
