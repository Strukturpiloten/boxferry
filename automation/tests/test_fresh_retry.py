"""Inert PodmanLens original age proof and protected continuation controls."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import test_fresh_podman as podman
from test_recovery import API, archive

from boxferry_ci import __main__ as cli
from boxferry_ci import eligibility as core
from boxferry_ci import fresh_binding as fresh
from boxferry_ci import fresh_retry as subject
from boxferry_ci import recovery
from boxferry_ci import retry_evidence as age
from boxferry_ci.policy import load_policy

B, C, H, N, P, X, NOW = (getattr(podman, name) for name in ("B", "C", "H", "N", "P", "X", "NOW"))
CI = ".github/workflows/ci.yml"
PRODUCER = "3dfd46227d7b1bbaef260a35506e52cb6060f1ef"
THEN = NOW + timedelta(hours=72)
# Hosted ordinary PodmanLens topology (including the skipped native wrapper).
# The first row in the opted-in topology is the reusable Source plan.
SUCCESS_JOBS = (
    "Validation plan / Source plan",
    "Repository files and documentation",
    "Public API release intent",
    "Dependency and license policy / Dependency and license policy",
    "Dev Container qualification / Resolve held workspace sources once",
    "Rust quality / Shared Rust task",
    "MSRV / Shared Rust task",
    "Coverage measurement / Shared Rust task",
    "Public API compatibility / Public API compatibility",
    "Dev Container qualification / Native arm64 candidate image",
    "Dev Container qualification / Native amd64 candidate image",
    "Dev Container qualification / Both native Dev Container lanes",
)
POLICY_JOBS = (
    "rust",
    "coverage",
    "msrv",
    "dependencies",
    "api-release-type",
    "api",
    "documentation",
    "lockfile-release-age",
    "devcontainer-validation",
)


class FreshRetry(unittest.TestCase):
    def setUp(self) -> None:
        self.api = podman.podman_fixture()
        original = (podman.SUPPORT / "retry-caller.yml.txt").read_bytes()
        self.api.base_files[CI] = original.replace(PRODUCER.encode(), C.encode())
        self.api.files(B, self.api.base_files)
        for sha in (X, N):
            self.api.files(
                sha, dict(self.api.base_files, **{"Cargo.lock": podman.lock("1.0.1", "2" * 64)})
            )
        self.original_run = self.api.run
        self.original_run.update(
            status="completed",
            conclusion="failure",
            created_at=(NOW - timedelta(seconds=30)).isoformat(),
            updated_at=(NOW + timedelta(seconds=10)).isoformat(),
        )
        self.api.responses["actions/runs/50/attempts/1"] = self.original_run
        self.api.responses.pop("actions/runs/50/attempts/1/jobs?per_page=100")
        self.add_job(
            self.original_run,
            800,
            fresh.PLAN_JOB,
            "success",
            ((fresh.PLAN_EMITTER, "success"), (subject.PLAN_STEP, "success")),
        )
        for index, name in enumerate(SUCCESS_JOBS[1:], start=820):
            self.add_job(self.original_run, index, name, "success")
        self.add_job(
            self.original_run,
            801,
            age.AGE_JOB,
            "failure",
            (
                (fresh.PLAN_EMITTER, "success"),
                ("Check out fresh admitted source C", "success"),
                ("Check out the exact fresh tested candidate", "success"),
                (subject.WAIT_STEP, "failure"),
            ),
        )
        self.add_job(
            self.original_run, 802, subject.GATE_JOB, "failure", ((subject.GATE_STEP, "failure"),)
        )
        self.add_job(self.original_run, 803, subject.NATIVE_SKIP, "skipped")
        self.api.responses["actions/jobs/802"]["steps"][0]["completed_at"] = (
            NOW + timedelta(seconds=6)
        ).isoformat()
        self.plan = {
            "schema": 3,
            "repository": podman.PODMAN,
            "event": "pull_request",
            "base_sha": B,
            "head_sha": H,
            "tested_sha": X,
            "profile": "full",
            "profiles": ["full"],
            "jobs": dict.fromkeys(POLICY_JOBS, True),
            "reasons": ["changes require complete validation"],
            "local_fingerprint": None,
        }
        self.plan_report = {
            "schema": 1,
            "status": "success",
            "native_conformance_selected": False,
            "plan": self.plan,
        }
        self.record(800, 2, subject.PLAN + json.dumps(self.plan_report))
        self.needs: dict[str, Any] = {
            job: {"result": "success"} for job in ("validation-plan", *POLICY_JOBS)
        }
        self.needs["lockfile-release-age"] = {"result": "failure"}
        self.needs["native-conformance"] = {"result": "skipped"}
        self.needs["devcontainer-validation"]["outputs"] = {"candidate_sha": X}
        code, stdout, stderr = self.execute_gate(self.needs)
        self.assertEqual(code, 1)
        self.assertIn(subject.GATE, stdout, stderr)
        self.assertIn(subject.AGE_FAILURE, stderr)
        self.record(802, 1, stdout + stderr)
        # This transports the independently named canonical producer archive, not a real API.
        self.enterContext(patch.object(fresh, "canonical_closure"))
        self.completed_service(100, NOW)
        # This archive is already complete. An unexpected poll is a fixture regression.
        with patch.object(
            core.time,
            "sleep",
            side_effect=AssertionError("fresh HOLD was not available on the first read"),
        ):
            code, stdout, stderr = self.wait()
        self.assertEqual((code, stderr), (1, ""))
        markers = [line for line in stdout.splitlines() if line.startswith(subject.HOLD)]
        self.assertEqual(len(markers), 1, stdout)
        self.record(801, 4, markers[0])
        self.completed_service(101, THEN)

    def add_job(
        self,
        run: dict[str, Any],
        identifier: int,
        name: str,
        conclusion: str | None,
        steps: tuple[tuple[str, str], ...] = (),
        *,
        pending: str = "in_progress",
    ) -> None:
        attempt = run["run_attempt"]
        listing = self.api.responses.setdefault(
            f"actions/runs/{run['id']}/attempts/{attempt}/jobs?per_page=100",
            {"total_count": 0, "jobs": []},
        )
        status = "completed" if conclusion else pending
        job = {
            "id": identifier,
            "name": name,
            "run_id": run["id"],
            "run_attempt": attempt,
            "workflow_name": run["name"],
            "head_sha": run["head_sha"],
            "status": status,
            "conclusion": conclusion,
            "check_run_url": f"https://api.github.com/repos/{podman.PODMAN}/check-runs/{identifier}",
            "steps": [
                {
                    "name": step,
                    "number": number,
                    "status": "completed",
                    "conclusion": state,
                    "completed_at": (NOW + timedelta(seconds=number)).isoformat(),
                }
                for number, (step, state) in enumerate(steps, start=1)
            ],
        }
        listing["jobs"].append(job)
        listing["total_count"] = len(listing["jobs"])
        self.api.responses[f"actions/jobs/{identifier}"] = job
        self.api.responses[f"check-runs/{identifier}"] = {
            "id": identifier,
            "name": name,
            "head_sha": run["head_sha"],
            "app": {"id": 15368, "slug": "github-actions"},
            "check_suite": {"id": run["check_suite_id"]},
            "details_url": f"https://github.com/{podman.PODMAN}/actions/runs/{run['id']}/job/{identifier}",
            "status": status,
            "conclusion": conclusion,
        }

    def record(self, job: int, step: int, line: str) -> None:
        self.api.responses[f"actions/jobs/{job}/steps/{step}/logs"] = "".join(
            f"2026-12-07T12:00:04.0Z {item}\n" for item in ("Runner detail", *line.splitlines())
        ).encode()

    def execute_gate(
        self,
        needs: dict[str, Any],
        *,
        opt_in: bool = True,
    ) -> tuple[int, str, str]:
        policy = load_policy(podman.SUPPORT / "validation-policy.json.txt")
        args = [
            "gate",
            "--repository-root",
            ".",
            "--config",
            str(policy.path),
            "--devcontainer-validation",
            "--event",
            "pull_request",
            "--base-sha",
            B,
            "--head-sha",
            H,
            "--tested-sha",
            X,
            "--policy-sha",
            B,
            "--automation-sha",
            C,
            "--plan-json",
            json.dumps(self.plan),
            "--needs-json",
            json.dumps(needs),
        ]
        env = {
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REPOSITORY": podman.PODMAN,
            "GITHUB_SHA": X,
            "GITHUB_JOB": "pr-gate",
            "GITHUB_RUN_ID": "50",
            "GITHUB_RUN_ATTEMPT": "1",
            "BOXFERRY_FRESH_GATE_EVIDENCE": "1" if opt_in else "",
        }
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(cli, "_policy", return_value=policy),
            patch.object(cli, "_plan", return_value=self.plan),
            patch.object(cli, "_native_selection", return_value=False),
            contextlib.redirect_stdout(io.StringIO()) as stdout,
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            result = cli.main(args)
        return result, stdout.getvalue(), stderr.getvalue()

    def completed_service(self, identifier: int, observed: datetime) -> None:
        service_test = podman.PodmanFreshContract(
            "test_actual_evaluator_service_and_reader_preserve_age_integrity_and_exact_object"
        )
        service_test.api = self.api
        metadata = json.dumps(
            {
                "version": {
                    "crate": "third-party-fixture",
                    "num": "1.0.1",
                    "checksum": "2" * 64,
                    "created_at": (NOW - timedelta(hours=1)).isoformat(),
                }
            }
        ).encode()
        prior = deepcopy(self.api.responses.get("actions/runs/100"))
        with patch.object(core, "registry_fetch", return_value=metadata):
            payload = service_test.service(observed)
        run = dict(
            self.api.responses["actions/runs/100"],
            id=identifier,
            status="completed",
            conclusion="success",
            updated_at=(
                observed + (timedelta(seconds=1) if identifier == 100 else timedelta())
            ).isoformat(),
            workflow_id=subject.LISTENER_ID,
            check_suite_id=911,
            name="Dependency eligibility service",
            repository={"full_name": podman.PODMAN, "id": fresh.IDENTITIES[podman.PODMAN][0]},
        )
        if prior is not None:
            self.api.responses["actions/runs/100"] = prior
        self.api.responses[f"actions/runs/{identifier}"] = run
        self.api.responses[f"actions/runs/{identifier}/attempts/1"] = deepcopy(run)
        self.api.responses[f"actions/workflows/{subject.LISTENER_ID}"] = {
            "id": subject.LISTENER_ID,
            "path": core.WORKFLOW_PATH,
        }
        self.add_job(run, identifier + 500, subject.LISTENER_JOB, "success")
        raw = archive(dict(payload, run_id=identifier), core.STATE_FILE)
        self.api.archives[identifier] = raw
        self.api.responses[f"actions/runs/{identifier}/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [
                {
                    "id": identifier,
                    "name": core.ARTIFACT_NAME,
                    "expired": False,
                    "size_in_bytes": len(raw),
                    "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
                }
            ],
        }
        self.api.responses[f"commits/{X}/statuses?per_page=100"] = [
            {
                **self.api.posts[-1][1],
                "target_url": f"https://github.com/{podman.PODMAN}/actions/runs/{identifier}",
                "creator": {"login": "github-actions[bot]"},
                "id": identifier,
                "created_at": observed.isoformat(),
            }
        ]

    def wait(
        self, *, candidate: str = X, attempt: int = 1, timeout: bool = False
    ) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as temporary:
            event = Path(temporary) / "event.json"
            pr = deepcopy(self.api.pr)
            pr["base"]["sha"] = P
            event.write_text(json.dumps({"pull_request": pr}))
            env = {
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_SHA": candidate,
                "GITHUB_REPOSITORY": podman.PODMAN,
                "GITHUB_RUN_ID": "50",
                "GITHUB_RUN_ATTEMPT": str(attempt),
                "GITHUB_EVENT_PATH": str(event),
                "GH_TOKEN": "fixture",
            }
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(core, "GitHub", return_value=self.api),
                patch.object(fresh, "datetime", wraps=datetime) as fc,
                patch.object(core, "datetime", wraps=datetime) as cc,
                contextlib.redirect_stdout(io.StringIO()) as stdout,
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                fc.now.return_value = cc.now.return_value = NOW + timedelta(seconds=2)
                if timeout:
                    with patch.object(
                        core, "wait_for_candidate", return_value=core.receipt_timeout(X, B, None)
                    ):
                        result = fresh.main(
                            ["wait", "--candidate-sha", X, "--automation-sha", C, "--policy-sha", B]
                        )
                else:
                    result = fresh.main(
                        ["wait", "--candidate-sha", X, "--automation-sha", C, "--policy-sha", B]
                    )
            return result, stdout.getvalue(), stderr.getvalue()

    def prove(self) -> subject.OriginalHold:
        return subject.prove_original(self.api, 50, C, THEN)

    def test_exact_causal_hold_and_independent_mature_pass(self) -> None:
        proof = self.prove()
        self.assertEqual(proof.publication.run_id, 100)
        self.assertEqual(proof.retry_at, NOW + timedelta(hours=71))
        ready = subject.prove_ready(self.api, proof, THEN)
        self.assertEqual(ready.run_id, 101)
        self.assertEqual((proof.binding.candidate.head, proof.binding.candidate.base), (X, B))
        self.assertNotEqual(proof.publication.digest, ready.digest)
        self.assertTrue(all(path == f"statuses/{X}" for path, _ in self.api.posts))

    def test_waiter_selects_exact_published_fresh_context_without_case_alias(self) -> None:
        payload = core.decode_artifact(self.api.archives[100])
        report = payload["reports"][X]
        descriptor = report["fresh_binding"]
        context = fresh.status_context(descriptor)
        self.assertNotEqual(context, context.casefold())
        status = {
            "id": 100,
            "context": context,
            "state": "pending",
            "created_at": NOW.isoformat(),
            "target_url": f"https://github.com/{podman.PODMAN}/actions/runs/100",
            "creator": {"login": "github-actions[bot]"},
        }
        endpoint = f"commits/{X}/statuses?per_page=100"
        with (
            patch.dict(self.api.responses, {endpoint: [status]}),
            patch.object(
                core.time, "sleep", side_effect=AssertionError("exact HOLD requires no polling")
            ),
        ):
            code, stdout, stderr = self.wait()
        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(sum(line.startswith(subject.HOLD) for line in stdout.splitlines()), 1)
        for foreign in (
            context.casefold(),
            fresh.status_context(dict(descriptor, source_run_id=51)),
        ):
            with (
                self.subTest(context=foreign),
                patch.dict(self.api.responses, {endpoint: [dict(status, context=foreign)]}),
            ):
                self.assertIsNone(
                    core.candidate_receipt(
                        self.api,
                        X,
                        C,
                        "main",
                        NOW + timedelta(seconds=2),
                        expected_base_sha=B,
                        expected_binding=descriptor,
                        require_explicit_live_artifact=True,
                    )
                )

    def test_timeout_and_wrong_actual_candidate_cannot_emit_marker(self) -> None:
        result, raw, _ = self.wait(timeout=True)
        self.assertEqual(result, 1)
        self.assertNotIn(subject.HOLD, raw)
        result, raw, stderr = self.wait(candidate=N)
        self.assertEqual(result, 2)
        self.assertNotIn(subject.HOLD, raw)
        self.assertIn("actual job SHA/event differs", stderr)

    def test_malformed_optional_marker_preserves_the_active_wait_result(self) -> None:
        with zipfile.ZipFile(io.BytesIO(self.api.archives[100])) as sealed:
            state = json.loads(sealed.read(core.STATE_FILE))
        report = state["reports"][X]
        item = next(result for result in report["results"] if result["status"] == "waiting")
        item["evidence_at"] = None
        raw = archive(state, core.STATE_FILE)
        self.api.archives[100] = raw
        self.api.responses["actions/runs/100/artifacts?per_page=100"]["artifacts"][0].update(
            size_in_bytes=len(raw),
            digest="sha256:" + hashlib.sha256(raw).hexdigest(),
        )
        endpoint = f"commits/{X}/statuses?per_page=100"
        status = dict(
            self.api.responses[endpoint][0],
            id=100,
            state="pending",
            created_at=NOW.isoformat(),
            target_url=f"https://github.com/{podman.PODMAN}/actions/runs/100",
        )
        with patch.dict(self.api.responses, {endpoint: [status]}):
            self.assertEqual(self.wait(), (1, core.summary(report), ""))
            with patch.object(
                subject, "hold_marker", side_effect=OSError("optional marker failed")
            ):
                self.assertEqual(self.wait(), (1, core.summary(report), ""))
        self.record(801, 4, core.summary(report))
        with self.assertRaisesRegex(core.EligibilityError, "no unique proof marker"):
            self.prove()

    def test_independent_failure_selected_skip_and_unknown_provider_refuse(self) -> None:
        for endpoint, field, invalid in (
            ("actions/jobs/820", "conclusion", "failure"),
            ("actions/jobs/820", "conclusion", "skipped"),
            ("actions/jobs/803", "conclusion", "success"),
            ("check-runs/820", "app", {"id": 123, "slug": "github-actions"}),
            ("check-runs/801", "check_suite", {"id": 999}),
            ("actions/jobs/801", "run_attempt", 2),
        ):
            with self.subTest(endpoint=endpoint, invalid=invalid):
                with patch.dict(self.api.responses[endpoint], {field: invalid}):
                    with self.assertRaises(core.EligibilityError):
                        self.prove()
        with patch.dict(self.plan_report, {"native_conformance_selected": True}):
            self.record(800, 2, subject.PLAN + json.dumps(self.plan_report))
            with self.assertRaisesRegex(core.EligibilityError, "plan does not select"):
                self.prove()

    def test_old_marker_and_archive_controls(self) -> None:
        endpoint = "actions/jobs/801/steps/4/logs"
        raw = self.api.responses[endpoint]
        for wrong in (b"", raw + raw, raw.replace(b'"publisher_run":100', b'"publisher_run":101')):
            with self.subTest(wrong=wrong[:25]), patch.dict(self.api.responses, {endpoint: wrong}):
                with self.assertRaises(core.EligibilityError):
                    self.prove()
        artifact = self.api.responses["actions/runs/100/artifacts?per_page=100"]["artifacts"][0]
        for invalid in ({"expired": True}, {"digest": "sha256:" + "f" * 64}):
            with self.subTest(invalid=invalid), patch.dict(artifact, invalid):
                with self.assertRaises(core.EligibilityError):
                    self.prove()

    def test_gate_failure_cause_and_locator_event_base_need_exact_provenance(self) -> None:
        name = "actions/jobs/802/steps/1/logs"
        wrong_cause = self.api.responses[name].replace(
            b"selected lockfile-release-age", b"selected rust"
        )
        with patch.dict(self.api.responses, {name: wrong_cause}):
            with self.assertRaisesRegex(core.EligibilityError, "single selected age failure"):
                self.prove()
        self.api.set_hint(dict(self.api.locator, event_base_sha=B))
        with self.assertRaisesRegex(core.EligibilityError, "did not emit this exact selection"):
            self.prove()

    def test_age_diagnostic_alone_never_proves_missing_independent_receipts(self) -> None:
        baseline, quiet, diagnostic = self.execute_gate(self.needs, opt_in=False)
        self.assertEqual((baseline, quiet), (1, ""))
        self.assertEqual(self.execute_gate(self.needs)[2], diagnostic)
        endpoint = "actions/jobs/802/steps/1/logs"
        for output in (None, {}, {"candidate_sha": N}, {"candidate_sha": 1}):
            with self.subTest(output=output):
                needs = deepcopy(self.needs)
                needs["devcontainer-validation"]["outputs"] = output
                code, stdout, stderr = self.execute_gate(needs)
                self.assertEqual((code, stdout, stderr), (1, "", diagnostic))
                self.record(802, 1, stderr)
                with self.assertRaisesRegex(core.EligibilityError, "no unique proof marker"):
                    self.prove()
                needs["lockfile-release-age"]["result"] = "success"
                green_age_result, _, cause = self.execute_gate(needs)
                self.assertEqual(green_age_result, 1)
                self.assertRegex(cause.lower(), r"dev ?container")
        self.assertNotIn(subject.GATE, self.api.responses[endpoint].decode())

    def test_gate_independent_proof_binds_source_run_and_delivered_result(self) -> None:
        code, marker, diagnostic = self.execute_gate(self.needs)
        self.assertEqual(code, 1)
        for field, altered in (
            ("run_id", 51),
            ("plan_sha256", "d" * 64),
            ("image_candidate_sha", N),
            ("needs_results", {"validation-plan": "success"}),
            ("native_result", "success"),
        ):
            with self.subTest(field=field):
                evidence = json.loads(marker.removeprefix(subject.GATE))
                evidence[field] = altered
                self.record(802, 1, subject.GATE + json.dumps(evidence) + "\n" + diagnostic)
                with self.assertRaisesRegex(
                    core.EligibilityError, "independent outcomes or receipts differ"
                ):
                    self.prove()

    def test_latest_negative_or_wrong_mature_publisher_refuses(self) -> None:
        proof = self.prove()
        statuses = self.api.responses[f"commits/{X}/statuses?per_page=100"]
        for state in ("pending", "failure"):
            statuses.insert(0, dict(statuses[0], state=state))
            try:
                with self.assertRaisesRegex(core.EligibilityError, "latest status"):
                    subject.prove_ready(self.api, proof, THEN)
            finally:
                statuses.pop(0)
        with patch.dict(self.api.responses["actions/runs/101"], {"workflow_id": 1}):
            with self.assertRaisesRegex(core.EligibilityError, "trusted listener"):
                subject.prove_ready(self.api, proof, THEN)
        with patch.dict(
            self.api.responses["actions/runs/101/artifacts?per_page=100"]["artifacts"][0],
            {"expired": True},
        ):
            with self.assertRaises(core.EligibilityError):
                subject.prove_ready(self.api, proof, THEN)

    def resume(self, *, gate_visible: bool = False) -> dict[str, Any]:
        resumed = dict(
            self.original_run,
            run_attempt=2,
            status="in_progress",
            conclusion=None,
            triggering_actor={"id": 5001, "login": "allowed-fixture-app"},
        )
        self.api.responses["actions/runs/50"] = resumed
        self.api.responses["actions/runs/50/attempts/2"] = resumed
        self.add_job(resumed, 805, age.AGE_JOB, None)
        if gate_visible:
            self.add_job(resumed, 806, subject.GATE_JOB, None, pending="queued")
        return resumed

    def attribution(
        self, original: subject.OriginalHold, passed: subject.Publication, current: dict[str, Any]
    ) -> subject.DispatchAttribution:
        return subject.DispatchAttribution(
            podman.PODMAN,
            50,
            1,
            2,
            current["check_suite_id"],
            5001,
            subject.binding_key(original.binding, THEN),
            original.plan_sha256,
            original.gate_evidence_sha256,
            original.publication,
            passed,
            "b" * 64,
            frozenset((*SUCCESS_JOBS, subject.NATIVE_SKIP)),
        )

    def continue_run(self, **overrides: object) -> str:
        args: dict[str, Any] = dict(
            run_id=50,
            authority=C,
            now=THEN,
            actual_sha=X,
            checkout_sha=X,
            event_base=P,
            policy_sha=B,
            head_sha=H,
            inherited_plan=self.plan,
            dispatch=self.attribution,
            expected_grant_sha256="b" * 64,
        )
        args.update(overrides)
        return subject.verify_continuation(self.api, **args)

    def test_inactive_waiter_gate_seam_and_exact_attempt_failures(self) -> None:
        resumed = self.resume()
        token = self.continue_run()
        self.assertRegex(token, "^[a-f0-9]{64}$")
        for changed in (
            {"actual_sha": N, "checkout_sha": N},
            {"checkout_sha": N},
            {"event_base": B},
            {"policy_sha": P},
            {"head_sha": X},
            {"authority": P},
            {"dispatch": None},
            {"expected_grant_sha256": None},
            {"expected_grant_sha256": "c" * 64},
            {"dispatch": lambda *args: None},
            {"inherited_plan": {}},
        ):
            with self.subTest(changed=changed), self.assertRaises(core.EligibilityError):
                self.continue_run(**changed)
        with patch.dict(resumed, {"run_attempt": 3}):
            with self.assertRaises(core.EligibilityError):
                self.continue_run()
        self.add_job(resumed, 806, subject.GATE_JOB, None)
        for endpoint in ("actions/jobs/805", "check-runs/805"):
            self.api.responses[endpoint].update(status="completed", conclusion="success")
        self.api.responses["actions/jobs/805"]["steps"] = [
            {
                "name": subject.WAIT_STEP,
                "number": 2,
                "status": "completed",
                "conclusion": "success",
            }
        ]
        for endpoint in ("actions/jobs/806", "check-runs/806"):
            self.api.responses[endpoint]["status"] = "in_progress"
        self.record(805, 2, subject.CONTINUED + json.dumps({"sha256": token}))
        self.assertEqual(self.continue_run(waiter_output=token), token)
        with self.assertRaisesRegex(core.EligibilityError, "current waiter output"):
            self.continue_run(waiter_output="f" * 64)
        self.record(805, 2, subject.CONTINUED + json.dumps({"sha256": "f" * 64}))
        with self.assertRaisesRegex(core.EligibilityError, "current waiter output"):
            self.continue_run(waiter_output=token)

    def test_full_rerun_or_wrong_grant_and_late_negative_refuse(self) -> None:
        resumed = self.resume()
        with self.assertRaisesRegex(core.EligibilityError, "attributed exact grant"):
            self.continue_run(dispatch=lambda *args: replace(self.attribution(*args), actor_id=1))

        def new_negative(
            original: subject.OriginalHold, passed: subject.Publication, current: dict[str, Any]
        ) -> subject.DispatchAttribution:
            statuses = self.api.responses[f"commits/{X}/statuses?per_page=100"]
            statuses.insert(0, dict(statuses[0], state="pending"))
            return self.attribution(original, passed, current)

        with self.assertRaisesRegex(core.EligibilityError, "latest status"):
            self.continue_run(dispatch=new_negative)
        self.api.responses[f"commits/{X}/statuses?per_page=100"].pop(0)
        self.add_job(resumed, 818, fresh.PLAN_JOB, None)
        with self.assertRaisesRegex(core.EligibilityError, "failed-jobs-only"):
            self.continue_run()

    def test_final_graph_reads_can_revoke_ready_and_continued_evidence(self) -> None:
        proof = self.prove()
        statuses = self.api.responses[f"commits/{X}/statuses?per_page=100"]
        actual = subject.reprove_graph

        def inject_negative() -> None:
            statuses.insert(
                0,
                dict(statuses[0], context=statuses[0]["context"].upper(), state="failure", id=303),
            )

        def readiness(api: core.GitHub, original: fresh.Binding, now: datetime) -> None:
            actual(api, original, now)
            inject_negative()

        with patch.object(subject, "reprove_graph", side_effect=readiness):
            with self.assertRaisesRegex(core.EligibilityError, "latest status"):
                subject.prove_ready(self.api, proof, THEN)
        statuses.pop(0)
        self.resume()
        count = 0

        def continuation(api: core.GitHub, original: fresh.Binding, now: datetime) -> None:
            nonlocal count
            actual(api, original, now)
            count += 1
            if count == 3:
                inject_negative()

        with patch.object(subject, "reprove_graph", side_effect=continuation):
            with self.assertRaisesRegex(core.EligibilityError, "latest status"):
                self.continue_run()
        self.assertEqual(count, 3)

    def test_alternate_scope_ignores_negative_but_bad_scoped_metadata_refuses(self) -> None:
        proof = self.prove()
        statuses = self.api.responses[f"commits/{X}/statuses?per_page=100"]
        current = statuses[0]
        exact_publisher = "actions/runs/101/attempts/1"
        with patch.dict(self.api.responses[exact_publisher], {"run_attempt": 2}):
            with self.assertRaisesRegex(core.EligibilityError, "exact attempt disagrees"):
                subject.prove_ready(self.api, proof, THEN)
        statuses.insert(0, dict(current, context="Peer original run", state="failure", id=303))
        statuses.append(dict(current, state="failure", id=304, created_at=NOW.isoformat()))
        self.assertEqual(subject.prove_ready(self.api, proof, THEN).run_id, 101)
        for changed in (
            dict(current, state="failure", id=303),
            dict(current, created_at="missing"),
            dict(current, target_url="https://invalid.invalid"),
        ):
            with self.subTest(changed=changed):
                statuses[0] = changed
                with self.assertRaises(core.EligibilityError):
                    subject.prove_ready(self.api, proof, THEN)
        statuses[:] = [dict(current, context="Other caller")]
        with self.assertRaisesRegex(core.EligibilityError, "latest status"):
            subject.prove_ready(self.api, proof, THEN)
        statuses[:] = [current] * 100
        with self.assertRaisesRegex(core.EligibilityError, "latest status"):
            subject.prove_ready(self.api, proof, THEN)

    def test_case_equivalent_scoped_statuses_refuse_both_proofs(self) -> None:
        original = self.prove()
        self.resume()
        endpoint = f"commits/{X}/statuses?per_page=100"
        current = self.api.responses[endpoint][0]
        variant = dict(current, context=current["context"].upper(), id=201)
        with patch.dict(self.api.responses, {endpoint: [variant]}):
            self.assertEqual(subject.prove_ready(self.api, original, THEN).run_id, 101)
            self.assertRegex(self.continue_run(), r"^[a-f0-9]{64}$")
        later = (THEN + timedelta(seconds=1)).isoformat()
        now = THEN + timedelta(seconds=2)
        for state in ("pending", "failure", "error"):
            with (
                self.subTest(state=state),
                patch.dict(
                    self.api.responses,
                    {endpoint: [dict(variant, state=state, created_at=later), current]},
                ),
                patch(__name__ + ".THEN", now),
            ):
                with self.assertRaisesRegex(core.EligibilityError, "latest status"):
                    subject.prove_ready(self.api, original, now)
                with self.assertRaisesRegex(core.EligibilityError, "latest status"):
                    self.continue_run(now=now)
        for rows in (
            [current, dict(variant, state="failure")],
            [current, dict(variant, created_at=later)],
            [current, dict(variant, id=current["id"])],
            [current, dict(variant, state="unknown", created_at=NOW.isoformat())],
            [dict(variant, context=None), current],
            [current, dict(variant, target_url=None, created_at=NOW.isoformat())],
        ):
            with self.subTest(rows=rows), patch.dict(self.api.responses, {endpoint: rows}):
                with self.assertRaises(core.EligibilityError):
                    subject.prove_ready(self.api, original, now)
        with patch.dict(
            self.api.responses,
            {
                endpoint: [
                    dict(variant, state="failure", context=f"{variant['context']}0"),
                    current,
                ],
            },
        ):
            self.assertEqual(subject.prove_ready(self.api, original, THEN).run_id, 101)
            self.assertRegex(self.continue_run(), r"^[a-f0-9]{64}$")

    def test_current_roles_require_direct_job_and_app_phase_corroboration(self) -> None:
        resumed = self.resume()
        token = self.continue_run()
        self.add_job(resumed, 806, subject.GATE_JOB, None, pending="queued")
        self.assertEqual(self.continue_run(), token)
        for identifier, conflicting in (
            (805, {"status": "completed", "conclusion": "success"}),
            (805, {"status": "queued"}),
            (806, {"status": "in_progress"}),
            (806, {"status": "completed", "conclusion": "success"}),
        ):
            for endpoint in (f"actions/jobs/{identifier}", f"check-runs/{identifier}"):
                with self.subTest(endpoint=endpoint, conflicting=conflicting):
                    with patch.dict(
                        self.api.responses,
                        {endpoint: dict(self.api.responses[endpoint], **conflicting)},
                    ):
                        with self.assertRaisesRegex(
                            core.EligibilityError, "contradictory provider phase"
                        ):
                            self.continue_run()

        self.api.responses["actions/jobs/805"].update(
            status="completed",
            conclusion="success",
            steps=[
                {
                    "name": subject.WAIT_STEP,
                    "number": 2,
                    "status": "completed",
                    "conclusion": "success",
                }
            ],
        )
        self.api.responses["check-runs/805"].update(status="completed", conclusion="success")
        self.api.responses["actions/jobs/806"]["status"] = "in_progress"
        self.api.responses["check-runs/806"]["status"] = "in_progress"
        self.record(805, 2, subject.CONTINUED + json.dumps({"sha256": token}))
        self.assertEqual(self.continue_run(waiter_output=token), token)
        with patch.dict(
            self.api.responses,
            {
                "actions/jobs/806": dict(self.api.responses["actions/jobs/806"], check_suite_id=99),
            },
        ):
            with self.assertRaisesRegex(core.EligibilityError, "contradictory check suite"):
                self.continue_run(waiter_output=token)
        for endpoint in ("actions/jobs/806", "check-runs/806"):
            terminal = dict(self.api.responses[endpoint], status="completed", conclusion="success")
            with (
                self.subTest(endpoint=endpoint),
                patch.dict(self.api.responses, {endpoint: terminal}),
            ):
                with self.assertRaisesRegex(core.EligibilityError, "contradictory provider phase"):
                    self.continue_run(waiter_output=token)

    def test_unstarted_gate_step_views_must_corroborate_its_phase(self) -> None:
        resumed = self.resume()
        token = self.continue_run()
        self.add_job(resumed, 806, subject.GATE_JOB, None, pending="queued")
        inventory_endpoint = "actions/runs/50/attempts/2/jobs?per_page=100"
        job_endpoint = "actions/jobs/806"
        inventory = self.api.responses[inventory_endpoint]
        direct = self.api.responses[job_endpoint]
        queued_step = {
            "name": "Set up job",
            "number": 1,
            "status": "queued",
            "conclusion": None,
            "started_at": None,
            "completed_at": None,
        }
        starting = dict(direct, status="waiting", started_at=THEN.isoformat(), steps=[queued_step])
        with patch.dict(
            self.api.responses,
            {
                job_endpoint: starting,
                "check-runs/806": dict(
                    self.api.responses["check-runs/806"], status="pending", completed_at=None
                ),
            },
        ):
            self.assertEqual(self.continue_run(), token)

        for conflicting in (
            {"status": "in_progress"},
            {"status": "completed", "conclusion": "success", "completed_at": THEN.isoformat()},
            {"conclusion": "success"},
            {"started_at": THEN.isoformat()},
            {"completed_at": THEN.isoformat()},
            {"status": ["queued"]},
        ):
            changed = dict(direct, steps=[dict(queued_step, **conflicting)])
            for endpoint, observed in (
                (job_endpoint, changed),
                (inventory_endpoint, dict(inventory, jobs=[inventory["jobs"][0], changed])),
            ):
                with (
                    self.subTest(endpoint=endpoint, conflicting=conflicting),
                    patch.dict(self.api.responses, {endpoint: observed}),
                    self.assertRaisesRegex(
                        core.EligibilityError, "unstarted job has contradictory steps"
                    ),
                ):
                    self.continue_run()

    def test_check_completion_time_cannot_corroborate_active_waiter_or_gate(self) -> None:
        resumed = self.resume()
        self.add_job(resumed, 806, subject.GATE_JOB, None, pending="queued")
        token = self.continue_run()
        for identifier in (805, 806):
            endpoint = f"check-runs/{identifier}"
            check = self.api.responses[endpoint]
            with (
                self.subTest(identifier=identifier),
                patch.dict(
                    self.api.responses, {endpoint: dict(check, completed_at=THEN.isoformat())}
                ),
                self.assertRaisesRegex(
                    core.EligibilityError, "contradictory phase completion time"
                ),
            ):
                self.continue_run()
        waiter = self.api.responses["actions/jobs/805"]
        waiter.update(
            status="completed",
            conclusion="success",
            steps=[
                {
                    "name": subject.WAIT_STEP,
                    "number": 2,
                    "status": "completed",
                    "conclusion": "success",
                }
            ],
        )
        self.api.responses["check-runs/805"].update(
            status="completed", conclusion="success", completed_at=THEN.isoformat()
        )
        self.api.responses["actions/jobs/806"].update(
            status="in_progress",
            steps=[
                {"name": "Set up job", "number": 1, "status": "completed", "conclusion": "success"}
            ],
        )
        gate_check = self.api.responses["check-runs/806"]
        gate_check.update(status="in_progress", completed_at=None)
        self.record(805, 2, subject.CONTINUED + json.dumps({"sha256": token}))
        self.assertEqual(self.continue_run(waiter_output=token), token)
        with (
            patch.dict(gate_check, completed_at=THEN.isoformat()),
            self.assertRaisesRegex(core.EligibilityError, "contradictory phase completion time"),
        ):
            self.continue_run(waiter_output=token)

    def test_waiter_can_start_without_future_gate_and_gate_needs_terminal_waiter(self) -> None:
        resumed = self.resume()
        token = self.continue_run()
        self.assertNotIn("actions/jobs/806", self.api.responses)
        self.assertNotIn("check-runs/806", self.api.responses)
        self.add_job(resumed, 806, subject.GATE_JOB, None)
        with self.assertRaisesRegex(core.EligibilityError, "contradictory"):
            self.continue_run()
        waiter = self.api.responses["actions/jobs/805"]
        waiter.update(
            status="completed",
            conclusion="success",
            steps=[
                {
                    "name": subject.WAIT_STEP,
                    "number": 2,
                    "status": "completed",
                    "conclusion": "success",
                }
            ],
        )
        self.api.responses["check-runs/805"].update(status="completed", conclusion="success")
        self.record(805, 2, subject.CONTINUED + json.dumps({"sha256": token}))
        self.assertEqual(self.continue_run(waiter_output=token), token)
        for endpoint, changes in (
            ("actions/jobs/805", {"status": "in_progress", "conclusion": None}),
            ("check-runs/805", {"status": "in_progress", "conclusion": None}),
            ("check-runs/805", {"conclusion": "failure"}),
            ("actions/jobs/805", {"steps": []}),
            ("actions/jobs/805", {"run_attempt": 1}),
            ("check-runs/805", {"check_suite": {"id": 999}}),
        ):
            with self.subTest(endpoint=endpoint, changes=changes):
                exact = dict(self.api.responses[endpoint], **changes)
                with patch.dict(self.api.responses, {endpoint: exact}):
                    with self.assertRaises(core.EligibilityError):
                        self.continue_run(waiter_output=token)

    def test_gate_marker_read_cannot_hide_a_late_negative_or_archive_change(self) -> None:
        resumed = self.resume()
        token = self.continue_run()
        self.add_job(resumed, 806, subject.GATE_JOB, None)
        self.api.responses["actions/jobs/805"].update(
            status="completed",
            conclusion="success",
            steps=[
                {
                    "name": subject.WAIT_STEP,
                    "number": 2,
                    "status": "completed",
                    "conclusion": "success",
                }
            ],
        )
        self.api.responses["check-runs/805"].update(status="completed", conclusion="success")
        self.record(805, 2, subject.CONTINUED + json.dumps({"sha256": token}))
        actual = self.api.step_log
        statuses = self.api.responses[f"commits/{X}/statuses?per_page=100"]
        artifact = self.api.responses["actions/runs/101/artifacts?per_page=100"]["artifacts"][0]

        def logged(job: int, step: int) -> bytes:
            raw = actual(job, step)
            if job == 805:
                statuses.insert(
                    0,
                    dict(
                        statuses[0], context=statuses[0]["context"].upper(), state="failure", id=501
                    ),
                )
            return raw

        with patch.object(self.api, "step_log", side_effect=logged):
            with self.assertRaisesRegex(core.EligibilityError, "latest status"):
                self.continue_run(waiter_output=token)
        statuses.pop(0)
        actual_graph = subject.reprove_graph

        def changed_archive(api: core.GitHub, original: fresh.Binding, now: datetime) -> None:
            actual_graph(api, original, now)
            artifact["expired"] = True

        proof = self.prove()
        with patch.object(subject, "reprove_graph", side_effect=changed_archive):
            with self.assertRaisesRegex(core.EligibilityError, "passing publication changed"):
                subject.prove_ready(self.api, proof, THEN)

    def test_changed_protected_target_requires_separate_retained_proof(self) -> None:
        self.api.responses["git/ref/heads/main"]["object"]["sha"] = N
        with self.assertRaises(core.EligibilityError):
            self.prove()


class FreshGateClosure(unittest.TestCase):
    def test_cold_fresh_closure_requires_exact_wait_helper_bytes(self) -> None:
        paths = set((*recovery.READER_CLOSURE, *fresh.EXTRA_CLOSURE))
        files = {path: (podman.ROOT / path).read_bytes() for path in paths}
        helper = "automation/src/boxferry_ci/fresh_retry.py"
        for replacement, error, message in (
            (None, recovery.RecoveryRefused, "requires the regular tracked file"),
            (
                files[helper] + b"\n# different fresh wait helper\n",
                core.EligibilityError,
                "closure differs",
            ),
        ):
            with self.subTest(missing=replacement is None):
                api = podman.podman_fixture()
                canonical = API()
                changed = dict(files)
                if replacement is None:
                    del changed[helper]
                else:
                    changed[helper] = replacement
                canonical.files(C, changed)
                with patch.object(core, "GitHub", return_value=canonical):
                    with self.assertRaisesRegex(error, message):
                        fresh.canonical_closure(api, C)
                    self.assertIsNone(api._fresh_closure)
                    canonical.files(C, files)
                    fresh.canonical_closure(api, C)
                    self.assertEqual(api._fresh_closure, C)

    def test_retry_gate_sources_are_verified_even_after_normal_fresh_closure(self) -> None:
        canonical = API()
        api = podman.podman_fixture()
        paths = set((*recovery.READER_CLOSURE, *fresh.EXTRA_CLOSURE, *fresh.RETRY_GATE_CLOSURE))
        files = {path: (podman.ROOT / path).read_bytes() for path in paths}
        canonical.files(C, files)
        with patch.object(core, "GitHub", return_value=canonical):
            fresh.canonical_closure(api, C)
            fresh.canonical_closure(api, C, retry_gate=True)
            for helper in ("gate.py", "markdown.py"):
                path = f"automation/src/boxferry_ci/{helper}"
                for replacement in (None, files[path] + b"\n# different evidence rule\n"):
                    with self.subTest(helper=helper, replacement=replacement is not None):
                        changed = dict(files)
                        if replacement is None:
                            del changed[path]
                        else:
                            changed[path] = replacement
                        canonical.files(C, changed)
                        with self.assertRaises((core.EligibilityError, recovery.RecoveryRefused)):
                            fresh.canonical_closure(api, C, retry_gate=True)
