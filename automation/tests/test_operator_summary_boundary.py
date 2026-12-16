"""Probe the CLI verdict and evidence boundaries with inert hosted inputs."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import test_fresh_binding as binding_fixtures
from test_eligibility import API, BASE, HEAD, IMPLEMENTATION, NOW, REPOSITORY, SOURCE
from test_fresh_binding import POLICY_PATH, REPO, B, C, P, X

from boxferry_ci import __main__ as cli
from boxferry_ci import eligibility as core
from boxferry_ci import fresh_binding as fresh
from boxferry_ci import retry_evidence
from boxferry_ci.policy import load_policy

ROOT = Path(__file__).resolve().parents[2]
SEED = ROOT / "automation/tests/fixtures/devcontainer_seed"
HOSTED = {
    "GH_TOKEN": "fixture",
    "GITHUB_EVENT_NAME": "pull_request",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_RUN_ID": "50",
    "GITHUB_REPOSITORY": REPOSITORY,
    "GITHUB_SHA": HEAD,
}


class SummaryBoundary(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.broken = self.root / "directory"
        self.broken.mkdir()

    def cli_result(
        self, argv: list[str], env: dict[str, str], entry: str = "ordinary"
    ) -> tuple[int, str, str]:
        output, error = io.StringIO(), io.StringIO()
        main = {"ordinary": core.main, "fresh": fresh.main, "gate": cli.main}[entry]
        with (
            patch.dict(os.environ, env, clear=True),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(error),
        ):
            status = main(argv)
        return status, output.getvalue(), error.getvalue()

    def aliases(self, output: Path) -> tuple[Path, ...]:
        symlink = output.with_suffix(".symlink")
        hardlink = output.with_suffix(".hardlink")
        subdir = output.with_suffix(".subdir")
        subdir.mkdir()
        symlink.symlink_to(output.name)
        hardlink.hardlink_to(output)
        return output, subdir / ".." / output.name, symlink, hardlink

    def ordinary(self, graph: dict[str, object], path: Path | None) -> tuple[int, str, str]:
        def replay(*_args: object, **kwargs: object) -> dict[str, object]:
            observe = kwargs.get("observe")
            if callable(observe):
                observe(core.VerifiedCandidateReceipt(graph, 22, 3, NOW))
            return graph

        args = [
            "wait",
            "--repository",
            REPOSITORY,
            "--candidate-sha",
            HEAD,
            "--expected-base-sha",
            BASE,
            "--implementation-revision",
            IMPLEMENTATION,
        ]
        if path is not None:
            args.extend(["--summary", str(path)])
        with (
            patch.object(core, "GitHub", return_value=API()),
            patch.object(core, "hosted_ordinary_context", return_value=None),
            patch.object(core, "wait_for_candidate", side_effect=replay),
        ):
            return self.cli_result(args, HOSTED)

    def test_waiter_console_marker_and_verdict_ignore_optional_human_output(self) -> None:
        passed: dict[str, object] = {
            "scope": "pull_request",
            "pull_request": 17,
            "candidate_sha": HEAD,
            "base_sha": BASE,
            "source_head_sha": SOURCE,
            "status": "pass",
            "results": [],
        }
        later = NOW + timedelta(seconds=2)
        hold: dict[str, object] = {
            **passed,
            "status": "waiting",
            "retry_at": later.isoformat(),
            "results": [
                {
                    "name": "autocfg",
                    "version": "1.5.2",
                    "status": "waiting",
                    "reason": "72-hour publication or artifact observation hold",
                    "age_evidence": "registry-publication",
                    "retry_eligible": True,
                    "retry_at": later.isoformat(),
                    "evidence_at": (later - timedelta(hours=72)).isoformat(),
                }
            ],
        }
        self.assertTrue(retry_evidence.age_only(hold, NOW))
        for index, (report, expected) in enumerate(
            (
                (passed, 0),
                (hold, 1),
                (core.receipt_timeout(HEAD, BASE, None), 1),
                ({**passed, "status": "failure"}, 1),
            )
        ):
            with self.subTest(index=index):
                first = self.ordinary(report, None)
                target = self.root / f"wait-{index}.md"
                self.assertEqual(self.ordinary(report, self.broken), first)
                self.assertEqual(self.ordinary(report, target), first)
                self.assertTrue(target.read_text())
                self.assertEqual(first[0], expected)
                if report is hold:
                    marker = first[1].removeprefix(core.summary(report)).rstrip()
                    self.assertTrue(marker.startswith(retry_evidence.HOLD_MARKER))
                    proof = json.loads(marker.removeprefix(retry_evidence.HOLD_MARKER))
                    self.assertEqual(proof["digest"], retry_evidence.report_digest(hold))
                else:
                    self.assertEqual(first[1], core.summary(report))
                self.assertEqual(first[2], "")
                with patch.object(
                    core, "wait_operator_summary", side_effect=RuntimeError("render")
                ):
                    self.assertEqual(self.ordinary(report, target), first)

    def test_unavailable_authoritative_context_still_returns_infrastructure_failure(self) -> None:
        args = [
            "wait",
            "--repository",
            REPOSITORY,
            "--candidate-sha",
            HEAD,
            "--expected-base-sha",
            BASE,
            "--implementation-revision",
            IMPLEMENTATION,
            "--summary",
            str(self.broken),
        ]
        with (
            patch.object(core, "GitHub", return_value=API()),
            patch.object(
                core,
                "hosted_ordinary_context",
                side_effect=core.EligibilityError("fixture transport failure"),
            ),
        ):
            status, stdout, stderr = self.cli_result(args, HOSTED)
        self.assertEqual(status, 2)
        self.assertEqual(
            stdout, "Dependency eligibility infrastructure failure: fixture transport failure\n"
        )
        self.assertEqual(stderr, "")

    def test_listener_archive_and_verdict_independent_of_human_output(self) -> None:
        output = self.root / "state.json"
        event = self.root / "event.json"
        event.write_text("{}")
        args = [
            "service",
            "--repository",
            REPOSITORY,
            "--implementation-revision",
            IMPLEMENTATION,
            "--event-name",
            "schedule",
            "--run-id",
            "22",
            "--run-attempt",
            "1",
            "--event-path",
            str(event),
            "--output",
            str(output),
        ]
        state: dict[str, object] = {
            "state_source": "initial",
            "reports": {},
            "infrastructure_errors": [],
        }

        def write_state(*_args: object, output: Path, **_kwargs: object) -> dict[str, object]:
            output.write_text(json.dumps(state))
            return state

        with (
            patch.object(core, "GitHub", return_value=API()),
            patch.object(core, "service", side_effect=write_state),
        ):
            first = self.cli_result(args, HOSTED)
            blob = output.read_bytes()
            self.assertEqual(first, (0, core.summary(state), ""))
            for path in (self.broken, self.root / "listener.md", *self.aliases(output)):
                self.assertEqual(self.cli_result([*args, "--summary", str(path)], HOSTED), first)
                self.assertEqual(output.read_bytes(), blob)
            with patch.object(core, "service_operator_summary", side_effect=RuntimeError("render")):
                self.assertEqual(
                    self.cli_result([*args, "--summary", str(self.root / "renderer.md")], HOSTED),
                    first,
                )

    def test_fresh_waiter_optional_summary_path(self) -> None:
        event = self.root / "fresh-event.json"
        event.write_text(json.dumps({"pull_request": {"number": 17, "base": {"sha": P}}}))
        env = {
            **HOSTED,
            "GITHUB_SHA": X,
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_EVENT_PATH": str(event),
        }
        args = [
            "wait",
            "--candidate-sha",
            X,
            "--automation-sha",
            C,
            "--policy-sha",
            B,
            "--config-path",
            POLICY_PATH,
        ]
        passed = {"status": "pass", "candidate_sha": X, "base_sha": B, "results": []}
        for target in (None, self.broken, self.root / "fresh.md"):
            fixture = binding_fixtures.FreshBinding()
            fixture.setUp()
            self.addCleanup(fixture.doCleanups)
            with (
                patch.object(core, "GitHub", return_value=fixture.api),
                patch.object(core, "wait_for_candidate", return_value=passed),
            ):
                target_env = {**env, "GITHUB_STEP_SUMMARY": str(target)} if target else env
                result = self.cli_result(args, target_env, entry="fresh")
            self.assertEqual(result, (0, core.summary(passed), ""))
            self.assertFalse(fixture.api.posts)

    def test_fresh_waiter_preserves_all_control_outputs_on_pass_and_refusal(self) -> None:
        event = self.root / "fresh-event.json"
        event.write_text(json.dumps({"pull_request": {"number": 17, "base": {"sha": P}}}))
        env = {
            **HOSTED,
            "GITHUB_SHA": X,
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_EVENT_PATH": str(event),
        }
        args = [
            "wait",
            "--candidate-sha",
            X,
            "--automation-sha",
            C,
            "--policy-sha",
            B,
            "--config-path",
            POLICY_PATH,
        ]
        outputs = []
        targets = [self.broken, self.root / "fresh-distinct.md"]
        for flag in ("github-output", "binding-output", "hint-output"):
            output = self.root / flag
            output.touch()
            outputs.append(output)
            targets.extend(self.aliases(output))
            args.extend(["--" + flag, str(output)])

        passed = {"status": "pass", "candidate_sha": X, "base_sha": B, "results": []}

        def replay(
            error: core.EligibilityError | None, target: Path | None
        ) -> tuple[tuple[int, str, str], list[bytes], list[str]]:
            for output in outputs:
                output.write_bytes(b"")
            api = binding_fixtures.Fixture()
            target_env = {**env, "GITHUB_STEP_SUMMARY": str(target)} if target else env
            with (
                patch.object(fresh, "datetime", **{"now.return_value": binding_fixtures.NOW}),
                patch.object(core, "GitHub", return_value=api),
                patch.object(core, "wait_for_candidate", return_value=passed, side_effect=error),
            ):
                result = self.cli_result(args, target_env, entry="fresh")
            self.assertFalse(api.posts)
            return result, [output.read_bytes() for output in outputs], api.reads

        refusal = core.EligibilityError("fixture authoritative receipt read failed")
        for error, expected in (
            (None, (0, core.summary(passed), "")),
            (refusal, (2, "", f"Fresh PR source binding refused: {refusal}\n")),
        ):
            plain = replay(error, None)
            self.assertEqual(plain[0], expected)
            self.assertIn(f"policy_sha={B}\n".encode(), plain[1][0])
            self.assertEqual(json.loads(plain[1][1])["candidate_sha"], X)
            self.assertEqual(json.loads(plain[1][2])["candidate_sha"], X)
            for target in targets:
                with self.subTest(error=error, target=target):
                    self.assertEqual(replay(error, target), plain)
        summary = (self.root / "fresh-distinct.md").read_text()
        self.assertIn("Dependency eligibility", summary)
        self.assertIn("Inspect the waiter log", summary)

    def gate(
        self,
        policy_path: Path,
        overrides: dict[str, str],
        target: Path | None,
        *,
        native: bool | None = None,
        report_path: Path | None = None,
        plan_overrides: dict[str, object] | None = None,
        devcontainer: bool = True,
    ) -> tuple[int, str, str]:
        policy = load_policy(policy_path)
        plan = {
            "schema": 3,
            "repository": policy.repository,
            "event": "pull_request",
            "base_sha": BASE,
            "head_sha": SOURCE,
            "tested_sha": HEAD,
            "profile": "full",
            "profiles": ["full"],
            "jobs": dict.fromkeys(policy.jobs, True),
            "reasons": ["full fixture"],
            "local_fingerprint": None,
        }
        keys = {"validation-plan", *policy.jobs}
        if devcontainer:
            keys.add("devcontainer-validation")
        if native is not None:
            keys.add("native-conformance")
        needs = {
            job: {"result": overrides.get(job, "success"), "outputs": {"candidate_sha": HEAD}}
            for job in keys
        }
        args = [
            "gate",
            "--repository-root",
            str(ROOT),
            "--config",
            str(policy_path),
            "--event",
            "pull_request",
            "--base-sha",
            BASE,
            "--head-sha",
            SOURCE,
            "--tested-sha",
            HEAD,
            "--plan-json",
            json.dumps({**plan, **(plan_overrides or {})}),
            "--needs-json",
            json.dumps(needs),
        ]
        if devcontainer:
            args.append("--devcontainer-validation")
        if report_path is not None:
            args.extend(["--report-json", str(report_path)])
        env = {
            **HOSTED,
            "GITHUB_REPOSITORY": policy.repository,
            "GITHUB_JOB": "pr-gate",
            "GITHUB_WORKFLOW_REF": (
                f"{policy.repository}/.github/workflows/ci.yml@refs/pull/17/merge"
            ),
        }
        if target is not None:
            env["GITHUB_STEP_SUMMARY"] = str(target)
        with (
            patch.object(cli, "_plan", return_value=plan),
            patch.object(cli, "_native_selection", return_value=native),
        ):
            return self.cli_result(args, env, entry="gate")

    def test_gate_proof_json_survives_broken_destination_and_renderer(self) -> None:
        policy = ROOT / "scripts/shared-validation-policy.json"
        for index, failure in enumerate(({}, {"lockfile-release-age": "failure"})):
            with self.subTest(failure=failure):
                plain = self.gate(policy, failure, None)
                target = self.root / f"gate-{index}.md"
                self.assertEqual(self.gate(policy, failure, self.broken), plain)
                self.assertEqual(self.gate(policy, failure, target), plain)
                self.assertTrue(target.read_text())
                with (
                    patch.object(cli, "_render_report_summary", side_effect=RuntimeError("report")),
                    patch.object(cli, "_render_gate_diagnostics", side_effect=RuntimeError("gate")),
                ):
                    self.assertEqual(self.gate(policy, failure, target), plain)
                if failure:
                    self.assertEqual(plain[0], 1)
                    self.assertEqual(
                        json.loads(plain[2])["cause"],
                        "selected lockfile-release-age concluded failure",
                    )
                else:
                    self.assertEqual(plain[0], 0)
                    self.assertEqual(json.loads(plain[1])["status"], "success")

    def test_gate_both_appenders_leave_aliased_failure_report_exact(self) -> None:
        policy = ROOT / "scripts/shared-validation-policy.json"
        failures = {"lockfile-release-age": "failure"}
        proof = self.root / "gate-proof.json"
        expected = self.gate(policy, failures, None, report_path=proof)
        exact = proof.read_bytes()
        self.assertEqual(json.loads(exact), json.loads(expected[2]))
        for target in self.aliases(proof):
            with self.subTest(target=target):
                self.assertEqual(self.gate(policy, failures, target, report_path=proof), expected)
                self.assertEqual(proof.read_bytes(), exact)

    def test_plan_summary_keeps_explicit_and_hosted_control_outputs(self) -> None:
        policy = ROOT / "scripts/shared-validation-policy.json"
        plan = {"profile": "full", "jobs": {"rust": True}}
        control = self.root / "control.txt"
        args = [
            "plan",
            "--repository-root",
            str(ROOT),
            "--config",
            str(policy),
            "--github-output",
            str(control),
        ]
        with (
            patch.object(cli, "_plan", return_value=plan),
            patch.object(cli, "_native_selection", return_value=None),
        ):
            expected = self.cli_result(args, HOSTED, entry="gate")
            output = control.read_bytes()
            self.assertEqual(expected[0], 0)
            for target in self.aliases(control):
                control.write_text("")
                self.assertEqual(
                    self.cli_result([*args, "--summary", str(target)], HOSTED, entry="gate"),
                    expected,
                )
                self.assertEqual(control.read_bytes(), output)
            other_control = self.root / "other-control.txt"
            for name in ("GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STATE"):
                with self.subTest(name=name):
                    other_control.write_text("protected control\n")
                    self.assertEqual(
                        self.cli_result(
                            args,
                            {
                                **HOSTED,
                                name: str(other_control),
                                "GITHUB_STEP_SUMMARY": str(other_control),
                            },
                            entry="gate",
                        ),
                        expected,
                    )
                    self.assertEqual(other_control.read_text(), "protected control\n")

    def test_seed_and_native_cofailures_leave_first_machine_cause_unchanged(self) -> None:
        for policy, native, jobs, first in (
            (
                SEED / "compose-lens-policy.json.txt",
                None,
                ("lockfile-release-age", "devcontainer-validation"),
                "lockfile-release-age",
            ),
            (
                SEED / "post-adoption-20261107/podman-lens-policy.json.txt",
                True,
                ("native-conformance", "rust", "lockfile-release-age"),
                "native-conformance",
            ),
        ):
            with self.subTest(first=first):
                target = self.root / f"{first}.md"
                failures = dict.fromkeys(jobs, "failure")
                actual = self.gate(policy, failures, target, native=native)
                self.assertEqual(actual, self.gate(policy, failures, self.broken, native=native))
                self.assertEqual(actual[0], 1)
                self.assertEqual(
                    json.loads(actual[2])["cause"], f"selected {first} concluded failure"
                )
                for job in jobs:
                    self.assertIn(f"Selected `{job}`: failure", target.read_text())

    def test_malformed_podman_needs_preserves_other_independent_outcomes(self) -> None:
        target = self.root / "incomplete.md"
        policy = SEED / "post-adoption-20261107/podman-lens-policy.json.txt"
        status, _, error = self.gate(
            policy,
            {
                "native-conformance": "failure",
                "rust": "failure",
                "dependencies": "failure",
                "lockfile-release-age": "failure",
                "msrv": "UNTRUSTED",
            },
            target,
            native=True,
        )
        self.assertEqual(status, 1)
        self.assertEqual(
            json.loads(error)["cause"], "selected native-conformance concluded failure"
        )
        text = target.read_text()
        for job in ("native-conformance", "rust", "dependencies", "lockfile-release-age"):
            self.assertIn(f"Selected `{job}`: failure", text)
        self.assertIn("Selected `api`: success", text)
        self.assertIn("Other selected outcomes could not be established", text)
        self.assertNotIn("UNTRUSTED", text)

    def test_partial_outcomes_require_proven_plan_and_never_approve_the_gate(self) -> None:
        target = self.root / "base-gate.md"
        policy = ROOT / "scripts/shared-validation-policy.json"
        needs = {"rust": "failure", "msrv": "unknown"}
        status, _, error = self.gate(policy, needs, target, devcontainer=False)
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(error)["cause"], "msrv has a missing or unknown result")
        self.assertIn("Selected `rust`: failure", target.read_text())
        target.unlink()
        status, _, error = self.gate(
            policy,
            needs,
            target,
            devcontainer=False,
            plan_overrides={"base_sha": SOURCE},
        )
        self.assertEqual(status, 1)
        self.assertEqual(
            json.loads(error)["cause"], "validation plan is not bound to the exact base_sha"
        )
        self.assertNotIn("Selected `rust`", target.read_text())
