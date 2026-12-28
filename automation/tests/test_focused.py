"""Exact-tree profile and gate regressions using disposable private Git repositories."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
import venv
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml
from focused_fixtures import POLICY_INPUT, assembled_caller

from boxferry_ci.__main__ import main
from boxferry_ci.contracts import ContractError
from boxferry_ci.focused import validate_focused
from boxferry_ci.focused_launch import SLOTS, verify_slots
from boxferry_ci.focused_origin import REPOSITORY, REPOSITORY_ID
from boxferry_ci.planner import Comparison, make_plan
from boxferry_ci.policy import load_policy

SOURCE = Path(__file__).resolve().parents[2]
POLICY = "scripts/shared-validation-policy.json"
IGNORE = ".gitignore"
GUIDANCE = "AGENTS.md"
EVENTS = ("pull_request", "merge_group")
JOBS = {
    "canonical-artifact-integrity",
    "kubernetes-artifact-integrity",
    "compose-provider-integrity",
    "automation",
    "release-binaries",
    "rust",
    "msrv",
    "dependencies",
    "documentation",
    "release-metadata",
    "semver-release-type",
    "semver",
    "coverage",
    "migration-readiness",
    "lockfile-release-age",
    "devcontainer-validation",
}
LIGHT = {"documentation", "lockfile-release-age"}
PROSE = {"automation", "documentation", "lockfile-release-age"}
RUST = JOBS - {"documentation", "devcontainer-validation"}
IGNORE_TEXT = (SOURCE / IGNORE).read_bytes()
AGENT_TEXT = (SOURCE / GUIDANCE).read_bytes()
REFLOWED = AGENT_TEXT.replace(
    b"preserve unrelated work. Reserve", b"preserve unrelated work.\nReserve", 1
)
SAFE_IGNORE = IGNORE_TEXT + b"\n# Focused Git fixture\n/test-scratch/\n"


class FocusedCI(unittest.TestCase):
    def setUp(self) -> None:
        self.assertNotEqual(REFLOWED, AGENT_TEXT, "guidance fixture must exercise a real reflow")
        scratch = tempfile.TemporaryDirectory(prefix="boxferry-ci-profile-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "tested"
        self.root.mkdir()
        self.trusted = Path(scratch.name) / "trusted"
        self.out = Path(scratch.name) / "github-output"
        self.git("init", "-q", "--template=", "-b", "main")
        self.git("config", "user.name", "CI profile fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.write(POLICY, POLICY_INPUT.read_bytes())
        for path in (
            IGNORE,
            GUIDANCE,
            "docs/documentation-examples.toml",
            ".codex/config.toml",
            "templates/shared-ci.py",
            "docs/public/development/releases/index.md",
            "fixtures/conversion/document-route-matrix/variables.env",
            *(
                path.relative_to(SOURCE).as_posix()
                for path in (SOURCE / ".codex/agents").glob("*.toml")
            ),
        ):
            self.write(path, (SOURCE / path).read_bytes())
        self.write("crates/boxferry/src/lib.rs", b"fn fixture() {}\n")
        self.write("docs/public/guide.md", b"Plain prose.\n")
        self.write("docs/public/commands.md", b"```console\n$ boxferry --help\n```\n")
        self.write("sample-ignore.txt", b"/copied/\n")
        self.write("Cargo.toml", b"[workspace]\n")
        self.write(".github/workflows/ci.yml", b"name: Fixture\n")
        self.base = self.commit()
        self.git("clone", "-q", str(self.root), str(self.trusted))

    def git(self, *args: str) -> str:
        return subprocess.run(
            ("git", "-c", "core.hooksPath=/dev/null", *args),
            cwd=self.root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def write(self, name: str, data: bytes) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def commit(self) -> str:
        self.git("add", "--force", "--all")
        self.git("commit", "-qm", "fixture", "--allow-empty")
        return self.git("rev-parse", "HEAD")

    def start(self) -> None:
        self.git("checkout", "-q", "--detach", self.base)

    def replace_base(self) -> None:
        self.base = self.commit()
        self.git("-C", str(self.trusted), "fetch", "-q", str(self.root), self.base)

    def comparison(self, event: str, source: str, tree: str = "") -> Comparison:
        tested = self.git(
            "commit-tree",
            tree or f"{source}^{{tree}}",
            "-p",
            self.base,
            "-p",
            source,
            "-m",
            "test merge",
        )
        self.git("checkout", "-q", "--detach", tested)
        return Comparison(event, self.base, source if event == "pull_request" else tested, tested)

    def origin(self, comparison: Comparison, branch: str, fault: str = "") -> dict[str, str]:
        base, tested = comparison.base_sha, comparison.tested_sha
        source = "e" * 40 if comparison.event == "merge_group" else comparison.head_sha
        repo = {"full_name": REPOSITORY, "id": REPOSITORY_ID}
        head = {"ref": branch, "sha": "f" * 40 if fault == "stale source" else source, "repo": repo}
        pr = {
            "number": 17,
            "state": "open",
            "base": {"ref": "main", "sha": base, "repo": repo},
            "head": head,
        }
        locator = f"refs/heads/gh-readonly-queue/main/pr-17-{base}"
        event_path = self.root.parent / "event.json"
        env = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": comparison.event,
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_SHA": tested,
            "GITHUB_HEAD_REF": branch,
            "GITHUB_BASE_REF": "main",
            "GITHUB_REF": "refs/pull/17/merge",
            "BOXFERRY_CI_API_PURPOSE": "development",
            "GITHUB_STEP_SUMMARY": "",
        }
        payload = {"action": "synchronize", "number": 17, "repository": repo, "pull_request": pr}
        if comparison.event == "merge_group":
            payload = {
                "action": "checks_requested",
                "repository": repo,
                "merge_group": {
                    "base_ref": "refs/heads/main",
                    "base_sha": base,
                    "head_ref": locator,
                    "head_sha": "f" * 40 if fault == "event head" else tested,
                },
            }
            env["GITHUB_REF"] = locator
            if fault == "untrusted source claim":
                payload["pull_request"] = pr
        elif fault == "ref mismatch":
            env["GITHUB_HEAD_REF"] = "other"
        if fault == "published":
            env["BOXFERRY_CI_API_PURPOSE"] = "published"
        event_path.write_text(json.dumps(payload))
        return env

    def plan(self, comparison: Comparison, *, focused: bool = True) -> dict[str, object]:
        env = self.origin(comparison, "feature", "" if focused else "published")
        with patch.dict(os.environ, env):
            return make_plan(
                self.root,
                load_policy(self.trusted / POLICY),
                event=comparison.event,
                base_sha=comparison.base_sha,
                head_sha=comparison.head_sha,
                tested_sha=comparison.tested_sha,
                policy_sha=comparison.base_sha,
            )

    def assert_selection(self, plan: dict[str, object], profile: str, expected: set[str]) -> None:
        self.assertEqual(plan["schema"], 3)
        self.assertEqual(plan["profile"], profile)
        self.assertEqual(plan["profiles"], [profile])
        self.assertEqual(plan["jobs"], {job: job in expected for job in JOBS})

    def cli(
        self,
        command: str,
        comparison: Comparison,
        *extra: str,
        branch: str = "feature",
        fault: str = "",
    ) -> tuple[int, str]:
        argv = [
            "boxferry-ci",
            command,
            "--repository-root",
            str(self.root),
            "--config",
            str(self.trusted / POLICY),
            "--event",
            comparison.event,
            "--base-sha",
            comparison.base_sha,
            "--head-sha",
            comparison.head_sha,
            "--tested-sha",
            comparison.tested_sha,
            "--policy-sha",
            comparison.base_sha,
            *extra,
        ]
        stream = io.StringIO()
        env = self.origin(comparison, branch, fault)
        with (
            patch("sys.argv", argv),
            patch.dict(os.environ, env),
            patch(
                "boxferry_ci.eligibility.GitHub",
                side_effect=AssertionError("unapproved provider read"),
            ),
            redirect_stdout(stream),
            redirect_stderr(stream),
        ):
            return main(), stream.getvalue()

    def test_isolated_profiles_emit_existing_outputs_and_require_each_job(self) -> None:
        event = "pull_request"
        for path, data, profile in (
            (IGNORE, SAFE_IGNORE, "root-gitignore"),
            (GUIDANCE, REFLOWED, "agent-guidance"),
        ):
            with self.subTest(event=event, profile=profile):
                self.start()
                self.write(path, data)
                comparison = self.comparison(event, self.commit())
                self.out.unlink(missing_ok=True)
                code, diagnostic = self.cli("plan", comparison, "--github-output", str(self.out))
                self.assertEqual(code, 0, diagnostic)
                values = dict(line.split("=", 1) for line in self.out.read_text().splitlines())
                plan = json.loads(values.pop("plan"))
                self.assert_selection(plan, profile, LIGHT)
                self.assertEqual(values.pop("profile"), profile)
                self.assertEqual(
                    values,
                    {f"select_{job.replace('-', '_')}": str(job in LIGHT).lower() for job in JOBS},
                )
                validate_focused(self.root, comparison, profile)
                with patch("boxferry_ci.bootstrap.automation_identity") as identity:
                    code, diagnostic = self.cli(
                        "check-focused",
                        comparison,
                        "--automation-sha",
                        "a" * 40,
                        "--profile",
                        profile,
                    )
                    self.assertEqual(code, 0, diagnostic)
                    identity.assert_called_once_with(self.root, "a" * 40, allow_dirty_self=False)
                    wrong = "agent-guidance" if profile == "root-gitignore" else "root-gitignore"
                    code, diagnostic = self.cli(
                        "check-focused",
                        comparison,
                        "--automation-sha",
                        "a" * 40,
                        "--profile",
                        wrong,
                    )
                    self.assertEqual(code, 1)
                    self.assertIn("differs from the exact tested-tree plan", diagnostic)

                needs = {
                    job: {"result": "success" if job in LIGHT | {"validation-plan"} else "skipped"}
                    for job in JOBS | {"validation-plan"}
                }
                self.assertEqual(self.gate(comparison, plan, needs)[0], 0)
                for job in ("documentation", "lockfile-release-age", "validation-plan"):
                    for result in ("failure", "skipped", "cancelled", "missing"):
                        rejected = dict(needs)
                        if result == "missing":
                            del rejected[job]
                        else:
                            rejected[job] = {"result": result}
                        self.assertEqual(self.gate(comparison, plan, rejected)[0], 1, (job, result))
                forged = {
                    **plan,
                    "profile": "prose",
                    "profiles": ["prose"],
                    "jobs": {job: job in PROSE for job in JOBS},
                }
                needs["automation"] = {"result": "success"}
                code, diagnostic = self.gate(comparison, forged, needs)
                self.assertEqual(code, 1)
                self.assertIn("independent exact-candidate comparison", diagnostic)

    def gate(
        self,
        comparison: Comparison,
        plan: dict,
        needs: dict,
        *,
        branch: str = "feature",
        fault: str = "",
    ) -> tuple[int, str]:
        return self.cli(
            "gate",
            comparison,
            "--devcontainer-validation",
            "--plan-json",
            json.dumps(plan),
            "--needs-json",
            json.dumps(needs),
            branch=branch,
            fault=fault,
        )

    def test_release_and_unverified_origins_require_all_jobs(self) -> None:
        self.write(IGNORE, SAFE_IGNORE)
        candidate = self.commit()
        for event in EVENTS:
            comparison = self.comparison(event, candidate)
            outcome = {"result": "success", "outputs": {"candidate_sha": comparison.tested_sha}}
            needs = dict.fromkeys(JOBS | {"validation-plan"}, outcome)
            code, output = self.cli("plan", comparison)
            self.assertEqual(code, 0, output)
            baseline = json.loads(output)
            if event == "pull_request":
                self.assert_selection(baseline, "root-gitignore", LIGHT)
                reduced = baseline
                cases = [
                    ("Release-Plz-1", ""),
                    ("feature", "stale source"),
                    ("feature", "published"),
                    ("feature", "ref mismatch"),
                ]
            else:
                self.assert_selection(baseline, "full", JOBS)
                reduced = {
                    **baseline,
                    "profile": "root-gitignore",
                    "profiles": ["root-gitignore"],
                    "jobs": {job: job in LIGHT for job in JOBS},
                }
                cases = [
                    ("feature", ""),
                    ("release-plz-1", ""),
                    ("feature", "event head"),
                    ("feature", "untrusted source claim"),
                ]
                with patch("boxferry_ci.bootstrap.automation_identity"):
                    code, message = self.cli(
                        "check-focused",
                        comparison,
                        "--automation-sha",
                        "a" * 40,
                        "--profile",
                        "root-gitignore",
                    )
                self.assertEqual(code, 1, message)
                self.assertIn("differs from the exact tested-tree plan", message)
            for branch, fault in cases:
                with self.subTest(event=event, branch=branch, fault=fault):
                    code, output = self.cli("plan", comparison, branch=branch, fault=fault)
                    self.assertEqual(code, 0, output)
                    plan = json.loads(output)
                    self.assert_selection(plan, "full", JOBS)
                    self.assertEqual(
                        self.gate(comparison, plan, needs, branch=branch, fault=fault)[0], 0
                    )
                    code, message = self.gate(
                        comparison, reduced, needs, branch=branch, fault=fault
                    )
                    self.assertEqual(code, 1, message)
                    self.assertIn("independent exact-candidate comparison", message)
                    skipped = {**needs, "rust": {"result": "skipped"}}
                    self.assertEqual(
                        self.gate(comparison, plan, skipped, branch=branch, fault=fault)[0], 1
                    )

    def test_full_fallback_for_mixed_modes_and_unproven_guidance(self) -> None:
        scenarios = (
            {IGNORE: SAFE_IGNORE, "nested/.gitignore": b"/out/\n"},
            {"nested/.gitignore": b"/out/\n"},
            {IGNORE: SAFE_IGNORE, GUIDANCE: REFLOWED},
            {IGNORE: SAFE_IGNORE, "docs/public/guide.md": b"Mixed prose.\n"},
            {IGNORE: SAFE_IGNORE, "crates/boxferry/src/lib.rs": b"fn mixed() {}\n"},
            {IGNORE: SAFE_IGNORE, "Cargo.toml": b"[workspace]\nmembers = []\n"},
            {IGNORE: SAFE_IGNORE, ".github/workflows/ci.yml": b"name: Mixed\n"},
            {IGNORE: SAFE_IGNORE, POLICY: POLICY_INPUT.read_bytes() + b" "},
            {IGNORE: b"/copied/\n"},
            {IGNORE: b"nontext\x00inside\n"},
            {
                GUIDANCE: AGENT_TEXT.replace(
                    b"Git or GitHub writes", b"limits on Git or GitHub writes"
                )
            },
            {GUIDANCE: AGENT_TEXT + b"\n```sh\nboxferry --help\n```\n"},
            {GUIDANCE: AGENT_TEXT + b"\n<!-- extra instructions -->\n"},
            {GUIDANCE: REFLOWED, ".codex/config.toml": b"[agents]\nenabled = false\n"},
            {".codex/config.toml": b"[agents]\nenabled = false\n"},
            {},
        )
        for event in EVENTS:
            for index, files in enumerate(scenarios):
                with self.subTest(event=event, scenario=index):
                    self.start()
                    for path, data in files.items():
                        self.write(path, data)
                    comparison = self.comparison(event, self.commit())
                    plan = self.plan(comparison)
                    self.assert_selection(plan, "full", JOBS)

    def test_focus_requires_each_operation_and_the_genuine_waiter_on_both_events(self) -> None:
        from boxferry_ci.focused_launch import CALLER

        self.write(CALLER, assembled_caller().encode())
        self.replace_base()
        self.write(IGNORE, SAFE_IGNORE)
        source = self.commit()
        for event in EVENTS:
            with self.subTest(event=event):
                if event == "pull_request":
                    comparison = self.comparison(event, source)
                else:
                    tested = self.git(
                        "commit-tree", f"{source}^{{tree}}", "-p", self.base, "-m", "queue squash"
                    )
                    self.git("checkout", "-q", "--detach", tested)
                    comparison = Comparison(event, self.base, tested, tested)
                self.check_focused_dependencies(comparison, source)

    def check_focused_dependencies(self, comparison: Comparison, source: str) -> None:
        from boxferry_ci.focused_launch import CALLER, SLOTS

        tested = comparison.tested_sha
        env = self.origin(comparison, "feature")
        proof = {
            "schema": 1,
            "job_id": 55,
            "repository": REPOSITORY,
            "run_id": 39,
            "attempt": 1,
            "event": comparison.event,
            "ref": env["GITHUB_REF"],
            "number": 17,
            "branch": (
                "feature"
                if comparison.event == "pull_request"
                else env["GITHUB_REF"].removeprefix("refs/heads/")
            ),
            "source": source,
            "base": self.base,
            "tested": tested,
            "path": IGNORE,
            "implementation": "a" * 40,
            "base_tree": self.git("rev-parse", f"{self.base}^{{tree}}"),
            "tested_tree": self.git("rev-parse", f"{tested}^{{tree}}"),
            "caller_blob": self.git("rev-parse", f"{self.base}:{CALLER}"),
            "policy_blob": self.git("rev-parse", f"{self.base}:{POLICY}"),
        }

        def dependency(operation: str) -> dict:
            result = {**proof, "operation": operation, "slot": SLOTS[operation]}
            return {"result": "success", "outputs": {"observation": json.dumps(result)}}

        def gate_result(plan: dict, needs: dict) -> int:
            return self.cli(
                "gate",
                comparison,
                "--automation-sha",
                "a" * 40,
                "--devcontainer-validation",
                "--require-focused-observation",
                "--plan-json",
                json.dumps(plan),
                "--needs-json",
                json.dumps(needs),
            )[0]

        with (
            patch.dict(os.environ, {"GITHUB_RUN_ID": "39", "GITHUB_RUN_ATTEMPT": "1"}),
            patch("boxferry_ci.bootstrap.automation_identity"),
        ):
            code, output = self.cli(
                "plan",
                comparison,
                "--automation-sha",
                "a" * 40,
                "--focused-observation",
                json.dumps(dependency("plan")),
            )
            self.assertEqual(code, 0, output)
            plan = json.loads(output)
            self.assert_selection(plan, "root-gitignore", LIGHT)
            for operation, status in (("check", 0), ("plan", 1)):
                code, diagnostic = self.cli(
                    "check-focused",
                    comparison,
                    "--automation-sha",
                    "a" * 40,
                    "--profile",
                    "root-gitignore",
                    "--focused-observation",
                    json.dumps(dependency(operation)),
                )
                self.assertEqual(code, status, diagnostic)
            needs: dict[str, dict] = {
                job: {"result": "success" if job in LIGHT | {"validation-plan"} else "skipped"}
                for job in JOBS | {"validation-plan"}
            }
            self.assertEqual(gate_result(plan, needs), 1)
            needs[SLOTS["gate"]] = dependency("plan")
            self.assertEqual(gate_result(plan, needs), 1)
            needs[SLOTS["gate"]] = dependency("gate")
            self.assertEqual(gate_result(plan, needs), 1)
            receipt = {
                "candidate_sha": tested,
                "admission_implementation_sha": "a" * 40,
                "admission_status": "eligible",
                "admission_evidence_kind": "exact-A-service-receipt",
            }
            needs["lockfile-release-age"] = {"result": "success", "outputs": receipt}
            self.assertEqual(gate_result(plan, needs), 0)
            for key in receipt:
                wrong = {"result": "success", "outputs": {**receipt, key: "inert-mismatch"}}
                self.assertEqual(gate_result(plan, {**needs, "lockfile-release-age": wrong}), 1)
            for result in ("failure", "cancelled", "skipped"):
                self.assertEqual(
                    gate_result(plan, {**needs, "lockfile-release-age": {"result": result}}), 1
                )
            needs.pop("lockfile-release-age")
            self.assertEqual(gate_result(plan, needs), 1)

    def test_root_ignore_removals_mode_and_type_changes(self) -> None:
        for event in EVENTS:
            for kind in ("remove", "rename", "chmod", "symlink"):
                with self.subTest(event=event, kind=kind):
                    self.start()
                    path = self.root / IGNORE
                    if kind == "rename":
                        path.rename(self.root / "replacement.ignore")
                    elif kind == "chmod":
                        path.chmod(0o755)
                    else:
                        path.unlink()
                        if kind == "symlink":
                            path.symlink_to("sample-ignore.txt")
                    self.assert_selection(
                        self.plan(self.comparison(event, self.commit())), "full", JOBS
                    )

    def test_root_ignore_addition_or_copy_from_another_path_is_full(self) -> None:
        (self.root / IGNORE).unlink()
        self.replace_base()
        for event in EVENTS:
            for value in (SAFE_IGNORE, (self.root / "sample-ignore.txt").read_bytes()):
                self.start()
                self.write(IGNORE, value)
                self.assert_selection(
                    self.plan(self.comparison(event, self.commit())), "full", JOBS
                )

    def test_combined_tested_tree_and_unavailable_comparisons(self) -> None:
        for event in EVENTS:
            with self.subTest(event=event):
                self.start()
                self.write(IGNORE, SAFE_IGNORE)
                source = self.commit()
                self.write("Cargo.lock", b"# extra queued input\n")
                combined = self.commit()
                mixed = self.comparison(event, source, f"{combined}^{{tree}}")
                self.assert_selection(self.plan(mixed), "full", JOBS)
                with patch("boxferry_ci.planner.changes_between", return_value=[("M", (IGNORE,))]):
                    self.assert_selection(self.plan(mixed), "full", JOBS)
                comparison = self.comparison(event, source)
                self.assert_selection(self.plan(comparison, focused=False), "full", JOBS)
                with patch(
                    "boxferry_ci.planner._root_entries",
                    side_effect=ContractError("incomplete inventory"),
                ):
                    self.assert_selection(self.plan(comparison), "full", JOBS)
                self.git("checkout", "-q", "--detach", source)
                self.assert_selection(self.plan(comparison), "full", JOBS)
                if event == "pull_request":
                    # The head alone cannot prove the tested synthetic merge.
                    self.assert_selection(
                        self.plan(Comparison(event, self.base, source, source)), "full", JOBS
                    )
                else:
                    self.git("checkout", "-q", "--detach", comparison.tested_sha)
                    self.assert_selection(
                        self.plan(Comparison(event, self.base, source, comparison.tested_sha)),
                        "full",
                        JOBS,
                    )

    def test_focused_checks_read_committed_git_blobs(self) -> None:
        self.write(IGNORE, SAFE_IGNORE)
        comparison = self.comparison("pull_request", self.commit())
        self.write(IGNORE, b"*\n")
        self.assert_selection(self.plan(comparison), "root-gitignore", LIGHT)
        validate_focused(self.root, comparison, "root-gitignore")

    def test_guidance_checks_existing_word_budget_and_agent_toml(self) -> None:
        extra_words = b"\nExtra " + b"word " * 20 + b"here.\n"
        self.write(GUIDANCE, AGENT_TEXT + extra_words)
        self.replace_base()
        self.write(GUIDANCE, REFLOWED + extra_words)
        comparison = self.comparison("pull_request", self.commit())
        self.assert_selection(self.plan(comparison), "agent-guidance", LIGHT)
        with self.assertRaisesRegex(ContractError, "1,500-word budget"):
            validate_focused(self.root, comparison, "agent-guidance")

        self.start()
        self.write(GUIDANCE, AGENT_TEXT)
        self.write(".codex/config.toml", b"[agents]\nenabled = false\n")
        self.replace_base()
        self.write(GUIDANCE, REFLOWED)
        comparison = self.comparison("pull_request", self.commit())
        self.assert_selection(self.plan(comparison), "agent-guidance", LIGHT)
        with self.assertRaisesRegex(ContractError, "Codex project launch defaults"):
            validate_focused(self.root, comparison, "agent-guidance")

    def test_established_selections_and_full_events(self) -> None:
        cases = (
            ("docs/public/guide.md", b"New plain prose.\n", "prose", PROSE),
            (
                "docs/public/commands.md",
                b"```console\n$ boxferry --version\n```\n",
                "executable-docs",
                PROSE,
            ),
            (
                "crates/boxferry/src/lib.rs",
                b"fn tested() { assert!(true); }\n",
                "rust-source",
                RUST,
            ),
            ("Cargo.toml", b"[workspace]\nmembers = []\n", "full", JOBS),
            (".github/workflows/ci.yml", b"name: Changed\n", "full", JOBS),
        )
        for event in EVENTS:
            for path, data, profile, expected in cases:
                with self.subTest(event=event, path=path):
                    self.start()
                    self.write(path, data)
                    comparison = self.comparison(event, self.commit())
                    self.assert_selection(self.plan(comparison), profile, expected)
        self.start()
        self.write(IGNORE, SAFE_IGNORE)
        source = self.commit()
        for event in ("push", "workflow_dispatch", "workflow_call", "local"):
            self.assert_selection(
                self.plan(Comparison(event, self.base, source, source)), "full", JOBS
            )

    def test_real_ignore_controls_and_git_whitespace_refuse_breakage(self) -> None:
        changes = (
            (IGNORE_TEXT.replace(b"/tmp/\n", b"tmp/\n"), "rooted /tmp/"),
            (IGNORE_TEXT + b"\n**/tmp/\n", "examples/tmp"),
            (IGNORE_TEXT + b"\n!*.env\n", "examples/private.env"),
            (IGNORE_TEXT + b"\n*.rs\n", "crates/boxferry/src/lib.rs"),
            (
                IGNORE_TEXT + b"\n**/variables.env\n",
                "fixtures/conversion/document-route-matrix/variables.env",
            ),
            (IGNORE_TEXT + b"\n# Trailing whitespace \n", "Git whitespace check"),
        )
        for text, diagnostic in changes:
            with self.subTest(diagnostic=diagnostic):
                self.start()
                self.write(IGNORE, text)
                comparison = self.comparison("pull_request", self.commit())
                self.assert_selection(self.plan(comparison), "root-gitignore", LIGHT)
                with self.assertRaisesRegex(ContractError, diagnostic):
                    validate_focused(self.root, comparison, "root-gitignore")

    def test_workflow_uses_existing_job_and_independent_aggregate(self) -> None:
        raw = (SOURCE / ".github/workflows/ci.yml").read_text()
        workflow = yaml.safe_load(raw)
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        jobs = workflow["jobs"]
        observers = set(SLOTS.values())
        adopted = bool(set(jobs) & observers)
        self.assertEqual(
            set(jobs), JOBS | {"validation-plan", "pr-gate"} | (observers if adopted else set())
        )
        gate_needs = JOBS | {"validation-plan"}
        if adopted:
            gate_needs.add(SLOTS["gate"])
            pin = json.loads((SOURCE / ".github/automation.json").read_text())["revision"]
            verify_slots(raw, pin)
            self.assertEqual(jobs["validation-plan"]["needs"], SLOTS["plan"])
            self.assertEqual(jobs["documentation"]["needs"], ["validation-plan", SLOTS["check"]])
            self.assertEqual(set(jobs[SLOTS["gate"]]["needs"]), JOBS | {"validation-plan"})
        self.assertEqual(set(jobs["pr-gate"]["needs"]), gate_needs)
        self.assertEqual(jobs["pr-gate"]["name"], "Required CI")
        self.assertEqual(
            jobs["pr-gate"]["outputs"]["candidate_sha"], "${{ steps.result.outputs.candidate_sha }}"
        )
        self.assertEqual(jobs["lockfile-release-age"]["with"]["candidate_sha"], "${{ github.sha }}")
        self.assertTrue(jobs["lockfile-release-age"]["with"]["boxferry_admission_v2"])
        focused = any(
            step.get("name") == "Check the proven focused change"
            for step in jobs["documentation"]["steps"]
        )
        profiles = load_policy(SOURCE / POLICY).profile_jobs
        focused_profiles = {"root-gitignore", "agent-guidance"}
        self.assertEqual(focused_profiles & profiles.keys(), focused_profiles if focused else set())
        if not (adopted or focused):
            self.assertFalse(
                any(
                    "--focused-observation" in step.get("run", "")
                    for step in jobs["validation-plan"]["steps"]
                )
            )
            return
        for job, module in (
            ("validation-plan", "plan"),
            ("pr-gate", "gate"),
            ("documentation", "check-focused"),
        ):
            commands = [
                step
                for step in jobs[job]["steps"]
                if f"-m boxferry_ci {module}" in step.get("run", "")
            ]
            self.assertEqual(len(commands), 1)
            command = commands[0]
            self.assertEqual(command["working-directory"], "_automation/automation")
            self.assertIn(f"./.venv/bin/python -I -m boxferry_ci {module}", command["run"])
            for value in (command["run"], *command["env"].values(), *workflow["env"].values()):
                self.assertNotIn("github.token", value)
                self.assertNotIn("secrets.", value)
                self.assertNotIn("BOXFERRY_FOCUSED_TOKEN", value)
            setup = next(
                step
                for step in jobs[job]["steps"]
                if step.get("uses") == "./_automation/.github/actions/shared-python"
            )
            self.assertLess(jobs[job]["steps"].index(setup), jobs[job]["steps"].index(command))
            self.assertEqual(
                setup["env"],
                {
                    "UV_NO_CONFIG": "true",
                    "UV_PROJECT_ENVIRONMENT": "${{ github.workspace }}"
                    "/_automation/automation/.venv",
                },
            )
            for clause in (
                '--policy-sha "${BASE_SHA}"',
                '--tested-sha "${GITHUB_SHA}"',
                '--automation-sha "${AUTOMATION_SHA}"',
            ):
                self.assertIn(clause, command["run"])

    def test_isolated_launch_excludes_candidate_startup_paths(self) -> None:
        trusted = self.root.parent / "immutable" / "automation"
        trusted.mkdir(parents=True)
        interpreter = trusted / ".venv/bin/python"
        venv.EnvBuilder(with_pip=False).create(interpreter.parents[1])
        libraries = Path(
            subprocess.check_output(
                [interpreter, "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
                cwd=trusted,
                env={},
                text=True,
                timeout=10,
            ).strip()
        )
        (libraries / "launch_probe.py").write_text(
            "import json, os, sys\n"
            "print(json.dumps([os.getcwd(), sys.path, bool(sys.flags.isolated)]))\n"
        )
        self.write("launch_probe.py", b"# Inert candidate module with the same name\n")
        self.write("uv.toml", b"# Inert candidate configuration marker\n")
        env = {
            "PYTHONPATH": str(self.root),
            "PYTHONHOME": str(self.root),
            "UV_PROJECT_ENVIRONMENT": str(self.root),
        }
        cwd, paths, isolated = json.loads(
            subprocess.check_output(
                ["./.venv/bin/python", "-I", "-m", "launch_probe"],
                cwd=trusted,
                env=env,
                text=True,
                timeout=10,
            )
        )
        self.assertEqual(cwd, str(trusted))
        self.assertTrue(isolated)
        self.assertIn(str(libraries), paths)
        self.assertFalse(any(Path(path).is_relative_to(self.root) for path in paths))


if __name__ == "__main__":
    unittest.main()
