"""Offline contracts for the private KubernetesLens API route."""

from __future__ import annotations

import copy
import inspect
import json
import os
import signal
import subprocess
import sys
import tempfile
import tomllib
import unittest
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import FrameType
from typing import Any
from unittest.mock import patch

import yaml

from boxferry_ci import api_baselines as api
from boxferry_ci import cargo_tools, locked_semver
from boxferry_ci import locked_semver_inputs as inputs
from boxferry_ci.contracts import ContractError
from boxferry_ci.runner import Diagnostic, RunResult

type Trace = Callable[[FrameType, str, object], Trace]

ROOT = Path(__file__).resolve().parents[2]
BASE = "0b6b3474d8a3b84e4f29f7dc5480d471af2c0062"
HEAD = "a" * 40
HEALTHY = "b" * 40
AUTOMATION = "c" * 40
SUBJECT = api.Context("development", "pull_request", HEAD, BASE, AUTOMATION, inputs.REPOSITORY)


class PrivateModeTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.baseline = self.root / "baseline"
        self.baseline.mkdir()
        (self.baseline / "Cargo.toml").write_text("[package]")
        (self.baseline / "Cargo.lock").write_text("baseline fixture lock")

    def selection(self, context: api.Context, event: dict, channel: str = "1.98.1") -> dict:
        git = {
            ("rev-parse", "HEAD"): context.candidate,
            ("rev-parse", f"{context.policy}:{inputs.POLICY_PATH}"): inputs.POLICY_BLOB,
            ("ls-tree", "-r", "--name-only", "-z", BASE): "Cargo.lock\0Cargo.toml\0",
            ("ls-tree", "-r", "--name-only", "-z", HEALTHY): "Cargo.lock\0Cargo.toml\0",
        }

        def lookup(_root: Path, *argv: str) -> str:
            return git.get(argv, "")

        with (
            patch.object(api, "git", side_effect=lookup),
            patch.object(api, "git_history"),
            patch.object(api, "dirty", return_value=False),
            patch.object(
                api,
                "first_parent_history",
                return_value=[
                    HEAD,
                    BASE if context.event == "push" else context.policy,
                ],
            ),
            patch.object(api, "default_authority", return_value=("main", HEAD)),
            patch.object(api, "fingerprint", return_value="1" * 64),
            patch.object(api, "snapshot", return_value=nullcontext(self.baseline)),
            patch.object(api, "metadata", return_value={inputs.PACKAGE: {"version": "0.1.0"}}),
            patch.object(api, "registry_version", return_value="0.1.0"),
            patch.object(
                cargo_tools,
                "select",
                return_value=cargo_tools.Selection("cargo-semver-checks", "0.50.0", channel),
            ),
            patch.object(inputs, "verified") as check_lock,
        ):
            value = api.prepare(self.root, context, event, inputs.PACKAGE, "", False)
            if value["checks"][0].get("comparison_mode"):
                check_lock.assert_called_once_with(
                    self.baseline / "Cargo.lock", inputs.BASELINE_LOCK_SHA
                )
            else:
                check_lock.assert_not_called()
            return value["checks"][0]

    def test_exact_first_transition_and_local_use_private(self) -> None:
        for name, changes, event in (
            ("pull_request", {}, {"pull_request": {"base": {"sha": BASE}}}),
            ("merge_group", {}, {"merge_group": {"base_sha": BASE}}),
            (
                "push",
                {"policy": HEAD},
                {
                    "repository": {"default_branch": "main"},
                    "ref": "refs/heads/main",
                    "before": BASE,
                },
            ),
            ("local", {}, {}),
        ):
            with self.subTest(event=name):
                context = replace(SUBJECT, event=name, **changes)
                check = self.selection(context, event)
                self.assertEqual(check["comparison_mode"], inputs.MODE)
                self.assertEqual(check["baseline_rev"], BASE)

    def test_hosted_compiler_setup_precedes_prepare_for_the_exact_development_caller(self) -> None:
        workflow = yaml.safe_load((ROOT / ".github/workflows/shared-rust-semver.yml").read_text())
        job = workflow["jobs"]["check"]
        self.assertEqual(job["timeout-minutes"], 20)
        steps = job["steps"]
        positions = {step.get("id", step["name"]): index for index, step in enumerate(steps)}
        setup = positions["Prepare Rust for the reviewed KubernetesLens development comparison"]
        for earlier in ("source", "fresh-source", "Install the locked shared Python project"):
            self.assertLess(positions[earlier], setup)
        self.assertLess(setup, positions["baseline"])
        self.assertLess(positions["baseline"], positions["private_api"])
        step = steps[setup]
        self.assertEqual(step["env"]["RUSTUP_AUTO_INSTALL"], "0")
        self.assertEqual(
            step["if"],
            f"github.repository == '{inputs.REPOSITORY}' && "
            f"inputs.package == '{inputs.PACKAGE}' && "
            "inputs.api_purpose == 'development' && "
            f"inputs.config_path == '{inputs.POLICY_PATH}' && "
            "(inputs.release_type == '' || inputs.release_type == 'minor')",
        )
        self.assertEqual(
            steps[positions["private_api"]]["if"],
            "steps.baseline.outputs.comparison_mode == 'private-locked-git'",
        )
        self.assertEqual(sum("rustup toolchain install" in row.get("run", "") for row in steps), 1)

    def test_hosted_compiler_readiness_checks_each_tool_before_prepare(self) -> None:
        workflow = yaml.safe_load((ROOT / ".github/workflows/shared-rust-semver.yml").read_text())
        setup = next(
            step
            for step in workflow["jobs"]["check"]["steps"]
            if step["name"] == "Prepare Rust for the reviewed KubernetesLens development comparison"
        )
        channel = inputs.CHANNEL
        components = ("cargo", "rustc", "rustdoc")
        complete = dict.fromkeys(components, channel)
        scenarios = (
            ("warm", complete, complete, 0, False, None),
            ("linked-parent", complete, complete, 0, False, None),
            ("linked-rustdoc", complete, complete, 0, True, "rustdoc is linked"),
            ("cold", {}, complete, 0, True, None),
            ("repaired", {"cargo": channel, "rustc": channel}, complete, 0, True, None),
            ("warm-mislabelled", dict.fromkeys(components, f"{channel}0"), complete, 0, True, None),
            ("install-failed", {}, complete, 42, True, "Failed to install Rust"),
            ("still-incomplete", {}, {"cargo": channel, "rustc": channel}, 0, True, "rustdoc"),
            ("wrong-cargo", {}, complete | {"cargo": f"{channel}0"}, 0, True, "cargo"),
            ("wrong-rustc", {}, complete | {"rustc": f"{channel}-dev"}, 0, True, "rustc"),
            ("wrong-rustdoc", {}, complete | {"rustdoc": f"{channel}0"}, 0, True, "rustdoc"),
        )
        for label, before, after, install_status, expect_install, error in scenarios:
            with self.subTest(case=label):
                work = self.root / label
                bin_path = work / "bin"
                bin_path.mkdir(parents=True)
                for state, versions in (("before", before), ("after", after)):
                    directory = work / state
                    directory.mkdir()
                    for tool, release in versions.items():
                        program = directory / tool
                        program.write_text(
                            f"#!/bin/bash -e\n[[ $1 == --version ]]\necho '{tool} {release}'\n"
                        )
                        program.chmod(0o700)
                if label == "linked-parent":
                    toolchain = (work / "before").rename(work / "toolchain")
                    (work / "before").symlink_to(toolchain, target_is_directory=True)
                if label == "linked-rustdoc":
                    for state in ("before", "after"):
                        rustdoc = work / state / "rustdoc"
                        binary = rustdoc.rename(rustdoc.with_name("rustdoc-target"))
                        rustdoc.symlink_to(binary)
                uv = bin_path / "uv"
                uv.write_text('#!/bin/bash\ncat >/dev/null\nprintf "%s\\n" "$CHANNEL"\n')
                uv.chmod(0o700)
                rustup = bin_path / "rustup"
                rustup.write_text(
                    "#!/bin/bash\n"
                    "set -eu\n"
                    'test "$RUSTUP_AUTO_INSTALL" = 0\n'
                    'case "$*" in\n'
                    '  "which --toolchain $CHANNEL rustc")\n'
                    "    state=before; if [[ -f installed ]]; then state=after; fi\n"
                    '    test -x "$PWD/$state/rustc"\n'
                    '    printf "%s\\n" "$PWD/$state/rustc" ;;\n'
                    '  "toolchain install $CHANNEL --profile minimal")\n'
                    '    touch attempted; test "$INSTALL_STATUS" = 0; touch installed ;;\n'
                    "  *) exit 70 ;;\n"
                    "esac\n"
                )
                rustup.chmod(0o700)
                result = subprocess.run(
                    ["/bin/bash", "-c", setup["run"]],
                    cwd=work,
                    env={
                        **setup["env"],
                        "PATH": f"{bin_path}:{os.defpath}",
                        "CHANNEL": channel,
                        "INSTALL_STATUS": str(install_status),
                    },
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
                self.assertEqual((work / "attempted").exists(), expect_install)
                self.assertEqual(result.returncode == 0, error is None, result.stderr)
                if error is not None:
                    self.assertIn(error, result.stderr)
                    self.assertIn("before API prepare", result.stderr)

    def test_healthy_baseline_and_other_scope_keep_stock(self) -> None:
        for context, event in (
            (replace(SUBJECT, policy=HEALTHY), {"pull_request": {"base": {"sha": HEALTHY}}}),
            (
                replace(SUBJECT, repository="Strukturpiloten/boxferry"),
                {"pull_request": {"base": {"sha": BASE}}},
            ),
            (replace(SUBJECT, purpose="published"), {}),
        ):
            with self.subTest(context=context):
                check = self.selection(context, event, channel="1.100.1")
                self.assertNotIn("comparison_mode", check)
                self.assertEqual(
                    api.argv_for(self.root, check)[:3], ("cargo", "semver-checks", "check-release")
                )

    def test_reviewed_broken_baseline_rejects_compiler_transition(self) -> None:
        with self.assertRaisesRegex(ContractError, "requires minor and Rust"):
            self.selection(SUBJECT, {"pull_request": {"base": {"sha": BASE}}}, channel="1.100.1")

    def test_private_selection_cannot_use_ordinary_success_path(self) -> None:
        receipt = {"checks": [{"comparison_mode": inputs.MODE}]}
        with patch.object(cargo_tools, "verify") as stock:
            with self.assertRaisesRegex(ContractError, "own bound execution"):
                api.finish(self.root, receipt, self.root)
            stock.assert_not_called()

    def test_protected_policy_drift_stops_the_private_route(self) -> None:
        with patch.object(api, "git", return_value="0" * 40):
            with self.assertRaisesRegex(ContractError, "protected policy blob"):
                api.verify_private_policy(self.root, SUBJECT)

    def test_hosted_private_finish_binds_digest_and_preserves_output_contract(self) -> None:
        report = self.root / "selected.json"
        outputs = self.root / "outputs"
        evidence = {
            "context": {"candidate": HEAD},
            "checks": [{"comparison_mode": inputs.MODE}],
            "status": "selected",
        }
        argv = [
            "run-private",
            "--repository-root",
            str(self.root),
            "--report-json",
            str(report),
            "--github-output",
            str(outputs),
            "--selection-sha256",
            api.selection_digest(evidence),
        ]
        for code in (0, 100, 101):
            with self.subTest(exit=code):
                report.write_text(json.dumps(evidence))
                outputs.unlink(missing_ok=True)
                with (
                    patch.object(api, "execute_private", return_value=code) as private,
                    patch.object(cargo_tools, "verify") as stock,
                ):
                    self.assertEqual(api.main(argv), code)
                    private.assert_called_once()
                    stock.assert_not_called()
                if code == 0:
                    self.assertEqual(
                        outputs.read_text(), f"candidate_sha={HEAD}\npublished_api_candidate_sha=\n"
                    )
                else:
                    self.assertFalse(outputs.exists())
        report.write_text(json.dumps({**evidence, "status": "substituted"}))
        with patch.object(api, "execute_private") as private:
            self.assertEqual(api.main(argv), 101)
            private.assert_not_called()

    def test_local_api_development_uses_private_executor(self) -> None:
        evidence = {
            "context": {"candidate": HEAD},
            "checks": [{"comparison_mode": inputs.MODE}],
            "status": "selected",
        }
        with (
            patch.object(api, "automation_identity", return_value={"revision": AUTOMATION}),
            patch.object(api, "prepare", return_value=evidence),
            patch.object(api, "execute_private", return_value=0) as private,
            patch.object(cargo_tools, "verify") as stock,
        ):
            self.assertEqual(
                api.main(
                    [
                        "run",
                        "--repository-root",
                        str(self.root),
                        "--report-json",
                        str(self.root / "out.json"),
                        "--repository",
                        inputs.REPOSITORY,
                        "--candidate-sha",
                        HEAD,
                        "--event",
                        "local",
                        "--api-purpose",
                        "development",
                        "--package",
                        inputs.PACKAGE,
                    ]
                ),
                0,
            )
            private.assert_called_once_with(self.root, evidence)
            stock.assert_not_called()


class PrivatePublicationTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.report = self.root / "report.json"
        self.output = self.root / "output"
        self.selection = {"context": {"candidate": HEAD}}

    def publish(self) -> int:
        self.report.write_text(json.dumps(self.selection))
        return api.main(
            [
                "run-private",
                "--repository-root",
                str(self.root),
                "--report-json",
                str(self.report),
                "--github-output",
                str(self.output),
                "--selection-sha256",
                api.selection_digest(self.selection),
            ]
        )

    def test_receipt_commits_before_successful_output(self) -> None:
        real = api.os.replace

        def commit(source: Path, dest: Path) -> None:
            self.assertEqual(source.parent, dest.parent)
            if dest == self.output:
                self.assertEqual(json.loads(self.report.read_text())["status"], "success")
            real(source, dest)

        with (
            patch.object(api.os, "replace", side_effect=commit),
            patch.object(
                api,
                "execute_private",
                return_value=0,
            ),
        ):
            self.assertEqual(self.publish(), 0)
        self.assertIn(f"candidate_sha={HEAD}", self.output.read_text())

    def test_private_statuses_commit_complete_receipts(self) -> None:
        for code, state in ((0, "success"), (100, "api-break"), (101, "failure")):
            with self.subTest(code=code), patch.object(api, "execute_private", return_value=code):
                self.output.write_text("other=existing\n")
                self.assertEqual(self.publish(), code)
                result = json.loads(self.report.read_text())
                self.assertEqual(result["status"], state)
                self.assertEqual(result["private_comparison"]["exit"], code)
                keys = f"candidate_sha={HEAD}\npublished_api_candidate_sha=\n" if code == 0 else ""
                self.assertEqual(self.output.read_text(), "other=existing\n" + keys)
                self.assertFalse(list(self.root.glob(".report.json.*")))

    def test_report_fault_revokes_stale_success_and_leaves_no_temporary(self) -> None:
        self.report.write_text('{"status": "success"}')
        for where in ("fsync", "replace"):
            with (
                self.subTest(stage=where),
                patch.object(api.os, where, side_effect=OSError("private /tmp/detail")),
                patch.object(api, "execute_private", return_value=0),
            ):
                self.assertEqual(self.publish(), 101)
            self.assertFalse(self.output.exists())
            self.assertFalse(self.report.exists())
            self.assertFalse(list(self.root.glob(".report.json.*")))

    def test_destination_blocks_commit_before_success_output(self) -> None:
        def execute(_root: Path, _state: dict) -> int:
            self.report.mkdir()
            return 0

        with patch.object(api, "execute_private", side_effect=execute):
            self.assertEqual(self.publish(), 101)
        self.assertTrue(self.report.is_dir())
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".report.json.*")))

    def test_late_output_cancellation_revokes_the_one_success_output(self) -> None:
        self.output.write_text("other=existing\n")
        real = api.os.replace
        interrupted = False

        def commit(source: Path, dest: Path) -> None:
            nonlocal interrupted
            real(source, dest)
            if dest == self.output and not interrupted:
                interrupted = True
                raise api.RunCancelled("private /tmp/detail")

        with (
            patch.object(api.os, "replace", side_effect=commit),
            patch.object(
                api,
                "execute_private",
                return_value=0,
            ),
        ):
            self.assertEqual(self.publish(), 101)
        self.assertEqual(self.output.read_text(), "other=existing\n")
        self.assertEqual(
            json.loads(self.report.read_text())["private_comparison"],
            {
                "exit": 101,
                "failure_stage": "output",
            },
        )
        self.assertFalse(list(self.root.glob(".output.*")))

    def test_signal_immediately_after_publication_reaches_cli_rollback(self) -> None:
        original = api.PrivateRun.publish

        def interrupt(transaction: api.PrivateRun, candidate: str) -> None:
            original(transaction, candidate)
            self.assertIn(f"candidate_sha={HEAD}", self.output.read_text())
            signal.raise_signal(signal.SIGTERM)

        with (
            patch.object(api.PrivateRun, "publish", interrupt),
            patch.object(api, "execute_private", return_value=0),
        ):
            self.output.write_bytes(b"other=unchanged\r\n")
            self.assertEqual(self.publish(), 101)
        self.assert_rolled_back()

    def test_signal_after_transaction_return_and_terminal_commit(self) -> None:
        source, first = inspect.getsourcelines(api.main)
        boundary = first + next(
            offset
            for offset, line in enumerate(source)
            if line.strip() == "private.committed = status"
        )
        for line, expected in ((boundary, 101), (boundary + 1, 0)):
            with self.subTest(line=line), patch.object(api, "execute_private", return_value=0):
                self.output.write_bytes(b"other=unchanged\r\n")
                interrupted = False

                def trace(frame: FrameType, event: str, _value: object, at: int = line) -> Trace:
                    nonlocal interrupted
                    if (
                        frame.f_code is api.main.__code__
                        and event == "line"
                        and frame.f_lineno == at
                    ):
                        self.assertIn(f"candidate_sha={HEAD}", self.output.read_text())
                        interrupted = True
                        signal.raise_signal(signal.SIGINT)
                    return trace

                sys.settrace(trace)
                try:
                    self.assertEqual(self.publish(), expected)
                finally:
                    sys.settrace(None)
                self.assertTrue(interrupted)
                if expected == 101:
                    self.assert_rolled_back()
                else:
                    self.assertEqual(json.loads(self.report.read_text())["status"], "success")
                    self.assertIn(f"candidate_sha={HEAD}", self.output.read_text())

    def assert_rolled_back(self) -> None:
        self.assertEqual(self.output.read_bytes(), b"other=unchanged\r\n")
        result = json.loads(self.report.read_text())
        self.assertEqual(result["status"], "failure")
        self.assertEqual(result["private_comparison"], {"exit": 101, "failure_stage": "output"})

    def test_ordinary_cli_cancellation_retains_130_without_private_output(self) -> None:
        def cancel(_root: Path, *_args: object, **_kwargs: object) -> None:
            signal.raise_signal(signal.SIGTERM)

        with patch.object(api, "git", side_effect=cancel):
            status = api.main(
                [
                    "run",
                    "--repository-root",
                    str(self.root),
                    "--report-json",
                    str(self.report),
                    "--github-output",
                    str(self.output),
                ]
            )
        self.assertEqual(status, 130)
        self.assertEqual(json.loads(self.report.read_text()), {"status": "cancelled"})
        self.assertFalse(self.output.exists())

    def test_cancelled_and_failed_private_execution_discard_raw_details(self) -> None:
        for error, status, state in (
            (api.RunCancelled("private /tmp/build"), 130, "cancelled"),
            (OSError("internal subprocess cwd=/tmp/private"), 101, "failure"),
        ):
            with (
                self.subTest(status=status),
                patch.object(api, "execute_private", side_effect=error),
            ):
                self.report.write_text('{"status": "success"}')
                self.assertEqual(self.publish(), status)
                text = self.report.read_text()
                self.assertNotIn("/tmp/", text)
                self.assertEqual(json.loads(text)["status"], state)
                self.assertFalse(self.output.exists())


class PrivateScopeTests(unittest.TestCase):
    def test_policy_removes_to_exact_ordinary_product_policy(self) -> None:
        product = tomllib.loads((ROOT / "deny.toml").read_text())
        scoped = tomllib.loads((inputs.DATA / "deny.toml").read_text())
        rows = scoped["licenses"].pop("exceptions")
        self.assertEqual(product, scoped)
        self.assertEqual(
            {row["crate"]: row["allow"] for row in rows},
            {
                f"{name}@={version}": [license_id]
                for name, (version, license_id) in locked_semver.LICENSES.items()
            },
        )

    def test_approved_graph_rejects_literal_identity_and_feature_or_edge_drift(self) -> None:
        doc: dict[str, Any] = {
            "workspace_members": ["root"],
            "packages": [
                {"id": "root", "name": "cargo-semver-checks", "version": "0.50.0", "source": None},
                {
                    "id": "dep",
                    "name": "rustls-webpki",
                    "version": "0.103.16",
                    "source": inputs.REGISTRY,
                },
            ],
            "resolve": {
                "root": "root",
                "nodes": [
                    {
                        "id": "root",
                        "features": [],
                        "deps": [
                            {
                                "name": "webpki",
                                "pkg": "dep",
                                "dep_kinds": [{"kind": None, "target": None}],
                            },
                        ],
                    },
                    {"id": "dep", "features": ["std"], "deps": []},
                ],
            },
        }
        with patch.object(locked_semver, "GRAPH_SHA", locked_semver.graph_identity(doc)):
            self.assertEqual(locked_semver.verify_graph(doc), locked_semver.GRAPH_SHA)
            for index, key, new in (
                (0, "name", "unrelated"),
                (1, "version", "0.103.16+scope-control"),
                (1, "version", "0.103.17"),
                (1, "source", "registry+https://registry.invalid"),
            ):
                with self.subTest(key=key, new=new):
                    mutated = copy.deepcopy(doc)
                    mutated["packages"][index][key] = new
                    with self.assertRaisesRegex(ContractError, "graph drift"):
                        locked_semver.verify_graph(mutated)
            for field, value in (("features", ["changed"]), ("deps", [])):
                mutated = copy.deepcopy(doc)
                mutated["resolve"]["nodes"][0][field] = value
                with self.assertRaisesRegex(ContractError, "graph drift"):
                    locked_semver.verify_graph(mutated)


class NativeReceiptTests(unittest.TestCase):
    def test_published_build_receipt_refuses_changed_executable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tool = work / "tool"
            tool.mkdir()
            lock = tool / "Cargo.lock"
            lock.write_text("test lock")
            executable = work / "binary"
            executable.write_text("original executable")
            builds = {
                "binary": inputs.digest(executable),
                "source": locked_semver.tool_source(tool),
            }
            record = work / "build-receipt.json"
            record.write_text(json.dumps(builds))
            anchor = inputs.digest(record)
            build = locked_semver.Build(work, executable, {}, builds, anchor, {}, lock)
            with patch.object(inputs, "TOOL_LOCK_SHA", inputs.digest(lock)):
                build.verify()
                executable.write_text("changed executable")
                with self.assertRaisesRegex(ContractError, "input differs"):
                    build.verify()
                executable.write_text("original executable")
                record.write_text(json.dumps({**builds, "unexpected": True}))
                with self.assertRaisesRegex(ContractError, "input differs"):
                    build.verify()

    def test_native_statuses_propagate_without_stock_fallback(self) -> None:
        for code, output, want in (
            (0, "", 0),
            (100, "--- failure inherent_method_missing: pub method removed or renamed ---", 100),
            (101, 'for the requirement `serde = "=1.0.229"`\n  version 1.0.229 is yanked', 101),
            (8, "unrelated native error", 101),
        ):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                current = work / "current"
                binary = work / "private-binary"
                installed = locked_semver.Build(
                    work, binary, {}, {"compiler_versions": {}}, "a" * 64, {}, work
                )
                observed = RunResult(
                    "success" if code == 0 else "failed",
                    code,
                    "",
                    output + f"\n{current}",
                    1,
                    Diagnostic("test", "test", "test", "test", "test"),
                    (),
                )
                with (
                    patch.object(locked_semver.Build, "verify") as verify,
                    patch.object(locked_semver, "command", return_value=observed) as command,
                    patch.object(
                        locked_semver, "graph_readbacks", return_value={"graph": "ok"}
                    ) as graph,
                ):
                    receipt: dict = {}
                    self.assertEqual(
                        locked_semver.compare(installed, work / "base", current, receipt), want
                    )
                    self.assertEqual(receipt["raw_exit"], code)
                    self.assertEqual(verify.call_count, 2)
                    argv = command.call_args.args[2]
                    self.assertEqual(argv[0], str(binary))
                    self.assertIn("--baseline-lock-sha256", argv)
                    self.assertIn("--all-features", argv)
                    self.assertEqual("yanked_current" in receipt, code == 101)
                    self.assertEqual(graph.call_count, int(code in (0, 100)))
