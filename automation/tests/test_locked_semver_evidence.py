"""Offline application tests with native-shaped private API receipt fixtures."""

from __future__ import annotations

import json
import tempfile
import tomllib
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

from boxferry_ci import locked_semver
from boxferry_ci import locked_semver_evidence as native
from boxferry_ci import locked_semver_inputs as inputs
from boxferry_ci.contracts import ContractError
from boxferry_ci.runner import Diagnostic, RunResult

BRANCH = "artifacts/kubernetes_lens/inherent_method_missing/0"
RUN = "run-Abc123"
PACKAGE = inputs.PACKAGE
VERSIONS = {"cargo": "cargo 1.98.1 (fixture)", "rustc": "rustc 1.98.1 (fixture)"}
SOURCE = f'[package]\nname = "{PACKAGE}"\nversion = "0.1.0"\n[features]\n'
LOCK = f'version = 4\n\n[[package]]\nname = "{PACKAGE}"\nversion = "0.1.0"\n'.encode()


def put(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def line(prefix: str, value: dict) -> str:
    return prefix + json.dumps(value)


class NativeEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.baseline, self.candidate = self.work / "base", self.work / "current"
        self.target = self.work / "compare-target"
        self.scoped = self.target / "semver-checks"
        self.root = self.scoped / "semver-checks/witnesses"
        self.baseline_manifest = self.scoped / "local-baseline/Cargo.toml"
        self.current_manifest = self.scoped / "local-current/Cargo.toml"
        mock = patch.object(inputs, "BASELINE_LOCK_SHA", native.sha(LOCK))
        mock.start()
        self.addCleanup(mock.stop)
        for folder in (self.baseline, self.candidate):
            put(folder / "Cargo.toml", SOURCE + "supervised-renderer = []\n")
        put(self.baseline / "Cargo.lock", LOCK.decode())
        self.placeholder(self.baseline_manifest, self.baseline, "supervised-renderer", locked=True)
        self.placeholder(self.current_manifest, self.candidate, "supervised-renderer")
        self.row = self.readback("placeholder", self.baseline_manifest)
        put(self.baseline_manifest.with_name(native.READBACK_NAME), json.dumps(self.row))
        self.witness_baseline = self.root / "tmp" / RUN / BRANCH / "baseline.rs"
        self.witness_current = self.witness_baseline.with_name("current.rs")
        self.witness = self.readback("baseline", self.witness_baseline)
        self.log = [line(native.READBACK, self.row)]

    def placeholder(self, path: Path, source: Path, *features: str, locked: bool = False) -> None:
        workspace = 'resolver = "3"\n' if locked else ""
        put(
            path,
            '[package]\nname = "placeholder"\nversion = "0.0.0"\n'
            f"[workspace]\n{workspace}[dependencies.{PACKAGE}]\n"
            f'path = "{source}"\nfeatures = {json.dumps(features)}\n',
        )
        put(path.with_name("Cargo.lock"), native.projection(LOCK, "placeholder").decode())

    def readback(self, context: str, manifest: Path) -> dict[str, str]:
        return {
            "manifest": str(manifest),
            "context": context,
            "target": inputs.TARGET,
            "original": native.sha(LOCK),
            "derived": native.sha(native.projection(LOCK, context)),
            "graph": "a" * 64,
            "target_graph": "b" * 64,
        }

    def compiler_rejection(self) -> str:
        current = self.witness_current
        return line(
            native.REJECTION,
            {
                "reason": "compiler-message",
                "package_id": f"path+{current.as_uri()}#current@0.0.0",
                "manifest_path": str(current),
                "target": {"src_path": str(current)},
                "message": {
                    "level": "error",
                    "code": {"code": "E0425"},
                    "spans": [{"is_primary": True, "file_name": "current.rs"}],
                },
            },
        )

    def run_result(self, status: int) -> RunResult:
        return RunResult(
            "success" if status == 0 else "failed",
            status,
            "",
            "\n".join(self.log),
            1,
            Diagnostic("test", "test", "test", "test", "test"),
            (),
        )

    def metadata(self, manifest: Path) -> dict:
        self.assertEqual(manifest, self.current_manifest)
        candidate = self.candidate / "Cargo.toml"
        workspace = tomllib.loads(manifest.read_text())
        selected = workspace["dependencies"][PACKAGE]["features"]
        return {
            "version": 1,
            "workspace_root": str(manifest.parent),
            "workspace_members": ["root"],
            "target_directory": str(self.target),
            "packages": [
                {
                    "id": "root",
                    "name": "placeholder",
                    "version": "0.0.0",
                    "source": None,
                    "manifest_path": str(manifest),
                },
                {
                    "id": "candidate",
                    "name": PACKAGE,
                    "version": "0.1.0",
                    "source": None,
                    "manifest_path": str(candidate),
                },
            ],
            "resolve": {
                "root": "root",
                "nodes": [
                    {
                        "id": "root",
                        "features": [],
                        "dependencies": ["candidate"],
                        "deps": [self.edge(PACKAGE.replace("-", "_"), "candidate")],
                    },
                    {"id": "candidate", "features": selected, "dependencies": [], "deps": []},
                ],
            },
        }

    @staticmethod
    def edge(name: str, package: str, target: str | None = None) -> dict:
        return {"name": name, "pkg": package, "dep_kinds": [{"kind": None, "target": target}]}

    def read(self, status: int = 0, metadata: Callable[[Path], dict] | None = None) -> dict:
        return native.graph_readbacks(
            self.run_result(status),
            self.target,
            self.baseline,
            self.candidate,
            VERSIONS,
            metadata or self.metadata,
            self.work / "compare-cargo-home",
        )

    def compare(self, lint: str) -> tuple[int, dict]:
        comparator = locked_semver.Build(
            self.work,
            self.work / "unexecuted",
            {},
            {"compiler_versions": VERSIONS},
            "f" * 64,
            {},
            self.work,
        )
        self.log.append(f"--- failure {lint}: expected fixture ---")
        receipt: dict = {}
        resolved = self.run_result(0)
        resolved = RunResult(
            resolved.status,
            resolved.returncode,
            json.dumps(self.metadata(self.current_manifest)),
            "",
            1,
            resolved.diagnostic,
            (),
        )
        with (
            patch.object(locked_semver.Build, "verify"),
            patch.object(
                locked_semver, "command", side_effect=[self.run_result(100), resolved]
            ) as run,
        ):
            status = locked_semver.compare(comparator, self.baseline, self.candidate, receipt)
        initial, readback = run.call_args_list
        self.assertNotIn("--locked", initial.args[2])
        self.assertEqual(initial.args[1], readback.args[1])
        self.assertEqual(readback.args[0], self.current_manifest.parent)
        self.assertEqual(readback.kwargs["timeout"], 60)
        self.assertEqual(
            readback.args[2],
            (
                "cargo",
                "metadata",
                "--offline",
                "--locked",
                "--format-version",
                "1",
                "--filter-platform",
                inputs.TARGET,
                "--manifest-path",
                str(self.current_manifest),
            ),
        )
        return status, receipt

    def bundle(self) -> tuple[Path, Path]:
        run = self.root / "run-results" / RUN
        files = run / BRANCH
        meta = {
            "format_version": 1,
            "run_id": RUN[4:],
            "crate_name": PACKAGE,
            "artifact_root": "artifacts",
            "internal_rust_version": inputs.CHANNEL,
            "internal_cargo_version": VERSIONS["cargo"],
            "internal_rustc_version": VERSIONS["rustc"],
            "confirmed_breaking": 0,
            "not_confirmed_by_witness": 1,
            "consistency_check_mismatches": 0,
            "consistency_check_errors": 0,
            "required_witness_errors": 0,
        }
        entry = {
            "crate_name": PACKAGE,
            "lint_id": "inherent_method_missing",
            "purpose": "required_for_correctness",
            "status": "not_confirmed_by_witness",
            "artifact_dir": BRANCH,
            "build_target": inputs.TARGET,
            "baseline_exit_code": 0,
            "current_exit_code": 0,
        }
        for field, name in (
            ("witness_path", "witness.rs"),
            ("baseline_path", "baseline.rs"),
            ("current_path", "current.rs"),
            ("query_result_path", "query-result.toml"),
            ("baseline_stdout_path", "baseline.stdout.txt"),
            ("baseline_stderr_path", "baseline.stderr.txt"),
            ("current_stdout_path", "current.stdout.txt"),
            ("current_stderr_path", "current.stderr.txt"),
            ("baseline_lockfile_path", "baseline-lockfile/Cargo.lock"),
        ):
            entry[field] = f"{BRANCH}/{name}"
            put(files / name, "")
        for name, folder in (("current", self.candidate), ("baseline", self.baseline)):
            put(
                files / f"{name}.rs",
                "#!/usr/bin/env cargo\n---\n"
                f'[dependencies.subject]\npackage = "{PACKAGE}"\npath = "{folder}"\n---\n',
            )
        query = {
            "crate_name": PACKAGE,
            "lint_id": entry["lint_id"],
            "purpose": entry["purpose"],
            "result_index": 0,
        }
        put(
            files / "query-result.toml",
            "\n".join(f"{key} = {json.dumps(value)}" for key, value in query.items()),
        )
        put(files / "baseline-lockfile/Cargo.lock", native.projection(LOCK, "baseline").decode())
        put(files / f"baseline-lockfile/{native.READBACK_NAME}", json.dumps(self.witness))
        put(files / "current.cargo.jsonl", '{"reason":"build-finished","success":true}\n')
        put(files / "current.cargo.stderr", "")
        put(
            run / "manifest.toml",
            "\n".join(f"{key} = {json.dumps(value)}" for key, value in meta.items())
            + "\n[[artifacts]]\n"
            + "\n".join(f"{key} = {json.dumps(value)}" for key, value in entry.items()),
        )
        self.log.extend((line(native.READBACK, self.witness), native.RETAINED + str(run)))
        return run, files

    def test_feature_removal_is_a_native_break(self) -> None:
        put(self.candidate / "Cargo.toml", SOURCE)
        self.placeholder(self.current_manifest, self.candidate)
        exit_code, receipt = self.compare("feature_missing")
        self.assertEqual(exit_code, 100)
        self.assertEqual(receipt["lints"], ["feature_missing"])
        self.assertEqual(
            receipt["current_projection"],
            inputs.digest(self.current_manifest.with_name("Cargo.lock")),
        )

    def test_method_removal_with_no_executable_witness_is_a_native_break(self) -> None:
        exit_code, receipt = self.compare("inherent_method_missing")
        self.assertEqual(exit_code, 100)
        self.assertEqual(receipt["locked_witness_readbacks"], 0)

    def test_clean_has_matched_placeholders_and_no_witnesses(self) -> None:
        actual = self.read()
        self.assertEqual(actual["baseline_projection"], self.row["derived"])
        self.assertEqual(
            actual["current_projection"],
            inputs.digest(self.current_manifest.with_name("Cargo.lock")),
        )
        self.assertEqual(actual["locked_witness_readbacks"], 0)

    def test_current_features_and_graph_must_match_candidate(self) -> None:
        put(
            self.candidate / "Cargo.toml",
            SOURCE + 'kept = ["dep:renamed"]\n'
            "[dependencies.renamed]\noptional = true\n"
            "[target.\"cfg(target_os = 'linux')\".dependencies.implicit]\noptional = true\n",
        )
        self.placeholder(self.current_manifest, self.candidate, "kept", "implicit")
        self.read()
        for features in (("kept",), ("kept", "renamed", "implicit"), ("supervised-renderer",)):
            with self.subTest(features=features):
                self.placeholder(self.current_manifest, self.candidate, *features)
                with self.assertRaisesRegex(ContractError, "placeholder features differ"):
                    self.read(100)
        self.placeholder(self.current_manifest, self.candidate, "kept", "implicit")
        put(self.current_manifest.with_name("Cargo.lock"), LOCK.decode())
        with self.assertRaisesRegex(ContractError, "fresh current lock does not bind"):
            self.read()

    def test_current_activated_edges_versions_and_archive_checksums(self) -> None:
        linux = 'cfg(target_os = "linux")'
        put(
            self.candidate / "Cargo.toml",
            SOURCE + 'supervised-renderer = ["dep:close_fds"]\n'
            '[dependencies]\nbase64 = "=0.22.1"\n'
            f"[target.'{linux}'.dependencies]\n"
            'close_fds = { version = "=0.3.2", optional = true }\n',
        )
        selected = self.current_manifest.with_name("Cargo.lock")
        raw = selected.read_text().replace(
            f'name = "{PACKAGE}"\nversion = "0.1.0"\n',
            f'name = "{PACKAGE}"\nversion = "0.1.0"\ndependencies = ["base64", "close_fds"]\n',
        )
        packages = (("base64", "0.22.1"), ("close_fds", "0.3.2"))
        rows = {}
        for name, version in packages:
            archive = f"{name}-{version}"
            contents = f"fixture archive {archive}"
            put(self.work / f"compare-cargo-home/registry/cache/index/{archive}.crate", contents)
            rows[name] = (
                f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
                f'source = "{inputs.REGISTRY}"\nchecksum = "{native.sha(contents.encode())}"\n'
            )
        valid = raw + "".join(rows.values())

        def resolution(manifest: Path, version: str = "0.22.1") -> dict:
            metadata = self.metadata(manifest)
            nodes = metadata["resolve"]["nodes"]
            for name, resolved, target in (
                ("base64", version, None),
                ("close_fds", "0.3.2", linux),
            ):
                metadata["packages"].append(
                    {"id": name, "name": name, "version": resolved, "source": inputs.REGISTRY}
                )
                nodes[1]["dependencies"].append(name)
                nodes[1]["deps"].append(self.edge(name, name, target))
                nodes.append({"id": name, "features": [], "dependencies": [], "deps": []})
            return metadata

        put(selected, valid)
        self.assertEqual(
            self.read(metadata=resolution)["current_projection"], native.sha(valid.encode())
        )
        put(selected, valid.replace(', "close_fds"', "").replace(rows["close_fds"], ""))
        with self.assertRaisesRegex(ContractError, "identity is absent from the fresh lock"):
            self.read(metadata=resolution)
        altered = valid.replace(
            'name = "base64"\nversion = "0.22.1"', 'name = "base64"\nversion = "0.22.0"'
        )
        put(selected, altered)
        with self.assertRaisesRegex(ContractError, "identity is absent from the fresh lock"):
            self.read(metadata=resolution)
        archive = self.work / "compare-cargo-home/registry/cache/index/base64-0.22.1.crate"
        (archive.with_name("base64-0.22.0.crate")).write_bytes(archive.read_bytes())
        with self.assertRaisesRegex(ContractError, "direct dependency differs"):
            self.read(metadata=lambda manifest: resolution(manifest, "0.22.0"))
        put(selected, valid)
        archive.write_text("same name, other payload")
        with self.assertRaisesRegex(ContractError, "archive checksum differs"):
            self.read(metadata=resolution)

    def test_metadata_must_not_modify_projection(self) -> None:
        lockfile = self.current_manifest.with_name("Cargo.lock")

        def mutate(manifest: Path) -> dict:
            lockfile.write_text(lockfile.read_text() + "\n# changed\n")
            return self.metadata(manifest)

        with self.assertRaisesRegex(ContractError, "metadata changed"):
            self.read(metadata=mutate)

    def test_removed_witness_requires_matching_native_confirmation(self) -> None:
        self.log.extend((line(native.READBACK, self.witness), self.compiler_rejection()))
        counters = self.read(100)
        self.assertEqual((counters["confirmed_witnesses"], counters["retained_witnesses"]), (1, 0))
        self.assertFalse(self.witness_current.exists())
        with self.assertRaisesRegex(ContractError, "unique locked baseline or break"):
            self.read(0)
        self.log.append(self.compiler_rejection())
        with self.assertRaisesRegex(ContractError, "unique locked baseline or break"):
            self.read(100)

    def test_rejects_missing_duplicate_malformed_and_inconsistent_witness_rows(self) -> None:
        seed = self.log.copy()
        for rows, diagnostic, error in (
            ([], self.compiler_rejection(), "unique locked baseline"),
            ([self.witness], "", "lacks execution evidence"),
            ([self.witness, self.witness], "", "unique baseline readback"),
            ([replace_row(self.witness, derived="0" * 64)], "", "projected lock digest differs"),
            (
                [replace_row(self.witness, graph="not-a-digest")],
                "",
                "projected lock digest differs",
            ),
            ([replace_row(self.witness, graph="f" * 64)], "", "graph disagrees"),
            (
                [replace_row(self.witness, manifest=str(self.root / "baseline.rs"))],
                "",
                "identity or layout",
            ),
        ):
            self.log = seed + [line(native.READBACK, row) for row in rows] + [diagnostic]
            with self.subTest(error=error), self.assertRaisesRegex(ContractError, error):
                self.read(100)
        encoded = json.dumps(self.row)
        self.log = [native.READBACK + encoded.replace("{", '{"context":"baseline",', 1)]
        with self.assertRaisesRegex(ContractError, "duplicate native evidence field"):
            self.read()

    def test_retained_bundle_verifies_disk_and_successful_current_compile(self) -> None:
        _, files = self.bundle()
        actual = self.read()
        self.assertEqual((actual["confirmed_witnesses"], actual["retained_witnesses"]), (0, 1))
        put(files / "current.cargo.jsonl", '{"reason":"build-finished","success":false}\n')
        with self.assertRaisesRegex(ContractError, "lacks successful Cargo output"):
            self.read()

    def test_retained_bundle_disagrees_or_remains_provisional(self) -> None:
        run, files = self.bundle()
        self.log.pop()
        with self.assertRaisesRegex(ContractError, "report disagrees"):
            self.read()
        self.log.append(native.RETAINED + str(run))
        sidecar = files / f"baseline-lockfile/{native.READBACK_NAME}"
        put(sidecar, json.dumps(replace_row(self.witness, graph="c" * 64)))
        with self.assertRaisesRegex(ContractError, "lock or readback differs"):
            self.read()
        put(sidecar, json.dumps(self.witness))
        self.witness_baseline.parent.mkdir(parents=True)
        with self.assertRaisesRegex(ContractError, "remained provisional"):
            self.read()


def replace_row(row: dict[str, str], **fields: str) -> dict[str, str]:
    return {**row, **fields}
