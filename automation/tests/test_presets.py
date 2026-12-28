"""Shared-policy composition examples; native extraction is validated separately.

Consumers can call ``consumer_config`` and ``effective`` for their own local
rules. This intentionally models only the matchers listed below, and rejects
unknown matchers instead of claiming complete Renovate emulation.
"""

from __future__ import annotations

import argparse
import copy
import fnmatch
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from boxferry_ci.devcontainer_updates import limited_config
from boxferry_ci.renovate_runtime import native_node

ROOT = Path(__file__).resolve().parents[2]
PRESETS = ROOT / "renovate-presets"
SHA = "a" * 40


def _merge(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(before)
    for key, value in after.items():
        if key == "extends":
            continue
        if key in {"packageRules", "customManagers"}:
            result[key] = [*result.get(key, []), *copy.deepcopy(value)]
        elif isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def consumer_config(path: Path) -> dict[str, Any]:
    """Compose shared files before consumer additions, preserving rule order."""
    local = json.loads(path.read_text())
    result: dict[str, Any] = {}
    for reference in local.get("extends", []):
        match = re.fullmatch(
            r"github>Strukturpiloten/boxferry//renovate-presets/(common|rust)#([a-f0-9]{40})",
            reference,
        )
        if not match:
            if reference == "config:best-practices":
                continue  # Native Renovate checks this external preset.
            raise AssertionError(f"unsupported or mutable preset reference: {reference}")
        result = _merge(result, json.loads((PRESETS / f"{match[1]}.json").read_text()))
    return _merge(result, local)


def _matches(value: str, patterns: list[str], *, file: bool = False) -> bool:
    def one(pattern: str) -> bool:
        if pattern.startswith("/") and pattern.endswith("/"):
            return bool(re.search(pattern[1:-1], value))
        return fnmatch.fnmatchcase(value, pattern) if file else value == pattern

    negative = [p[1:] for p in patterns if p.startswith("!")]
    positive = [p for p in patterns if not p.startswith("!")]
    return not any(one(p) for p in negative) and (not positive or any(one(p) for p in positive))


def effective(config: dict[str, Any], dependency: dict[str, str]) -> dict[str, Any]:
    """Evaluate the supported policy matchers for an independent dependency case."""
    result = {
        key: copy.deepcopy(value)
        for key, value in config.items()
        if key not in {"packageRules", "customManagers"}
    }
    fields = {
        "matchManagers": "manager",
        "matchDatasources": "datasource",
        "matchPackageNames": "packageName",
        "matchDepNames": "depName",
        "matchDepTypes": "depType",
        "matchUpdateTypes": "updateType",
        "matchFileNames": "fileName",
    }
    for rule in config.get("packageRules", []):
        unknown = {key for key in rule if key.startswith("match")} - fields.keys()
        if unknown:
            raise AssertionError(
                f"unsupported Renovate matcher in static examples: {sorted(unknown)}"
            )
        if all(
            _matches(dependency.get(fields[key], ""), value, file=key == "matchFileNames")
            for key, value in rule.items()
            if key in fields
        ):
            result = _merge(
                result, {key: value for key, value in rule.items() if key not in fields}
            )
    return result


def assert_automatic_policy(config: dict[str, Any]) -> None:
    """Regression contract for a consumer's effective local/shared rule order."""
    examples = [
        {
            "manager": "cargo",
            "datasource": "crate",
            "packageName": "serde",
            "updateType": "major",
        },
        {
            "manager": "rust-toolchain",
            "datasource": "rust-version",
            "packageName": "rust",
            "updateType": "major",
        },
        {
            "manager": "pep621",
            "datasource": "pypi",
            "packageName": "ruff",
            "fileName": "automation/pyproject.toml",
            "updateType": "major",
        },
        {
            "manager": "pyenv",
            "datasource": "github-tags",
            "packageName": "python/cpython",
            "fileName": "automation/.python-version",
            "updateType": "major",
        },
        {
            "manager": "custom.regex",
            "datasource": "github-runners",
            "packageName": "ubuntu",
            "fileName": ".github/workflows/ci.yml",
            "updateType": "major",
        },
        {
            "manager": "custom.regex",
            "datasource": "docker",
            "packageName": "example/image",
            "fileName": ".devcontainer/Dockerfile",
            "updateType": "major",
        },
        {
            "manager": "custom.regex",
            "datasource": "github-release-attachments",
            "packageName": "docker/compose",
            "fileName": "scripts/lib/compose-provider.sh",
            "updateType": "major",
        },
    ]
    for dependency in examples:
        result = effective(config, dependency)
        if (
            result.get("automerge") is not True
            or result.get("dependencyDashboardApproval") is not False
        ):
            raise AssertionError(f"routine human approval overrides shared policy: {dependency}")
    first_party = effective(
        config,
        {
            "manager": "cargo",
            "datasource": "crate",
            "packageName": "compose-lens",
            "updateType": "minor",
        },
    )
    has_rust = any(
        rule.get("groupName") == "First-party Rust releases"
        for rule in config.get("packageRules", [])
    )
    if has_rust and (
        first_party.get("groupName") != "First-party Rust releases"
        or first_party.get("minimumReleaseAge") != "0 days"
    ):
        raise AssertionError("late consumer rule breaks isolated first-party release policy")

    for dependency in (
        {
            "manager": "devcontainer",
            "depType": "feature",
            "fileName": ".devcontainer/devcontainer.json",
        },
        {
            "manager": "custom.regex",
            "datasource": "github-releases",
            "packageName": "cli/cli",
            "fileName": ".devcontainer/devcontainer.json",
        },
    ):
        if effective(config, dependency).get("enabled") is not False:
            raise AssertionError("hosted App must yield feature ownership to limited updater")


def _shared() -> dict[str, Any]:
    return _merge(
        json.loads((PRESETS / "common.json").read_text()),
        json.loads((PRESETS / "rust.json").read_text()),
    )


class PresetTests(unittest.TestCase):
    def test_consumer_can_load_policy_examples_with_only_the_pinned_package(self) -> None:
        script = textwrap.dedent("""
            import importlib.util
            import sys
            from pathlib import Path

            root = Path(sys.argv[1])
            examples = root / "automation/tests/test_presets.py"
            sys.path.insert(0, str(root / "automation/src"))
            import_path = sys.path[:]
            spec = importlib.util.spec_from_file_location("shared_preset_examples", examples)
            assert spec is not None and spec.loader is not None
            presets = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(presets)
            presets.assert_automatic_policy(presets.consumer_config(root / ".github/renovate.json"))
            assert sys.path == import_path
            assert "native_preset_source" not in sys.modules
        """)
        with tempfile.TemporaryDirectory() as directory:
            completed = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-c", script, str(ROOT)],
                cwd=directory,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_automatic_policy_including_major_compiler_image_checksum(self) -> None:
        assert_automatic_policy(_shared())

    def test_common_and_adopted_local_policy_inherit_queue_auto(self) -> None:
        local_path = ROOT / ".github/renovate.json"
        local = json.loads(local_path.read_text())
        self.assertNotIn("rebaseWhen", local)
        for config in (_shared(), consumer_config(local_path)):
            result = effective(
                config,
                {
                    "manager": "cargo",
                    "datasource": "crate",
                    "packageName": "serde",
                    "updateType": "minor",
                },
            )
            self.assertEqual(result["rebaseWhen"], "auto")
            self.assertEqual(result["minimumReleaseAge"], "3 days")

    def test_devcontainer_node_image_couples_source_without_changing_age_or_other_owners(
        self,
    ) -> None:
        config = _shared()
        rule = next(
            rule
            for rule in config["packageRules"]
            if rule.get("matchPackageNames") == ["docker.io/library/node"]
        )
        self.assertEqual(rule["matchManagers"], ["custom.regex"])
        self.assertEqual(rule["matchDatasources"], ["docker"])
        self.assertEqual(rule["matchFileNames"], [".devcontainer/Dockerfile"])
        self.assertNotIn("minimumReleaseAge", rule)
        self.assertFalse(rule["separateMajorMinor"])
        node = {
            "manager": "custom.regex",
            "datasource": "docker",
            "packageName": "docker.io/library/node",
            "fileName": ".devcontainer/Dockerfile",
        }
        for update in ("major", "minor", "patch", "digest"):
            result = effective(config, {**node, "updateType": update})
            self.assertEqual(result["groupName"], "Shared BoxFerry automation")
            self.assertEqual(result["minimumReleaseAge"], "3 days")
            self.assertEqual(result["minimumReleaseAgeBehaviour"], "timestamp-required")
            self.assertFalse(result["separateMajorMinor"])
        before = copy.deepcopy(config)
        before["packageRules"].remove(rule)
        counterexamples = (
            {**node, "packageName": "docker.io/library/node-extra"},
            {**node, "fileName": "Dockerfile"},
            {**node, "manager": "dockerfile"},
            {**node, "datasource": "node-version"},
            {
                "manager": "custom.regex",
                "datasource": "node-version",
                "packageName": "node",
                "fileName": ".github/workflows/ci.yml",
                "updateType": "major",
            },
            {"manager": "cargo", "datasource": "crate", "packageName": "compose-lens"},
            {
                "manager": "github-actions",
                "datasource": "github-digest",
                "packageName": "Strukturpiloten/boxferry",
            },
        )
        for dependency in counterexamples:
            with self.subTest(dependency=dependency):
                self.assertEqual(effective(config, dependency), effective(before, dependency))
        source = effective(config, counterexamples[-1])
        self.assertEqual(source["minimumReleaseAge"], "0 days")

    def test_ordinary_age_and_missing_timestamp_policy_are_explicit(self) -> None:
        config = _shared()
        result = effective(
            config,
            {
                "manager": "cargo",
                "datasource": "crate",
                "packageName": "serde",
                "updateType": "minor",
            },
        )
        self.assertEqual(result["minimumReleaseAge"], "3 days")
        self.assertEqual(result["minimumReleaseAgeBehaviour"], "timestamp-required")
        self.assertEqual(result["internalChecksFilter"], "strict")

    def test_exact_first_party_names_do_not_match_prefix_or_other_ecosystems(
        self,
    ) -> None:
        config = _shared()
        for dependency in (
            {
                "manager": "cargo",
                "datasource": "crate",
                "packageName": "compose-lens-malicious",
            },
            {"manager": "npm", "datasource": "npm", "packageName": "compose-lens"},
            {
                "manager": "cargo",
                "datasource": "github-tags",
                "packageName": "compose-lens",
            },
        ):
            self.assertEqual(effective(config, dependency)["minimumReleaseAge"], "3 days")

    def test_first_party_group_wins_ordinary_rust_group(self) -> None:
        result = effective(
            _shared(),
            {
                "manager": "cargo",
                "datasource": "crate",
                "packageName": "podman-lens",
                "updateType": "minor",
            },
        )
        self.assertEqual(result["groupName"], "First-party Rust releases")
        self.assertEqual(result["minimumReleaseAge"], "0 days")

    def test_lock_maintenance_uses_required_transitive_age_gate(self) -> None:
        result = effective(
            _shared(),
            {
                "manager": "cargo",
                "datasource": "crate",
                "packageName": "serde",
                "updateType": "lockFileMaintenance",
            },
        )
        self.assertEqual(result["minimumReleaseAge"], "0 days")
        self.assertNotEqual(result.get("groupName"), "First-party Rust releases")
        self.assertTrue(result["automerge"])

    def test_shared_preset_sha_has_one_active_updater_and_round_trips(self) -> None:
        config = _shared()
        reference = f"github>Strukturpiloten/boxferry//renovate-presets/common#{SHA}"
        managers = config["customManagers"]
        owners = []
        for manager in managers:
            for expression in manager["matchStrings"]:
                expression = re.sub(r"\(\?<([A-Za-z]+)>", r"(?P<\1>", expression)
                match = re.search(expression, reference)
                if match:
                    owners.append((manager, match.groupdict()))
        self.assertEqual(len(owners), 1)
        manager, groups = owners[0]
        self.assertEqual(manager["datasourceTemplate"], "github-digest")
        self.assertEqual(manager["currentValueTemplate"], "automation-v1")
        replacement = reference.replace(groups["currentDigest"], "b" * 40)
        self.assertEqual(
            replacement,
            "github>Strukturpiloten/boxferry//renovate-presets/common#" + "b" * 40,
        )
        native = effective(
            config,
            {
                "manager": "renovate-config",
                "datasource": "github-tags",
                "packageName": "Strukturpiloten/boxferry",
            },
        )
        self.assertFalse(native["enabled"])
        updater = effective(
            config,
            {
                "manager": "custom.regex",
                "datasource": "github-digest",
                "packageName": "Strukturpiloten/boxferry",
            },
        )
        self.assertEqual(updater["minimumReleaseAge"], "0 days")
        self.assertTrue(updater["automerge"])

    def test_all_shared_adoption_pins_extract_and_replace_once(self) -> None:
        config = _shared()
        examples = [
            (".github/automation.json", '{"revision": "' + SHA + '"}'),
            (".github/workflows/ci.yml", "    automation_sha: " + SHA + "\n"),
            (".github/workflows/ci.yml", '    automation-sha: "' + SHA + '"\n'),
            (".github/workflows/ci.yml", "    AUTOMATION_SHA: '" + SHA + "'\n"),
            (
                ".github/workflows/ci.yml",
                "    # renovate: datasource=github-digest "
                "depName=Strukturpiloten/boxferry currentValue=automation-v1\n    ref: "
                + SHA
                + "\n",
            ),
        ]
        for path, content in examples:
            with self.subTest(path=path, content=content):
                owners = []
                for manager in config["customManagers"]:
                    if not any(
                        re.search(pattern[1:-1], path) for pattern in manager["managerFilePatterns"]
                    ):
                        continue
                    for pattern in manager["matchStrings"]:
                        pattern = re.sub(r"\(\?<([A-Za-z]+)>", r"(?P<\1>", pattern)
                        for match in re.finditer(pattern, content):
                            owners.append((manager, match))
                self.assertEqual(len(owners), 1)
                manager, match = owners[0]
                replacement = match.group().replace(match["currentDigest"], "b" * 40)
                updated = content[: match.start()] + replacement + content[match.end() :]
                self.assertEqual(updated, content.replace(SHA, "b" * 40))

    def test_shared_native_workflow_refs_keep_atomic_group_after_actions_group(self) -> None:
        result = effective(
            _shared(),
            {
                "manager": "github-actions",
                "datasource": "github-digest",
                "packageName": "Strukturpiloten/boxferry",
                "depType": "action",
                "updateType": "digest",
            },
        )
        self.assertEqual(result["groupName"], "Shared BoxFerry automation")
        self.assertEqual(result["minimumReleaseAge"], "0 days")
        self.assertTrue(result["pinDigests"])

    def test_first_party_source_identities_are_exact(self) -> None:
        config = _shared()
        for name, age in (
            ("Strukturpiloten/compose-lens", "0 days"),
            ("Strukturpiloten/compose-lens-extra", "3 days"),
            ("someone/compose-lens", "3 days"),
        ):
            result = effective(
                config,
                {"manager": "custom.regex", "datasource": "github-tags", "packageName": name},
            )
            self.assertEqual(result["minimumReleaseAge"], age)

    def test_both_presets_share_the_same_distribution_group(self) -> None:
        manager = _shared()["customManagers"][0]
        pattern = re.sub(r"\(\?<([A-Za-z]+)>", r"(?P<\1>", manager["matchStrings"][0])
        for preset in ("common", "rust"):
            self.assertIsNotNone(
                re.search(
                    pattern,
                    f"github>Strukturpiloten/boxferry//renovate-presets/{preset}#{SHA}",
                )
            )

    def test_late_manual_or_first_party_override_is_detected(self) -> None:
        for rule in (
            {"matchManagers": ["cargo"], "automerge": False},
            {"matchManagers": ["cargo"], "dependencyDashboardApproval": True},
            {"matchManagers": ["cargo"], "minimumReleaseAge": "3 days"},
        ):
            config = _merge(_shared(), {"packageRules": [rule]})
            with self.assertRaises(AssertionError):
                assert_automatic_policy(config)

    def test_foundation_bootstrap_uv_owners_equal_shared_definitions(self) -> None:
        local = json.loads((ROOT / ".github/renovate.json").read_text())
        if any(
            ref.startswith("github>Strukturpiloten/boxferry//renovate-presets/common#")
            for ref in local.get("extends", [])
        ):
            return
        shared = _shared()
        for manager in shared["customManagers"]:
            if manager.get("depNameTemplate") in {"uv", "astral-sh/uv"}:
                self.assertEqual(local["customManagers"].count(manager), 1)
        for dependency in (
            {"manager": "pep621", "datasource": "pypi", "packageName": "ruff"},
            {"manager": "custom.regex", "datasource": "pypi", "packageName": "uv"},
            {
                "manager": "custom.regex",
                "datasource": "github-release-attachments",
                "packageName": "astral-sh/uv",
            },
        ):
            result = effective(local, dependency)
            self.assertEqual(result["groupName"], "Python automation")
            self.assertTrue(result["automerge"])
            self.assertFalse(result["dependencyDashboardApproval"])

    def test_actionlint_uses_one_atomic_manager_and_existing_admission(
        self,
    ) -> None:
        config = _shared()
        owners = [
            manager
            for manager in config["customManagers"]
            if "/^automation/tool-artifacts\\.json$/" in manager["managerFilePatterns"]
        ]
        self.assertEqual(len(owners), 1)
        self.assertIn("kjanat/actionlint", owners[0]["matchStrings"][0])
        self.assertNotIn("rhysd/actionlint", owners[0]["matchStrings"][0])
        self.assertEqual(owners[0]["datasourceTemplate"], "github-release-attachments")
        result = effective(
            config,
            {
                "manager": "custom.regex",
                "datasource": "github-release-attachments",
                "packageName": "kjanat/actionlint",
                "fileName": "automation/tool-artifacts.json",
                "updateType": "major",
            },
        )
        self.assertEqual(result["groupName"], "Canonical downloaded tools")
        self.assertIs(result["pinDigests"], True)
        self.assertIs(result["automerge"], True)
        self.assertIs(result["dependencyDashboardApproval"], False)
        self.assertEqual(result["minimumReleaseAge"], "3 days")
        self.assertEqual(result["minimumReleaseAgeBehaviour"], "timestamp-required")
        self.assertEqual(result["internalChecksFilter"], "strict")

    def test_timestamp_optional_requires_exact_operational_source_manager_and_path(self) -> None:
        cases = [
            (
                {
                    "manager": "custom.regex",
                    "datasource": "docker",
                    "packageName": "ghcr.io/example/tool",
                    "fileName": ".devcontainer/Dockerfile",
                },
                True,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "docker",
                    "packageName": "ghcr.io/renovatebot/renovate",
                    "fileName": "automation/renovate-runtime.json",
                },
                True,
            ),
            (
                {
                    "manager": "devcontainer",
                    "datasource": "docker",
                    "depType": "feature",
                    "packageName": "ghcr.io/devcontainers/features/github-cli",
                    "fileName": ".devcontainer/devcontainer.json",
                },
                False,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "docker",
                    "packageName": "quay.io/libpod/alpine",
                    "fileName": "scripts/podman-live-conformance.sh",
                },
                True,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "github-runners",
                    "packageName": "ubuntu",
                    "fileName": ".github/workflows/ci.yml",
                },
                True,
            ),
            (
                {
                    "manager": "github-actions",
                    "datasource": "github-runners",
                    "packageName": "ubuntu",
                    "fileName": ".github/workflows/ci.yml",
                },
                True,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "docker",
                    "packageName": "mcr.microsoft.com/devcontainers/rust",
                    "fileName": ".devcontainer/Dockerfile",
                },
                True,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "docker",
                    "packageName": "code.forgejo.org/forgejo/forgejo",
                    "fileName": "fixtures/conformance/forgejo-application/images.tsv",
                },
                False,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "docker",
                    "packageName": "quay.io/podman/stable",
                    "fileName": "scripts/native-runtime-pins.sh",
                },
                False,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "custom.fcos-qemu-x86_64-stable",
                    "packageName": "fcos",
                    "fileName": "scripts/kind-vm-image.json",
                },
                False,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "docker",
                    "packageName": "ghcr.io/example/tool",
                    "fileName": ".github/workflows/ci.yml",
                },
                False,
            ),
            (
                {
                    "manager": "devcontainer",
                    "datasource": "docker",
                    "depType": "image",
                    "packageName": "ghcr.io/example/tool",
                    "fileName": ".devcontainer/devcontainer.json",
                },
                False,
            ),
            (
                {
                    "manager": "github-actions",
                    "datasource": "docker",
                    "packageName": "ghcr.io/example/tool",
                    "fileName": ".github/workflows/ci.yml",
                },
                False,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "docker",
                    "packageName": "codeberg.org/forgejo/forgejo",
                    "fileName": "fixtures/conformance/forgejo-application/images.tsv",
                },
                True,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "docker",
                    "packageName": "mcr.microsoft.com/other/tool",
                    "fileName": ".devcontainer/Dockerfile",
                },
                False,
            ),
            (
                {
                    "manager": "custom.regex",
                    "datasource": "docker",
                    "packageName": "ghcr.io/devcontainers/features/github-cli",
                    "fileName": ".devcontainer/devcontainer-lock.json",
                },
                False,
            ),
            (
                {
                    "manager": "devcontainer",
                    "datasource": "docker",
                    "depType": "feature",
                    "packageName": "ghcr.io/other/feature",
                    "fileName": ".devcontainer/devcontainer.json",
                },
                False,
            ),
        ]
        for dependency, optional in cases:
            with self.subTest(dependency=dependency):
                actual = effective(_shared(), dependency)
                self.assertEqual(
                    actual["minimumReleaseAgeBehaviour"],
                    "timestamp-optional" if optional else "timestamp-required",
                )

    def test_json_files_have_interface_contract(self) -> None:
        for name in ("common", "rust"):
            config = json.loads((PRESETS / f"{name}.json").read_text())
            self.assertIn("interface v1", config["description"])
            self.assertIn("$schema", config)


def _validate_native_runtime(runtime: Path) -> None:
    """Require the already provisioned SDK; this test never acquires or skips it."""
    pin = json.loads((ROOT / "automation/renovate-runtime.json").read_text())["image"]
    try:
        assert (runtime / "source-image.txt").read_text().strip() == pin
        package = json.loads((runtime / "package.json").read_text())
        assert package["version"] == pin.split(":", 1)[1].split("@", 1)[0]
        assert (runtime / "dist/modules/manager/github-actions/index.js").is_file()
    except (OSError, ValueError, KeyError, AssertionError) as error:
        raise AssertionError(
            "missing or corrupt pinned native Renovate SDK; provision before the complete gate"
        ) from error


class NativePresetTests(unittest.TestCase):
    _cached_native_report: dict[str, Any] | None = None

    def test_recorded_source_slots_keep_unique_native_owners_and_atomic_replacement(self) -> None:
        runtime = Path(
            os.environ.get("BOXFERRY_RENOVATE_PACKAGE", ROOT / "target/tools/renovate")
        ).resolve()
        _validate_native_runtime(runtime)
        script = r"""
(async () => {
  const fs = require("fs"), path = require("path"), assert = require("assert/strict");
  const base = process.argv[1] + "/dist/", root = process.argv[2];
  await require(base + "logger/index.js").init();
  const { extractPackageFile: extract } = require(base + "modules/manager/index.js");
  const actions = require(base + "modules/manager/github-actions/index.js");
  const { doAutoReplace } = require(base + "workers/repository/update/branch/auto-replace.js");
  const { applyPackageRules } = require(base + "util/package-rules/index.js");
  const { resolveConfigPresets } = require(base + "config/presets/index.js");
  const { mergeChildConfig } = require(base + "config/utils.js");
  const { matchRegexOrGlobList } = require(base + "util/string-match.js");
  const { GlobalConfig } = require(base + "config/global.js");
  const temporary = fs.mkdtempSync(require("os").tmpdir() + "/boxferry-source-slot-");
  GlobalConfig.set({localDir: temporary});
  const fixtureRoot = root + "/automation/tests/fixtures/source-slot-parity/";
  const index = JSON.parse(fs.readFileSync(fixtureRoot + "index.json"));
  const read = file => fs.readFileSync(fixtureRoot + file, "utf8");
  const fileMatches = (file, manager) =>
    matchRegexOrGlobList(file, manager.managerFilePatterns || []);
  const expected = (content, slots, before) => {
    const lines = content.split("\n");
    for (const slot of slots) {
      const line = lines[slot.line - 1], start = slot.column;
      assert.equal(line.slice(start, start + 40), before);
      lines[slot.line - 1] = line.slice(0, start) + "b".repeat(40) + line.slice(start + 40);
    }
    return lines.join("\n");
  };
  let newInputs = 0, existingInputs = 0, knownUnsupported = 0;
  try {
  for (const consumer of index.consumers) {
    const configFile = consumer.files.find(item => /(^|\/)renovate.json$/.test(item.path));
    const local = JSON.parse(read(configFile.fixture));
    for (const candidate of [false, true]) {
      let config = {};
      // Resolve the recorded immutable first-party closure offline, using native merge
      // and built-in preset resolution; never substitute current bytes for old presets.
      for (const reference of local.extends || []) {
        const match = new RegExp("^github>Strukturpiloten/boxferry//" +
          "renovate-presets/(common|rust)#([a-f0-9]{40})$").exec(reference);
        let preset;
        if (match) {
          const item = index.presets.find(item => item.revision === match[2] &&
            item.path === `renovate-presets/${match[1]}.json`);
          assert.ok(item, reference);
          preset = JSON.parse(candidate ?
            fs.readFileSync(root + "/" + item.path, "utf8") : read(item.fixture));
        } else preset = {extends: [reference]};
        config = mergeChildConfig(config, (await resolveConfigPresets(preset)).config);
      }
      const {extends: ignored, ...own} = local;
      config = mergeChildConfig(config, own);
      const sourcePolicy = await applyPackageRules({...config, manager:"regex",
        datasource:"github-digest", depName:"Strukturpiloten/boxferry",
        packageName:"Strukturpiloten/boxferry",
        packageFile:".github/workflows/ci.yml", updateType:"digest"}, config.packageRules || []);
      assert.equal(sourcePolicy.minimumReleaseAge, "0 days");
      assert.equal(sourcePolicy.groupName, "Shared BoxFerry automation");
      for (const [manager, datasource, packageName, packageFile] of [
        ["npm", "npm", "example-third-party", "package.json"],
        ["regex", "node-version", "node", ".github/workflows/ci.yml"],
        ["dockerfile", "docker", "node", ".devcontainer/Dockerfile"],
      ]) {
        const rule = await applyPackageRules({...config, manager, datasource, packageName,
          depName:packageName, packageFile, updateType:"patch"}, config.packageRules || []);
        assert.equal(rule.minimumReleaseAge, "3 days");
        assert.equal(rule.minimumReleaseAgeBehaviour, "timestamp-required");
      }
      for (const item of consumer.workflows) {
        const original = read(item.fixture), before = consumer.before, file = item.path;
        const managers = (config.customManagers || []).filter(manager =>
          fileMatches(file, manager));
        for (const slot of item.slots.filter(slot => slot.kind.startsWith("shared-"))) {
          const line = original.split("\n")[slot.line - 1] + "\n";
          const extracted = await Promise.all(managers.map(manager =>
            extract(manager.customType, line, file, manager)));
          assert.equal(extracted.filter(result => (result?.deps || [])
            .some(dep => dep.currentDigest === before)).length, 1,
            `${consumer.repository}:${slot.line}`);
          if (!candidate) slot.kind === "shared-source" ? existingInputs++ : newInputs++;
        }
        let updated = original;
        for (const manager of managers) {
          for (let count = 0; ; count++) {
            assert.ok(count < 200, "bounded native replacement");
            const deps = (await extract(manager.customType, updated, file, manager))?.deps || [];
            const depIndex = deps.findIndex(dep => dep.depName === "Strukturpiloten/boxferry" &&
              dep.currentDigest === before);
            if (depIndex < 0) break;
            const dep = deps[depIndex];
            const next = await doAutoReplace({...manager, ...dep, manager:manager.customType,
              packageFile:file, depIndex, newValue:dep.currentValue, newDigest:"b".repeat(40)},
              updated, false);
            assert.notEqual(next, updated); updated = next;
          }
        }
        for (let count = 0; ; count++) {
          assert.ok(count < 200);
          const deps = (await actions.extractPackageFile(updated, file, {}))?.deps || [];
          const depIndex = deps.findIndex(dep => dep.depName === "Strukturpiloten/boxferry" &&
            dep.currentDigest === before);
          if (depIndex < 0) break;
          const dep = deps[depIndex];
          const next = await doAutoReplace({...dep, manager:"github-actions", packageFile:file,
            depIndex, newValue:dep.currentValue, newDigest:"b".repeat(40)}, updated, false);
          assert.notEqual(next, updated); updated = next;
        }
        const desired = expected(original, [...item.slots, ...item.unowned], before);
        const desiredLines = desired.split("\n");
        const differences = updated.split("\n").flatMap((line, row) =>
          line === desiredLines[row] ? [] : [row + 1]);
        assert.equal(updated === desired, true,
          `${consumer.repository}:${file}: differing lines ${differences.slice(0, 20)}`);
        if (item.unowned.length) {
          assert.notEqual(updated, expected(original, item.slots, before),
            "native regex ownership does not authorize a local workflow");
          if (!candidate) knownUnsupported += item.unowned.length;
        }
      }
    }
  }
  } finally { fs.rmSync(temporary, {recursive:true, force:true}); }
  console.log(JSON.stringify({newInputs, existingInputs, knownUnsupported}));
})().catch(error => {console.error(error); process.exit(1);});
"""
        completed = subprocess.run(
            [
                str(native_node(runtime)),
                "--experimental-vm-modules",
                "-e",
                script,
                str(runtime),
                str(ROOT),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(
            completed.returncode, 0, completed.stdout[-4000:] + completed.stderr[-4000:]
        )
        self.assertEqual(
            json.loads(completed.stdout.splitlines()[-1]),
            {
                "newInputs": 22,
                "existingInputs": 17,
                "knownUnsupported": 1,
            },
        )

    def _native_report(self) -> dict[str, Any]:
        if self._cached_native_report is not None:
            return self._cached_native_report
        # Consumers load the policy examples without the producer's test directory.
        from native_preset_source import pinned_preset_input

        runtime = Path(
            os.environ.get("BOXFERRY_RENOVATE_PACKAGE", ROOT / "target/tools/renovate")
        ).resolve()
        _validate_native_runtime(runtime)
        script = r"""
(async () => {
  const fs = require("fs"),
    os = require("os"),
    path = require("path");
  const assert = require("assert/strict"),
    cp = require("child_process");
  const packageRoot = process.argv[1],
    root = process.argv[2];
  const base = packageRoot + "/dist/";
  assert.equal(require(base + "util/regex.js").regexEngineStatus.type, "available");
  await require(base + "logger/index.js").init();
  const { GlobalConfig } = require(base + "config/global.js");
  const { extractPackageFile } = require(base + "modules/manager/index.js");
  const extract = (content, file, manager) =>
    extractPackageFile(manager.customType, content, file, manager);
  const { doAutoReplace } = require(
    base + "workers/repository/update/branch/auto-replace.js",
  );
  const { applyPackageRules } = require(base + "util/package-rules/index.js");
  const common = JSON.parse(fs.readFileSync(root + "/renovate-presets/common.json"));
  const rust = JSON.parse(fs.readFileSync(root + "/renovate-presets/rust.json"));
  require(root + "/automation/tests/native_preset_source.cjs")(base);
  const { resolveConfigPresets } = require(base + "config/presets/index.js");
  const { config: resolvedCommon } = await resolveConfigPresets(common);
  assert.equal(resolvedCommon.rebaseWhen, "auto");
  const shared = {
    ...resolvedCommon,
    packageRules: [...resolvedCommon.packageRules, ...rust.packageRules],
  };
  const old = "a".repeat(40),
    next = "b".repeat(40),
    digest = "a".repeat(64);
  const preset = '"github>Strukturpiloten/boxferry//renovate-presets/';
  const marker =
    "# renovate: datasource=github-digest " +
    "depName=Strukturpiloten/boxferry currentValue=automation-v1\n    ref: ";
  const uvMetadata = (arch) =>
    JSON.stringify(
      {
        filename: "uv-" + arch + "-unknown-linux-gnu.tar.gz",
        currentVersion: "1.2.3",
        sha256: digest,
      },
      null,
      2,
    );
  const temporary = fs.mkdtempSync(os.tmpdir() + "/boxferry-native-regression-");
  GlobalConfig.set({ localDir: temporary });
  let replacements = 0;
  try {
    const fixtures = [
      [".github/renovate.json", preset + "common#" + old + '"', 0, old, next],
      [".github/renovate.json", preset + "rust#" + old + '"', 0, old, next],
      [".github/automation.json", '{"revision":"' + old + '"}', 1, old, next],
      [".github/workflows/ci.yml", "    automation_sha: " + old, 2, old, next],
      [".github/workflows/ci.yml", marker + old, 3, old, next],
      ["automation/uv-artifacts.json", uvMetadata("x86_64"), 4, digest, "b".repeat(64)],
      [
        "automation/uv-artifacts.json",
        uvMetadata("aarch64"),
        4,
        digest,
        "b".repeat(64),
      ],
      [
        "automation/pyproject.toml",
        '[tool.uv]\nrequired-version = "==1.2.3"\n',
        5,
        "1.2.3",
        "1.2.4",
      ],
      [
        "automation/renovate-runtime.json",
        '{"image":"ghcr.io/renovatebot/renovate:1.2.3@sha256:' + digest + '"}',
        6,
        "sha256:" + digest,
        "sha256:" + "b".repeat(64),
      ],
    ];
    for (const [file, content, index, current, replacement] of fixtures) {
      const manager = common.customManagers[index],
        result = await extract(content, file, manager);
      assert.equal(result.deps.length, 1, file);
      if (index === 4)
        assert.equal(result.deps[0].depType, JSON.parse(content).filename);
      const dep = result.deps[0],
        isDigest = Boolean(dep.currentDigest);
      const upgrade = {
        ...manager,
        ...dep,
        manager: "regex",
        depIndex: 0,
        packageFile: file,
        newValue: [4, 6].includes(index)
          ? "1.2.4"
          : isDigest
            ? dep.currentValue
            : replacement,
        ...(isDigest ? { newDigest: replacement } : {}),
      };
      const updated = await doAutoReplace(upgrade, content, false);
      const expected = content.replace(current, replacement);
      assert.equal(
        updated,
        index === 4
          ? expected.replace('"currentVersion": "1.2.3"', '"currentVersion": "1.2.4"')
          : index === 6
            ? expected.replace(":1.2.3@", ":1.2.4@")
            : expected,
      );
      replacements++;
    }
    const actions = require(base + "modules/manager/github-actions/index.js");
    // Node's producer literal has one native manager, even when YAML aliases reuse it.
    const producerConfig = JSON.parse(fs.readFileSync(root + "/.github/renovate.json"));
    const nodeCustom = async (file, content) => {
      const managers = (producerConfig.customManagers || []).filter(manager =>
        manager.managerFilePatterns.some(pattern => new RegExp(pattern.slice(1,-1)).test(file)));
      const results = await Promise.all(managers.map(manager => extract(content,file,manager)));
      return results.flatMap(result => result?.deps || []).filter(dep => dep.depName === "node");
    };
    const producerFile = ".github/workflows/ci.yml";
    const producerText = fs.readFileSync(root + "/" + producerFile,"utf8");
    const literalVersions = [...producerText.matchAll(
      /^\s+node-version: ([0-9]+\.[0-9]+\.[0-9]+)$/gm)];
    assert.equal(literalVersions.length,1,"one physical independent producer authority");
    const nodeVersion = literalVersions[0][1];
    const producerDiscovery = await actions.extractPackageFile(producerText,producerFile,{});
    const producerNodes = producerDiscovery.deps.filter(dep => dep.depName === "node");
    assert.ok(producerNodes.length >= 1,"native Node owner must remain");
    assert.ok(producerNodes.every(dep => dep.currentValue === nodeVersion &&
      dep.datasource === "github-releases" &&
      dep.packageName === "actions/node-versions" && !dep.skipReason));
    assert.equal((await nodeCustom(producerFile,producerText)).length,0,
      "no duplicate custom Node owner");
    const replacedNode = await doAutoReplace({...producerNodes[0],manager:"github-actions",
      packageFile:producerFile,depIndex:producerDiscovery.deps.indexOf(producerNodes[0]),
      newValue:"99.7.3"},producerText,false);
    assert.equal(replacedNode,producerText.replace("node-version: "+nodeVersion,
      "node-version: 99.7.3"),"native replacement changes only the physical authority");
    const legacyNode = "---\njobs:\n  fixture:\n    steps:\n      - uses: " +
      "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0\n" +
      "        with:\n          # renovate: datasource=node-version depName=node\n" +
      "          node-version: " + nodeVersion + "\n";
    for(const oldFile of [producerFile,".github/workflows/shared-devcontainer-updates.yml"]) {
      const legacyNative = await actions.extractPackageFile(legacyNode,oldFile,{});
      assert.equal(legacyNative.deps.filter(
        dep => dep.depName === "node" && !dep.skipReason).length,1);
      assert.equal((await nodeCustom(oldFile,legacyNode)).length,1,
        "both former annotations duplicated native ownership");
    }
        // Independent decoded YAML-node inventory prevents native extraction from silently
    // omitting an orphan input. The SDK must discover each physical value independently.
    const packageRequire = require("module").createRequire(
      packageRoot + "/package.json",
    );
    const YAML = packageRequire("yaml");
    const { config: effectiveProducer } =
      await resolveConfigPresets(producerConfig);
    const matrix = {
      positive: [],
      partial: [],
      competing: [],
      scalar: [],
      production: [],
    };
    const matchFiles = require(base + "util/string-match.js").matchRegexOrGlobList;
    const nodeRecord = (dep) =>
      dep.depName === "node" &&
      dep.datasource === "github-releases" &&
      dep.packageName === "actions/node-versions" &&
      !dep.skipReason;
    async function validateNodeOwners(
      text,
      file,
      {
        required = false,
        config = effectiveProducer,
        sdk = actions.extractPackageFile,
      } = {},
    ) {
      const document = YAML.parseDocument(text);
      assert.equal(document.errors.length, 0, "YAML parser errors");
      assert.equal(document.warnings.length, 0, "unsupported YAML parser warnings");
      const fields = [];
      function inventory(node, keys = []) {
        if (YAML.isMap(node))
          for (const pair of node.items) {
            assert.ok(
              YAML.isScalar(pair.key),
              "unsupported non-scalar mapping key",
            );
            const key = pair.key.value;
            if (key === "with" && keys.at(-2) === "steps")
              assert.ok(YAML.isMap(pair.value), "step inputs must be a mapping");
            const interfaceDeclaration =
              keys.length === 1 &&
              ["inputs", "outputs"].includes(keys[0]) &&
              /\/action\.ya?ml$/.test(file);
            if (key === "node-version" && !interfaceDeclaration)
              fields.push({ keys: [...keys, key], value: pair.value });
            inventory(pair.value, [...keys, key]);
          }
        else if (YAML.isSeq(node))
          node.items.forEach((item, index) => inventory(item, [...keys, index]));
        // Aliases refer to their original physical declaration; scalars are never mappings.
      }
      inventory(document.contents);
      assert.ok(
        !required || fields.length > 0,
        "missing physical Node input owner",
      );
      const result = await sdk(text, file, {});
      const deps = result?.deps || [];
      const nativeRows = deps.filter(nodeRecord);
      const configuredManagers = config.enabledManagers;
      assert.ok(
        !fields.length ||
          !configuredManagers ||
          configuredManagers.includes("github-actions"),
        "native manager disabled",
      );
      const nativeManager = config["github-actions"] || {};
      assert.ok(!fields.length || nativeManager.enabled !== false,
        "native manager config disabled");
      assert.ok(!fields.length || matchFiles(file, nativeManager.managerFilePatterns ||
        actions.defaultConfig.managerFilePatterns), "native manager file discovery excluded owner");
      const literalFields = fields.filter(({ value }) =>
        YAML.isScalar(value) && (typeof value.value === "string" || Number.isFinite(value.value)));
      let nodeProbes;
      const customRows = [];
      for (const manager of config.customManagers || []) {
        if (!matchFiles(file, manager.managerFilePatterns)) continue;
        const result = await extract(text, file, manager);
        let rows = result?.deps || [];
        if (manager.customType === "jsonata") {
          if (!rows.length || !literalFields.length) continue;
          // JSONata rows have no source range. Change each Node input independently,
          // keeping its scalar type, and subtract unchanged rows one at a time.
          nodeProbes ??= literalFields.map(({ value }) => {
            const [start, end] = value.range;
            const current = value.value;
            let probe;
            if (typeof current === "number") {
              const next = current + 1;
              probe = next === current ? 98 : next;
            } else {
              let component = 0n;
              const bumped = current.replace(/\d+/g, digits => {
                component += 1n;
                return String(BigInt(digits) + component);
              });
              probe = bumped === current ? "98.7.1" : bumped;
            }
            return text.slice(0, start) + JSON.stringify(probe) + text.slice(end);
          });
          const overlaps = new Set();
          for (const probe of nodeProbes) {
            const probeResult = await extract(probe, file, manager);
            const unchanged = (probeResult?.deps || []).map(dep => JSON.stringify(dep));
            for (const dep of rows) {
              const index = unchanged.indexOf(JSON.stringify(dep));
              if (index < 0) overlaps.add(dep);
              else unchanged.splice(index, 1);
            }
          }
          rows = [...overlaps];
        } else {
          rows = rows.filter(dep => (dep.replaceString || "").includes("node-version"));
        }
        for (const dep of rows) {
          const effective = await applyPackageRules(
            { ...config, ...manager, ...dep, manager: manager.customType, packageFile: file },
            config.packageRules || [],
          );
          if (effective.enabled !== false) customRows.push(dep);
        }
      }
      assert.equal(
        customRows.length,
        0,
        "competing effective custom owner for Node input",
      );
      // Validate every physical owner/SDK record before any replacement side effect.
      for (const field of fields) {
        assert.ok(YAML.isScalar(field.value), "Node input must be scalar");
        const keys = field.keys;
        assert.equal(keys.at(-2), "with", "detached Node input");
        assert.equal(keys.at(-4), "steps", "Node input must belong to a real step");
        assert.equal(
          typeof keys.at(-3),
          "number",
          "Node input must belong to a step sequence",
        );
        const step = document.getIn(keys.slice(0, -2), true);
        assert.ok(YAML.isMap(step), "missing setup step");
        const use = step.get("uses", true);
        assert.ok(YAML.isScalar(use), "missing setup-node SDK action");
        assert.match(
          use.value,
          /^actions\/setup-node@[a-f0-9]{40}$/,
          "immutable setup-node reference",
        );
        assert.match(
          (use.comment || "").trim(),
          /^v\d+\.\d+(?:\.\d+)?$/,
          "exact setup-node tag",
        );
        assert.ok(
          deps.some(
            (dep) =>
              dep.depName === "actions/setup-node" &&
              dep.currentDigest === use.value.split("@")[1] &&
              dep.currentValue === use.comment.trim() &&
              !dep.skipReason,
          ),
          "missing setup-node SDK record",
        );
        const value = String(field.value.value);
        assert.ok(
          nativeRows.some((dep) => dep.currentValue === value),
          "missing native Node record",
        );
        for (const dep of nativeRows.filter((dep) => dep.currentValue === value)) {
          const effective = await applyPackageRules(
            { ...config, ...nativeManager, ...dep, manager: "github-actions", packageFile: file },
            config.packageRules || [],
          );
          assert.notEqual(
            effective.enabled,
            false,
            "native Node owner disabled by effective config",
          );
        }
      }
      for (const [index, field] of fields.entries()) {
        const changedVersion = "98.7." + (index + 1);
        const [start, end] = field.value.range;
        const challenge = text.slice(0, start) + changedVersion + text.slice(end);
        const discovery = await sdk(challenge, file, {});
        const challenged = discovery?.deps.find(
          (dep) => nodeRecord(dep) && dep.currentValue === changedVersion,
        );
        assert.ok(
          challenged,
          "SDK omitted independently changed physical Node input",
        );
        const replacement = await doAutoReplace(
          {
            ...challenged,
            manager: "github-actions",
            depIndex: discovery.deps.indexOf(challenged),
            packageFile: file,
            newValue: "99.7.3",
          },
          challenge,
          false,
        );
        assert.equal(
          replacement,
          text.slice(0, start) + "99.7.3" + text.slice(end),
          "native replacement must affect only independently changed physical input",
        );
      }
      assert.ok(!required || nativeRows.length > 0, "missing native Node owner");
      return { physical: fields.length, nativeRows: nativeRows.length };
    }
    const setup =
      "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0";
    const wrapSteps = (steps) => "---\njobs:\n  fixture:\n    steps:\n" + steps;
    const validStep =
      "      - uses: " +
      setup +
      "\n        with:\n          node-version: 25.0.0\n";
    const valid = wrapSteps(validStep);
    const block = await validateNodeOwners(valid, producerFile, { required: true });
    assert.equal(block.physical, 1);
    matrix.positive.push({ name: "block", accepted: true, ...block });
    const positiveForms = [
      [
        "anchor alias",
        wrapSteps(
          validStep.replace("- uses:", "- &node\n        uses:") +
            "      - *node\n",
        ),
      ],
      ["quoted key", valid.replace("node-version:", '"node-version":')],
      ["escaped key", valid.replace("node-version:", '"node\\u002dversion":')],
      ["tagged key", valid.replace("node-version:", '!!str "node\\u002dversion":')],
      [
        "anchored key",
        valid.replace("node-version:", '&key "node\\u002dversion":'),
      ],
      [
        "flow input",
        valid.replace(
          "with:\n          node-version: 25.0.0",
          'with: {"node\\u002dversion": "25.0.0"}',
        ),
      ],
    ];
    for (const [name, text] of positiveForms) {
      // These representations are independently observed supported by the pinned SDK.
      matrix.positive.push({
        name,
        accepted: true,
        ...(await validateNodeOwners(text, producerFile, { required: true })),
      });
    }
    assert.ok(
      matrix.positive.find((row) => row.name === "anchor alias").accepted,
      "current alias form must work",
    );
    const orphanSteps = [
      ["bad SDK ref", validStep.replace(setup, "actions/setup-node@example")],
      [
        "bad SHA",
        validStep.replace(
          "949feb2413d6458794dcd2491c4babbbce0c15c1",
          "a".repeat(39),
        ),
      ],
      ["missing exact tag", validStep.replace(" # v7.1.0", "")],
      [
        "foreign action",
        validStep.replace("actions/setup-node@", "foreign/setup-node@"),
      ],
      [
        "similar action",
        validStep.replace("actions/setup-node@", "actions/setup-node-extra@"),
      ],
      ["detached field", validStep.replace("with:", "env:")],
      [
        "missing action",
        validStep.replace("      - uses: " + setup, "      - name: orphan"),
      ],
      [
        "escaped detached key",
        validStep
          .replace("with:", "env:")
          .replace("node-version:", '!!str "node\\u002dversion":'),
      ],
      [
        "anchored detached key",
        validStep
          .replace("with:", "env:")
          .replace("node-version:", '&key "node\\u002dversion":'),
      ],
      [
        "quoted detached key",
        validStep
          .replace("with:", "env:")
          .replace("node-version:", '"node-version":'),
      ],
      [
        "input scalar",
        validStep.replace("node-version: 25.0.0", "node-version:25.0.0"),
      ],
    ];
    const partialCategories = {
      "missing owner": "missing physical Node input owner",
      "bad SDK ref": "immutable setup-node reference",
      "bad SHA": "immutable setup-node reference",
      "missing exact tag": "exact setup-node tag",
      "foreign action": "immutable setup-node reference",
      "similar action": "immutable setup-node reference",
      "detached field": "detached Node input",
      "missing action": "missing setup-node SDK action",
      "escaped detached key": "detached Node input",
      "anchored detached key": "detached Node input",
      "quoted detached key": "detached Node input",
      "input scalar": "step inputs must be a mapping",
      "missing SDK node": "missing native Node record",
      "missing SDK actions/setup-node": "missing setup-node SDK record",
    };
    const competingCategories = {
      "node-version/node": "competing effective custom owner for Node input",
      "github-tags/nodejs/node": "competing effective custom owner for Node input",
      "npm/other-package blank line": "competing effective custom owner for Node input",
      "node-version/node blank line": "competing effective custom owner for Node input",
      "jsonata Node owner": "competing effective custom owner for Node input",
      "jsonata different package": "competing effective custom owner for Node input",
      "jsonata equal rows on different inputs": "competing effective custom owner for Node input",
      "jsonata Node major only": "competing effective custom owner for Node input",
      "jsonata numeric Node input": "competing effective custom owner for Node input",
      "jsonata coupled Node inputs": "competing effective custom owner for Node input",
      "disabled native manager": "native manager disabled",
      "disabled native manager config": "native manager config disabled",
      "excluded native manager file": "native manager file discovery excluded owner",
      "disabled effective native rule": "native Node owner disabled by effective config",
    };
    async function refused(group, name, text, options = {}) {
      const expectedCategory = group === "partial" ?
        partialCategories[name.replace(/ (alone|alongside valid owner)$/, "")] :
        group === "competing" ? competingCategories[name] : "missing physical Node input owner";
      assert.ok(expectedCategory, "negative case lacks an intended refusal category: " + name);
      let refusal;
      try {
        await validateNodeOwners(text, producerFile, {
          required: true,
          ...options,
        });
      } catch (error) {
        refusal = error.message;
      }
      assert.ok(refusal, "ownership unexpectedly accepted: " + name);
      const category = refusal.split("\n")[0];
      assert.equal(category, expectedCategory, "wrong refusal category for " + name);
      matrix[group].push({ name, expectedCategory, category, refusal });
    }
    await refused(
      "partial",
      "missing owner",
      wrapSteps("      - run: echo no-node\n"),
    );
    for (const [name, step] of orphanSteps)
      for (const alongside of [false, true])
        await refused(
          "partial",
          name + (alongside ? " alongside valid owner" : " alone"),
          wrapSteps((alongside ? validStep : "") + step),
        );
    for (const missing of ["node", "actions/setup-node"])
      for (const alongside of [false, true]) {
        const second = validStep
          .replace("25.0.0", "26.0.0")
          .replace("949feb2413d6458794dcd2491c4babbbce0c15c1", "b".repeat(40));
        await refused(
          "partial",
          "missing SDK " +
            missing +
            (alongside ? " alongside valid owner" : " alone"),
          wrapSteps((alongside ? validStep : "") + second),
          {
            sdk: async (...args) => {
              const result = await actions.extractPackageFile(...args);
              return {
                ...result,
                deps: result.deps.filter(
                  (dep) =>
                    !(
                      dep.depName === missing &&
                      (missing === "node"
                        ? dep.currentValue === "26.0.0"
                        : dep.currentDigest === "b".repeat(40))
                    ),
                ),
              };
            },
          },
        );
      }
    await assert.rejects(
      refused("partial", "missing SDK node alone", valid, {
        sdk: async () => { throw new Error("update-failure"); },
      }),
      /wrong refusal category for missing SDK node alone/,
      "an unrelated replacement/SDK failure must not satisfy an ownership refusal",
    );
    matrix.categoryGuardControl = {unrelatedFailureRejected: true};
    for (const [datasource, packageName, blank] of [
      ["node-version", "node", ""],
      ["github-tags", "nodejs/node", ""],
      ["npm", "other-package", "\n"],
      ["node-version", "node", "\n"],
    ])
      await refused(
        "competing",
        datasource + "/" + packageName + (blank ? " blank line" : ""),
        valid.replace(
          "          node-version:",
          "          # renovate: datasource=" +
            datasource +
            " depName=" +
            packageName +
            "\n" +
            blank +
            "          node-version:",
        ),
      );
    const nodeSelector = '**.with."node-version"[$type($) = "string"].{"currentValue": $}';
    const nodeMajorSelector = '**.with."node-version"[$type($) = "string"].' +
      '{"currentValue": $substringBefore($, ".")}';
    const numericSelector = '**.with."node-version"[$type($) = "number"].' +
      '{"currentValue": $string($)}';
    const coupledSelector = '($v := **.with."node-version"; ' +
      '$a := $number($substringBefore($v[0], ".")); ' +
      '$b := $number($substringBefore($v[1], ".")); {"currentValue": $string($a-$b+24)})';
    const phpSelector = '**.with."php-version"[$type($) = "string"].{"currentValue": $}';
    const jsonataManager = (matchStrings, datasourceTemplate, depNameTemplate) => ({
      customType: "jsonata",
      managerFilePatterns: [producerFile],
      fileFormat: "yaml",
      matchStrings,
      datasourceTemplate,
      depNameTemplate,
    });
    const withManager = (manager) => ({
      ...effectiveProducer,
      customManagers: [...effectiveProducer.customManagers, manager],
    });
    const equalVersions = wrapSteps(validStep.replace("25.0.0", "8.3.2") +
      "      - uses: shivammathur/setup-php@" + "a".repeat(40) +
      "\n        with:\n          php-version: 8.3.2\n");
    const disjointManager = jsonataManager([phpSelector], "npm", "other-package");
    const disjointRows = (await extract(equalVersions, producerFile, disjointManager))?.deps || [];
    assert.deepEqual(disjointRows.map(dep => dep.currentValue), ["8.3.2"]);
    const duplicateManager = jsonataManager([phpSelector, nodeSelector], "npm", "other-package");
    const duplicateRows =
      (await extract(equalVersions, producerFile, duplicateManager))?.deps || [];
    assert.equal(duplicateRows.length, 2);
    assert.deepEqual(duplicateRows[0], duplicateRows[1]);
    const disjoint = await validateNodeOwners(equalVersions, producerFile, {
      required: true,
      config: withManager(disjointManager),
    });
    matrix.positive.push({ name: "jsonata equal version on disjoint input", accepted: true,
      ...disjoint });
    const numericNode = valid.replace("25.0.0", "25");
    const numericDiscovery = await actions.extractPackageFile(numericNode, producerFile, {});
    assert.ok(numericDiscovery.deps.some(dep => nodeRecord(dep) && dep.currentValue === "25"));
    const coupledNode = wrapSteps(validStep + validStep.replace("25.0.0", "24.0.0"));
    for (const [name, text, manager] of [
      ["jsonata Node owner", valid, jsonataManager([nodeSelector], "node-version", "node")],
      ["jsonata different package", valid, jsonataManager([nodeSelector], "npm", "other-package")],
      ["jsonata equal rows on different inputs", equalVersions, duplicateManager],
      ["jsonata Node major only", valid,
        jsonataManager([nodeMajorSelector], "npm", "other-package")],
      ["jsonata numeric Node input", numericNode,
        jsonataManager([numericSelector], "npm", "other-package")],
      ["jsonata coupled Node inputs", coupledNode,
        jsonataManager([coupledSelector], "npm", "other-package")],
    ]) await refused("competing", name, text, { config: withManager(manager) });
    await refused("competing", "disabled native manager", valid, {
      config: { ...effectiveProducer, enabledManagers: ["custom.regex"] },
    });
    await refused("competing", "disabled native manager config", valid, {
      config: {...effectiveProducer, "github-actions": {enabled: false}},
    });
    await refused("competing", "excluded native manager file", valid, {
      config: {...effectiveProducer,
        "github-actions": {managerFilePatterns: ["never-matches.yml"]}},
    });
    await refused("competing", "disabled effective native rule", valid, {
      config: {
        ...effectiveProducer,
        packageRules: [
          ...(effectiveProducer.packageRules || []),
          {
            matchManagers: ["github-actions"],
            matchPackageNames: ["actions/node-versions"],
            enabled: false,
          },
        ],
      },
    });
    const fake =
      "          steps:\n            - uses: " +
      setup +
      "\n              with:\n                node-version: 25.0.0\n";
    for (const header of [
      "|",
      "&payload |",
      "!!str |",
      '"script',
      '&payload "script',
      '!!str "script',
      "'script",
    ]) {
      const quoted = header.includes("script");
      const text = wrapSteps(
        "      - run: " +
          header +
          "\n" +
          fake +
          (quoted
            ? header.includes('"')
              ? '          "\n'
              : "          '\n"
            : ""),
      );
      await refused("scalar", header + " scalar spoof", text);
      // Alongside a genuine owner, scalar text contributes no independent authority.
      const alongside = await validateNodeOwners(
        text.replace("    steps:\n", "    steps:\n" + validStep),
        producerFile,
        { required: true },
      );
      assert.equal(
        alongside.physical,
        1,
        "scalar text must not count as a second owner",
      );
      matrix.scalar.push({ name: header + " alongside valid owner", ...alongside });
    }
    for (const file of fs
      .readdirSync(root + "/.github/workflows")
      .filter((file) => /\.ya?ml$/.test(file))) {
      const name = ".github/workflows/" + file;
      matrix.production.push({
        file: name,
        ...(await validateNodeOwners(
          fs.readFileSync(root + "/" + name, "utf8"),
          name,
          { required: name === producerFile },
        )),
      });
    }
    const sharedNodeFile = ".github/actions/shared-node/action.yml";
    matrix.production.push({
      file: sharedNodeFile,
      ...(await validateNodeOwners(
        fs.readFileSync(root + "/" + sharedNodeFile, "utf8"),
        sharedNodeFile,
        { required: true },
      )),
    });
    matrix.oracle = {
      image: fs.readFileSync(packageRoot + "/source-image.txt", "utf8").trim(),
      version: JSON.parse(fs.readFileSync(packageRoot + "/package.json")).version,
      yamlVersion: packageRequire("yaml/package.json").version,
      provenance:
        "existing integrity-pinned cached Renovate SDK; public APIs only; " +
        "no oracle source copied",
      license: {
        renovate: JSON.parse(fs.readFileSync(packageRoot + "/package.json"))
          .license,
        yaml: packageRequire("yaml/package.json").license,
      },
      command:
        "node --experimental-vm-modules -e <repository-owned matrix> " +
        "<cached-sdk> <repository> <limited-config>",
      redistribution: "no oracle source redistributed",
    };
    const nodeActionFile = ".github/actions/shared-node/action.yml";
    const nodeAction = fs.readFileSync(root + "/" + nodeActionFile,"utf8");
    const nodeFileMatches = require(base + "util/string-match.js").matchRegexOrGlobList;
    assert.ok(nodeFileMatches(nodeActionFile,actions.defaultConfig.managerFilePatterns),
      "shared composite must remain in native manager file discovery");
    const setupPins = [...nodeAction.matchAll(
      /^ +uses: actions\/setup-node@([a-f0-9]{40}) # (v[0-9]+\.[0-9]+\.[0-9]+)$/gm,
    )];
    assert.equal(setupPins.length,1,"one literal immutable setup-node pin and tag");
    const sharedDiscovery = await actions.extractPackageFile(nodeAction,nodeActionFile,{});
    const dynamicNodes = sharedDiscovery.deps.filter(dep => dep.depName === "node");
    assert.ok(dynamicNodes.length >= 1,"dynamic Node input must be discovered");
    // github-actions preserves this expression; native lookup rejects its value before I/O.
    assert.ok(dynamicNodes.every(dep =>
      dep.currentValue === "${{ steps.version.outputs.node_version }}" && !dep.skipReason));
    const nodeVm = require("vm");
    const lookupFile = base + "workers/repository/process/lookup/index.js";
    const lookupRequire = require("module").createRequire(lookupFile);
    const datasourceIndex = lookupRequire.resolve("../../../../modules/datasource/index.js");
    const ioAttempts = [];
    const datasourceIo = ["getDigest","getPkgReleases","getRawPkgReleases"];
    const denied = label => (...args) => {
      ioAttempts.push(label);
      throw new Error("unexpected shared Node discovery I/O: " + label);
    };
    const guardedLookup = new nodeVm.SourceTextModule(fs.readFileSync(lookupFile,"utf8"),
      {identifier:lookupFile});
    const restored = [];
    for(const [module,names] of [
      [require("http"),["request","get"]], [require("https"),["request","get"]],
      [require("net"),["connect","createConnection"]],
      [require("net").Socket.prototype,["connect"]], [require("tls"),["connect"]],
      [require("dns"),["lookup","resolve","resolve4","resolve6"]],
      [require("dns").promises,["lookup","resolve","resolve4","resolve6"]],
      [require("dgram").Socket.prototype,["send","connect"]],
      [globalThis,["fetch","WebSocket"]],
    ]) for(const name of names) {
      if(typeof module[name] !== "function") continue;
      const original = module[name];
      module[name] = denied("transport."+name);
      restored.push(()=>{module[name]=original;});
    }
    require("module").syncBuiltinESMExports();
    let nodeLookupProof;
    try {
      await guardedLookup.link(specifier => {
        const resolved = lookupRequire.resolve(specifier);
        const actual = lookupRequire(specifier);
        const names = Object.keys(actual);
        return new nodeVm.SyntheticModule(names,function() {
          for(const name of names) this.setExport(name,
            resolved === datasourceIndex && datasourceIo.includes(name)
              ? denied("datasource."+name) : actual[name]);
        });
      });
      await guardedLookup.evaluate();
      const results = [];
      for(const row of dynamicNodes) {
        const result = await guardedLookup.namespace.lookupUpdates({...row,
          manager:"github-actions",packageFile:nodeActionFile});
        const unwrapped = await result.unwrap();
        assert.equal(unwrapped.ok,true);
        assert.equal(unwrapped.val.skipReason,"invalid-value");
        assert.deepEqual(unwrapped.val.updates,[]);
        assert.deepEqual(ioAttempts,[],"dynamic Node must cause no datasource/network I/O");
        results.push(unwrapped.val);
      }
      // A real valid-version lookup must reach the denied datasource: the guard is live.
      await guardedLookup.namespace.lookupUpdates({...dynamicNodes[0],currentValue:nodeVersion,
        manager:"github-actions",packageFile:nodeActionFile,updatePinnedDependencies:true});
      assert.ok(ioAttempts.some(value=>value.startsWith("datasource.")),
        "valid native lookup must exercise the datasource guard");
      nodeLookupProof = {extracted:dynamicNodes,results,blockedDatasourceMethods:datasourceIo,
        transportGuardControl:ioAttempts.slice()};
    } finally {
      for(const restore of restored.reverse()) restore();
      require("module").syncBuiltinESMExports();
    }
    const setupOwners = sharedDiscovery.deps.filter(dep => dep.depName === "actions/setup-node");
    assert.equal(setupOwners.length,1,"one native Action owner for this literal occurrence");
    assert.equal(setupOwners[0].currentDigest,setupPins[0][1]);
    assert.equal(setupOwners[0].currentValue,setupPins[0][2]);
    assert.equal((await nodeCustom(nodeActionFile,nodeAction)).length,0);
    const updaterFile = ".github/workflows/shared-devcontainer-updates.yml";
    const updaterText = fs.readFileSync(root + "/" + updaterFile,"utf8");
    const updaterDiscovery = await actions.extractPackageFile(updaterText,updaterFile,{});
    assert.equal(updaterDiscovery.deps.filter(
      dep => dep.depName === "node" && !dep.skipReason).length,0);
    assert.equal((await nodeCustom(updaterFile,updaterText)).length,0);
    const workflow = await actions.extractPackageFile(
      "---\njobs:\n  shared:\n    uses: Strukturpiloten/boxferry/.github/workflows/rust-ci.yml@" +
        old +
        " # automation-v1\n",
      ".github/workflows/ci.yml",
      {},
    );
    assert.equal(workflow.deps.length, 1);
    assert.equal(workflow.deps[0].datasource, "github-digest");
    assert.equal(workflow.deps[0].currentDigest, old);
    const extraComment =
      "---\njobs:\n  shared:\n    uses: " +
      "Strukturpiloten/boxferry/.github/workflows/shared-dependency-eligibility.yml@" +
      old +
      " # automation-v1 interface v1\n";
    const nativeRef = await actions.extractPackageFile(
      extraComment,
      ".github/workflows/ci.yml",
      {},
    );
    assert.equal(nativeRef.deps[0].datasource, "github-digest");
    assert.equal(nativeRef.deps[0].currentValue, "automation-v1");
    const refUpdate = await doAutoReplace(
      {
        ...nativeRef.deps[0],
        manager: "github-actions",
        packageFile: ".github/workflows/ci.yml",
        depIndex: 0,
        newValue: "automation-v1",
        newDigest: next,
      },
      extraComment,
      false,
    );
    assert.equal(refUpdate, extraComment.replace(old, next));
    replacements++;
    const cases = [
      [
        { manager: "regex", datasource: "pypi", packageName: "uv" },
        "Python automation",
      ],
      [
        {
          manager: "regex",
          datasource: "github-release-attachments",
          packageName: "astral-sh/uv",
        },
        "Python automation",
      ],
      [
        { manager: "pep621", datasource: "pypi", packageName: "ruff" },
        "Python automation",
      ],
      [
        {
          manager: "cargo",
          datasource: "crate",
          packageName: "compose-lens",
          updateType: "minor",
        },
        "First-party Rust releases",
      ],
      [
        {
          manager: "github-actions",
          datasource: "github-digest",
          packageName: "Strukturpiloten/boxferry",
          updateType: "digest",
        },
        "Shared BoxFerry automation",
      ],
      [
        {
          manager: "regex",
          datasource: "docker",
          packageName: "ghcr.io/renovatebot/renovate",
          updateType: "major",
        },
        "Renovate native test runtime",
      ],
    ];
    for (const [dep, group] of cases) {
      const result = await applyPackageRules({
        ...shared,
        depName: dep.packageName,
        ...dep,
      });
      assert.equal(result.groupName, group);
      assert.equal(result.automerge, true);
      assert.equal(result.dependencyDashboardApproval, false);
      assert.equal(result.rebaseWhen, "auto");
    }
    const defaults = require(base+"config/defaults.js").getConfig();
    const { generateBranchName } = require(base+"workers/repository/updates/branch-name.js");
    const { generateBranchConfig } = require(base+"workers/repository/updates/generate.js");
    const sourceAdoption = await applyPackageRules({...defaults,...shared,
      manager:"regex",datasource:"github-digest",depName:"Strukturpiloten/boxferry",
      packageName:"Strukturpiloten/boxferry",packageFile:".github/automation.json",
      updateType:"digest",currentValue:"automation-v1",newValue:"automation-v1",
      currentDigest:old,newDigest:next,isDigest:true});
    const nodeImage = await applyPackageRules({...defaults,...shared,
      manager:"regex",datasource:"docker",depName:"docker.io/library/node",
      packageName:"docker.io/library/node",packageFile:".devcontainer/Dockerfile",
      updateType:"major",currentValue:"24.0.0",newValue:"25.0.0",newVersion:"25.0.0",newMajor:25,
      currentDigest:"sha256:"+digest,newDigest:"sha256:"+"b".repeat(64)});
    assert.equal(nodeImage.minimumReleaseAge,"3 days");
    assert.equal(nodeImage.minimumReleaseAgeBehaviour,"timestamp-required");
    assert.equal(nodeImage.separateMajorMinor,false);
    assert.equal(sourceAdoption.minimumReleaseAge,"0 days");
    generateBranchName(sourceAdoption);
    generateBranchName(nodeImage);
    assert.equal(nodeImage.branchName,sourceAdoption.branchName);
    const coupledBranch=generateBranchConfig([sourceAdoption,nodeImage]);
    assert.equal(coupledBranch.upgrades.length,2);
    assert.equal(coupledBranch.groupName,"Shared BoxFerry automation");
    const waitingBranch=generateBranchConfig([{...sourceAdoption,pendingChecks:false},
      {...nodeImage,pendingChecks:true}]);
    assert.equal(waitingBranch.upgrades.length,1);
    assert.equal(waitingBranch.upgrades[0].depName,"Strukturpiloten/boxferry");
    assert.equal(nodeImage.minimumReleaseAge,"3 days");
    const agedNode={...nodeImage,pendingChecks:false};
    generateBranchName(agedNode);
    assert.equal(agedNode.branchName,sourceAdoption.branchName);
    const readyBranch=generateBranchConfig([{...sourceAdoption,pendingChecks:false},agedNode]);
    assert.equal(readyBranch.upgrades.length,2);
    const ordinaryCrate=await applyPackageRules({...defaults,...shared,manager:"cargo",
      datasource:"crate",depName:"compose-lens",packageName:"compose-lens",updateType:"minor"});
    assert.equal(ordinaryCrate.groupName,"First-party Rust releases");
    assert.equal(ordinaryCrate.minimumReleaseAge,"0 days");
    for(const change of [{packageName:"docker.io/library/alpine"},
      {packageFile:"other/Dockerfile"},{manager:"dockerfile"},
      {datasource:"node-version",packageName:"node",packageFile:".github/workflows/ci.yml"}]) {
      const unrelated=await applyPackageRules({...defaults,...shared,manager:"regex",
        datasource:"docker",packageName:"docker.io/library/node",depName:"docker.io/library/node",
        packageFile:".devcontainer/Dockerfile",updateType:"major",...change});
      assert.notEqual(unrelated.groupName,"Shared BoxFerry automation");
      assert.equal(unrelated.minimumReleaseAge,"3 days");
    }
    const featureName = "ghcr.io/devcontainers/features/github-cli";
    const featurePath = ".devcontainer/devcontainer.json";
    const featureLockPath = ".devcontainer/devcontainer-lock.json";
    assert.equal(common.customManagers.some(manager =>
      manager.managerFilePatterns.some(pattern => pattern.includes("devcontainer-lock"))), false);
    const devcontainer = require(base + "modules/manager/devcontainer/index.js");
    const { matchRegexOrGlobList } = require(base + "util/string-match.js");
    assert.equal(
      matchRegexOrGlobList(
        featureLockPath,
        devcontainer.defaultConfig.managerFilePatterns,
      ),
      false,
    );
    const declaration = JSON.stringify({
      features: { [featureName + ":1.1.0"]: { version: "2.103.2" } },
    });
    const declared = devcontainer.extractPackageFile(declaration, featurePath, {});
    assert.equal(declared.deps.length, 1);
    const declarationEffective = await applyPackageRules({
      ...shared,
      ...declared.deps[0],
      manager: "devcontainer",
      packageName: featureName,
      packageFile: featurePath,
    });
    assert.equal(declarationEffective.enabled, false);
    const declarationUpdated = await doAutoReplace(
      {
        ...declarationEffective,
        manager: "devcontainer",
        packageFile: featurePath,
        depIndex: 0,
        newValue: "1.2.0",
      },
      declaration,
      false,
    );
    assert.equal(
      JSON.parse(declarationUpdated).features[featureName + ":1.2.0"].version,
      "2.103.2",
    );
    const cliOption = await applyPackageRules({
      ...shared,
      manager: "regex",
      datasource: "github-releases",
      packageName: "cli/cli",
      depName: "cli/cli",
      packageFile: featurePath,
    });
    assert.equal(cliOption.enabled, false);
    assert.equal(cliOption.minimumReleaseAgeBehaviour, "timestamp-required");
    replacements += 2;
    // Execute the unmodified pinned ESM prune algorithm with no real platform writes.
    const vm = require("node:vm");
    const {PackageFiles} = require(base+"workers/repository/package-files.js");
    const context = vm.createContext({});
    const removed = [], visited = [];
    const prefix = "renovate-devcontainer/";
    const stubs = {
      "../../../constants/error-messages.js": {},
      "../../../util/regex.js": {regEx: value => new RegExp(value)},
      "../../../config/global.js": {GlobalConfig: {get: () => undefined}},
      "../../../util/string.js": {uniqueStrings:
        (value,index,array) => array.indexOf(value)===index},
      "../../../logger/index.js": {logger: new Proxy({}, {get:()=>()=>{}})},
      "../../../util/git/index.js": {getBranchList:()=>
        [prefix+"features",prefix+"lock-file-maintenance","unrelated"],
        setUserRepoConfig:()=>{}},
      "../../../modules/platform/scm.js": {scm:{isBranchModified:async branch=>{
        visited.push(branch);return false;},
        deleteBranch:async branch=>removed.push(branch)}},
      "../../../modules/platform/index.js": {platform:{findPr:async()=>null}},
      "../../../modules/platform/comment.js": {ensureComment:()=>{
        throw Error("unexpected comment");}},
      "../package-files.js": {PackageFiles},
      "../process/index.js": {isMultiBaseBranch:()=>false},
      "../reconfigure/utils.js": {getReconfigureBranchName: value=>value+"reconfigure"},
      "@sindresorhus/is": {isNonEmptyStringAndNotWhitespace:
        value=>typeof value==="string"&&!!value.trim()},
    };
    const pruneModule = new vm.SourceTextModule(
      fs.readFileSync(base+"workers/repository/finalize/prune.js","utf8"),{context});
    await pruneModule.link(specifier=>{
      assert.ok(Object.hasOwn(stubs,specifier),"unreviewed native prune import "+specifier);
      const values=stubs[specifier];
      return new vm.SyntheticModule(Object.keys(values),function(){
        for(const [name,value] of Object.entries(values))this.setExport(name,value);
      },{context});
    });
    await pruneModule.evaluate();
    const pruneConfig={repoIsOnboarded:true,defaultBranch:"main",
      branchPrefix:prefix,pruneStaleBranches:true};
    await pruneModule.namespace.pruneStaleBranches(pruneConfig,[]);
    assert.deepEqual(removed,[prefix+"features"]);
    assert.deepEqual(visited,[prefix+"features"]);
    removed.length=0;visited.length=0;
    await pruneModule.namespace.pruneStaleBranches(pruneConfig,[prefix+"features"]);
    assert.deepEqual(removed,[]);
    assert.deepEqual(visited,[]);
    if (typeof PackageFiles.hasLookupFailure === "function") {
      try {
        PackageFiles.add("main", {"github-actions": [{deps: [{lookupFailed: true}]}]});
        assert.equal(PackageFiles.hasLookupFailure(), true);
        await pruneModule.namespace.pruneStaleBranches(pruneConfig,[]);
        assert.deepEqual(removed,[]);
        assert.deepEqual(visited,[]);
      } finally { PackageFiles.clear(); }
    }
    GlobalConfig.set({localDir:root});
    const npmExtractor = require(base+"modules/manager/npm/extract/index.js");
    const cliManifest = "automation/devcontainer/package.json";
    const cliPackage = await npmExtractor.extractPackageFile(
      fs.readFileSync(root+"/"+cliManifest,"utf8"),cliManifest,{});
    assert.equal(cliPackage.managerData.npmLock,"automation/devcontainer/package-lock.json");
    assert.equal(cliPackage.deps.filter(dep=>dep.depName==="@devcontainers/cli").length,1);
    for(const manager of common.customManagers) {
      assert.equal(
        await extract(fs.readFileSync(root+"/"+cliManifest,"utf8"),cliManifest,manager),null);
    }
    GlobalConfig.set({localDir:temporary});
    const limited = JSON.parse(process.argv[3]);
    const optionManager = limited.customManagers[0];
    const option = await extract(declaration,featurePath,optionManager);
    assert.equal(option.deps.length,1);
    assert.equal(option.deps[0].depName,"cli/cli");
    const optionUpdated = await doAutoReplace({...optionManager,...option.deps[0],
      manager:"regex",depIndex:0,packageFile:featurePath,newValue:"2.104.0"},declaration,false);
    assert.equal(JSON.parse(optionUpdated).features[featureName+":1.1.0"].version,"2.104.0");
    assert.equal(await extract('{"version":"2.103.2"}',featurePath,optionManager),null);
    for(const [depType,enabled] of [["feature",true],["image",false],["node",false],
      ["go",false],["python",false],["ruby",false]]) {
      const actual = await applyPackageRules({...limited,manager:"devcontainer",depType,
        packageName:featureName,packageFile:featurePath});
      assert.equal(actual.enabled,enabled);
      assert.equal(actual.minimumReleaseAge,"3 days");
      assert.equal(actual.groupName,"Dev Container features");
    }
    const limitedOption = await applyPackageRules({...limited,...option.deps[0],manager:"regex",
      packageName:"cli/cli",packageFile:featurePath});
    assert.equal(limitedOption.minimumReleaseAge,"3 days");
    assert.equal(limitedOption.dependencyDashboardApproval,false);
    assert.equal(limitedOption.automerge,false);
    assert.equal(limitedOption.groupName,"Dev Container features");
    replacements++;
    // Runner policy uses the real native extractor; matrix-only discovery remains caller-owned.
    const runnerSemantics = {
      native: [],
      matrix: [],
      exclusions: [],
      scopeControls: [],
    };
    const runnerWorkflow = [
      "---",
      "jobs:",
      "  linux:",
      "    runs-on: ubuntu-24.04",
      "    steps:",
      "      - uses: " + setup,
      "        with:",
      "          node-version: " + nodeVersion,
      // Synthetic immutable Action identity: extraction fixture only, never downloaded/executed.
      "      - uses: actions/setup-python@" + old + " # v1.2.3",
      "        with:",
      "          python-version: 3.13.14",
      "  apple:",
      "    runs-on: macos-15",
      "    steps:",
      "      - run: true",
      "  microsoft:",
      "    runs-on: windows-2025",
      "    steps:",
      "      - run: true",
      "",
    ].join("\n");
    const runnerFile = ".github/workflows/runner-policy.yml";
    const runnerDiscovery = await actions.extractPackageFile(
      runnerWorkflow,
      runnerFile,
      {},
    );
    const nativeRunners = runnerDiscovery.deps.filter(
      (dep) => dep.datasource === "github-runners",
    );
    assert.deepEqual(nativeRunners.map((dep) => dep.depName).sort(), [
      "macos",
      "ubuntu",
      "windows",
    ]);
    assert.ok(
      nativeRunners.every(
        (dep) => dep.depType === "github-runner" && !dep.skipReason,
      ),
    );
    const runnerRule = shared.packageRules.filter((rule) =>
      rule.matchDatasources?.includes("github-runners"),
    );
    assert.equal(
      runnerRule.length,
      1,
      "one existing runner rule, not a duplicate policy",
    );
    assert.deepEqual(runnerRule[0].matchManagers, [
      "custom.regex",
      "github-actions",
    ]);
    const priorRunnerConfig = structuredClone(shared);
    priorRunnerConfig.packageRules.find((rule) =>
      rule.matchDatasources?.includes("github-runners"),
    ).matchManagers = ["custom.regex"];
    async function runnerPolicy(dep, manager, file, config = shared) {
      const result = await applyPackageRules({
        ...config,
        ...dep,
        manager,
        packageFile: file,
        packageName: dep.packageName || dep.depName,
      });
      return {
        enabled: result.enabled !== false,
        minimumReleaseAge: result.minimumReleaseAge,
        behaviour: result.minimumReleaseAgeBehaviour,
        approval: result.dependencyDashboardApproval,
        automerge: result.automerge,
      };
    }
    function requireRunnerPolicy(result) {
      assert.deepEqual(
        result,
        {
          enabled: true,
          minimumReleaseAge: "3 days",
          behaviour: "timestamp-optional",
          approval: false,
          automerge: true,
        },
        "native/custom runner selector retains operational age and quarantine policy",
      );
    }
    for (const file of [runnerFile, ".github/workflows/runner-policy.yaml"]) {
      for (const dep of nativeRunners) {
        const result = await runnerPolicy(dep, "github-actions", file);
        requireRunnerPolicy(result);
        runnerSemantics.native.push({
          file,
          depName: dep.depName,
          depType: dep.depType,
          datasource: dep.datasource,
          currentValue: dep.currentValue,
          result,
        });
      }
    }
    const actualProducerRunners = producerDiscovery.deps.filter(
      (dep) => dep.datasource === "github-runners",
    );
    assert.ok(
      actualProducerRunners.length > 0,
      "real producer CI native runner rows remain discoverable",
    );
    for (const dep of actualProducerRunners)
      requireRunnerPolicy(await runnerPolicy(dep, "github-actions", producerFile));
    runnerSemantics.actualProducerNativeRows = actualProducerRunners.length;
    const oldNative = await runnerPolicy(
      nativeRunners[0],
      "github-actions",
      runnerFile,
      priorRunnerConfig,
    );
    assert.equal(oldNative.behaviour, "timestamp-required");
    assert.throws(
      () => requireRunnerPolicy(oldNative),
      /runner selector retains operational age/,
    );
    runnerSemantics.preFixNativeControl = oldNative;
    const matrixWorkflow = [
      "---",
      "jobs:",
      "  fixture:",
      "    runs-on: ${{ matrix.runner }}",
      "    strategy:",
      "      matrix:",
      "        # renovate: datasource=github-runners",
      "        runner:",
      "          - ubuntu-24.04",
      "    steps:",
      "      - run: true",
      "",
    ].join("\n");
    const matrixNative = await actions.extractPackageFile(
      matrixWorkflow,
      runnerFile,
      {},
    );
    assert.equal(
      (matrixNative?.deps || []).filter(
        (dep) => dep.datasource === "github-runners",
      ).length,
      0,
      "pinned SDK leaves annotated matrix discovery to the caller custom extractor",
    );
    const matrixManager = {
      customType: "regex",
      datasourceTemplate: "github-runners",
      matchStrings: [
        "# renovate: datasource=github-runners\\n\\s+runner:\\n\\s+-\\s+" +
          "(?<depName>ubuntu)-(?<currentValue>[0-9]+\\.[0-9]+)",
      ],
    };
    const matrixRows =
      (await extract(matrixWorkflow, runnerFile, matrixManager))?.deps || [];
    assert.equal(matrixRows.length, 1);
    for (const dep of matrixRows) {
      const result = await runnerPolicy(dep, "regex", runnerFile);
      requireRunnerPolicy(result);
      runnerSemantics.matrix.push({
        depName: dep.depName,
        datasource: dep.datasource,
        currentValue: dep.currentValue,
        result,
      });
    }
    const canonicalRunnerExtractions = await Promise.all((shared.customManagers || []).map(
      manager => extract(runnerWorkflow + matrixWorkflow, runnerFile, manager),
    ));
    const canonicalRunnerRows = canonicalRunnerExtractions
      .flatMap(result => result?.deps || [])
      .filter((dep) => dep.datasource === "github-runners");
    assert.equal(
      canonicalRunnerRows.length,
      0,
      "common must not add a runner extractor/inventory",
    );
    runnerSemantics.canonicalCustomRunnerRows = canonicalRunnerRows.length;
    const nativeControls = runnerDiscovery.deps.filter(
      (dep) =>
        dep.packageName === "actions/python-versions" ||
        dep.packageName === "actions/node-versions" ||
        (dep.datasource === "github-tags" && dep.currentDigest),
    );
    assert.equal(
      nativeControls.length,
      4,
      "native Action SHA, Python and Node controls must be observed",
    );
    for (const dep of nativeControls) {
      const result = await runnerPolicy(dep, "github-actions", runnerFile);
      assert.deepEqual(
        result,
        await runnerPolicy(dep, "github-actions", runnerFile, priorRunnerConfig),
      );
      assert.deepEqual(result, {
        enabled: true,
        minimumReleaseAge: "3 days",
        behaviour: "timestamp-required",
        approval: false,
        automerge: true,
      });
      runnerSemantics.exclusions.push({
        depName: dep.depName,
        packageName: dep.packageName,
        depType: dep.depType,
        datasource: dep.datasource,
        result,
      });
    }
    for (const [manager, dep, expectedAge] of [
      [
        "cargo",
        { depName: "podman-lens", packageName: "podman-lens", datasource: "crate" },
        "0 days",
      ],
      [
        "pep621",
        { depName: "ruff", packageName: "ruff", datasource: "pypi" },
        "3 days",
      ],
      [
        "regex",
        {
          depName: "astral-sh/uv",
          packageName: "astral-sh/uv",
          datasource: "github-release-attachments",
        },
        "3 days",
      ],
    ]) {
      const result = await runnerPolicy(dep, manager, runnerFile);
      assert.deepEqual(
        result,
        await runnerPolicy(dep, manager, runnerFile, priorRunnerConfig),
      );
      assert.equal(result.enabled, true);
      assert.equal(result.approval, false);
      assert.equal(result.minimumReleaseAge, expectedAge);
      runnerSemantics.exclusions.push({
        depName: dep.depName,
        datasource: dep.datasource,
        result,
      });
    }
    for (const [label, manager, dep, file] of [
      [
        "outside workflow path",
        "github-actions",
        nativeRunners[0],
        "fixtures/runner.yml",
      ],
      [
        "unrelated package",
        "github-actions",
        { ...nativeRunners[0], packageName: "self-hosted" },
        runnerFile,
      ],
      [
        "unrelated datasource",
        "github-actions",
        { ...nativeRunners[0], datasource: "github-tags" },
        runnerFile,
      ],
      ["unrelated manager", "npm", nativeRunners[0], runnerFile],
    ]) {
      const result = await runnerPolicy(dep, manager, file);
      assert.equal(result.behaviour, "timestamp-required", label);
      assert.equal(result.minimumReleaseAge, "3 days", label);
      runnerSemantics.scopeControls.push({ label, result });
    }
    const timestampCases = [
      [
        "regex",
        "docker",
        "ghcr.io/example/tool",
        ".devcontainer/Dockerfile",
        null,
        true,
      ],
      [
        "devcontainer",
        "docker",
        "ghcr.io/devcontainers/features/github-cli",
        ".devcontainer/devcontainer.json",
        "feature",
        false,
      ],
      [
        "regex",
        "docker",
        "quay.io/libpod/alpine",
        "scripts/podman-live-conformance.sh",
        null,
        true,
      ],
      ["regex", "github-runners", "ubuntu", ".github/workflows/ci.yml", null, true],
      [
        "regex",
        "docker",
        "mcr.microsoft.com/devcontainers/rust",
        ".devcontainer/Dockerfile",
        null,
        true,
      ],
      [
        "regex",
        "docker",
        "code.forgejo.org/forgejo/forgejo",
        "fixtures/conformance/forgejo-application/images.tsv",
        null,
        false,
      ],
      [
        "regex",
        "docker",
        "quay.io/podman/stable",
        "scripts/native-runtime-pins.sh",
        null,
        false,
      ],
      [
        "regex",
        "custom.fcos-qemu-x86_64-stable",
        "fcos",
        "scripts/kind-vm-image.json",
        null,
        false,
      ],
      [
        "regex",
        "docker",
        "ghcr.io/example/tool",
        ".github/workflows/ci.yml",
        null,
        false,
      ],
      [
        "devcontainer",
        "docker",
        "ghcr.io/example/tool",
        ".devcontainer/devcontainer.json",
        "image",
        false,
      ],
      [
        "github-actions",
        "docker",
        "ghcr.io/example/tool",
        ".github/workflows/ci.yml",
        null,
        false,
      ],
    ];
    timestampCases.push(
      [
        "regex",
        "docker",
        "codeberg.org/forgejo/forgejo",
        "fixtures/conformance/forgejo-application/images.tsv",
        null,
        true,
      ],
      [
        "regex",
        "docker",
        "mcr.microsoft.com/other/tool",
        ".devcontainer/Dockerfile",
        null,
        false,
      ],
      [
        "regex",
        "docker",
        "ghcr.io/devcontainers/features/github-cli",
        ".devcontainer/devcontainer-lock.json",
        null,
        false,
      ],
      [
        "devcontainer",
        "docker",
        "ghcr.io/other/feature",
        ".devcontainer/devcontainer.json",
        "feature",
        false,
      ],
    );
    for (const [
      manager,
      datasource,
      packageName,
      packageFile,
      depType,
      optional,
    ] of timestampCases) {
      const actual = await applyPackageRules({
        ...shared,
        manager,
        datasource,
        packageName,
        depName: packageName,
        packageFile,
        depType,
      });
      assert.equal(
        actual.minimumReleaseAgeBehaviour,
        optional ? "timestamp-optional" : "timestamp-required",
      );
    }
    GlobalConfig.set({ localDir: root });
    const local = JSON.parse(fs.readFileSync(root + "/.github/renovate.json"));
    const { config: resolvedLocal } = await resolveConfigPresets(local);
    const localEffective = await applyPackageRules({
      ...resolvedLocal,
      manager: "cargo",
      datasource: "crate",
      packageName: "serde",
      depName: "serde",
    });
    assert.equal(Object.hasOwn(local, "rebaseWhen"), false, "inherit shared queue policy");
  assert.equal(localEffective.rebaseWhen, "auto");
    const adopted = (local.extends || []).some((ref) =>
      ref.startsWith("github>Strukturpiloten/boxferry//renovate-presets/common#"),
    );
    const managers = [
      ...(local.customManagers || []),
      ...(adopted ? common.customManagers : []),
    ];
    const files = cp
      .execFileSync(
        "git",
        ["ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        { cwd: root, encoding: "utf8" },
      )
      .split("\0")
      .filter(Boolean);
    const owners = new Map();
    let extracted = 0;
    for (let index = 0; index < managers.length; index++) {
      const manager = managers[index];
      for (const file of files) {
        if (
          !manager.managerFilePatterns.some((pattern) =>
            new RegExp(pattern.slice(1, -1)).test(file),
          )
        )
          continue;
        const result = await extract(
          fs.readFileSync(path.join(root, file), "utf8"),
          file,
          manager,
        );
        for (const dep of result?.deps || []) {
          const key = JSON.stringify([
            file,
            dep.replaceString,
            dep.currentValue,
            dep.currentDigest,
          ]);
          if (!owners.has(key)) owners.set(key, new Set());
          owners.get(key).add(index);
          extracted++;
        }
      }
    }
    assert.equal(
      [...owners.values()].filter((value) => value.size > 1).length,
      0,
      "duplicate active custom extraction owners",
    );
    console.log(
      JSON.stringify({
        version: JSON.parse(fs.readFileSync(packageRoot + "/package.json")).version,
        replacements,
        ruleCases: cases.length,
        operationalExtractions: extracted,
        runnerSemantics,
        nodeOwnership: {physicalProducerLiterals:literalVersions.length,
          nativeProducerRows:producerNodes, lookup:nodeLookupProof,
          actionOwners:setupOwners, matrix},
validationWiring: (() => {
  const ci=YAML.parse(producerText);
  const release=YAML.parse(fs.readFileSync(root+'/.github/workflows/release.yml','utf8'));
  return {automation:ci.jobs.automation, required:ci.jobs["pr-gate"],
    validationPlan:ci.jobs["validation-plan"],
    documentation:ci.jobs.documentation,
    observers:Object.fromEntries(
      Object.entries(ci.jobs).filter(([id]) => id.startsWith("focused-"))
    ),
    events:Object.keys(ci.on), release:release.jobs.deterministic};
})(),
      }),
    );
  } finally {
    fs.rmSync(temporary, { recursive: true, force: true });
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
"""
        with patch.dict(os.environ, {"BOXFERRY_NODE": "/trusted/node"}):
            limited = limited_config(
                "Strukturpiloten/boxferry", Path("/trusted/source"), Path("/trusted/python")
            )
        completed = subprocess.run(
            [
                str(native_node(runtime)),
                "--experimental-vm-modules",
                "-e",
                script,
                str(runtime),
                str(ROOT),
                json.dumps(limited),
            ],
            cwd=ROOT,
            input=pinned_preset_input(ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        if evidence := os.environ.get("BOXFERRY_NODE_OWNERSHIP_EVIDENCE"):
            output = Path(evidence)
            output.write_text(
                json.dumps(json.loads(completed.stdout.splitlines()[-1]), indent=2) + "\n"
            )
            output.with_suffix(".raw.log").write_text(completed.stdout + completed.stderr)
        report = json.loads(completed.stdout.splitlines()[-1])
        type(self)._cached_native_report = report
        return report

    def test_real_extraction_replacement_rule_order_and_unique_local_owners(self) -> None:
        report = self._native_report()
        self.assertGreater(report["replacements"], 0)
        self.assertGreater(report["operationalExtractions"], 0)

    def test_native_and_custom_runner_selectors_preserve_age_and_unrelated_updates(self) -> None:
        proof = self._native_report()["runnerSemantics"]
        self.assertEqual(len(proof["native"]), 6)
        self.assertGreater(proof["actualProducerNativeRows"], 0)
        self.assertEqual(len(proof["matrix"]), 1)
        self.assertEqual(proof["canonicalCustomRunnerRows"], 0)
        self.assertEqual(proof["preFixNativeControl"]["behaviour"], "timestamp-required")
        self.assertEqual(len(proof["exclusions"]), 7)
        self.assertEqual(len(proof["scopeControls"]), 4)
        self.assertTrue(all(row["result"]["enabled"] for row in proof["exclusions"]))

    def test_native_node_owner_accepts_real_block_anchor_alias_and_decoded_yaml(self) -> None:
        matrix = self._native_report()["nodeOwnership"]["matrix"]
        self.assertEqual(len(matrix["positive"]), 8)
        for observed in matrix["positive"]:
            with self.subTest(observed=observed["name"]):
                self.assertTrue(observed["accepted"])
                self.assertEqual(observed["physical"], 1)
                self.assertGreaterEqual(observed["nativeRows"], 1)
        pin = json.loads((ROOT / "automation/renovate-runtime.json").read_text())["image"]
        self.assertEqual(matrix["oracle"]["version"], pin.split(":", 1)[1].split("@", 1)[0])
        production = {item["file"]: item for item in matrix["production"]}
        self.assertEqual(production[".github/workflows/ci.yml"]["physical"], 1)
        self.assertEqual(production[".github/actions/shared-node/action.yml"]["physical"], 1)

    def test_native_node_owner_rejects_partial_or_missing_ownership(self) -> None:
        cases = self._native_report()["nodeOwnership"]["matrix"]["partial"]
        self.assertEqual(len(cases), 27)
        for case in cases:
            self.assertEqual(case["category"], case["expectedCategory"])
            self.assertEqual(case["refusal"].splitlines()[0], case["expectedCategory"])
        self.assertEqual(sum("alongside valid owner" in case["name"] for case in cases), 13)
        self.assertTrue(
            self._native_report()["nodeOwnership"]["matrix"]["categoryGuardControl"][
                "unrelatedFailureRejected"
            ]
        )

    def test_native_node_owner_rejects_competing_effective_managers(self) -> None:
        cases = self._native_report()["nodeOwnership"]["matrix"]["competing"]
        self.assertEqual(len(cases), 14)
        for case in cases:
            self.assertEqual(case["category"], case["expectedCategory"])
            self.assertEqual(case["refusal"].splitlines()[0], case["expectedCategory"])

    def test_native_node_scalar_text_is_not_an_owner(self) -> None:
        cases = self._native_report()["nodeOwnership"]["matrix"]["scalar"]
        self.assertEqual(len(cases), 14)
        for observed in cases:
            if "refusal" in observed:
                self.assertEqual(observed["category"], "missing physical Node input owner")
                self.assertEqual(observed["refusal"].splitlines()[0], observed["expectedCategory"])
            else:
                self.assertEqual(observed["physical"], 1)

    def test_native_node_dynamic_lookup_stays_inactive(self) -> None:
        proof = self._native_report()["nodeOwnership"]["lookup"]
        self.assertTrue(proof["transportGuardControl"])
        self.assertTrue(
            all(value.startswith("datasource.") for value in proof["transportGuardControl"])
        )
        for result in proof["results"]:
            self.assertEqual(result["skipReason"], "invalid-value")
            self.assertEqual(result["updates"], [])

    def test_native_node_runtime_missing_or_corrupt_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="boxferry-native-cache-control-") as directory:
            runtime = Path(directory)
            for corrupt in (False, True):
                with self.subTest(corrupt=corrupt):
                    if corrupt:
                        (runtime / "source-image.txt").write_text("wrong-image")
                        (runtime / "package.json").write_text("{}")
                    with self.assertRaisesRegex(AssertionError, "missing or corrupt pinned native"):
                        _validate_native_runtime(runtime)
            pin = json.loads((ROOT / "automation/renovate-runtime.json").read_text())["image"]
            (runtime / "source-image.txt").write_text(pin)
            (runtime / "package.json").write_text(
                json.dumps({"version": pin.split(":", 1)[1].split("@", 1)[0]})
            )
            module = runtime / "dist/modules/manager/github-actions/index.js"
            module.parent.mkdir(parents=True)
            module.write_text("throw new Error('synthetic corrupt SDK module');")
            _validate_native_runtime(runtime)
            verified = Path(
                os.environ.get("BOXFERRY_RENOVATE_PACKAGE", ROOT / "target/tools/renovate")
            )
            failed = subprocess.run(
                [str(native_node(verified)), "-e", "require(process.argv[1])", str(module)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("synthetic corrupt SDK module", failed.stderr)

    def _trusted_shared_selection_cases(self) -> dict[str, Any]:
        """Exercise real schema-3 planning/gating; only the read-only Git transport is synthetic."""
        from boxferry_ci import gate as shared_gate
        from boxferry_ci import planner as shared_planner
        from boxferry_ci.__main__ import main as shared_cli
        from boxferry_ci.contracts import ContractError, object_value
        from boxferry_ci.policy import load_policy

        current = load_policy(ROOT / "scripts/shared-validation-policy.json")
        self.assertIn("automation", current.selected_jobs(("prose",)))
        observed: dict[str, Any] = {
            "current_policy_prose_selects_automation": True,
            "controlled_trusted_prose_skip_fixture": True,
            "source_cases": [],
            "refusals": [],
        }
        with tempfile.TemporaryDirectory(prefix="boxferry-trusted-node-plan-") as directory:
            fixture = Path(directory)
            raw = json.loads(current.path.read_text())
            # This fixture models the approved future choice; live policy remains unchanged.
            raw["profile_jobs"]["prose"] = [
                job for job in raw["profile_jobs"]["prose"] if job != "automation"
            ]
            config = fixture / "scripts/shared-validation-policy.json"
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps(raw, sort_keys=True) + "\n")
            trusted_bytes = config.read_bytes()
            fixture_policy = load_policy(config)
            base, head, tested = "a" * 40, "b" * 40, "c" * 40
            revisions = {base, head, tested}
            contents: dict[str, bytes] = {"scripts/shared-validation-policy.json": trusted_bytes}
            if current.documentation_examples_manifest is not None:
                manifest = current.documentation_examples_manifest
                contents[manifest] = (ROOT / manifest).read_bytes()
                target = fixture / manifest
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(contents[manifest])
            paths = (
                ".github/workflows/ci.yml",
                ".github/workflows/shared-devcontainer-updates.yml",
                ".github/workflows/shared-devcontainer-validation.yml",
                ".github/workflows/shared-release-validation.yml",
                ".github/actions/shared-node/action.yml",
                ".github/renovate.json",
                "renovate-presets/common.json",
                "renovate-presets/rust.json",
                "automation/tests/test_presets.py",
                "automation/src/boxferry_ci/node_setup.py",
            )
            contents.update({path: (ROOT / path).read_bytes() for path in paths})
            prose = "docs/public/guide/controlled-native-prose-fixture.md"
            contents[prose] = b"Plain documentation without executable content.\n"
            selected_path = [paths[0]]

            def transport(_root: Path, *args: str, optional: bool = False) -> bytes | None:
                if args == ("rev-parse", "--show-toplevel"):
                    return str(fixture).encode()
                if args == ("rev-parse", "HEAD"):
                    return tested.encode()
                if args[:2] == ("merge-base", "--is-ancestor"):
                    self.assertEqual(args[2:], (head, tested))
                    return b""
                if args == ("merge-base", "HEAD", "origin/main"):
                    return base.encode()
                if args[0] == "diff":
                    return (
                        b"M\0" + selected_path[0].encode() + b"\0"
                        if "--find-renames" in args
                        else b""
                    )
                if args == ("ls-files", "--others", "--exclude-standard", "-z"):
                    return b""
                if args[:2] == ("ls-tree", "-z"):
                    revision, separator, path = args[2], args[3], args[4]
                    self.assertIn(revision, revisions)
                    self.assertEqual(separator, "--")
                    if path not in contents:
                        return b""
                    blob = contents[path]
                    oid = hashlib.sha1(
                        b"blob " + str(len(blob)).encode() + b"\0" + blob, usedforsecurity=False
                    ).hexdigest()
                    return f"100644 blob {oid}\t{path}\0".encode()
                if args[0] == "show":
                    revision, path = args[1].split(":", 1)
                    self.assertIn(revision, revisions)
                    return contents.get(path)
                raise AssertionError(f"unexpected fixture Git read: {args}, optional={optional}")

            def recompute() -> dict[str, Any]:
                return shared_planner.make_plan(
                    fixture,
                    fixture_policy,
                    event="pull_request",
                    base_sha=base,
                    head_sha=head,
                    tested_sha=tested,
                    policy_sha=base,
                )

            def needs_for(plan: dict[str, Any]) -> dict[str, Any]:
                jobs = object_value(plan["jobs"], "fixture plan jobs")
                return {
                    "validation-plan": {"result": "success"},
                    **{
                        job: {"result": "success" if jobs[job] else "skipped"}
                        for job in fixture_policy.jobs
                    },
                }

            def gate_cli(plan: dict[str, Any], needs: dict[str, Any]) -> tuple[int, str]:
                needs["devcontainer-validation"]["outputs"] = {"candidate_sha": tested}
                argv = [
                    "boxferry-ci",
                    "gate",
                    "--devcontainer-validation",
                    "--repository-root",
                    str(fixture),
                    "--config",
                    str(config),
                    "--event",
                    "pull_request",
                    "--base-sha",
                    base,
                    "--head-sha",
                    head,
                    "--tested-sha",
                    tested,
                    "--policy-sha",
                    base,
                    "--plan-json",
                    json.dumps(plan),
                    "--needs-json",
                    json.dumps(needs),
                    "--summary",
                    str(fixture / "gate-summary.md"),
                ]
                output = io.StringIO()
                with (
                    patch.object(sys, "argv", argv),
                    redirect_stdout(output),
                    redirect_stderr(output),
                ):
                    return shared_cli(), output.getvalue()

            comparison = shared_planner.Comparison("pull_request", base, head, tested)
            with patch.object(shared_planner, "git", side_effect=transport):
                # All four policy/planning/gate functions stay live; nothing returns a canned plan.
                shared_planner.verify_policy_revision(fixture_policy, base, comparison)
                for path in paths:
                    selected_path[0] = path
                    self.assertEqual(
                        shared_planner.classify(fixture, comparison, fixture_policy)[0], ("full",)
                    )
                    plan = recompute()
                    self.assertIs(object_value(plan["jobs"], "fixture jobs")["automation"], True)
                    expected = recompute()
                    shared_gate.verify_gate(
                        plan, needs_for(plan), fixture_policy, comparison, expected_plan=expected
                    )
                    observed["source_cases"].append({"path": path, "automation_selected": True})
                    for result in ("skipped", "failure", "cancelled", "missing"):
                        needs = needs_for(plan)
                        if result == "missing":
                            del needs["automation"]
                        else:
                            needs["automation"]["result"] = result
                        with self.assertRaisesRegex(
                            ContractError, "selected automation|dependencies do not match"
                        ):
                            shared_gate.verify_gate(
                                plan, needs, fixture_policy, comparison, expected_plan=recompute()
                            )
                        observed["refusals"].append({"path": path, "result": result})
                selected_path[0] = prose
                prose_plan = recompute()
                self.assertIs(object_value(prose_plan["jobs"], "fixture jobs")["automation"], False)
                shared_gate.verify_gate(
                    prose_plan,
                    needs_for(prose_plan),
                    fixture_policy,
                    comparison,
                    expected_plan=recompute(),
                )
                observed["controlled_prose_planned_skip_accepted"] = True
                selected_path[0] = paths[0]
                node_plan = recompute()
                status, output = gate_cli(node_plan, needs_for(node_plan))
                self.assertEqual(status, 0, output)
                skipped = needs_for(node_plan)
                skipped["automation"] = {"result": "skipped"}
                status, output = gate_cli(node_plan, skipped)
                self.assertEqual(status, 1, output)
                self.assertIn("selected automation concluded skipped", output)
                status, output = gate_cli(prose_plan, needs_for(prose_plan))
                self.assertEqual(status, 1, output)
                self.assertIn("independent exact-candidate comparison", output)
                observed["refusals"].append({"case": "prose plan forged for Node source change"})
                with self.assertRaisesRegex(ContractError, "exact comparison base"):
                    shared_planner.make_plan(
                        fixture,
                        fixture_policy,
                        event="pull_request",
                        base_sha=base,
                        head_sha=head,
                        tested_sha=tested,
                        policy_sha=head,
                    )
                observed["refusals"].append({"case": "untrusted policy SHA"})
                config.write_bytes(trusted_bytes + b" ")
                with self.assertRaisesRegex(ContractError, "contents differ from the trusted base"):
                    recompute()
                config.write_bytes(trusted_bytes)
                observed["refusals"].append({"case": "untrusted policy bytes"})
                plan = recompute()
                changed = shared_planner.Comparison("pull_request", base, head, "d" * 40)
                with self.assertRaisesRegex(ContractError, "exact tested_sha"):
                    shared_gate.verify_gate(
                        plan, needs_for(plan), fixture_policy, changed, expected_plan=recompute()
                    )
                observed["refusals"].append({"case": "untrusted tested identity"})
                for event in ("push", "workflow_dispatch", "workflow_call", "local"):
                    plan = shared_planner.make_plan(
                        fixture, fixture_policy, event=event, tested_sha=tested
                    )
                    self.assertIs(object_value(plan["jobs"], "fixture jobs")["automation"], True)
            observed["trusted_fixture_policy_sha256"] = hashlib.sha256(trusted_bytes).hexdigest()
            observed["trusted_blob_sha256"] = {
                path: hashlib.sha256(value).hexdigest() for path, value in contents.items()
            }
        return observed

    @staticmethod
    def _shared_route_command(command: str, paired: bool) -> str:
        mode = "plan" if command == "plan" else "gate --devcontainer-validation"
        python = "uv run --locked --project _automation/automation python"
        config = ".validation-base/scripts/shared-validation-policy.json"
        if paired:
            python = "./.venv/bin/python -I"
            config = '"${GITHUB_WORKSPACE}/' + config + '"'
            mode += (
                ' --focused-observation "${FOCUSED_OBSERVATION}"'
                if command == "plan"
                else " --require-focused-observation"
            )
        suffix = (
            '--github-output "${GITHUB_OUTPUT}"'
            if command == "plan"
            else ('--plan-json "${PLAN_JSON}" --needs-json "${NEEDS_JSON}"')
        )
        return (
            f"set -euo pipefail\n{python} -m boxferry_ci {mode} "
            '--repository-root "${GITHUB_WORKSPACE}" '
            f"--config {config} "
            '--event "${EVENT_NAME}" --base-sha "${BASE_SHA}" --head-sha "${HEAD_SHA}" '
            '--tested-sha "${GITHUB_SHA}" --policy-sha "${BASE_SHA}" '
            f'--automation-sha "${{AUTOMATION_SHA}}" {suffix}'
        )

    def _required_step(self, job: dict[str, Any], name: str) -> dict[str, Any]:
        matches = [step for step in job["steps"] if step.get("name") == name]
        self.assertEqual(len(matches), 1, name)
        return matches[0]

    def _assert_trusted_shared_node_route(
        self, wiring: dict[str, Any], paired: bool, jobs: list[str], supplier: str
    ) -> None:
        automation = wiring["automation"]
        self.assertEqual(
            automation.get("if"), "needs.validation-plan.outputs.select_automation == 'true'"
        )
        dependencies = automation.get("needs")
        self.assertEqual(
            [dependencies] if isinstance(dependencies, str) else dependencies, ["validation-plan"]
        )
        planner = wiring["validationPlan"]
        required = wiring["required"]
        self.assertEqual(required["if"], "always()")
        self.assertEqual(
            required["needs"],
            [*(["focused-gate-origin"] if paired else []), "validation-plan", *jobs],
        )
        observers = wiring["observers"]
        documentation = wiring["documentation"]
        selector = "needs.validation-plan.outputs.select_documentation == 'true'"
        if paired:
            self.assertEqual(planner["if"], "always()")
            self.assertEqual(planner["needs"], "focused-plan-origin")
            main = "(github.event_name == 'push' && github.ref == 'refs/heads/main')"
            profile = "fromJSON(needs.validation-plan.outputs.plan || '{}').profile"
            selected = f"{main} || {profile} == 'root-gitignore' || {profile} == 'agent-guidance'"
            self.assertEqual(
                set(observers), {f"focused-{op}-origin" for op in ("plan", "check", "gate")}
            )
            for operation, condition in (
                (
                    "plan",
                    f"{main} || github.event_name == 'pull_request' "
                    "|| github.event_name == 'merge_group'",
                ),
                ("check", selected),
                ("gate", f"always() && ({selected})"),
            ):
                observer = observers[f"focused-{operation}-origin"]
                self.assertEqual(observer["if"], condition)
                self.assertEqual(
                    observer.get("needs"),
                    {
                        "plan": None,
                        "check": "validation-plan",
                        "gate": ["validation-plan", *jobs],
                    }[operation],
                )
                self.assertEqual(
                    observer["uses"],
                    f"Strukturpiloten/boxferry/.github/workflows/shared-focused-validation.yml@{supplier}",
                )
                self.assertEqual(
                    observer["with"], {"operation": operation, "automation_sha": supplier}
                )
                self.assertEqual(observer["permissions"], {"contents": "read"})
            self.assertEqual(documentation["needs"], ["validation-plan", "focused-check-origin"])
            self.assertEqual(
                documentation["if"],
                f"always() && needs.validation-plan.result == 'success' && {selector}",
            )
            focused = self._required_step(documentation, "Check the proven focused change")
            self.assertEqual(focused["if"], "env.FOCUSED_PROFILE != ''")
            self.assertIs(focused.get("continue-on-error", False), False)
            self.assertEqual(
                focused["env"]["FOCUSED_OBSERVATION"], "${{ toJSON(needs.focused-check-origin) }}"
            )
        else:
            self.assertNotIn("if", planner)
            self.assertNotIn("needs", planner)
            self.assertEqual(observers, {})
            self.assertEqual(documentation["needs"], "validation-plan")
            self.assertEqual(documentation["if"], selector)
        self.assertIs(planner.get("continue-on-error", False), False)
        self.assertEqual(
            planner["outputs"]["select_automation"], "${{ steps.plan.outputs.select_automation }}"
        )
        self.assertEqual(planner["outputs"]["plan"], "${{ steps.plan.outputs.plan }}")
        base_ref = (
            "${{ github.event.pull_request.base.sha || "
            "github.event.merge_group.base_sha || github.sha }}"
        )
        head_ref = "${{ github.event.pull_request.head.sha || github.sha }}"
        for command, job, name in (
            ("plan", planner, "Select validation from trusted policy"),
            (
                "gate",
                required,
                "Require every selected job to succeed and every skip to be planned",
            ),
        ):
            self.assertIs(job.get("continue-on-error", False), False)
            checkout = [
                step
                for step in job["steps"]
                if step.get("uses", "").startswith("actions/checkout@")
            ]
            self.assertEqual(len(checkout), 3)
            by_path = {step.get("with", {}).get("path", "."): step for step in checkout}
            self.assertEqual(set(by_path), {".", "_automation", ".validation-base"})
            self.assertEqual(by_path["."]["with"]["ref"], "${{ github.sha }}")
            self.assertEqual(by_path["."]["with"]["fetch-depth"], 0)
            shared = by_path["_automation"]["with"]
            self.assertEqual(shared["repository"], "Strukturpiloten/boxferry")
            self.assertEqual(shared["ref"], supplier)
            self.assertEqual(by_path[".validation-base"]["with"]["ref"], base_ref)
            self.assertNotIn("repository", by_path[".validation-base"]["with"])
            self.assertTrue(
                all(step["with"].get("persist-credentials") is False for step in checkout)
            )
            setup = self._required_step(job, "Install locked shared Python tools")
            self.assertEqual(setup["uses"], "./_automation/.github/actions/shared-python")
            call = self._required_step(job, name)
            self.assertEqual(call.get("shell"), "bash")
            self.assertGreater(
                job["steps"].index(setup), max(job["steps"].index(step) for step in checkout)
            )
            self.assertGreater(job["steps"].index(call), job["steps"].index(setup))
            for step in [*checkout, setup, call]:
                self.assertNotIn("if", step)
                self.assertIs(step.get("continue-on-error", False), False)
            if paired:
                self.assertEqual(
                    setup["env"],
                    {
                        "UV_NO_CONFIG": "true",
                        "UV_PROJECT_ENVIRONMENT": (
                            "${{ github.workspace }}/_automation/automation/.venv"
                        ),
                    },
                )
                self.assertEqual(call["working-directory"], "_automation/automation")
            else:
                self.assertNotIn("working-directory", call)
            env = call["env"]
            self.assertEqual(env["EVENT_NAME"], "${{ github.event_name }}")
            self.assertEqual(env["BASE_SHA"], base_ref)
            self.assertEqual(env["HEAD_SHA"], head_ref)
            self.assertEqual(env["AUTOMATION_SHA"], shared["ref"])
            self.assertTrue(call["run"].startswith("set -euo pipefail\n"))
            normalized = " ".join(call["run"].replace("\\\n", " ").split())
            self.assertEqual(
                normalized, " ".join(self._shared_route_command(command, paired).split())
            )
            self.assertEqual("--devcontainer-validation" in normalized, command == "gate")
            if command == "plan":
                self.assertEqual(call["id"], "plan")
                if paired:
                    self.assertEqual(
                        env["FOCUSED_OBSERVATION"], "${{ toJSON(needs.focused-plan-origin) }}"
                    )
                else:
                    self.assertNotIn("FOCUSED_OBSERVATION", env)
            else:
                self.assertEqual(env["PLAN_JSON"], "${{ needs.validation-plan.outputs.plan }}")
                self.assertEqual(env["NEEDS_JSON"], "${{ toJSON(needs) }}")

    def test_native_node_ownership_validation_cannot_be_skipped(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "boxferry_node_selector", ROOT / "scripts/validation-plan.py"
        )
        assert spec is not None and spec.loader is not None
        selector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(selector)
        policy = selector.policy_at(ROOT)
        route_policy = json.loads((ROOT / "scripts/shared-validation-policy.json").read_text())
        paired = "root-gitignore" in route_policy["profile_jobs"]
        manifest = json.loads((ROOT / ".github/automation.json").read_text())
        self.assertEqual(manifest["repository"], "Strukturpiloten/boxferry")
        supplier = manifest["revision"]
        self.assertRegex(supplier, r"^[a-f0-9]{40}$")
        wiring = self._native_report()["validationWiring"]
        local = (ROOT / "scripts/check-all.sh").read_text()
        suite = unittest.TestLoader().discover(
            str(ROOT / "automation/tests"), pattern="test_presets.py"
        )

        def discovered_names(tests: unittest.TestSuite) -> set[str]:
            names = set()
            for test in tests:
                if isinstance(test, unittest.TestSuite):
                    names.update(discovered_names(test))
                elif isinstance(test, unittest.TestCase):
                    names.add(test.id().rsplit(".", 1)[-1])
            return names

        discovered = discovered_names(suite)
        required = {
            "test_native_node_owner_accepts_real_block_anchor_alias_and_decoded_yaml",
            "test_native_node_owner_rejects_partial_or_missing_ownership",
            "test_native_node_owner_rejects_competing_effective_managers",
            "test_native_node_scalar_text_is_not_an_owner",
            "test_native_node_dynamic_lookup_stays_inactive",
            "test_native_node_runtime_missing_or_corrupt_fails_closed",
            "test_native_node_ownership_validation_cannot_be_skipped",
        }

        def check(current: dict[str, Any], local_gate: str, names: set[str]) -> None:
            automation = current["automation"]
            self._assert_trusted_shared_node_route(current, paired, route_policy["jobs"], supplier)
            self.assertIs(automation.get("continue-on-error", False), False)
            steps = automation["steps"]
            candidate = [
                step
                for step in steps
                if step.get("uses", "").startswith("actions/checkout@")
                and step.get("with", {}).get("path") == "_automation"
            ]
            self.assertEqual(len(candidate), 1)
            self.assertEqual(candidate[0]["with"]["ref"], "${{ github.sha }}")
            self.assertIs(candidate[0]["with"].get("persist-credentials"), False)
            self.assertNotIn("if", candidate[0])
            self.assertIs(candidate[0].get("continue-on-error", False), False)
            node = self._required_step(automation, "Validate candidate shared Node composite")
            provision = self._required_step(
                automation, "Prepare the integrity-pinned native Renovate test runtime"
            )
            discover = self._required_step(automation, "Test shared automation failure contracts")
            self.assertEqual(node["uses"], "./_automation/.github/actions/shared-node")
            self.assertEqual(node["with"], {"automation-sha": "${{ github.sha }}", "cache": ""})
            selected = [steps.index(step) for step in (*candidate, node, provision, discover)]
            self.assertEqual(selected, sorted(selected))
            for step in (node, provision, discover):
                self.assertNotIn("if", step)
                self.assertIs(step.get("continue-on-error", False), False)
            hosted_python = "uv run --locked --project _automation/automation python -m "
            self.assertEqual(
                " ".join(provision["run"].split()),
                hosted_python + "boxferry_ci.renovate_runtime --engine docker "
                "--pin _automation/automation/renovate-runtime.json "
                "--destination _automation/target/tools/renovate",
            )
            self.assertEqual(
                " ".join(discover["run"].split()),
                hosted_python + "boxferry_ci.test_reporting --repository-root _automation "
                "--start-directory _automation/automation/tests",
            )
            self.assertEqual(
                discover["env"]["BOXFERRY_RENOVATE_PACKAGE"],
                "${{ github.workspace }}/_automation/target/tools/renovate",
            )
            self.assertIn(
                'run_step "Prepare the integrity-pinned native Renovate test runtime" \\\n'
                "  uv run --locked --project automation python -m boxferry_ci.renovate_runtime \\\n"
                "  --engine podman --pin automation/renovate-runtime.json "
                "--destination target/tools/renovate\n"
                'export BOXFERRY_RENOVATE_PACKAGE="${repository_root}/target/tools/renovate"\n'
                'run_step "Test shared automation contracts" \\\n'
                "  uv run --locked --project automation python -m boxferry_ci.test_reporting "
                "--repository-root . --start-directory automation/tests\n",
                local_gate,
            )
            self.assertIn(
                'unittest.TestLoader().discover(str(args.start_directory), pattern="test*.py")',
                (ROOT / "automation/src/boxferry_ci/test_reporting_worker.py").read_text(),
            )
            self.assertTrue(required.issubset(names))
            self.assertEqual(
                policy["local_commands"]["full"], [["bash", "scripts/check-all.sh", "--check"]]
            )
            self.assertTrue(
                {"push", "workflow_dispatch", "workflow_call"}.issubset(current["events"])
            )
            self.assertEqual(current["release"]["uses"], "./.github/workflows/ci.yml")
            self.assertEqual(current["release"]["with"]["api_purpose"], "published")
            for path in (
                ".github/workflows/ci.yml",
                ".github/workflows/shared-devcontainer-updates.yml",
                ".github/workflows/shared-devcontainer-validation.yml",
                ".github/workflows/shared-release-validation.yml",
                ".github/actions/shared-node/action.yml",
                "renovate-presets/common.json",
                "renovate-presets/rust.json",
                ".github/renovate.json",
                "automation/tests/test_presets.py",
                "automation/src/boxferry_ci/node_setup.py",
            ):
                self.assertEqual(selector.path_profile(path, [], policy, set()), "full", path)
                profile, _ = selector.profile_for_changes(
                    ROOT, SHA, SHA, [("M", (path,))], policy, ROOT, local=False
                )
                self.assertEqual(profile, "full", path)
            for event in ("push", "workflow_dispatch", "workflow_call"):
                args = argparse.Namespace(
                    repository_root=ROOT,
                    policy_root=ROOT,
                    event=event,
                    tested_sha=SHA,
                    force_full=False,
                )
                self.assertEqual(selector.make_plan(args, policy)["profile"], "full")
            local_args = argparse.Namespace(
                repository_root=ROOT,
                policy_root=ROOT,
                event="local",
                tested_sha=SHA,
                force_full=False,
                base_ref="origin/main",
            )
            with (
                patch.object(selector, "git", return_value=SHA.encode()),
                patch.object(
                    selector,
                    "local_changes",
                    return_value=([("M", ("automation/tests/test_presets.py",))], "f" * 64),
                ),
            ):
                self.assertEqual(selector.make_plan(local_args, policy)["profile"], "full")

        check(wiring, local, discovered)
        selection_evidence = self._trusted_shared_selection_cases()
        selection_evidence["caller_route"] = "paired isolated" if paired else "installed locked"

        plan_name = "Select validation from trusted policy"
        gate_name = "Require every selected job to succeed and every skip to be planned"
        for label, job_key, step_name in (
            ("plan", "validationPlan", plan_name),
            ("gate", "required", gate_name),
            ("native Node", "automation", "Validate candidate shared Node composite"),
            (
                "native provisioning",
                "automation",
                "Prepare the integrity-pinned native Renovate test runtime",
            ),
            ("full discovery", "automation", "Test shared automation failure contracts"),
        ):
            for field, value in (("if", False), ("continue-on-error", True)):
                with self.subTest(step=label, field=field), self.assertRaises(AssertionError):
                    changed = copy.deepcopy(wiring)
                    self._required_step(changed[job_key], step_name)[field] = value
                    check(changed, local, discovered)
                selection_evidence.setdefault("binding_refusals", []).append(
                    f"{label} step {field}"
                )

        for label, job_key, field, value in (
            ("missing dependency", "automation", "needs", []),
            ("wrong selector", "automation", "if", "always()"),
            ("automation failure masked", "automation", "continue-on-error", True),
            ("planner skipped", "validationPlan", "if", False),
            ("planner failure masked", "validationPlan", "continue-on-error", True),
            ("gate failure masked", "required", "continue-on-error", True),
            (
                "unordered aggregate",
                "required",
                "needs",
                list(reversed(wiring["required"]["needs"])),
            ),
            ("unconditioned documentation", "documentation", "if", "always()"),
        ):
            with self.subTest(route_mutation=label), self.assertRaises(AssertionError):
                changed = copy.deepcopy(wiring)
                changed[job_key][field] = value
                check(changed, local, discovered)
            selection_evidence.setdefault("binding_refusals", []).append(label)

        for label, job_key, step_name, field, value in (
            (
                "wrong policy checkout",
                "validationPlan",
                "Check out independently trusted policy",
                "ref",
                "${{ github.sha }}",
            ),
            (
                "wrong supplier checkout",
                "validationPlan",
                "Check out immutable shared automation",
                "ref",
                "f" * 40,
            ),
            (
                "wrong tested checkout",
                "validationPlan",
                "Check out exact tested revision and comparison history",
                "ref",
                "main",
            ),
            (
                "wrong candidate package",
                "automation",
                "Check out the exact shared package candidate",
                "ref",
                "main",
            ),
        ):
            with self.subTest(route_mutation=label), self.assertRaises(AssertionError):
                changed = copy.deepcopy(wiring)
                self._required_step(changed[job_key], step_name)["with"][field] = value
                check(changed, local, discovered)
            selection_evidence.setdefault("binding_refusals", []).append(label)

        for field in (
            "PLAN_JSON",
            "NEEDS_JSON",
            "EVENT_NAME",
            "BASE_SHA",
            "HEAD_SHA",
            "AUTOMATION_SHA",
        ):
            with self.subTest(gate_binding=field), self.assertRaises(AssertionError):
                changed = copy.deepcopy(wiring)
                self._required_step(changed["required"], gate_name)["env"][field] = "{}"
                check(changed, local, discovered)
            selection_evidence.setdefault("binding_refusals", []).append(
                f"gate environment {field}"
            )

        for flag, original, replacement in (
            ("image gate", "--devcontainer-validation", ""),
            ("policy location", ".validation-base/scripts/", "scripts/"),
            ("policy identity", '--policy-sha "${BASE_SHA}"', '--policy-sha "${GITHUB_SHA}"'),
            ("tested identity", '--tested-sha "${GITHUB_SHA}"', '--tested-sha "${HEAD_SHA}"'),
            *([("focused observation", "--require-focused-observation", "")] if paired else []),
        ):
            changed = copy.deepcopy(wiring)
            call = self._required_step(changed["required"], gate_name)
            self.assertIn(original, call["run"])
            call["run"] = call["run"].replace(original, replacement)
            with self.subTest(gate_argument=flag), self.assertRaises(AssertionError):
                check(changed, local, discovered)
            selection_evidence.setdefault("binding_refusals", []).append(f"gate argument {flag}")

        changed = copy.deepcopy(wiring)
        changed["validationPlan"]["outputs"]["select_automation"] = (
            "${{ steps.untrusted.outputs.select_automation }}"
        )
        with self.assertRaises(AssertionError):
            check(changed, local, discovered)
        selection_evidence.setdefault("binding_refusals", []).append("untrusted planner output")

        if paired:
            for operation in ("plan", "check", "gate"):
                with self.subTest(observer=operation), self.assertRaises(AssertionError):
                    changed = copy.deepcopy(wiring)
                    changed["observers"][f"focused-{operation}-origin"]["if"] = "always()"
                    check(changed, local, discovered)
                selection_evidence.setdefault("binding_refusals", []).append(
                    f"unconditional {operation} observer"
                )
        if evidence := os.environ.get("BOXFERRY_NODE_SELECTION_EVIDENCE"):
            Path(evidence).write_text(json.dumps(selection_evidence, indent=2) + "\n")
        with self.assertRaises(AssertionError):
            check(wiring, local, discovered - {next(iter(required))})
        with patch.object(selector, "path_profile", return_value="prose"):
            with self.assertRaises(AssertionError):
                check(wiring, local, discovered)
        with self.assertRaises(AssertionError):
            check(wiring, local.replace("boxferry_ci.test_reporting", "omitted"), discovered)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--consumer":
        assert_automatic_policy(consumer_config(Path(sys.argv[2])))
    else:
        unittest.main()
