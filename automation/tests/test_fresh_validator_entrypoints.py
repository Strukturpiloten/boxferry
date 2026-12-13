"""Exercise the two real validator entry points without building or running images."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from textwrap import dedent
from typing import Any
from unittest.mock import patch

from test_fresh_binding import REPO, B, C, Fixture, H, N, P, X

from boxferry_ci import api_baselines as api
from boxferry_ci import devcontainer_validation as image
from boxferry_ci import eligibility as core


class FreshValidatorEntrypoints(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = Fixture()
        self.payload = {"pull_request": {"number": 17, "base": {"sha": P}, "head": {"sha": H}}}
        self.env = {
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_SHA": X,
            "GITHUB_RUN_ID": "50",
            "GITHUB_RUN_ATTEMPT": "1",
            "GH_TOKEN": "fixture",
        }

    def test_source_action_keeps_event_bases_and_binds_fresh_action_checkout(self) -> None:
        action = Path(__file__).resolve().parents[2] / ".github/actions/shared-source/action.yml"
        command = dedent(
            action.read_text().split("      run: |\n", 1)[1].split("\n    - name:", 1)[0]
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = root / "git"
            git.write_text(
                "#!/bin/bash\n"
                'test "$1" = -C && test "$3 $4" = "rev-parse HEAD" || exit 1\n'
                'case "$2" in\n'
                '  _automation) echo "$AUTOMATION_SHA" ;;\n'
                '  "$SOURCE_ACTION_PATH") echo "$ACTION_HEAD" ;;\n'
                "  *) exit 1 ;;\n"
                "esac\n"
            )
            python = root / "python3"
            python.write_text('#!/bin/bash\nprintf "%s\\n" "$@"\n')
            for executable in (git, python):
                executable.chmod(0o755)
            env = self.env | {
                "AUTOMATION_SHA": C,
                "ACTION_HEAD": C,
                "CANDIDATE_SHA": X,
                "CONFIG_PATH": "scripts/validation-policy.json",
                "EVENT_NAME": "pull_request",
                "GITHUB_WORKSPACE": str(root),
                "PATH": directory,
                "PR_BASE_SHA": P,
                "QUEUE_BASE_SHA": B,
                "SOURCE_ACTION_PATH": str(root / ".github/actions/shared-source"),
            }
            fresh = {"BINDING_MODE": "fresh-pr-base-v1", "POLICY_SHA": B}
            event = {"BINDING_MODE": "event", "POLICY_SHA": P}
            queue = event | {"EVENT_NAME": "merge_group", "POLICY_SHA": B}
            for overrides, admitted in (
                (event, True),
                (event | {"POLICY_SHA": B}, False),
                (queue, True),
                (queue | {"POLICY_SHA": P}, False),
                (fresh, True),
                (fresh | {"EVENT_NAME": "merge_group"}, False),
                (fresh | {"ACTION_HEAD": N}, False),
                (event | {"BINDING_MODE": "other"}, False),
                (fresh | {"GITHUB_SHA": N}, False),
            ):
                with self.subTest(overrides=overrides):
                    result = subprocess.run(
                        ["/bin/bash", "-c", command],
                        env=env | overrides,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=5,
                    )
                    self.assertEqual(
                        result.returncode == 0, admitted, result.stdout + result.stderr
                    )
                    if overrides == fresh:
                        self.assertEqual(
                            result.stdout.splitlines(),
                            [
                                "-P",
                                "-m",
                                "boxferry_ci.fresh_binding",
                                "source",
                                "--candidate-sha",
                                X,
                                "--automation-sha",
                                C,
                                "--policy-sha",
                                B,
                                "--config-path",
                                env["CONFIG_PATH"],
                                "--source-only",
                            ],
                        )
                    else:
                        self.assertEqual(result.stdout, "")

    def test_api_selects_protected_tested_base_and_keeps_other_purposes_separate(self) -> None:
        context = api.Context("development", "pull_request", X, B, C, REPO, "fresh-pr-base-v1")
        for variant in ("proven", "old-policy", "other-object", "published", "legacy", "queue"):
            with (
                self.subTest(variant=variant),
                tempfile.TemporaryDirectory() as directory,
                patch.dict(os.environ, self.env),
                patch.object(core, "GitHub", return_value=self.provider),
                patch.object(api, "git_history"),
                patch.object(api, "git", return_value=f"{X} {B} {H}"),
                patch.object(api, "dirty", return_value=False),
            ):
                root = Path(directory)
                if variant == "proven":
                    base, authority = api.select_git(root, context, self.payload)
                    self.assertEqual(
                        (base, authority["event_base"], authority["tested_base"]), (B, P, B)
                    )
                    self.assertNotIn("GH_TOKEN", os.environ)
                elif variant == "queue":
                    queue = replace(context, event="merge_group", binding_mode="event")
                    self.assertEqual(
                        api.select_git(root, queue, {"merge_group": {"base_sha": B}})[0], B
                    )
                else:
                    changed = {
                        "old-policy": replace(context, policy=P),
                        "other-object": replace(context, candidate=N),
                        "published": replace(context, purpose="published"),
                        "legacy": replace(context, binding_mode="event"),
                    }
                    with self.assertRaises(ValueError):
                        api.select_git(root, changed[variant], self.payload)

    def test_both_image_lanes_verify_fresh_binding_before_build_setup(self) -> None:
        class BuildWouldStart(RuntimeError):
            pass

        for machine, architecture in (("x86_64", "amd64"), ("aarch64", "arm64")):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                event = root / "event.json"
                event.write_text(json.dumps(self.payload))
                settings: dict[str, Any] = {
                    "repository": REPO.split("/")[1],
                    "candidate": X,
                    "policy_sha": B,
                    "automation_sha": C,
                    "source": root,
                    "policy": root,
                    "automation": root,
                    "manifest": {},
                    "engine": "docker",
                    "mode": "hosted",
                    "work": root,
                    "expected_architecture": architecture,
                    "binding_mode": "fresh-pr-base-v1",
                }
                for case in ("good", "stale-policy", "other-object", "legacy"):
                    with (
                        self.subTest(architecture=architecture, case=case),
                        patch.dict(os.environ, {**self.env, "GITHUB_EVENT_PATH": str(event)}),
                        patch.object(core, "GitHub", return_value=self.provider),
                        patch.object(image, "parse_sources", return_value={}),
                        patch.object(image, "validate_hosted_runner"),
                        patch.object(image.platform, "machine", return_value=machine),
                        patch.object(
                            image.tempfile, "mkdtemp", side_effect=BuildWouldStart
                        ) as build,
                    ):
                        if case == "good":
                            with self.assertRaises(BuildWouldStart):
                                image.qualify(**settings)
                            build.assert_called_once()
                            self.assertNotIn("GH_TOKEN", os.environ)
                        else:
                            mutation = {
                                "stale-policy": {"policy_sha": P},
                                "other-object": {"candidate": N},
                                "legacy": {"binding_mode": "event"},
                            }
                            overridden = settings.copy()
                            overridden.update(mutation[case])
                            with self.assertRaises(ValueError):
                                image.qualify(**overridden)
                            build.assert_not_called()
