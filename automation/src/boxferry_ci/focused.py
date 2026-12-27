"""Checks for BoxFerry's two focused exact-tree documentation profiles."""

from __future__ import annotations

import os
import subprocess
import tempfile
import tomllib
from pathlib import Path

from boxferry_ci.contracts import ContractError
from boxferry_ci.planner import FOCUSED_PATHS, Comparison, git, regular_contents

_TRACKED_VISIBLE = (
    "crates/boxferry/src/lib.rs",
    "docs/public/development/releases/index.md",
    "fixtures/conversion/document-route-matrix/variables.env",
    "templates/shared-ci.py",
)
_IGNORED = (
    "tmp/task/worker/probe.txt",
    "examples/.env",
    "examples/private.env",
    "examples/private.pfx",
    "target/debug/probe.txt",
    "examples/generated.tmp",
)
_VISIBLE = ("examples/tmp/task/worker/probe.txt", "examples/tmp-file.txt", *_TRACKED_VISIBLE)
_ROLES = {
    "implementation-worker": ("gpt-6.2-sol", "high", "workspace-write"),
    "integration-worker": ("gpt-6.2-sol", "high", "workspace-write"),
    "presentation-worker": ("gpt-6.1-terra", "medium", "workspace-write"),
    "reviewer": ("gpt-6.2-sol", "high", "read-only"),
    "specification-researcher": ("gpt-6.2-sol", "high", "read-only"),
    "verifier": ("gpt-6-luna", "medium", "workspace-write"),
}
_SESSION_RULES = (
    "Session launch settings determine the actual model and reasoning",
    "Before substantive work, check the requested and effective settings and the actual admitted "
    "model and effort",
    "On resume, terminal reuse, or a one-time chat wake, verify the intended pair first",
)


def _contents(root: Path, revision: str, path: str) -> bytes:
    value = regular_contents(root, revision, path)
    if value is None:
        raise ContractError(f"missing tracked focused policy input {path}")
    return value


def _check_ignore(root: Path, revision: str, value: bytes) -> None:
    if b"/tmp/" not in value.splitlines():
        raise ContractError("root .gitignore must declare the rooted /tmp/ directory")
    for path in _TRACKED_VISIBLE:
        _contents(root, revision, path)
    # Use the tested blob alone. Neither this checkout's index/excludes nor the
    # runner's system/user Git configuration can influence the controls.
    with tempfile.TemporaryDirectory(prefix="boxferry-ignore-") as temporary:
        fixture = Path(temporary)
        environment = {
            "PATH": os.defpath,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        command = ("git", "-c", "core.excludesFile=/dev/null")
        subprocess.run(
            (*command, "init", "--quiet", "--template="),
            cwd=fixture,
            env=environment,
            check=True,
            timeout=10,
        )
        (fixture / ".gitignore").write_bytes(value)
        for path in (*_IGNORED, *_VISIBLE):
            probe = fixture / path
            probe.parent.mkdir(parents=True, exist_ok=True)
            probe.touch()
        result = subprocess.run(
            (*command, "check-ignore", "--no-index", "-z", "--stdin"),
            cwd=fixture,
            env=environment,
            input=b"".join(path.encode() + b"\0" for path in (*_IGNORED, *_VISIBLE)),
            capture_output=True,
            check=False,
            timeout=10,
        )
        if result.returncode not in {0, 1} or result.stderr:
            raise ContractError("Git could not evaluate the root ignore controls")
        actual = set(result.stdout.decode().split("\0")) - {""}
        if actual != set(_IGNORED):
            missing = sorted(set(_IGNORED) - actual)
            hidden = sorted(actual - set(_IGNORED))
            raise ContractError(
                f"root ignore controls differ (visible {missing}, ignored {hidden})"
            )


def _check_guidance(root: Path, revision: str, value: bytes) -> None:
    text = value.decode("utf-8")
    if len(text.split()) > 1500:
        raise ContractError("AGENTS.md exceeds the 1,500-word budget")
    if any(rule not in text for rule in _SESSION_RULES):
        raise ContractError("AGENTS.md changed line-sensitive session admission guidance")

    config = tomllib.loads(_contents(root, revision, ".codex/config.toml").decode())
    agents = config.get("agents")
    if (
        config.get("model") != "gpt-6.2-sol"
        or config.get("model_reasoning_effort") != "medium"
        or not isinstance(agents, dict)
        or agents.get("enabled") is not True
        or type(agents.get("max_concurrent_threads_per_session")) is not int
        or agents
        != {
            "enabled": True,
            "max_concurrent_threads_per_session": 4,
            "default_subagent_model": "gpt-6.2-sol",
            "default_subagent_reasoning_effort": "medium",
        }
    ):
        raise ContractError("Codex project launch defaults differ from repository policy")
    names = git(
        root, "ls-tree", "--full-tree", "--name-only", "-r", "-z", revision, "--", ".codex/agents/"
    )
    expected = {f".codex/agents/{role}.toml" for role in _ROLES}
    if (
        not names
        or {name for name in names.decode().split("\0") if name.endswith(".toml")} != expected
    ):
        raise ContractError("Codex TOML profile inventory differs from repository policy")
    for role, expected_settings in _ROLES.items():
        data = tomllib.loads(_contents(root, revision, f".codex/agents/{role}.toml").decode())
        instructions = data.get("developer_instructions")
        if (
            data.get("name") != role.replace("-", "_")
            or tuple(data.get(key) for key in ("model", "model_reasoning_effort", "sandbox_mode"))
            != expected_settings
            or not isinstance(instructions, str)
            or "Read and follow the repository AGENTS.md" not in instructions
        ):
            raise ContractError(f"Codex role {role} differs from repository policy")


def validate_focused(root: Path, comparison: Comparison, profile: str) -> None:
    if profile not in FOCUSED_PATHS.values():
        raise ContractError("focused validator requires a proven focused profile")
    path = next(name for name, selected in FOCUSED_PATHS.items() if selected == profile)
    try:
        git(
            root,
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--check",
            comparison.base_sha,
            comparison.tested_sha,
            "--",
            path,
        )
    except ContractError as error:
        raise ContractError(f"{path} failed the Git whitespace check") from error
    value = _contents(root, comparison.tested_sha, path)
    if path == ".gitignore":
        _check_ignore(root, comparison.tested_sha, value)
    else:
        _check_guidance(root, comparison.tested_sha, value)
