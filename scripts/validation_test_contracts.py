"""Independent expected values for the reviewed BoxFerry CI graphs."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

CALLER = ".github/workflows/ci.yml"
CALLEE = ".github/workflows/shared-focused-validation.yml"
POLICY = "scripts/shared-validation-policy.json"

# Reviewed independently of the classifier, policy loader and focused renderer.
PATH_ONLY = (
    "d35d1043c09569ba575120963886216b3b85c0704227d6b4ae41bce85b4489c0",
    "7dbd0da0ddb4465463c6be0c890ea8f5c3a00bf080fffc055e89bd428ea068aa",
)
PAIRED = (
    "f97b3a2d8226d5c22ae052d94bcde1b88aa9c1dbf3aaf5e68f145018caedb40d",
    "aaac7028d0edbe5c766131a9b4cdba9f7936d7c4f7209730f13886de8c326b59",
)
CALLEE_SHA256 = "c7b95e6656f41c747b42e71f9a7d19cbe65d21abba3a8504a7fe56e6f2b0131a"
DIAGNOSTIC_CALLEE_SHA256 = "124fea4020941e44a8f53654f514e6533440140799c941ea2246233c6388d54a"
REVIEWED_GRAPHS = frozenset(
    {
        (*PATH_ONLY, CALLEE_SHA256),
        (*PAIRED, CALLEE_SHA256),
        (*PATH_ONLY, DIAGNOSTIC_CALLEE_SHA256),
        (*PAIRED, DIAGNOSTIC_CALLEE_SHA256),
    }
)
FULL_JOBS = (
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
)
FOCUSED_JOBS = ("documentation", "lockfile-release-age")
FOCUSED_PROFILES = ("root-gitignore", "agent-guidance")


def paired_graph(root: Path, pin: str) -> bool:
    if not re.fullmatch(r"[a-f0-9]{40}", pin):
        raise AssertionError("Expected an immutable caller pin")
    caller = (root / CALLER).read_bytes().replace(pin.encode(), b"<reviewed-automation-sha>")
    callee = (root / CALLEE).read_bytes()
    policy = (root / POLICY).read_bytes()
    identity = hashlib.sha256(caller).hexdigest(), hashlib.sha256(policy).hexdigest()
    if (*identity, hashlib.sha256(callee).hexdigest()) not in REVIEWED_GRAPHS:
        raise AssertionError(f"Unreviewed caller, callee and policy combination: {identity}")
    return identity == PAIRED


def aggregate_dependencies(paired: bool) -> tuple[str, ...]:
    observers = ("focused-gate-origin",) if paired else ()
    return (*observers, "validation-plan", *FULL_JOBS)


def job_block(workflow: str, name: str) -> str:
    matches = re.findall(rf"(?ms)^  {re.escape(name)}:\n.*?(?=^  [\w-]+:\n|\Z)", workflow)
    if len(matches) != 1:
        raise AssertionError(f"Expected one caller job named {name}")
    return matches[0]


def job_dependencies(job: str) -> tuple[str, ...]:
    match = re.search(r"(?m)^    needs: *(\n\s*\[[^]]*\]|[^\n]+)$", job)
    if match is None:
        return ()
    return tuple(name.strip() for name in match[1].strip().strip("[]").split(",") if name.strip())


def step_command(step: str) -> str:
    """Read the complete shell body of the designated planner or aggregate step."""
    match = re.search(r"(?m)^        run: (?:\||>-)\n((?: {10}[^\n]*\n)+)", step)
    if match is None:
        raise AssertionError("Expected one multiline validation command")
    return " ".join(line.strip().removesuffix("\\").rstrip() for line in match[1].splitlines())


def expected_command(operation: str, paired: bool) -> str:
    path = ".validation-base/scripts/shared-validation-policy.json"
    python = "uv run --locked --project _automation/automation python"
    if paired:
        path = '"${GITHUB_WORKSPACE}/' + path + '"'
        python = "./.venv/bin/python -I"
    flags = {
        "plan": '--focused-observation "${FOCUSED_OBSERVATION}"' if paired else "",
        "gate": "--devcontainer-validation" + (" --require-focused-observation" if paired else ""),
        "check-focused": '--focused-observation "${FOCUSED_OBSERVATION}"',
    }[operation]
    output = {
        "plan": '--github-output "${GITHUB_OUTPUT}"',
        "gate": '--plan-json "${PLAN_JSON}" --needs-json "${NEEDS_JSON}"',
        "check-focused": '--profile "${FOCUSED_PROFILE}"',
    }[operation]
    prefix = "set -euo pipefail " if operation != "check-focused" else ""
    invocation = f"{python} -m boxferry_ci {operation}" + (f" {flags}" if flags else "")
    return (
        f'{prefix}{invocation} --repository-root "${{GITHUB_WORKSPACE}}" --config {path} '
        '--event "${EVENT_NAME}" --base-sha "${BASE_SHA}" --head-sha "${HEAD_SHA}" '
        '--tested-sha "${GITHUB_SHA}" --policy-sha "${BASE_SHA}" '
        f'--automation-sha "${{AUTOMATION_SHA}}" {output}'
    )
