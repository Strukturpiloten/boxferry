"""Opted-in ordinary PR binding under the service/immutable-job split proof.

The service proves an evaluated object, never the executed synthetic SHA. Only
the admitted job compares that object with its own GITHUB_SHA. No recovery or
runtime mutation is authorized by this capability.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import sys
import time
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Never

from . import eligibility as core
from . import recovery
from .admission import MANIFEST_PATH
from .runner import append_job_summary

CAPABILITY = "fresh-pr-base-v1"
PLAN_PATH = "Strukturpiloten/boxferry/.github/workflows/shared-validation-plan.yml"
READER_PATH = recovery.READER_PATH
HINT_PREFIX = "dependency-fresh-binding-"
HINT_FILE = "dependency-fresh-binding.json"
PLAN_JOB = "Validation plan / Source plan"
PLAN_EMITTER = "Admit protected source before loading selected code"
LISTENER_JOB = "Trusted dependency metadata / Trusted dependency metadata"
OWNER_ID = 239347111
# Reviewed GET observations on 2026-12-07. Other consumers retain event mode.
IDENTITIES = {
    "Strukturpiloten/boxferry": (1318220645, 324427239),
    "Strukturpiloten/compose-lens": (1318221040, 324427250),
    "Strukturpiloten/podman-lens": (1339989072, 338173591),
    "Strukturpiloten/quadlet-lens": (1318221344, 324427267),
}
BASE_OUTPUT = "${{ needs.validation-plan.outputs.policy_sha }}"
MODE_INPUT = "${{ needs.validation-plan.outputs.binding_mode }}"
PLAN_MODE_INPUT = "${{ github.event_name == 'pull_request' && 'auto-pr-base-v1' || 'event' }}"
EVENT_BASE_INPUT = (
    "${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha || github.sha }}"
)
EXTRA_CLOSURE = (
    ".github/workflows/shared-validation-plan.yml",
    ".github/actions/shared-source/action.yml",
    "automation/src/boxferry_ci/fresh_binding.py",
    "automation/src/boxferry_ci/fresh_retry.py",
    "automation/bootstrap/fresh-source.py.txt",
)
RETRY_GATE_CLOSURE = (
    "automation/src/boxferry_ci/__main__.py",
    "automation/src/boxferry_ci/devcontainer_seed.py",
    "automation/src/boxferry_ci/gate.py",
    "automation/src/boxferry_ci/markdown.py",
    "automation/src/boxferry_ci/planner.py",
    "automation/src/boxferry_ci/podman_native.py",
    "automation/src/boxferry_ci/policy.py",
)
HISTORICAL_PLAN_CONTRACTS = frozenset(
    {
        # The emitter runs inline before any checkout or mutable plan code.
        "eb6c198aa89ccceb4f39788207cfa616da9c352cf92d5813597c2aca8f4a21c1",
        "d604adb27f48b5a119a7f2b908da135275614ad96e4ac28722ea5b6f6fcd10e4",
        "353ff1c38f17a312d4f938893f9ed86d15212c6bb7a85f0b51f64d3089361708",
        "8f23dc80e9fcfbd22e38e8a77a9572e663e2d014b4b18c84996dba71909dc32d",
        "23306e28f1a33606dcf6cfe8066dcfdc01cd6ed8e04a9b02b3858600d508a9e5",
    }
)
DESCRIPTOR_KEYS = frozenset(
    {
        "schema",
        "capability",
        "repository",
        "repository_id",
        "pull_request",
        "source_run_id",
        "source_run_attempt",
        "workflow_id",
        "candidate_sha",
        "base_sha",
        "source_head_sha",
        "tree_sha",
        "policy_automation_sha",
        "service_implementation_sha",
        "bootstrap_ref",
        "reader_ref",
        "event_base_sha",
        "proof_kind",
        "observed_at",
    }
)


def fail(message: str) -> Never:
    raise core.EligibilityError(f"fresh PR binding: {message}")


class RegistrationPending(core.EligibilityError):
    """GitHub has not exposed all immutable links for this in-flight attempt."""


def repository_identity(api: core.GitHub) -> tuple[int, int]:
    expected = IDENTITIES.get(api.repository)
    if expected is None:
        fail("repository has no reviewed immutable identity")
    value = api.get("")
    if (
        value.get("full_name") != api.repository
        or type(value.get("id")) is not int
        or value["id"] != expected[0]
        or value.get("owner", {}).get("id") != OWNER_ID
        or value.get("default_branch") != "main"
    ):
        fail("repository ID, owner or default branch changed")
    branch = api.get("branches/main")
    if branch.get("name") != "main" or branch.get("protected") is not True:
        fail("default branch is not independently protected")
    return expected


def references(run: dict[str, Any], implementation: str, *, live: bool = False) -> None:
    values = run.get("referenced_workflows")
    if live and (values is None or values == []):
        raise RegistrationPending("fresh PR workflow registration has not arrived")
    if not isinstance(values, list) or not 1 <= len(values) <= 30:
        fail("missing or unbounded immutable workflow registration")
    for path in (PLAN_PATH, READER_PATH):
        matches = [
            item
            for item in values
            if isinstance(item, dict) and str(item.get("path", "")).split("@", 1)[0] == path
        ]
        if live and not matches:
            raise RegistrationPending("fresh PR immutable workflow reference has not arrived")
        if len(matches) != 1 or any(
            matches[0].get(key) != value
            for key, value in {"path": f"{path}@{implementation}", "sha": implementation}.items()
        ):
            fail("missing, ambiguous or floating bootstrap/reader registration")


def run_identity(
    api: core.GitHub, run: dict[str, Any], number: int, source: str, implementation: str
) -> None:
    repository_id, workflow_id = IDENTITIES[api.repository]
    if (
        type(run.get("id")) is not int
        or run["id"] < 1
        or type(run.get("run_attempt")) is not int
        or run["run_attempt"] != 1
        or not core.candidate_run(api, run, source)
        or run.get("event") != "pull_request"
        or run.get("workflow_id") != workflow_id
        or run.get("repository", {}).get("id") != repository_id
        or run.get("head_repository", {}).get("id") != repository_id
        or run.get("status")
        not in ("requested", "queued", "pending", "waiting", "in_progress", "completed")
        or run.get("conclusion") in ("cancelled", "skipped", "timed_out", "action_required")
    ):
        fail("source run/attempt/repository/workflow identity is unsupported")
    prs = run.get("pull_requests")
    if (
        not isinstance(prs, list)
        or len(prs) != 1
        or not isinstance(prs[0], dict)
        or not isinstance(prs[0].get("head"), dict)
        or prs[0].get("number") != number
        or prs[0].get("head", {}).get("sha") != source
    ):
        fail("source run does not identify one unchanged PR head")
    workflow = api.get(f"actions/workflows/{workflow_id}")
    if workflow.get("id") != workflow_id or workflow.get("path") != core.workflow_file(
        api.repository
    ):
        fail("registered workflow ID/path differs from the reviewed CI entry point")
    references(run, implementation, live=True)
    exact = api.get(f"actions/runs/{run['id']}/attempts/1")
    for key in (
        "id",
        "run_attempt",
        "workflow_id",
        "head_sha",
        "event",
        "path",
        "repository",
        "head_repository",
        "check_suite_id",
    ):
        if exact.get(key) != run.get(key):
            fail("exact run attempt disagrees with source run metadata")
    if exact.get("status") not in (
        "requested",
        "queued",
        "pending",
        "waiting",
        "in_progress",
        "completed",
    ) or exact.get("conclusion") in ("cancelled", "skipped", "timed_out", "action_required"):
        fail("exact source attempt was cancelled or is unsupported")
    references(exact, implementation, live=True)


def provider_second(value: object) -> datetime:
    """Validate whole-second provider syntax before parsing could discard digits."""
    if isinstance(value, str) and not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)",
        value,
        re.ASCII,
    ):
        fail("exact execution requires whole-second provider timestamps")
    return core.utc(value)


def exact_attempt_jobs(api: core.GitHub, run_id: int, attempt: int) -> list[dict[str, Any]]:
    listing = api.get(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    jobs = listing.get("jobs")
    if (
        not isinstance(jobs, list)
        or len(jobs) >= 100
        or type(listing.get("total_count")) is not int
        or listing["total_count"] != len(jobs)
        or any(not isinstance(job, dict) for job in jobs)
    ):
        fail("fresh retry attempt inventory is incomplete")
    return jobs


def job_provider(
    api: core.GitHub,
    run: dict[str, Any],
    *,
    completed: bool = False,
    name: str = PLAN_JOB,
    conclusion: str = "success",
    jobs: list[dict[str, Any]] | None = None,
    live: bool = False,
    active_states: frozenset[str] | None = None,
    strict_execution: bool = False,
) -> dict[str, Any]:
    """Authenticate a fixed job/check; its REST head is H, never proof of X."""
    if strict_execution and (not completed or live or active_states is not None):
        fail("strict execution requires the completed terminal job proof")
    attempt = run["run_attempt"]
    if jobs is None:
        listing = api.get(f"actions/runs/{run['id']}/attempts/{attempt}/jobs?per_page=100")
        jobs = listing.get("jobs")
        if (
            not isinstance(jobs, list)
            or len(jobs) >= 100
            or type(listing.get("total_count")) is not int
            or listing["total_count"] != len(jobs)
        ):
            fail("attempt jobs are incomplete")
    selected = [job for job in jobs if isinstance(job, dict) and job.get("name") == name]
    if not selected and live and active_states is None:
        raise RegistrationPending("fresh PR plan job has not arrived")
    if len(selected) != 1:
        fail("attempt has no unique fixed trusted job")
    job = selected[0]
    identifier = job.get("id")
    suite = run.get("check_suite_id")
    if (
        type(identifier) is not int
        or identifier < 1
        or type(suite) is not int
        or suite < 1
        or job.get("run_id") != run["id"]
        or job.get("run_attempt") != attempt
        or job.get("head_sha") != run["head_sha"]
        or job.get("workflow_name") != run.get("name")
        or (
            active_states is None
            and (
                job.get("status")
                not in (
                    ("queued", "in_progress", "completed") if live else ("in_progress", "completed")
                )
                or (job.get("status") == "completed" and job.get("conclusion") != conclusion)
                or (completed and job.get("status") != "completed")
            )
        )
    ):
        fail("trusted job belongs to another run/attempt or failed source proof")
    if (
        job.get("check_run_url")
        != f"https://api.github.com/repos/{api.repository}/check-runs/{identifier}"
    ):
        fail("job check URL has no fixed repository origin")
    exact = api.get(f"actions/jobs/{identifier}")
    for key in (
        "id",
        "name",
        "run_id",
        "run_attempt",
        "head_sha",
        "workflow_name",
        "check_run_url",
    ):
        if exact.get(key) != job.get(key):
            fail("exact job disagrees with the attempt inventory")
    if (
        not live
        and active_states is None
        and any(exact.get(key) != job.get(key) for key in ("status", "conclusion", "steps"))
    ):
        fail("exact job disagrees with the attempt inventory")
    check = api.get(f"check-runs/{identifier}")
    app, check_suite = check.get("app"), check.get("check_suite")
    if (
        live
        and active_states is None
        and (app is None or check_suite is None or check.get("details_url") is None)
    ):
        raise RegistrationPending("fresh PR plan provider links have not arrived")
    if (
        check.get("id") != identifier
        or check.get("name") != name
        or check.get("head_sha") != run["head_sha"]
        or not isinstance(app, dict)
        or app.get("id") != recovery.ACTIONS_APP
        or app.get("slug") != "github-actions"
        or not isinstance(check_suite, dict)
        or check_suite.get("id") != suite
        or job.get("check_suite_id", suite) != suite
        or check.get("details_url")
        != f"https://github.com/{api.repository}/actions/runs/{run['id']}/job/{identifier}"
    ):
        fail("job check lacks exact GitHub Actions provider provenance")
    if active_states is not None:
        if exact.get("check_suite_id", suite) != suite:
            fail("fresh continuation exact job has a contradictory check suite")
        for observed in (job, exact, check):
            state = observed.get("status")
            if (
                not isinstance(state, str)
                or state not in active_states
                or "conclusion" not in observed
                or observed["conclusion"] is not None
            ):
                fail("fresh continuation job has a contradictory provider phase")
        if check.get("completed_at") is not None:
            fail("fresh continuation Check has a contradictory phase completion time")
        if "in_progress" not in active_states:
            # Queued provider views may have no step inventory yet. Any
            # published steps must agree that execution has not started.
            for observed in (job, exact):
                steps = observed.get("steps", [])
                if not isinstance(steps, list) or any(
                    not isinstance(step, dict)
                    or not isinstance(step.get("status"), str)
                    or step["status"] not in active_states
                    or any(
                        step.get(key) is not None
                        for key in ("conclusion", "started_at", "completed_at")
                    )
                    for step in steps
                ):
                    fail("fresh continuation unstarted job has contradictory steps")
    elif live:
        # Different provider endpoints can see different steps of the same
        # progressing run. Corroborate immutable links and reject bad terminals.
        for observed in (job, exact, check):
            state = (observed.get("status"), observed.get("conclusion"))
            if state not in (("queued", None), ("in_progress", None), ("completed", conclusion)):
                fail("live plan provider reports an unsupported terminal outcome")
    elif any(check.get(key) != job.get(key) for key in ("status", "conclusion")):
        fail("job check lacks exact GitHub Actions provider provenance")
    if strict_execution:
        if any(
            type(row.get(key)) is not int
            for row in (job, exact)
            for key in ("id", "run_id", "run_attempt")
        ) or any(type(value) is not int for value in (check["id"], app["id"], check_suite["id"])):
            fail("exact job and check execution identities are malformed")
        for key in ("started_at", "completed_at"):
            listed_at, exact_at, checked_at = (
                provider_second(row.get(key)) for row in (job, exact, check)
            )
            if not listed_at == exact_at == checked_at:
                fail("exact job and check timing disagree with the attempt inventory")
    return job


def confirm_live_attempt(
    api: core.GitHub,
    run_id: int,
    number: int,
    source: str,
    implementation: str,
    *,
    verify_provider: bool,
) -> None:
    prior_deadline = api.deadline
    deadline = min(time.monotonic() + 6, prior_deadline)
    api.deadline = deadline
    try:
        for index in range(3):
            try:
                run = api.get(f"actions/runs/{run_id}")
                if run.get("id") != run_id or run.get("run_attempt") != 1:
                    fail("source run response differs from the requested exact identity")
                run_identity(api, run, number, source, implementation)
                if verify_provider:
                    job_provider(api, run, live=True)
                api.check_deadline()
                return
            except (RegistrationPending, core.MissingResource):
                remaining = deadline - time.monotonic()
                if index == 2 or remaining <= 0:
                    break
                time.sleep(min(1, remaining))
    finally:
        api.deadline = prior_deadline
    raise RegistrationPending("fresh PR immutable run and plan links are not ready")


def successful_step(job: dict[str, Any], name: str) -> dict[str, Any]:
    steps = job.get("steps")
    if (
        not isinstance(steps, list)
        or not 1 <= len(steps) <= 64
        or not all(isinstance(step, dict) for step in steps)
    ):
        fail("authenticated job steps are incomplete")
    matches = [step for step in steps if step.get("name") == name]
    if len(matches) != 1:
        fail("authenticated job has no unique fixed step")
    step = matches[0]
    number = step.get("number")
    if (
        type(number) is not int
        or number < 1
        or sum(step.get("number") == number for step in steps) != 1
        or (step.get("status"), step.get("conclusion")) != ("completed", "success")
    ):
        fail("fixed step has an ambiguous number or unsuccessful execution")
    return step


def emitted_step_log(api: core.GitHub, job: dict[str, Any], name: str) -> bytes:
    return api.step_log(job["id"], successful_step(job, name)["number"])


def plan_emission(api: core.GitHub, run: dict[str, Any], locator: dict[str, Any]) -> None:
    job = job_provider(api, run, completed=True)
    checksum = hashlib.sha256(
        json.dumps(locator, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    raw = emitted_step_log(api, job, PLAN_EMITTER)
    markers = re.findall(
        rb"(?m)^\d{4}-\d\d-\d\dT[0-9:.]+Z boxferry-source-plan-v1 sha256=([0-9a-f]{64})\r?$", raw
    )
    if markers != [checksum.encode()]:
        fail("the fixed source plan step did not emit this exact selection")


def legacy_event_emission(
    api: core.GitHub, run: dict[str, Any], candidate: core.Candidate, jobs: list[dict[str, Any]]
) -> None:
    reader = job_provider(
        api,
        run,
        completed=True,
        name="Dependency eligibility / Dependency eligibility",
        conclusion="failure",
        jobs=jobs,
    )
    raw = emitted_step_log(api, reader, "Record a bounded candidate hint for the trusted service")
    fields = re.findall(
        rb"(?m)^\d{4}-\d\d-\d\dT[0-9:.]+Z +HINT_(CANDIDATE|BASE|SOURCE|PR): ([0-9a-f]+)\r?$", raw
    )
    if len(fields) != 4 or dict(fields) != {
        b"CANDIDATE": candidate.head.encode(),
        b"BASE": candidate.base.encode(),
        b"SOURCE": candidate.source_head.encode(),
        b"PR": str(candidate.number).encode(),
    }:
        fail("trusted legacy reader step did not run on the exact current event graph")


def caller_shape(content: bytes, implementation: str) -> None:
    """Prove the alternate caller keeps the exact source, reader and queue bindings."""
    jobs = recovery.job_blocks(content)
    plan = jobs.get("validation-plan", "")
    reader = jobs.get("lockfile-release-age", "")
    for block, path, name in (
        (plan, PLAN_PATH, "Validation plan"),
        (reader, READER_PATH, "Dependency eligibility"),
    ):
        for token in (
            f"    name: {name}\n",
            "      candidate_sha: ${{ github.sha }}\n",
            f"      automation_sha: {implementation}\n",
            f"      binding_mode: {PLAN_MODE_INPUT if path == PLAN_PATH else MODE_INPUT}\n",
        ):
            if token not in block:
                fail("protected caller lacks the exact opted-in source/reader shape")
        if (
            re.search(
                rf"(?m)^    uses: {re.escape(path + '@' + implementation)}"
                r"(?: # automation-v1 interface v1)?$",
                block,
            )
            is None
        ):
            fail("protected caller lacks the exact annotated immutable source/reader reference")
        if re.findall(r"(?m)^    uses: ([^\s#]+)", block) != [f"{path}@{implementation}"]:
            fail("source/reader repeats or changes its immutable reference")
        if re.search(r"(?m)^    (?:steps|secrets|env|strategy):", block):
            fail("source/reader call contains unsupported executable or inherited inputs")
        if re.search(r"(?m)^      [\w-]+: (?:write|inherit)\s*$", block):
            fail("source/reader call exceeds its read-only permissions")
    if f"      policy_sha: {BASE_OUTPUT}\n" not in reader:
        fail("reader does not consume the common proven base")
    if (
        "    needs: validation-plan\n" not in reader
        or "    if: needs.validation-plan.outputs.select_lockfile_release_age == 'true'\n"
        not in reader
        or not re.search(rb"(?m)^  merge_group:(?: null)?[ \t]*$", content)
    ):
        fail("caller does not select the read-only reader on the reviewed queue route")
    if f"      policy_sha: {EVENT_BASE_INPUT}\n" not in plan:
        fail("ordinary and queue plans must receive the original event base")
    gates = [block for block in jobs.values() if "    name: Required CI\n" in block]
    if len(gates) != 1 or "    if: always()\n" not in gates[0]:
        fail("caller lacks one unconditional genuine Required CI gate")
    gate = gates[0]
    guard = """      - name: Require admitted source plan
        env:
          SOURCE_PLAN_RESULT: ${{ needs.validation-plan.result }}
        run: test "${SOURCE_PLAN_RESULT}" = success
"""
    source_step = gate.find("        uses:")
    if guard not in gate or source_step < 0 or gate.index(guard) > source_step:
        fail("aggregate must fail before loading selected code when the source plan failed")
    if not any(
        option in gate for option in ('--policy-sha "${POLICY_SHA}"', '--policy-sha "${BASE_SHA}"')
    ) or not any(
        f"HEAD_SHA: ${{{{ {expression} }}}}\n" in gate
        for expression in (
            "github.event.pull_request.head.sha || github.sha",
            "github.event.pull_request.head.sha || github.event.merge_group.head_sha",
            "github.event.pull_request.head.sha || github.event.merge_group.head_sha || github.sha",
            "needs.validation-plan.outputs.source_head_sha || "
            "github.event.pull_request.head.sha || github.event.merge_group.head_sha || github.sha",
        )
    ):
        fail("aggregate does not pass its exact proven base or valid event head to the gate")
    for block, scopes in (
        (plan, ("contents", "actions")),
        (reader, ("contents", "actions", "statuses")),
    ):
        if "    permissions:\n" not in block or any(
            f"      {scope}: read\n" not in block for scope in scopes
        ):
            fail("source/reader needs its explicit read-only scopes")
    for token in (
        "validation-plan",
        "lockfile-release-age",
        "boxferry_ci gate",
        '--tested-sha "${GITHUB_SHA}"',
        '--plan-json "${PLAN_JSON}"',
        '--needs-json "${NEEDS_JSON}"',
        f"BASE_SHA: {BASE_OUTPUT}",
        f"POLICY_SHA: {BASE_OUTPUT}",
        "binding-mode: " + MODE_INPUT,
        "policy-sha: " + BASE_OUTPUT,
        f"AUTOMATION_SHA: {implementation}",
    ):
        if token not in gate:
            fail("aggregate does not independently bind the common base and genuine reader")
    for identifier, block in jobs.items():
        if identifier == "validation-plan":
            continue
        # Every shared job/source slot must use the same proven base. No expression interpreter.
        shared = "uses: Strukturpiloten/boxferry/.github/workflows/shared-" in block
        local = "uses: ./_automation/.github/actions/shared-source" in block
        if shared:
            uses = re.findall(r"(?m)^    uses: ([^\s#]+)", block)
            supported = {
                f"Strukturpiloten/boxferry/.github/workflows/{name}@{implementation}"
                for name in (
                    "shared-rust-ci.yml",
                    "shared-rust-dependencies.yml",
                    "shared-rust-semver.yml",
                    "shared-devcontainer-validation.yml",
                    "shared-dependency-wait.yml",
                )
            }
            if len(uses) != 1 or uses[0] not in supported:
                fail("shared task has an unreviewed workflow or code reference")
            if (
                f"      policy_sha: {BASE_OUTPUT}\n" not in block
                or f"      binding_mode: {MODE_INPUT}\n" not in block
                or f"      automation_sha: {implementation}\n" not in block
            ):
                fail("shared task has an uncoordinated policy/source slot")
        if local and (
            "binding-mode: " + MODE_INPUT not in block or "policy-sha: " + BASE_OUTPUT not in block
        ):
            fail("local source action has an uncoordinated policy/source slot")
        if "github.event.pull_request.base.sha" in block:
            fail("opted-in task/gate reconstructs the stale event base")


def canonical_closure(api: core.GitHub, implementation: str, *, retry_gate: bool = False) -> None:
    api.check_deadline()
    source_checked = getattr(api, "_fresh_closure", None) == implementation
    if source_checked and not retry_gate:
        return
    if not source_checked:
        recovery.reader_closure(api, implementation)
    paths = () if source_checked else EXTRA_CLOSURE
    if retry_gate:
        paths += RETRY_GATE_CLOSURE
    canonical = core.GitHub("Strukturpiloten/boxferry", api.token)
    canonical.deadline = api.deadline
    canonical.requests = api.requests
    canonical.request_limit = api.request_limit
    root = Path(__file__).resolve().parents[3]
    try:
        tree = recovery.inventory(canonical, implementation)
        for path in paths:
            remote = recovery.required_file(canonical, path, implementation, tree)
            local = root / path
            if local.is_symlink() or not local.is_file() or local.read_bytes() != remote:
                fail("fresh bootstrap/reader closure differs from trusted service C")
    finally:
        api.requests = canonical.requests
    api.check_deadline()
    api._fresh_closure = implementation


def historical_plan_contract(api: core.GitHub, original: str) -> None:
    """Authenticate canonical A's self-contained emitter independently of C."""
    canonical = core.GitHub("Strukturpiloten/boxferry", api.token)
    canonical.deadline = api.deadline
    canonical.requests = api.requests
    canonical.request_limit = api.request_limit
    try:
        tree = recovery.inventory(canonical, original)
        path = ".github/workflows/shared-validation-plan.yml"
        workflow = recovery.required_file(canonical, path, original, tree)
        if hashlib.sha256(workflow).hexdigest() not in HISTORICAL_PLAN_CONTRACTS:
            fail("historical source plan emitter contract is unsupported")
    finally:
        api.requests = canonical.requests
    api.check_deadline()


@dataclass(frozen=True)
class Binding:
    candidate: core.Candidate
    descriptor: dict[str, Any]
    policy_path: str


def owned_identity(
    api: core.GitHub, pr: dict[str, Any], number: int, repository_id: int
) -> tuple[str, str, str, str, str]:
    identity = core.pr_identity(pr, api.repository, number, expected_target="main")
    if (
        pr.get("draft") is not False
        or identity[3:] != ("renovate[bot]", "Bot")
        or pr.get("head", {}).get("repo", {}).get("full_name") != api.repository
        or pr.get("head", {}).get("repo", {}).get("id") != repository_id
        or pr.get("base", {}).get("repo", {}).get("id") != repository_id
        or not isinstance(pr.get("head", {}).get("ref"), str)
        or re.fullmatch(r"renovate/[A-Za-z0-9._/-]+", pr["head"]["ref"]) is None
        or pr["head"]["ref"] == "renovate/shared-boxferry-automation"
    ):
        fail("PR is draft, foreign or outside the initial owned dependency scope")
    return identity


def resolve(
    api: core.GitHub,
    *,
    candidate_sha: str,
    implementation: str,
    number: int,
    run_id: int,
    run_attempt: int,
    event_base: str,
    now: datetime | None = None,
    authenticate_run: bool = True,
    verify_provider: bool = True,
) -> Binding:
    """Independently prove X/B even if live N is a distinct identical-tree object."""
    now = now or datetime.now(UTC)
    for value in (candidate_sha, implementation, event_base):
        core.revision(value)
    if (
        type(number) is not int
        or number < 1
        or type(run_id) is not int
        or run_id < 1
        or type(run_attempt) is not int
        or run_attempt != 1
    ):
        fail("fresh mode requires one positive original run and attempt 1")
    repository_id, workflow_id = repository_identity(api)
    pr = api.get(f"pulls/{number}")
    identity = owned_identity(api, pr, number, repository_id)
    _, live, source, actor, actor_type = identity
    base = core.target_revision(api, "main")
    if event_base == base:
        fail("fresh binding requires a positively stale event base")
    core.require_ancestor(api, event_base, base)
    for sha in {candidate_sha, live}:
        recovery.ordered_merge(api, sha, base, source)
    commit = api.get(f"git/commits/{candidate_sha}")
    tree = core.revision(commit.get("tree", {}).get("sha"))
    if api.get(f"git/commits/{live}").get("tree", {}).get("sha") != tree:
        fail("live and evaluated objects have different full Git trees")
    candidate = core.Candidate(
        base, candidate_sha, number, source, actor, actor_type, "pull_request"
    )
    modes: dict[str, dict[str, str]] = {sha: {} for sha in {base, candidate_sha}}
    trees = {sha: recovery.inventory(api, sha, modes=modes[sha]) for sha in modes}
    selected, policy_path, _ = recovery.authority(api, base, trees[base])
    if selected != implementation:
        fail("protected authority A(B) differs from admitted implementation C")
    closed = {
        path for path in trees[base] | trees[candidate_sha] if path.startswith(".github/workflows/")
    } | {MANIFEST_PATH, policy_path}
    for path in closed:
        if (
            path not in trees[base]
            or path not in trees[candidate_sha]
            or trees[base][path] != trees[candidate_sha][path]
            or modes[base][path] != modes[candidate_sha][path]
        ):
            fail("tested merge changes the protected workflow/manifest/policy closure")
    caller_shape(
        recovery.required_file(api, core.workflow_file(api.repository), base, trees[base]),
        implementation,
    )
    # M/H owns the ordinary Renovate diff. M need not have today's B workflow catalog.
    comparison = api.get(f"compare/{base}...{source}")
    merge_base = core.revision(comparison.get("merge_base_commit", {}).get("sha"))
    if comparison.get("base_commit", {}).get("sha") != base or comparison.get("status") not in {
        "ahead",
        "diverged",
    }:
        fail("source comparison is not anchored to protected B")
    core.require_ancestor(api, merge_base, base)
    core.require_ancestor(api, merge_base, source)
    for sha in {merge_base, source} - trees.keys():
        modes[sha] = {}
        trees[sha] = recovery.inventory(api, sha, modes=modes[sha])
    recovery.ordinary_native_changes(
        api, comparison, candidate, merge_base, trees, modes, python_manifests=True
    )
    if authenticate_run:
        confirm_live_attempt(
            api,
            run_id,
            number,
            source,
            implementation,
            verify_provider=verify_provider,
        )
    # Live N may be recomputed, but its exact parents and full tree must stay equivalent.
    latest = api.get(f"pulls/{number}")
    observed = owned_identity(api, latest, number, repository_id)
    if (
        observed[:1] + observed[2:] != identity[:1] + identity[2:]
        or latest["head"]["ref"] != pr["head"]["ref"]
    ):
        fail("PR source/target/author changed during proof")
    recovery.ordered_merge(api, observed[1], base, source)
    if (
        api.get(f"git/commits/{observed[1]}").get("tree", {}).get("sha") != tree
        or core.target_revision(api, "main") != base
    ):
        fail("source/target/tree drifted during proof")
    descriptor = {
        "schema": 1,
        "capability": CAPABILITY,
        "repository": api.repository,
        "repository_id": repository_id,
        "workflow_id": workflow_id,
        "pull_request": number,
        "source_run_id": run_id,
        "source_run_attempt": 1,
        "candidate_sha": candidate_sha,
        "base_sha": base,
        "source_head_sha": source,
        "tree_sha": tree,
        "policy_automation_sha": implementation,
        "service_implementation_sha": implementation,
        "bootstrap_ref": f"{PLAN_PATH}@{implementation}",
        "reader_ref": f"{READER_PATH}@{implementation}",
        "event_base_sha": event_base,
        "proof_kind": "evaluated-git-object",
        "observed_at": now.isoformat(),
    }
    api.check_deadline()
    return Binding(candidate, descriptor, policy_path)


def validate_descriptor(value: object, *, now: datetime) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != DESCRIPTOR_KEYS:
        fail("missing or unknown exact binding descriptor")
    if (
        type(value["schema"]) is not int
        or value["schema"] != 1
        or value["capability"] != CAPABILITY
        or value["proof_kind"] != "evaluated-git-object"
    ):
        fail("unsupported binding capability/proof kind")
    expected = IDENTITIES.get(value["repository"]) if isinstance(value["repository"], str) else None
    if expected is None or (value["repository_id"], value["workflow_id"]) != expected:
        fail("binding repository/workflow IDs are unreviewed")
    for key in (
        "repository_id",
        "workflow_id",
        "pull_request",
        "source_run_id",
        "source_run_attempt",
    ):
        if type(value[key]) is not int or value[key] < 1:
            fail("binding contains a malformed run/PR identity")
    if value["source_run_attempt"] != 1:
        fail("binding is not an original attempt")
    for key in (
        "candidate_sha",
        "base_sha",
        "source_head_sha",
        "tree_sha",
        "policy_automation_sha",
        "service_implementation_sha",
        "event_base_sha",
    ):
        core.revision(value[key])
    implementation = value["policy_automation_sha"]
    if (
        value["service_implementation_sha"] != implementation
        or value["bootstrap_ref"] != f"{PLAN_PATH}@{implementation}"
        or value["reader_ref"] != f"{READER_PATH}@{implementation}"
    ):
        fail("binding source/authority references disagree")
    if not now - timedelta(hours=24) <= core.utc(value["observed_at"]) <= now:
        fail("binding proof observation is expired or in the future")
    return value


def same_descriptor(actual: object, expected: dict[str, Any], now: datetime) -> bool:
    value = validate_descriptor(actual, now=now)
    validate_descriptor(expected, now=now)
    return all(value[key] == expected[key] for key in DESCRIPTOR_KEYS - {"observed_at"})


def bind_hosted_job(
    *, repository: str, candidate: str, policy: str, implementation: str, event: object
) -> Binding:
    """Prove X/B/C from the original hosted event with Contents read only."""
    if (
        os.environ.get("GITHUB_EVENT_NAME") != "pull_request"
        or os.environ.get("GITHUB_REPOSITORY") != repository
        or os.environ.get("GITHUB_SHA") != candidate
    ):
        fail("hosted job identity differs from its explicit PR candidate")
    pr = event.get("pull_request") if isinstance(event, dict) else None
    if not isinstance(pr, dict) or not all(
        isinstance(pr.get(key), dict) for key in ("base", "head")
    ):
        fail("hosted job event lacks a PR base and source")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if attempt != "1" or re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is None:
        fail("hosted job requires an exact first attempt")
    token = os.environ.pop("GH_TOKEN", None)
    if not token:
        fail("hosted job cannot read the protected source")
    binding = resolve(
        core.GitHub(repository, token),
        candidate_sha=candidate,
        implementation=implementation,
        number=pr.get("number"),
        run_id=int(run_id),
        run_attempt=1,
        event_base=core.revision(pr["base"].get("sha")),
        authenticate_run=False,
        verify_provider=False,
    )
    if (binding.candidate.base, binding.candidate.source_head) != (policy, pr["head"].get("sha")):
        fail("hosted job policy or source differs from the protected tested graph")
    return binding


def status_context(binding: dict[str, Any]) -> str:
    """Run-scoped discovery prevents another original run on X masking this receipt."""
    return (
        f"{core.STATUS_CONTEXT} / fresh {binding['source_run_id']}-{binding['source_run_attempt']}"
    )


def hint(api: core.GitHub, run: dict[str, Any], *, timeout: int = 0) -> dict[str, Any] | None:
    """Untrusted run-scoped selection/locator; absence never selects event mode."""
    if not 0 <= timeout <= 120:
        fail("hint wait exceeds its bounded arrival window")
    if any(type(run.get(key)) is not int or run[key] < 1 for key in ("id", "run_attempt")):
        fail("locator requires an exact positive source run/attempt")
    deadline = time.monotonic() + timeout
    while True:
        listing = api.get(f"actions/runs/{run['id']}/artifacts?per_page=100")
        items = listing.get("artifacts")
        if (
            not isinstance(items, list)
            or len(items) >= 100
            or type(listing.get("total_count")) is not int
            or listing["total_count"] != len(items)
            or not all(
                isinstance(item, dict) and isinstance(item.get("name"), str) for item in items
            )
        ):
            fail("hint artifact listing is incomplete")
        scoped = [item for item in items if item["name"].startswith(HINT_PREFIX)]
        for item in scoped:
            match = re.fullmatch(rf"{HINT_PREFIX}{run['id']}-([1-9][0-9]*)", item["name"])
            if match is None or int(match[1]) > run["run_attempt"]:
                fail("hint name belongs to an unknown run or future attempt")
        selected = [
            item
            for item in scoped
            if item["name"] == f"{HINT_PREFIX}{run['id']}-{run['run_attempt']}"
        ]
        selected_attempt = run["run_attempt"]
        if not selected and scoped:
            # A failed-jobs rerun may retain a successful earlier source plan.
            # Only its event selection can be reused, after independent proof.
            selected_attempt = max(int(item["name"].rsplit("-", 1)[1]) for item in scoped)
            selected = [
                item
                for item in scoped
                if item["name"] == f"{HINT_PREFIX}{run['id']}-{selected_attempt}"
            ]
        if selected:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        time.sleep(min(2, remaining))
    if (
        len(selected) != 1
        or selected[0]["name"] != f"{HINT_PREFIX}{run['id']}-{selected_attempt}"
        or selected[0].get("expired") is not False
        or type(selected[0].get("id")) is not int
        or selected[0]["id"] < 1
        or type(selected[0].get("size_in_bytes")) is not int
        or not 0 < selected[0]["size_in_bytes"] <= recovery.HINT_LIMIT
    ):
        fail("ambiguous, expired or wrong-attempt binding hint")
    raw = api.artifact(selected[0]["id"])
    if len(raw) > recovery.HINT_LIMIT:
        fail("binding hint archive exceeds its byte bound")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if (
                len(entries) != 1
                or entries[0].filename != HINT_FILE
                or entries[0].file_size > 4096
                or entries[0].flag_bits & 1
                or entries[0].is_dir()
                or (entries[0].external_attr >> 16) & 0o170000 == 0o120000
            ):
                fail("binding hint archive has unsupported members")
            value = json.loads(archive.read(entries[0]), object_pairs_hook=recovery.unique_object)
    except recovery._HINT_DECODE_ERRORS as error:
        raise core.EligibilityError("fresh PR binding: malformed hint archive") from error
    if (
        not isinstance(value, dict)
        or set(value)
        != {
            "schema",
            "capability",
            "repository",
            "run_id",
            "run_attempt",
            "pull_request",
            "candidate_sha",
            "event_base_sha",
            "source_head_sha",
            "binding_mode",
        }
        or type(value["schema"]) is not int
        or value["schema"] != 1
        or value["capability"] != CAPABILITY
        or value["repository"] != api.repository
        or type(value["run_id"]) is not int
        or value["run_id"] != run["id"]
        or type(value["run_attempt"]) is not int
        or value["run_attempt"] != selected_attempt
        or value["run_attempt"] < 1
        or not isinstance(value["binding_mode"], str)
        or value["binding_mode"] not in {"event", CAPABILITY}
        or (value["binding_mode"] == CAPABILITY and value["run_attempt"] != 1)
        or type(value["pull_request"]) is not int
        or value["pull_request"] < 1
    ):
        fail("hint does not identify this original run and capability")
    for key in ("candidate_sha", "event_base_sha", "source_head_sha"):
        core.revision(value[key])
    if selected_attempt != run["run_attempt"] and value["binding_mode"] != "event":
        fail("a later attempt cannot reuse a fresh source binding")
    return value


def ordinary_attempt_selection(
    api: core.GitHub,
    run: dict[str, Any],
    number: int,
    value: dict[str, Any],
    *,
    historical: core.Candidate | None = None,
    reviewed_historical_caller: bytes | None = None,
    verify_emitter: bool = True,
    executing: str | None = None,
) -> None:
    """Authenticate the actual plan attempt and prove the ordinary live graph."""
    attempt = value["run_attempt"]
    reused = attempt < run["run_attempt"]
    if value["binding_mode"] != "event" or not 1 <= attempt <= run["run_attempt"]:
        fail("only an exact ordinary source plan attempt can select event mode")
    original = api.get(f"actions/runs/{run['id']}/attempts/{attempt}")
    for key in (
        "id",
        "workflow_id",
        "event",
        "path",
        "head_sha",
        "repository",
        "head_repository",
        "check_suite_id",
    ):
        if original.get(key) != run.get(key):
            fail("retained source plan differs from the current run identity")
    if (
        type(original.get("run_attempt")) is not int
        or original["run_attempt"] != attempt
        or original.get("status") not in ("queued", "in_progress", "completed")
        or (reused and original["status"] != "completed")
        or not core.candidate_run(api, original, value["source_head_sha"])
    ):
        fail("retained source plan has no exact completed ordinary attempt")
    for source_run in (run, original):
        prs = source_run.get("pull_requests")
        if (
            not isinstance(prs, list)
            or len(prs) != 1
            or not isinstance(prs[0], dict)
            or not isinstance(prs[0].get("head"), dict)
            or prs[0].get("number") != number
            or prs[0].get("head", {}).get("sha") != value["source_head_sha"]
        ):
            fail("retained source plan PR/source association changed")

    def reference(source_run: dict[str, Any]) -> tuple[str, str]:
        values = source_run.get("referenced_workflows")
        if not isinstance(values, list) or len(values) > 30:
            fail("retained plan registration is missing or unbounded")
        selected = [
            item
            for item in values
            if isinstance(item, dict) and str(item.get("path", "")).split("@", 1)[0] == PLAN_PATH
        ]
        if len(selected) != 1:
            fail("retained plan registration is ambiguous")
        sha = core.revision(selected[0].get("sha"))
        if selected[0].get("path") != f"{PLAN_PATH}@{sha}":
            fail("retained plan registration is floating or mismatched")
        return selected[0]["path"], sha

    admitted = reference(original)
    if admitted != reference(run):
        fail("retained source plan changed immutable implementation")
    candidate = historical or core.pr_candidate(api, number, expected_target="main")
    if (candidate.head, candidate.base, candidate.source_head) != (
        value["candidate_sha"],
        value["event_base_sha"],
        value["source_head_sha"],
    ):
        fail("retained ordinary selection differs from the live candidate/base/source")
    path = core.workflow_file(api.repository)
    base_tree = recovery.inventory(api, candidate.base)
    tested_tree = recovery.inventory(api, candidate.head)
    caller = (
        reviewed_historical_caller
        if historical is not None and reviewed_historical_caller is not None
        else recovery.required_file(api, path, candidate.base, base_tree)
    )
    if recovery.required_file(api, path, candidate.head, tested_tree) != caller:
        fail("ordinary source plan caller differs from its protected base")
    caller_shape(caller, admitted[1])
    references(original, admitted[1])
    if verify_emitter:
        if historical is not None and executing is not None and admitted[1] != executing:
            historical_plan_contract(api, admitted[1])
        else:
            canonical_closure(api, admitted[1])
        plan_emission(api, original, value)
    else:
        job_provider(api, original, completed=reused)
    if historical is None and core.pr_candidate(api, number, expected_target="main") != candidate:
        fail("retained ordinary selection source/target changed during proof")


def historical_event_selection(
    api: core.GitHub,
    run: dict[str, Any],
    candidate: core.Candidate,
    *,
    reviewed_caller: bytes | None = None,
    executing: str | None = None,
) -> None:
    caller = reviewed_caller or core.file_bytes(
        api, core.workflow_file(api.repository), candidate.base
    )
    if opted_run(run) or (caller is not None and PLAN_PATH.encode() in caller):
        locator = hint(api, run)
        if locator is None:
            fail("adopted original has no exact event selection locator")
        ordinary_attempt_selection(
            api,
            run,
            candidate.number,
            locator,
            historical=candidate,
            reviewed_historical_caller=reviewed_caller,
            executing=executing,
        )


def from_run(
    api: core.GitHub,
    run: dict[str, Any],
    implementation: str,
    *,
    wait: int = 0,
    now: datetime | None = None,
    locator: dict[str, Any] | None = None,
) -> Binding | None:
    value = hint(api, run, timeout=wait) if locator is None else locator
    if value is None:
        return None
    if value["binding_mode"] != CAPABILITY:
        fail("event selection cannot be consumed as a fresh proof")
    binding = resolve(
        api,
        candidate_sha=value["candidate_sha"],
        implementation=implementation,
        number=value["pull_request"],
        run_id=run["id"],
        run_attempt=run["run_attempt"],
        event_base=value["event_base_sha"],
        now=now,
    )
    if binding.candidate.source_head != value["source_head_sha"]:
        fail("hint source differs from authoritative H")
    canonical_closure(api, implementation)
    return binding


def opted_run(run: dict[str, Any]) -> bool:
    values = run.get("referenced_workflows")
    return isinstance(values, list) and any(
        isinstance(item, dict) and str(item.get("path", "")).split("@", 1)[0] == PLAN_PATH
        for item in values
    )


def callback_source(
    api: core.GitHub,
    source: dict[str, Any],
    branch: str,
) -> dict[str, Any]:
    """Wait for a registered plan when protected workflow bytes expect one."""
    api.check_deadline()
    if api.repository not in IDENTITIES or opted_run(source):
        return source
    caller = core.file_bytes(api, core.workflow_file(api.repository), branch)
    if caller is not None and PLAN_PATH.encode() not in caller:
        # A positive protected legacy caller may evaluate normally even on a
        # requested event. Effects still require its actual immutable reference.
        jobs = recovery.job_blocks(caller)
        reader = jobs.get("lockfile-release-age", "")
        refs = re.findall(r"(?m)^    uses: ([^\s#]+)", reader)
        if len(refs) == 1 and re.fullmatch(rf"{re.escape(READER_PATH)}@[a-f0-9]{{40}}", refs[0]):
            return source
    deadline = min(time.monotonic() + 4, api.deadline)
    prior_deadline = api.deadline
    api.deadline = deadline
    try:
        for _ in range(3):
            newer = api.get(f"actions/runs/{source['id']}")
            if any(
                source.get(key) != newer.get(key)
                for key in (
                    "id",
                    "run_attempt",
                    "workflow_id",
                    "head_sha",
                    "repository",
                    "head_repository",
                    "event",
                    "path",
                )
            ):
                fail("callback changed exact run or source during registration")
            if opted_run(newer):
                api.check_deadline()
                return newer
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(1, remaining))
    finally:
        api.deadline = prior_deadline
    raise RegistrationPending("fresh PR referenced workflow has not arrived")


def selects_fresh(
    api: core.GitHub,
    run: dict[str, Any],
    number: int,
    *,
    wait: int = 0,
    locator: dict[str, Any] | None = None,
) -> bool | None:
    """Only a located stale-event graph can select fresh; missing proof defers."""
    if not opted_run(run):
        return False
    value = hint(api, run, timeout=wait) if locator is None else locator
    if value is None:
        return None
    if value["pull_request"] != number or value["source_head_sha"] != run.get("head_sha"):
        fail("selection differs from this exact run/source/PR")
    prs = run.get("pull_requests")
    if (
        not isinstance(prs, list)
        or len(prs) != 1
        or not isinstance(prs[0], dict)
        or prs[0].get("number") != number
    ):
        fail("selection has no unique registered PR")
    if value["binding_mode"] == "event":
        if run["run_attempt"] > 1:
            ordinary_attempt_selection(api, run, number, value, verify_emitter=False)
        # A claimed event route must prove the event-base graph, never a catch-all
        # fallback after a stale authority/closure failure.
        recovery.ordered_merge(
            api, value["candidate_sha"], value["event_base_sha"], value["source_head_sha"]
        )
        return False
    if value["event_base_sha"] == core.target_revision(api, "main"):
        fail("fresh selection is not a stale event")
    return True


def locate_run(
    api: core.GitHub,
    run: dict[str, Any],
    implementation: str,
    number: int,
    *,
    wait: int = 0,
    now: datetime | None = None,
    locator: dict[str, Any] | None = None,
) -> tuple[bool | None, Binding | None]:
    """One locator acquisition shared by selection and the independent full proof."""
    if not opted_run(run):
        return False, None
    value = hint(api, run, timeout=wait) if locator is None else locator
    if value is None:
        return None, None
    selected = selects_fresh(api, run, number, locator=value)
    return selected, from_run(
        api, run, implementation, now=now, locator=value
    ) if selected else None


def scheduled(
    api: core.GitHub, pr: dict[str, Any], implementation: str, *, now: datetime | None = None
) -> Binding | None:
    if api.repository not in IDENTITIES:
        return None
    head = pr.get("head")
    source = head.get("sha") if isinstance(head, dict) else None
    if not isinstance(source, str) or not core.SHA.fullmatch(source):
        return None
    try:
        listing = api.get(f"actions/workflows/ci.yml/runs?head_sha={source}&per_page=20")
    except core.MissingResource:
        return None
    runs = listing.get("workflow_runs")
    if not isinstance(runs, list) or len(runs) > 20:
        fail("scheduled source run listing is incomplete")
    for run in runs:
        if (
            isinstance(run, dict)
            and run.get("event") == "pull_request"
            and core.candidate_run(api, run, source)
        ):
            selection, result = locate_run(api, run, implementation, pr["number"], now=now)
            if selection is None:
                fail("early hint has not arrived; next schedule rechecks")
            if selection is False:
                return None
            if result is None:
                fail("early hint has not arrived; next schedule rechecks")
            return result
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("source", "wait"))
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--automation-sha", required=True)
    parser.add_argument("--policy-sha", default="")
    parser.add_argument("--config-path", default="")
    parser.add_argument("--github-output", type=Path)
    parser.add_argument("--binding-output", type=Path)
    parser.add_argument("--hint-output", type=Path)
    parser.add_argument("--source-only", action="store_true")
    options = parser.parse_args(argv)
    summary_controls = (options.github_output, options.binding_output, options.hint_output)
    try:
        if (
            os.environ.get("GITHUB_EVENT_NAME") != "pull_request"
            or os.environ.get("GITHUB_SHA") != options.candidate_sha
        ):
            fail("actual job SHA/event differs from the explicit candidate")
        event_path = Path(os.environ["GITHUB_EVENT_PATH"])
        if event_path.stat().st_size > core.MAX_JSON_BYTES:
            fail("event payload exceeds its byte budget")
        event = json.loads(event_path.read_bytes())
        pr = event.get("pull_request") if isinstance(event, dict) else None
        if not isinstance(pr, dict) or not isinstance(pr.get("base"), dict):
            fail("event has no exact PR/base identity")
        api = core.GitHub(os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"])
        binding = resolve(
            api,
            candidate_sha=options.candidate_sha,
            implementation=options.automation_sha,
            number=pr["number"],
            run_id=int(os.environ["GITHUB_RUN_ID"]),
            run_attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]),
            event_base=pr["base"]["sha"],
            authenticate_run=not options.source_only,
            verify_provider=False,
        )
        if options.policy_sha and options.policy_sha != binding.candidate.base:
            fail("explicit policy SHA differs from independently proven B")
        if options.config_path and options.config_path != binding.policy_path:
            fail("configured policy path differs from the protected manifest")
        api.check_deadline()
        if options.binding_output:
            options.binding_output.write_text(json.dumps(binding.descriptor) + "\n")
        if options.hint_output:
            value = {
                "schema": 1,
                "capability": CAPABILITY,
                "repository": api.repository,
                "run_id": binding.descriptor["source_run_id"],
                "run_attempt": 1,
                "pull_request": binding.candidate.number,
                "candidate_sha": binding.candidate.head,
                "source_head_sha": binding.candidate.source_head,
                "event_base_sha": binding.descriptor["event_base_sha"],
                "binding_mode": CAPABILITY,
            }
            options.hint_output.write_text(json.dumps(value) + "\n")
        if options.github_output:
            with options.github_output.open("a", encoding="utf-8") as output:
                output.write(f"policy_sha={binding.candidate.base}\n")
                output.write(f"automation_sha={options.automation_sha}\n")
                output.write(f"source_head_sha={binding.candidate.source_head}\n")
                output.write(f"binding_mode={CAPABILITY}\n")
        if options.command == "wait":
            from .fresh_retry import hold_marker

            receipts: list[core.VerifiedCandidateReceipt] = []
            deadline = min(api.deadline, time.monotonic() + 90)
            observation = core.ReceiptObservation()
            summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
            try:
                report = core.wait_for_candidate(
                    api,
                    binding.candidate.head,
                    options.automation_sha,
                    expected_base_sha=binding.candidate.base,
                    expected_binding=binding.descriptor,
                    observe=receipts.append,
                    deadline=deadline,
                    observation=observation if summary_path else None,
                )
                if report.get("status") == "pass":
                    with api.proof_window(deadline):
                        current = resolve(
                            api,
                            candidate_sha=binding.candidate.head,
                            implementation=options.automation_sha,
                            number=binding.candidate.number,
                            run_id=binding.descriptor["source_run_id"],
                            run_attempt=1,
                            event_base=binding.descriptor["event_base_sha"],
                            verify_provider=False,
                        )
                        if not same_descriptor(
                            current.descriptor, binding.descriptor, datetime.now(UTC)
                        ):
                            fail("source/target binding changed while waiting for the receipt")
            except core.ProofDeadline:
                report = core.receipt_timeout(
                    binding.candidate.head, binding.candidate.base, binding.descriptor
                )
            rendered = core.summary(report)
            if time.monotonic() >= deadline:
                report = core.receipt_timeout(
                    binding.candidate.head, binding.candidate.base, binding.descriptor
                )
                rendered = core.summary(report)
            print(rendered, end="")
            if len(receipts) == 1 and receipts[0].report is report and time.monotonic() < deadline:
                # Supplemental evidence cannot change the active wait verdict.
                try:
                    marker = hold_marker(binding, receipts[0], datetime.now(UTC))
                    if marker is not None and time.monotonic() < deadline:
                        print(marker)
                except (ValueError, KeyError, TypeError, OverflowError, RecursionError, OSError):
                    pass
            append_job_summary(
                Path(summary_path) if summary_path else None,
                lambda: core.wait_operator_summary(report, observation),
                *summary_controls,
            )
            return 0 if report.get("status") == "pass" else 1
        return 0
    except (ValueError, KeyError, OSError) as error:
        print(f"Fresh PR source binding refused: {error}", file=sys.stderr)
        if options.command == "wait" and (target := os.environ.get("GITHUB_STEP_SUMMARY")):
            append_job_summary(
                Path(target),
                lambda: (
                    "\nFresh PR source binding unavailable. Inspect the waiter log for the "
                    "proof failure. Dependency maturity and CI authority remain unestablished.\n"
                ),
                *summary_controls,
            )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
