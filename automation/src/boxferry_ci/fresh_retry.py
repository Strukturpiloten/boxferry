"""Read-only fresh PR age and continuation evidence. No dispatch or grant issuer."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from . import eligibility as core
from . import fresh_binding as fresh
from . import recovery
from . import retry_evidence as age
from .contracts import ContractError, object_value
from .gate import verify_devcontainer_gate, verify_native_conformance
from .planner import Comparison
from .policy import Policy

HOLD = "boxferry-fresh-age-hold-v1 "
PLAN = "boxferry-fresh-plan-v1 "
GATE = "boxferry-fresh-gate-v1 "
AGE_FAILURE = "selected lockfile-release-age concluded failure"
CONTINUED = "boxferry-fresh-continuation-v1 "
PLAN_STEP = "Plan against the independently proven common base"
WAIT_STEP = "Read the fresh exact-job binding and service receipt"
GATE_JOB = "Required CI"
GATE_STEP = "Require selected jobs and only planned skips"
PODMAN = "Strukturpiloten/podman-lens"
LISTENER_ID = 406751919
LISTENER_JOB = "Trusted dependency metadata / Trusted dependency metadata"
# Frozen #745 caller plus the fresh evidence opt-in, with automation literals normalized.
CALLER_SHA256 = "40ca3efa462555ebff394c3981e5a15a3d111c8b3dc569b5f691a67a579b41e2"
JOBS = {
    "rust": ("Rust quality / Shared Rust task",),
    "coverage": ("Coverage measurement / Shared Rust task",),
    "msrv": ("MSRV / Shared Rust task",),
    "dependencies": ("Dependency and license policy / Dependency and license policy",),
    "api-release-type": ("Public API release intent",),
    "api": ("Public API compatibility / Public API compatibility",),
    "documentation": ("Repository files and documentation",),
    "lockfile-release-age": (age.AGE_JOB,),
    "devcontainer-validation": (
        "Dev Container qualification / Resolve held workspace sources once",
        "Dev Container qualification / Native amd64 candidate image",
        "Dev Container qualification / Native arm64 candidate image",
        "Dev Container qualification / Both native Dev Container lanes",
    ),
}
NATIVE_SKIP = "Native Fedora image qualification"
RUN_FIELDS = (
    "id",
    "event",
    "workflow_id",
    "check_suite_id",
    "name",
    "path",
    "head_sha",
    "repository",
    "head_repository",
    "referenced_workflows",
)

PUBLICATION_FIELDS = (
    "id",
    "run_attempt",
    "workflow_id",
    "check_suite_id",
    "head_sha",
    "path",
    "event",
    "head_branch",
    "repository",
    "referenced_workflows",
    "status",
    "conclusion",
)


def binding_key(binding: fresh.Binding, now: datetime) -> str:
    value = fresh.validate_descriptor(binding.descriptor, now=now)
    return age.report_digest({key: value[key] for key in value if key != "observed_at"})


def report_matches(binding: fresh.Binding, report: dict[str, Any], now: datetime) -> bool:
    candidate = binding.candidate
    return (
        report.get("scope") == "pull_request"
        and type(report.get("pull_request")) is int
        and (
            report.get("candidate_sha"),
            report.get("base_sha"),
            report.get("source_head_sha"),
            report.get("pull_request"),
        )
        == (candidate.head, candidate.base, candidate.source_head, candidate.number)
        and "ordinary_receipt_context" not in report
        and not report.get("protected_queue_required")
        and "evidence_kind" not in report
        and fresh.same_descriptor(report.get("fresh_binding"), binding.descriptor, now)
    )


def hold_marker(
    binding: fresh.Binding, receipt: core.VerifiedCandidateReceipt, now: datetime
) -> str | None:
    """Emit only at the immutable waiter's failing age step, after exact receipt selection."""
    if (
        os.environ.get("GITHUB_EVENT_NAME") != "pull_request"
        or os.environ.get("GITHUB_RUN_ATTEMPT") != "1"
        or os.environ.get("GITHUB_REPOSITORY") != binding.descriptor["repository"]
        or os.environ.get("GITHUB_RUN_ID") != str(binding.descriptor["source_run_id"])
        or os.environ.get("GITHUB_SHA") != binding.candidate.head
        or type(receipt.run_id) is not int
        or receipt.run_id < 1
        or type(receipt.run_attempt) is not int
        or receipt.run_attempt < 1
        or receipt.observed_at is None
        or receipt.observed_at > now
        or not age.age_only(receipt.report, receipt.observed_at)
        or not report_matches(binding, receipt.report, now)
    ):
        return None
    return HOLD + json.dumps(
        {
            "binding_sha256": binding_key(binding, now),
            "publisher_run": receipt.run_id,
            "publisher_attempt": receipt.run_attempt,
            "report_sha256": age.report_digest(receipt.report),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


@dataclass(frozen=True)
class Publication:
    run_id: int
    attempt: int
    digest: str
    observed: datetime
    completed: datetime
    archive_id: int
    archive_digest: str
    publisher_sha256: str


@dataclass(frozen=True)
class OriginalHold:
    binding: fresh.Binding
    plan_sha256: str
    run_identity_sha256: str
    gate_evidence_sha256: str
    publication: Publication
    wait_completed: datetime
    retry_at: datetime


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
        fresh.fail("fresh retry attempt inventory is incomplete")
    return jobs


def required_marker(raw: bytes, prefix: str) -> dict[str, Any]:
    lines = age.STAMP.findall(raw)
    values = age.log_json(lines, prefix.encode())
    if len(values) != 1:
        fresh.fail("fresh retry step has no unique proof marker")
    return values[0]


def check_publisher_attempt(api: core.GitHub, run: dict[str, Any]) -> None:
    attempt = api.get(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}")
    if (
        type(attempt.get("id")) is not int
        or type(attempt.get("run_attempt")) is not int
        or any(attempt.get(field) != run.get(field) for field in PUBLICATION_FIELDS)
    ):
        fresh.fail("fresh retry publisher exact attempt disagrees with the completed run")


def publisher(
    api: core.GitHub, binding: fresh.Binding, identifier: int, attempt: int, now: datetime
) -> tuple[Publication, dict[str, Any]]:
    authority = binding.descriptor["policy_automation_sha"]
    run = api.get(f"actions/runs/{identifier}")
    workflow = api.get(f"actions/workflows/{LISTENER_ID}")
    if (
        type(identifier) is not int
        or identifier < 1
        or type(attempt) is not int
        or attempt < 1
        or type(run.get("id")) is not int
        or run["id"] != identifier
        or type(run.get("run_attempt")) is not int
        or run["run_attempt"] != attempt
        or run.get("workflow_id") != LISTENER_ID
        or run.get("head_sha") != binding.candidate.base
        or not isinstance(run.get("repository"), dict)
        or run["repository"].get("id") != binding.descriptor["repository_id"]
        or workflow.get("id") != LISTENER_ID
        or workflow.get("path") != core.WORKFLOW_PATH
        or not core.trusted_run(api, run, authority, "main")
    ):
        fresh.fail("fresh retry publisher is not the exact completed trusted listener")
    check_publisher_attempt(api, run)
    fresh.job_provider(api, run, completed=True, name=LISTENER_JOB)
    completed = core.utc(run.get("updated_at"))
    inventory = api.get(f"actions/runs/{identifier}/artifacts?per_page=100")
    payload = core.validate_state(
        core.run_artifact(
            api,
            identifier,
            require_explicit_live_artifact=True,
            require_digest=True,
            inventory=inventory,
        ),
        repository=api.repository,
        run_id=identifier,
        implementation=authority,
        now=now,
    )
    artifact = next(
        item for item in inventory["artifacts"] if item.get("name") == core.ARTIFACT_NAME
    )
    report = payload["reports"].get(binding.candidate.head)
    observed = core.utc(payload["observed_at"])
    if (
        not observed <= completed <= now
        or payload.get("run_attempt") != attempt
        or not isinstance(report, dict)
        or not report_matches(binding, report, now)
    ):
        fresh.fail("fresh retry publisher receipt differs from the exact graph or attempt")
    return Publication(
        identifier,
        attempt,
        age.report_digest(report),
        observed,
        completed,
        artifact["id"],
        artifact["digest"],
        age.report_digest(run),
    ), report


def expectations(
    value: dict[str, Any], binding: fresh.Binding
) -> tuple[dict[str, Any], dict[str, str]]:
    """One exact full PodmanLens PR topology, with the original native skip."""
    candidate = binding.candidate
    plan = value.get("plan")
    if (
        set(value) != {"schema", "status", "plan", "native_conformance_selected"}
        or type(value["schema"]) is not int
        or value["schema"] != 1
        or value["status"] != "success"
        or value["native_conformance_selected"] is not False
        or not isinstance(plan, dict)
        or type(plan.get("schema")) is not int
        or plan["schema"] != 3
        or (
            plan.get("repository"),
            plan.get("event"),
            plan.get("base_sha"),
            plan.get("head_sha"),
            plan.get("tested_sha"),
            plan.get("profile"),
            plan.get("profiles"),
            plan.get("local_fingerprint"),
        )
        != (
            PODMAN,
            "pull_request",
            candidate.base,
            candidate.source_head,
            candidate.head,
            "full",
            ["full"],
            None,
        )
        or not isinstance(plan.get("jobs"), dict)
        or set(plan["jobs"]) != set(JOBS)
        or any(selected is not True for selected in plan["jobs"].values())
    ):
        fresh.fail("fresh retry plan does not select the reviewed PodmanLens job topology")
    expected = {name: "success" for rows in JOBS.values() for name in rows}
    expected.update(
        {
            fresh.PLAN_JOB: "success",
            age.AGE_JOB: "failure",
            GATE_JOB: "failure",
            NATIVE_SKIP: "skipped",
        }
    )
    return plan, expected


def gate_evidence(
    run_id: int,
    comparison: Comparison,
    authority: str,
    plan: dict[str, Any],
    outcomes: dict[str, str],
    image_candidate: str,
    native_result: str,
) -> dict[str, Any]:
    return {
        "schema": 1,
        "run_id": run_id,
        "run_attempt": 1,
        "repository": PODMAN,
        "candidate_sha": comparison.tested_sha,
        "base_sha": comparison.base_sha,
        "source_head_sha": comparison.head_sha,
        "automation_sha": authority,
        "plan_sha256": age.report_digest(plan),
        "needs_results": outcomes,
        "image_candidate_sha": image_candidate,
        "native_result": native_result,
    }


def gate_marker(
    comparison: Comparison,
    authority: str,
    plan: dict[str, Any],
    needs: object,
    policy: Policy,
    expected_plan: dict[str, object],
    native_selected: bool | None,
) -> str | None:
    """Prove the delivered independent outputs as if only the failed age job had passed."""
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if (
        comparison.event != "pull_request"
        or policy.repository != PODMAN
        or os.environ.get("GITHUB_EVENT_NAME") != comparison.event
        or os.environ.get("GITHUB_REPOSITORY") != policy.repository
        or os.environ.get("GITHUB_SHA") != comparison.tested_sha
        or os.environ.get("GITHUB_RUN_ATTEMPT") != "1"
        or os.environ.get("GITHUB_JOB") != "pr-gate"
        or re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is None
        or native_selected is not False
        or plan.get("jobs") != dict.fromkeys(JOBS, True)
    ):
        return None
    try:
        # The real failing verdict remains untouched. Validate all other actual
        # needs and their receipts with the same trusted gate and recomputed plan.
        working, native = verify_native_conformance(needs, native_selected, comparison.tested_sha)
        waiter = object_value(working.get("lockfile-release-age"), "age job outcome")
        if waiter.get("result") != "failure":
            return None
        working["lockfile-release-age"] = dict(waiter, result="success")
        outcomes = dict(
            verify_devcontainer_gate(
                plan,
                working,
                policy,
                comparison,
                expected_plan=expected_plan,
            )
        )
        image = object_value(working.get("devcontainer-validation"), "image outcome")
        outputs = object_value(image.get("outputs"), "image outputs")
        image_candidate = core.revision(outputs.get("candidate_sha"))
    except (ContractError, core.EligibilityError):
        return None
    outcomes["lockfile-release-age"] = "failure"
    evidence = gate_evidence(
        int(run_id),
        comparison,
        authority,
        plan,
        outcomes,
        image_candidate,
        native,
    )
    return GATE + json.dumps(evidence, sort_keys=True, separators=(",", ":"))


def prove_original(api: core.GitHub, run_id: int, authority: str, now: datetime) -> OriginalHold:
    """Authenticate actual attempt 1, selections and the old waiting publication."""
    if api.repository != PODMAN:
        fresh.fail("fresh retry origin has no reviewed job topology")
    run = api.get(f"actions/runs/{run_id}/attempts/1")
    if run.get("id") != run_id or (
        run.get("run_attempt"),
        run.get("status"),
        run.get("conclusion"),
    ) != (1, "completed", "failure"):
        fresh.fail("fresh retry origin is not the completed failed original attempt")
    latest = api.get(f"actions/runs/{run_id}")
    if type(latest.get("run_attempt")) is not int or latest["run_attempt"] not in (1, 2):
        fresh.fail("fresh retry run has an unsupported current attempt")
    if any(latest.get(key) != run.get(key) for key in RUN_FIELDS) or (
        latest["run_attempt"] == 1
        and (latest.get("status"), latest.get("conclusion")) != ("completed", "failure")
    ):
        fresh.fail("fresh retry run identity differs from its original attempt")
    locator = fresh.hint(api, run)
    if locator is None or locator["binding_mode"] != fresh.CAPABILITY:
        fresh.fail("fresh retry origin has no exact fresh locator")
    fresh.run_identity(api, run, locator["pull_request"], locator["source_head_sha"], authority)
    fresh.canonical_closure(api, authority, retry_gate=True)
    fresh.plan_emission(api, run, locator)
    binding = fresh.resolve(
        api,
        candidate_sha=locator["candidate_sha"],
        implementation=authority,
        number=locator["pull_request"],
        run_id=run_id,
        run_attempt=1,
        event_base=locator["event_base_sha"],
        now=now,
        authenticate_run=False,
    )
    catalog = recovery.inventory(api, binding.candidate.base)
    caller = recovery.required_file(
        api, core.workflow_file(api.repository), binding.candidate.base, catalog
    )
    if hashlib.sha256(caller.replace(authority.encode(), b"0" * 40)).hexdigest() != CALLER_SHA256:
        fresh.fail("fresh retry protected caller topology has no reviewed fingerprint")
    jobs = exact_attempt_jobs(api, run_id, 1)
    source = fresh.job_provider(api, run, completed=True, jobs=jobs)
    plan_value = required_marker(fresh.emitted_step_log(api, source, PLAN_STEP), PLAN)
    plan, outcomes = expectations(plan_value, binding)
    if len(jobs) != len(outcomes) or {job.get("name") for job in jobs} != outcomes.keys():
        fresh.fail("fresh retry jobs differ from the authenticated plan")
    proved = {
        name: fresh.job_provider(api, run, completed=True, name=name, conclusion=result, jobs=jobs)
        for name, result in outcomes.items()
    }
    reader = proved[age.AGE_JOB]
    step = age.failed_step(reader, (WAIT_STEP,))
    for name in (
        fresh.PLAN_EMITTER,
        "Check out fresh admitted source C",
        "Check out the exact fresh tested candidate",
    ):
        prior = [row for row in reader["steps"] if row.get("name") == name]
        if (
            len(prior) != 1
            or prior[0]["number"] >= step["number"]
            or prior[0]["conclusion"] != "success"
        ):
            fresh.fail("fresh retry waiter did not prove its immutable checkout")
    waited = core.utc(step.get("completed_at"))
    if not core.utc(run.get("created_at")) <= waited <= core.utc(run.get("updated_at")) <= now:
        fresh.fail("fresh retry waiter completion is outside the original attempt")
    marker = required_marker(api.step_log(reader["id"], step["number"]), HOLD)
    if (
        set(marker) != {"binding_sha256", "publisher_run", "publisher_attempt", "report_sha256"}
        or marker["binding_sha256"] != binding_key(binding, now)
        or type(marker["publisher_run"]) is not int
        or type(marker["publisher_attempt"]) is not int
    ):
        fresh.fail("fresh retry causal marker identifies another binding or publisher")
    historical_binding = fresh.Binding(
        binding.candidate,
        dict(binding.descriptor, observed_at=waited.isoformat()),
        binding.policy_path,
    )
    with api.receipt_budget():
        publication, report = publisher(
            api, historical_binding, marker["publisher_run"], marker["publisher_attempt"], waited
        )
    if publication.digest != marker["report_sha256"] or not age.age_only(
        report, publication.observed
    ):
        fresh.fail("fresh retry marker does not bind an exclusive age hold")
    gate = proved[GATE_JOB]
    gate_step = age.failed_step(gate, (GATE_STEP,))
    gate_log = api.step_log(gate["id"], gate_step["number"])
    diagnostics = age.log_json(
        [line for line in age.STAMP.findall(gate_log) if line.startswith(b"{")],
        b"",
    )
    if len(diagnostics) != 1:
        fresh.fail("fresh retry aggregate has no unique gate diagnostic")
    diagnostic = diagnostics[0]
    if (
        type(diagnostic.get("schema")) is not int
        or diagnostic["schema"] != 1
        or diagnostic.get("stage") != "gate"
        or diagnostic.get("status") != "failed"
        or diagnostic.get("cause") != AGE_FAILURE
        or not waited <= core.utc(gate_step.get("completed_at")) <= now
    ):
        fresh.fail("fresh retry aggregate does not attest the single selected age failure")
    independent = required_marker(gate_log, GATE)
    candidate = binding.candidate
    results = dict.fromkeys(("validation-plan", *JOBS), "success")
    results["lockfile-release-age"] = "failure"
    expected_gate = gate_evidence(
        run_id,
        Comparison("pull_request", candidate.base, candidate.source_head, candidate.head),
        authority,
        plan,
        results,
        candidate.head,
        "skipped",
    )
    if age.report_digest(independent) != age.report_digest(expected_gate):
        fresh.fail("fresh retry aggregate independent outcomes or receipts differ")
    if (
        api.get(f"actions/runs/{run_id}") != latest
        or core.target_revision(api, "main") != binding.candidate.base
    ):
        fresh.fail("fresh retry subject changed during original evidence verification")
    reprove_graph(api, binding, now)
    return OriginalHold(
        binding,
        age.report_digest(plan),
        age.report_digest({key: run[key] for key in RUN_FIELDS}),
        age.report_digest(independent),
        publication,
        waited,
        max(
            core.utc(item["retry_at"]) for item in report["results"] if item["status"] == "waiting"
        ),
    )


def reprove_graph(api: core.GitHub, original: fresh.Binding, now: datetime) -> None:
    binding = original.descriptor
    current = fresh.resolve(
        api,
        candidate_sha=binding["candidate_sha"],
        implementation=binding["policy_automation_sha"],
        number=binding["pull_request"],
        run_id=binding["source_run_id"],
        run_attempt=1,
        event_base=binding["event_base_sha"],
        now=now,
        authenticate_run=False,
    )
    if not fresh.same_descriptor(current.descriptor, binding, now):
        fresh.fail("fresh retry live graph differs from its original binding")


def status_publisher(api: core.GitHub, status: dict[str, Any]) -> int:
    url = status.get("target_url")
    match = (
        re.fullmatch(
            rf"https://github\.com/{re.escape(api.repository)}/actions/runs/([1-9][0-9]{{0,19}})",
            url,
        )
        if isinstance(url, str)
        else None
    )
    if (
        match is None
        or not isinstance(status.get("creator"), dict)
        or status["creator"].get("login") != "github-actions[bot]"
    ):
        fresh.fail("fresh retry scoped status has no exact publisher link")
    return int(match[1])


def latest_status(api: core.GitHub, binding: fresh.Binding) -> dict[str, Any]:
    rows = api.items(f"commits/{binding.candidate.head}/statuses?per_page=100")
    if len(rows) >= 100:
        fresh.fail("fresh retry latest status has no positive readiness")
    context = fresh.status_context(binding.descriptor).casefold()
    scoped: list[dict[str, Any]] = []
    for item in rows:
        label = item.get("context")
        if (
            not isinstance(label, str)
            or not label.strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in label)
        ):
            fresh.fail("fresh retry status has a malformed context")
        if label.casefold() == context:
            scoped.append(item)
    if not scoped or scoped[0].get("state") != "success":
        fresh.fail("fresh retry latest status has no positive readiness")
    seen: set[int] = set()
    newest = previous = core.utc(scoped[0].get("created_at"))
    publisher_id = status_publisher(api, scoped[0])
    for item in scoped:
        identifier = item.get("id")
        stamp = core.utc(item.get("created_at"))
        state = item.get("state")
        publisher = status_publisher(api, item)
        if (
            type(identifier) is not int
            or identifier < 1
            or identifier in seen
            or stamp > previous
            or state not in ("success", "failure", "pending", "error")
            or (stamp == newest and (state != "success" or publisher != publisher_id))
        ):
            fresh.fail("fresh retry status chronology or outcome is ambiguous")
        seen.add(identifier)
        previous = stamp
    return scoped[0]


def seal_publication(
    api: core.GitHub,
    binding: fresh.Binding,
    ready: Publication,
    status: dict[str, Any],
) -> None:
    """Finish with exact publisher/artifact metadata and the scoped latest status."""
    run = api.get(f"actions/runs/{ready.run_id}")
    inventory = api.get(f"actions/runs/{ready.run_id}/artifacts?per_page=100")
    entries = inventory.get("artifacts")
    if (
        age.report_digest(run) != ready.publisher_sha256
        or not isinstance(entries, list)
        or len(entries) >= 100
        or type(inventory.get("total_count")) is not int
        or inventory["total_count"] != len(entries)
        or not all(isinstance(item, dict) for item in entries)
    ):
        fresh.fail("fresh retry publisher or artifact inventory changed")
    matching = [item for item in entries if item.get("name") == core.ARTIFACT_NAME]
    if (
        len(matching) != 1
        or type(matching[0].get("id")) is not int
        or matching[0]["id"] != ready.archive_id
        or matching[0].get("digest") != ready.archive_digest
        or matching[0].get("expired") is not False
    ):
        fresh.fail("fresh retry passing publication changed during proof")
    check_publisher_attempt(api, run)
    if core.target_revision(api, "main") != binding.candidate.base:
        fresh.fail("fresh retry target changed during final proof")
    if latest_status(api, binding) != status:
        fresh.fail("fresh retry latest status changed during proof")
    api.check_deadline()


def resolve_ready(
    api: core.GitHub,
    original: OriginalHold,
    now: datetime,
) -> tuple[Publication, dict[str, Any]]:
    """Bind the completed publisher to the very status that selected it."""
    binding = original.binding
    status = latest_status(api, binding)
    identifier = status_publisher(api, status)
    run = api.get(f"actions/runs/{identifier}")
    attempt = run.get("run_attempt")
    if type(attempt) is not int:
        fresh.fail("fresh retry passing publisher has no exact attempt")
    with api.receipt_budget():
        ready, report = publisher(api, binding, identifier, attempt, now)
    status_at = core.utc(status.get("created_at"))
    if (
        not ready.observed.replace(microsecond=0) <= status_at <= ready.completed
        or ready.run_id == original.publication.run_id
        or ready.observed <= original.wait_completed
        or ready.observed < original.retry_at
        or report.get("status") != "pass"
        or age.report_digest(run) != ready.publisher_sha256
    ):
        fresh.fail("fresh retry readiness changed or does not independently supersede the hold")
    reprove_graph(api, binding, now)
    seal_publication(api, binding, ready, status)
    return ready, status


def prove_ready(api: core.GitHub, original: OriginalHold, now: datetime) -> Publication:
    """Resolve the current passing publication without falling back past a negative."""
    return resolve_ready(api, original, now)[0]


@dataclass(frozen=True)
class DispatchAttribution:
    """Positive evidence supplied only by a future trusted grant/dispatch adapter."""

    repository: str
    original_run: int
    original_attempt: int
    resumed_attempt: int
    suite: int
    actor_id: int
    binding_sha256: str
    plan_sha256: str
    gate_evidence_sha256: str
    waiting: Publication
    passing: Publication
    grant_sha256: str
    inherited_jobs: frozenset[str]


def verify_continuation(
    api: core.GitHub,
    *,
    run_id: int,
    authority: str,
    now: datetime,
    actual_sha: str,
    checkout_sha: str,
    event_base: str,
    policy_sha: str,
    head_sha: str,
    inherited_plan: dict[str, Any],
    dispatch: Callable[[OriginalHold, Publication, dict[str, Any]], DispatchAttribution | None]
    | None = None,
    waiter_output: str | None = None,
    expected_grant_sha256: str | None = None,
) -> str:
    """Inactive seam. A trusted adapter must attest grant, dispatch and provider inheritance."""
    if (
        dispatch is None
        or actual_sha != checkout_sha
        or expected_grant_sha256 is None
        or re.fullmatch(r"[a-f0-9]{64}", expected_grant_sha256) is None
    ):
        fresh.fail("fresh continuation lacks trusted dispatch or the exact held checkout")
    original = prove_original(api, run_id, authority, now)
    binding = original.binding
    current = api.get(f"actions/runs/{run_id}")
    exact = api.get(f"actions/runs/{run_id}/attempts/2")
    if (
        type(current.get("id")) is not int
        or current["id"] != run_id
        or age.report_digest({key: current.get(key) for key in RUN_FIELDS})
        != original.run_identity_sha256
        or type(current.get("run_attempt")) is not int
        or (current["run_attempt"], current.get("status"), current.get("conclusion"))
        != (2, "in_progress", None)
        or exact != current
        or (actual_sha, event_base, policy_sha, head_sha)
        != (
            binding.candidate.head,
            binding.descriptor["event_base_sha"],
            binding.candidate.base,
            binding.candidate.source_head,
        )
        or age.report_digest(inherited_plan) != original.plan_sha256
    ):
        fresh.fail(
            "fresh continuation does not identify the exact running attempt and inherited plan"
        )
    old_jobs = exact_attempt_jobs(api, run_id, 1)
    new_jobs = exact_attempt_jobs(api, run_id, 2)
    rerun = {age.AGE_JOB, GATE_JOB}
    inherited = frozenset(job["name"] for job in old_jobs if job["name"] not in rerun)
    names = {job.get("name") for job in new_jobs}
    required = rerun if waiter_output is not None else {age.AGE_JOB}
    if not required <= names or not names <= inherited | rerun or len(names) != len(new_jobs):
        fresh.fail("fresh continuation current jobs lack the expected failed-jobs-only structure")
    previous_jobs = {job["name"]: job for job in old_jobs}
    for visible in new_jobs:
        if visible["name"] in inherited:
            earlier = previous_jobs[visible["name"]]
            if (
                visible.get("status") != "completed"
                or any(
                    visible.get(field) != earlier.get(field)
                    for field in (
                        "conclusion",
                        "started_at",
                        "completed_at",
                        "runner_id",
                        "steps",
                    )
                )
                or not visible.get("started_at")
                or not visible.get("completed_at")
            ):
                fresh.fail("fresh continuation inherited job is not positively failed-jobs-only")
    if waiter_output is None:
        waiter = fresh.job_provider(
            api,
            current,
            name=age.AGE_JOB,
            jobs=new_jobs,
            active_states=frozenset({"in_progress"}),
        )
        if GATE_JOB in names:
            fresh.job_provider(
                api,
                current,
                name=GATE_JOB,
                jobs=new_jobs,
                active_states=frozenset({"queued", "pending", "waiting", "requested"}),
            )
    else:
        waiter = fresh.job_provider(api, current, name=age.AGE_JOB, jobs=new_jobs, completed=True)
        fresh.job_provider(
            api,
            current,
            name=GATE_JOB,
            jobs=new_jobs,
            active_states=frozenset({"in_progress"}),
        )
    ready, status = resolve_ready(api, original, now)
    proof = dispatch(original, ready, current)
    actor = current.get("triggering_actor")
    if (
        not isinstance(proof, DispatchAttribution)
        or not isinstance(actor, dict)
        or type(actor.get("id")) is not int
        or any(
            type(value) is not int
            for value in (
                proof.original_run,
                proof.original_attempt,
                proof.resumed_attempt,
                proof.suite,
            )
        )
        or type(proof.actor_id) is not int
        or proof.actor_id < 1
        or proof.actor_id != actor["id"]
        or proof.repository != api.repository
        or (proof.original_run, proof.original_attempt, proof.resumed_attempt, proof.suite)
        != (run_id, 1, 2, current["check_suite_id"])
        or proof.binding_sha256 != binding_key(binding, now)
        or proof.plan_sha256 != original.plan_sha256
        or proof.gate_evidence_sha256 != original.gate_evidence_sha256
        or proof.waiting != original.publication
        or proof.passing != ready
        or proof.inherited_jobs != inherited
        or proof.grant_sha256 != expected_grant_sha256
    ):
        fresh.fail("fresh continuation has no positively attributed exact grant and dispatch")
    token = age.report_digest(
        {
            "capability": "fresh-pr-continuation-v1",
            "run": run_id,
            "attempt": 2,
            "binding": proof.binding_sha256,
            "plan": proof.plan_sha256,
            "original_gate": proof.gate_evidence_sha256,
            "grant": proof.grant_sha256,
            "publisher_run": ready.run_id,
            "publisher_attempt": ready.attempt,
            "pass": ready.digest,
        }
    )
    if waiter_output is not None:
        emitted = required_marker(fresh.emitted_step_log(api, waiter, WAIT_STEP), CONTINUED)
        if waiter_output != token or emitted != {"sha256": token}:
            fresh.fail("fresh continuation aggregate does not have the exact current waiter output")
    reprove_graph(api, binding, now)
    if (
        api.get(f"actions/runs/{run_id}") != current
        or api.get(f"actions/runs/{run_id}/attempts/2") != exact
    ):
        fresh.fail("fresh continuation exact attempt changed during final proof")
    seal_publication(api, binding, ready, status)
    return token
