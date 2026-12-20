"""Provider evidence that an original ordinary PR failed solely on release age."""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from . import eligibility as core

if TYPE_CHECKING:
    from .recovery import RetainedBinding

AGE_STEP = "Read the exact candidate receipt under A's policy"
AGE_JOB = "Dependency eligibility / Dependency eligibility"
HINT_STEPS = (
    "Record a bounded candidate hint for the trusted service",
    "Retain the untrusted candidate hint",
)
GATE_STEPS = (
    "Require every selected job to succeed and every skip to be planned",
    "Require selected jobs and independently planned skips",
    "Require selected jobs and only planned skips",
    "Require selected jobs and planned skips",
    "Require selected jobs and only intentional skips",
    "Require exact selected outcomes",
)
HOLD_MARKER = "boxferry-dependency-age-hold-v1 "
LEGACY_READER = "79833af33f6bd48c8989ab36c3353b26c7005995"
RECEIPT_FIELDS = ("pull_request", "candidate_sha", "base_sha", "source_head_sha")
AGE_REASONS = {
    "72-hour publication or artifact observation hold": (
        "registry-publication",
        "artifact-first-seen",
    ),
    "72-hour operational observation hold": ("runner-label-first-seen", "manifest-first-seen"),
}
STAMP = re.compile(rb"(?m)^\d{4}-\d\d-\d\dT[0-9:.]+Z ([^\r\n]*)\r?$")


def report_digest(report: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def age_only(report: dict[str, Any], observed: datetime) -> bool:
    results = report.get("results")
    if report.get("status") != "waiting" or not isinstance(results, list) or not results:
        return False
    waits = []
    for item in results:
        if not isinstance(item, dict):
            return False
        if item.get("status") == "pass":
            continue
        reason = item.get("reason")
        if (
            item.get("status") != "waiting"
            or item.get("retry_eligible") is not True
            or not isinstance(reason, str)
            or item.get("age_evidence") not in AGE_REASONS.get(reason, ())
        ):
            return False
        first, retry = core.utc(item.get("evidence_at")), core.utc(item.get("retry_at"))
        if not first <= observed < retry or retry - first != timedelta(hours=72):
            return False
        waits.append(retry)
    return bool(waits) and core.utc(report.get("retry_at")) == min(waits)


def hosted_marker(
    receipt: core.VerifiedCandidateReceipt,
    repository: str,
    authority: str,
    candidate_sha: str,
    base_sha: str,
) -> str | None:
    report = receipt.report
    identifier = os.environ.get("GITHUB_RUN_ID", "")
    if (
        os.environ.get("GITHUB_EVENT_NAME") != "pull_request"
        or os.environ.get("GITHUB_RUN_ATTEMPT") != "1"
        or os.environ.get("GITHUB_REPOSITORY") != repository
        or os.environ.get("GITHUB_SHA") != candidate_sha
        or re.fullmatch(r"[1-9][0-9]{0,19}", identifier) is None
        or type(receipt.run_attempt) is not int
        or report.get("scope") != "pull_request"
        or report.get("candidate_sha") != candidate_sha
        or report.get("base_sha") != base_sha
        or receipt.observed_at is None
        or not age_only(report, receipt.observed_at)
    ):
        return None
    return HOLD_MARKER + json.dumps(
        {
            "repository": repository,
            "run_id": int(identifier),
            "run_attempt": 1,
            "reader": authority,
            "service_run_id": receipt.run_id,
            "service_run_attempt": receipt.run_attempt,
            "digest": report_digest(report),
            **{name: report[name] for name in RECEIPT_FIELDS},
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def failed_step(job: dict[str, Any], names: tuple[str, ...]) -> dict[str, Any]:
    steps = job.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= 64:
        raise core.EligibilityError("unavailable terminal job step inventory")
    numbers: set[int] = set()
    failed = []
    for step in steps:
        if (
            not isinstance(step, dict)
            or type(step.get("number")) is not int
            or step["number"] < 1
            or step["number"] in numbers
            or step.get("status") != "completed"
            or step.get("conclusion") not in ("success", "skipped", "failure")
        ):
            raise core.EligibilityError("malformed terminal job step inventory")
        numbers.add(step["number"])
        if step.get("conclusion") == "failure":
            failed.append(step)
    if len(failed) != 1 or failed[0].get("name") not in names:
        raise core.EligibilityError("original attempt failed outside the reviewed proof step")
    if sum(step.get("name") == failed[0]["name"] for step in steps) != 1:
        raise core.EligibilityError("original attempt has an ambiguous failed proof step")
    return failed[0]


def log_json(lines: list[bytes], prefix: bytes) -> list[dict[str, Any]]:
    from .recovery import unique_object

    objects = []
    for line in lines:
        if not line.startswith(prefix):
            continue
        try:
            data = json.loads(line[len(prefix) :], object_pairs_hook=unique_object)
        except (ValueError, RecursionError) as error:
            raise core.EligibilityError("invalid original attempt proof log") from error
        if not isinstance(data, dict):
            raise core.EligibilityError("invalid original attempt proof log")
        objects.append(data)
    return objects


def matching_wait(
    api: core.GitHub,
    candidate: core.Candidate,
    authority: str,
    run_id: int,
    waited_before: datetime,
    attempt: int | None,
    *,
    historical_queue: bool | None = None,
    admission_context: str | None = None,
) -> dict[str, Any]:
    from .recovery import HISTORICAL_REPORT

    run = api.get(f"actions/runs/{run_id}")
    if (
        run.get("id") != run_id
        or type(run.get("run_attempt")) is not int
        or (attempt is not None and run["run_attempt"] != attempt)
        or not core.trusted_run(api, run, authority, "main")
        or core.utc(run.get("updated_at")) > waited_before
    ):
        raise core.EligibilityError("original reader has no exact completed waiting artifact")
    inventory = authenticated_archive = None
    if admission_context is not None:
        from . import admission_job

        admission_job.exact_receipt_publisher(api, run)
        inventory = api.get(f"actions/runs/{run_id}/artifacts?per_page=100")
        artifact = core.state_artifact_entry(inventory, require_explicit_live_artifact=True)
        if core.utc(run.get("updated_at")) >= waited_before:
            raise core.EligibilityError(
                "BoxFerry original waiting archive did not precede the failure"
            )
        authenticated_archive = admission_job.exact_receipt_archive(
            api, run, artifact, datetime.now(UTC)
        )
    payload = core.validate_state(
        core.run_artifact(
            api,
            run_id,
            inventory=inventory,
            require_explicit_live_artifact=True,
            verify_reported_digest=True,
            require_digest=admission_context is not None,
        ),
        repository=api.repository,
        run_id=run_id,
        implementation=authority,
        now=waited_before,
    )
    if authenticated_archive is not None:
        admission_job.check_receipt_observation(
            authenticated_archive, core.utc(payload["observed_at"])
        )
    report = payload["reports"].get(candidate.head)
    historical = isinstance(report, dict) and "evidence_kind" in report
    if (
        payload.get("run_attempt") != run["run_attempt"]
        or not isinstance(report, dict)
        or core.admission_report_context(report) != admission_context
        or any(
            report.get(key) != value
            for key, value in (
                ("candidate_sha", candidate.head),
                ("base_sha", candidate.base),
                ("source_head_sha", candidate.source_head),
                ("pull_request", candidate.number),
                ("scope", "pull_request"),
            )
        )
        or "fresh_binding" in report
        or (
            historical
            and (
                historical_queue is None
                or report.get("evidence_kind") != HISTORICAL_REPORT
                or report.get("protected_queue_required", False) is not historical_queue
            )
        )
        or (not historical and report.get("protected_queue_required"))
        or not age_only(report, core.utc(payload["observed_at"]))
    ):
        raise core.EligibilityError("waiting receipt did not establish the exact age-only graph")
    return report


def legacy_wait(
    api: core.GitHub,
    candidate: core.Candidate,
    authority: str,
    lines: list[bytes],
    waited_before: datetime,
    *,
    historical_queue: bool | None = None,
) -> None:
    if authority != LEGACY_READER:
        raise core.EligibilityError("original reader has no supported release-age outcome")
    with api.receipt_budget():
        statuses = api.items(f"commits/{candidate.head}/statuses?per_page=100")
        if len(statuses) >= 100:
            raise core.EligibilityError("legacy waiting receipt is outside bounded visible history")
        identities = core.receipt_status_page(statuses)
        for status, identity in zip(statuses, identities, strict=True):
            if (
                identity.context.casefold() != core.STATUS_CONTEXT.casefold()
                or identity.created_at > waited_before
            ):
                continue
            if identity.context != core.STATUS_CONTEXT or identity.state != "pending":
                break
            run_id, _ = core.candidate_status_link(api.repository, status)
            report = matching_wait(
                api,
                candidate,
                authority,
                run_id,
                waited_before,
                None,
                historical_queue=historical_queue,
            )
            rendered = core.summary(report).strip().encode()
            if (
                b"\n".join(lines).count(rendered) == 1
                and b"additional waiting or failed" not in rendered
            ):
                return
            break
    raise core.EligibilityError("legacy reader did not consume the exact age-only waiting receipt")


def prove_age_failure(
    api: core.GitHub,
    run: dict[str, Any],
    candidate: core.Candidate,
    jobs: list[dict[str, Any]],
    authority: str,
    *,
    historical_queue: bool | None = None,
) -> None:
    _prove_age_failure(api, run, candidate, jobs, authority, AGE_JOB, historical_queue)


def prove_boxferry_age_failure(
    api: core.GitHub,
    candidate: core.Candidate,
    run_id: int,
    authority: str,
    *,
    retained: RetainedBinding | None = None,
) -> dict[str, Any]:
    """Prove the failed first PR attempt for the existing route."""
    return boxferry_age_failure(api, candidate, run_id, authority, retained=retained).run


@dataclass(frozen=True)
class BoxFerryAgeFailure:
    run: dict[str, Any]
    jobs: list[dict[str, Any]]
    waited_until: datetime
    mature_at: datetime


def boxferry_age_failure(
    api: core.GitHub,
    candidate: core.Candidate,
    run_id: int,
    authority: str,
    *,
    retained: RetainedBinding | None = None,
    require_all_checks: bool = False,
    require_native_caller: bool = False,
) -> BoxFerryAgeFailure:
    """Return the paid attempt inventory and consumed age evidence, without authority."""
    from .admission_job import WAITER, attempt_graph_current, prove_failed_attempt

    if candidate.scope != "pull_request":
        raise core.EligibilityError("BoxFerry queue waiter has no PR age-only failure contract")
    run, jobs = prove_failed_attempt(
        api,
        candidate,
        run_id,
        authority,
        retained=retained,
        require_all_checks=require_all_checks,
        require_native_caller=require_native_caller,
    )
    timing = _prove_age_failure(api, run, candidate, jobs, authority, WAITER, None)
    if timing is None:
        raise core.EligibilityError("BoxFerry admission waiter lacks timed v2 evidence")
    if (
        not attempt_graph_current(api, candidate, retained)
        or api.get(f"actions/runs/{run_id}") != run
    ):
        raise core.EligibilityError("BoxFerry age proof graph or original attempt moved")
    api.check_deadline()
    return BoxFerryAgeFailure(run, jobs, *timing)


def _prove_age_failure(
    api: core.GitHub,
    run: dict[str, Any],
    candidate: core.Candidate,
    jobs: list[dict[str, Any]],
    authority: str,
    waiter: str,
    historical_queue: bool | None,
) -> tuple[datetime, datetime] | None:
    from .fresh_binding import job_provider

    failures = [job.get("name") for job in jobs if job.get("conclusion") == "failure"]
    if len(failures) != 2 or waiter not in failures or "Required CI" not in failures:
        raise core.EligibilityError("original ordinary attempt has other failed jobs")
    reader = job_provider(api, run, completed=True, name=waiter, conclusion="failure", jobs=jobs)
    step = failed_step(reader, (AGE_STEP,))
    for required in HINT_STEPS:
        prerequisite = [item for item in reader["steps"] if item.get("name") == required]
        if (
            len(prerequisite) != 1
            or prerequisite[0]["number"] >= step["number"]
            or prerequisite[0]["conclusion"] != "success"
        ):
            raise core.EligibilityError(
                "original reader did not complete its exact hint prerequisites"
            )
    lines = STAMP.findall(api.step_log(reader["id"], step["number"]))
    waited_before = core.utc(step.get("completed_at"))
    markers = log_json(lines, HOLD_MARKER.encode())
    mature_at = None
    if not markers:
        if waiter != AGE_JOB:
            raise core.EligibilityError(
                "BoxFerry admission waiter has no exact age-only receipt marker"
            )
        legacy_wait(
            api, candidate, authority, lines, waited_before, historical_queue=historical_queue
        )
    else:
        if len(markers) != 1:
            raise core.EligibilityError("original reader has repeated age-hold outcomes")
        marker = markers[0]
        if (
            marker.get("repository") != api.repository
            or marker.get("reader") != authority
            or type(marker.get("run_id")) is not int
            or marker["run_id"] != run["id"]
            or type(marker.get("run_attempt")) is not int
            or marker["run_attempt"] != 1
            or type(marker.get("pull_request")) is not int
            or marker["pull_request"] != candidate.number
            or marker.get("candidate_sha") != candidate.head
            or marker.get("base_sha") != candidate.base
            or marker.get("source_head_sha") != candidate.source_head
            or type(marker.get("service_run_id")) is not int
            or marker["service_run_id"] < 1
            or type(marker.get("service_run_attempt")) is not int
            or marker["service_run_attempt"] < 1
        ):
            raise core.EligibilityError(
                "original release-age marker identifies another attempt or graph"
            )
        with api.receipt_budget():
            report = matching_wait(
                api,
                candidate,
                authority,
                marker["service_run_id"],
                waited_before,
                marker["service_run_attempt"],
                historical_queue=historical_queue,
                admission_context=(
                    core.admission_status_name(authority, "pull_request", candidate.number)
                    if waiter != AGE_JOB
                    else None
                ),
            )
        if report_digest(report) != marker.get("digest"):
            raise core.EligibilityError(
                "original release-age marker differs from its waiting receipt"
            )
        mature_at = max(
            core.utc(row["retry_at"]) for row in report["results"] if row["status"] == "waiting"
        )
    gate = job_provider(
        api, run, completed=True, name="Required CI", conclusion="failure", jobs=jobs
    )
    step = failed_step(gate, GATE_STEPS)
    gate_lines = STAMP.findall(api.step_log(gate["id"], step["number"]))
    diagnostics = log_json([line for line in gate_lines if line.startswith(b"{")], b"")
    if len(diagnostics) != 1 or any(
        diagnostics[0].get(key) != value
        for key, value in {
            "schema": 1,
            "stage": "gate",
            "status": "failed",
            "cause": "selected lockfile-release-age concluded failure",
        }.items()
    ):
        raise core.EligibilityError(
            "Required CI did not report the age job as its sole selected failure"
        )
    return (waited_before, mature_at) if mature_at is not None else None
