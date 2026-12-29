"""Read-only qualification of the distinct BoxFerry admission waiter."""

import hashlib
import json
import re
from datetime import datetime
from typing import Any

from . import eligibility as core
from . import fresh_binding, recovery
from .admission import AdmissionError
from .eligibility_state import BOXFERRY_REPOSITORY

REPOSITORY = BOXFERRY_REPOSITORY
WAITER = "BoxFerry dependency admission v2 / Exact dependency receipt v2"
NATIVE_PLAN_JOB = "Validation plan"
LEGACY_NAMES = frozenset(
    {
        "Lockfile release age",
        "Dependency eligibility",
        "lockfile-release-age",
        "Dependency eligibility / Dependency eligibility",
    }
)
CALLER = ".github/workflows/ci.yml"
LISTENER_ID = 406525455
LISTENER_NAME = "Dependency eligibility service"
TERMINAL_UNUSABLE = ("cancelled", "failure", "timed_out")
type ReceiptArchiveIdentity = tuple[int, int, str, datetime, datetime, datetime, datetime]

PUBLISHER_FIELDS = (
    "id",
    "workflow_id",
    "check_suite_id",
    "run_number",
    "run_attempt",
    "name",
    "path",
    "event",
    "head_sha",
    "head_branch",
    "repository",
    "head_repository",
    "referenced_workflows",
    "created_at",
    "run_started_at",
    "updated_at",
    "status",
    "conclusion",
)
PINNED_WORKFLOWS = frozenset(
    {
        CALLER,
        core.WORKFLOW_PATH,
        ".github/workflows/devcontainer-feature-qualification.yml",
        ".github/workflows/release-plz.yml",
        ".github/workflows/release.yml",
    }
)
CALLER_SHA256 = "b618163277882fba5649044650ff2ac0fc9682c6e123c8e75b6024aac377be7f"
CATALOG_SHA256 = "b56e6d6911ec60654c4b708144784c3f0476f183474781f3eba02f4e7866ee9a"
# Exact producer and consumer coexistence across the reader-first marker rollout.
NATIVE_CALLER_SHA256 = "7af49052e59df5a00e13254cc3fc150f841975dc81cafec190db14a1c01d615c"
NATIVE_CATALOG_SHA256 = "e6f4a696478c1b8f96d31f839306656c95453ae7ce2b9c0cb20e61df74d353d6"
PREPARATION_WORKFLOW = ".github/workflows/dependency-retry-prepare.yml"
PREPARATION_CATALOG_SHA256 = "d7c065666d66d4ff3847e26218ab5833f9f234c86596c01bb9aa4d4fc79048a2"
POLICY = "scripts/shared-validation-policy.json"
POLICY_BLOB = "d8ebb92d4e71ce9b73cf063decf995eac293ee73"
REVIEWED_CATALOGS = {
    (CALLER_SHA256, False): frozenset({(CATALOG_SHA256, POLICY_BLOB)}),
    (NATIVE_CALLER_SHA256, False): frozenset({(NATIVE_CATALOG_SHA256, POLICY_BLOB)}),
    (NATIVE_CALLER_SHA256, True): frozenset({(PREPARATION_CATALOG_SHA256, POLICY_BLOB)}),
    # Exact successor catalogs for ordinary PR and queue receipts. The
    # second catalog adds only the reviewed dormant focused workflow path.
    (
        "d35d1043c09569ba575120963886216b3b85c0704227d6b4ae41bce85b4489c0",
        True,
    ): frozenset(
        {
            ("86b80f2f05a5905cb45341de5bef749a199c5023ef778931ea7afe92d35f8365", POLICY_BLOB),
            ("0a71bd309dfb1e44fc61b812b23ac76789eddea47f45f36caf711e212340ca89", POLICY_BLOB),
            (
                "7e889c75ebe4901037aacc3f0f6725145bf8c2cf148280f08faaa682dc02383a",
                POLICY_BLOB,
            ),
        }
    ),
    # The focused caller is enrolled only with its paired policy and preparation.
    (
        "f97b3a2d8226d5c22ae052d94bcde1b88aa9c1dbf3aaf5e68f145018caedb40d",
        True,
    ): frozenset(
        {
            (
                "5acd1eb2165db58f9a966cc05eb33d9008bf27cb3957b7af9038a1b7c01ae9ff",
                "33f3dd66e359e51ee37a78c735b67aa0765c37ac",
            ),
            (
                "481f261663745fd872e8aa536748d6ec38bf478c65c46198f62161f273bef72e",
                "33f3dd66e359e51ee37a78c735b67aa0765c37ac",
            ),
        }
    ),
}
NORMALIZED_REVISION = b"<reviewed-automation-sha>"
# Only pin fields are parameterized. The complete digest fixes their locations.
PIN_SLOT = (
    rb"(?m)^([ ]+(?:uses: Strukturpiloten/boxferry/\.github/workflows/[^@ \n]+@"
    rb"|ref: |AUTOMATION_SHA: |automation_sha: |automation-sha: ))"
)


def _pinned_workflow_digest(raw: bytes, pin: bytes) -> str | None:
    if NORMALIZED_REVISION in raw:
        return None
    normalized, count = re.subn(
        PIN_SLOT + pin + rb"(?= |\n|$)", rb"\g<1>" + NORMALIZED_REVISION, raw
    )
    return hashlib.sha256(normalized).hexdigest() if count else None


def reviewed_caller(raw: bytes, implementation: str) -> bool:
    """Recognize the complete reviewed caller, parameterized only by the pin."""
    pin = core.revision(implementation).encode()
    return (_pinned_workflow_digest(raw, pin), False) in REVIEWED_CATALOGS


def workflow_catalog(
    api: core.GitHub,
    base: str,
    candidate: str,
    implementation: str,
    *,
    retained_excluded_jobs: frozenset[str] | None = None,
    require_native_caller: bool = False,
) -> None:
    base_modes: dict[str, str] = {}
    before = recovery.inventory(api, base, modes=base_modes)
    if candidate == base:
        after, candidate_modes = before, base_modes
    else:
        candidate_modes: dict[str, str] = {}
        after = recovery.inventory(api, candidate, modes=candidate_modes)
    protected = {path: oid for path, oid in before.items() if path.startswith(".github/workflows/")}
    tested = {path: oid for path, oid in after.items() if path.startswith(".github/workflows/")}
    policy_blob = before.get(POLICY)
    if (
        protected != tested
        or not PINNED_WORKFLOWS <= protected.keys()
        or any(
            base_modes[path] != "100644" or candidate_modes[path] != "100644" for path in protected
        )
        or policy_blob != after.get(POLICY)
        or base_modes.get(POLICY) != "100644"
        or candidate_modes.get(POLICY) != "100644"
        or base_modes.get(recovery.MANIFEST_PATH) != "100644"
        or candidate_modes.get(recovery.MANIFEST_PATH) != "100644"
    ):
        raise core.EligibilityError(
            "BoxFerry admission requires the unchanged closed workflow catalog"
        )
    admitted = recovery.authority(api, base, before)
    if admitted[:2] != (implementation, POLICY) or (
        candidate != base and recovery.authority(api, candidate, after) != admitted
    ):
        raise core.EligibilityError(
            "BoxFerry admission authority or policy differs across the graph"
        )
    normalized = dict(protected)
    caller = b""
    pin = core.revision(implementation).encode()
    for path in PINNED_WORKFLOWS:
        raw = recovery.required_file(api, path, base, before)
        if path == CALLER:
            caller = raw
        workflow_digest = _pinned_workflow_digest(raw, pin)
        if workflow_digest is None:
            raise core.EligibilityError("BoxFerry admission workflow pin is ambiguous")
        normalized[path] = workflow_digest
    preparation = PREPARATION_WORKFLOW in protected
    if preparation:
        raw = recovery.required_file(api, PREPARATION_WORKFLOW, base, before)
        slot = b'      PREFIX_IMPLEMENTATION: "' + pin + b'"\n'
        if pin == b"0" * 40 or NORMALIZED_REVISION in raw or raw.count(slot) != 1:
            raise core.EligibilityError("BoxFerry preparation workflow must pin the exact reader")
        normalized[PREPARATION_WORKFLOW] = hashlib.sha256(
            raw.replace(slot, slot.replace(pin, NORMALIZED_REVISION), 1)
        ).hexdigest()
    digest = hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode())
    identities = REVIEWED_CATALOGS.get((normalized[CALLER], preparation), frozenset())
    if (digest.hexdigest(), policy_blob) not in identities:
        raise core.EligibilityError("BoxFerry admission catalog has no exact reviewed identity")
    if require_native_caller and normalized[CALLER] != NATIVE_CALLER_SHA256:
        raise core.EligibilityError("BoxFerry native opening requires the protected marker caller")
    if (
        retained_excluded_jobs is not None
        and retained_excluded_jobs
        != recovery.static_pr_exclusions(api.repository, caller, admitted[2])
    ):
        raise core.EligibilityError(
            "BoxFerry retained admission has different protected exclusions"
        )


def enrolled_receipt_base(api: core.GitHub, base: str, implementation: str) -> bool:
    """Select the new receipt family only from the reviewed protected event base."""
    if api.repository != REPOSITORY:
        return False
    api.check_deadline()
    key = (core.revision(base), core.revision(implementation))
    if key in api._admission_receipt_bases:
        core._require_blob_memo_scope(api)
        return api._admission_receipt_bases[key]
    caller = core.file_bytes(api, CALLER, base)
    if caller is not None and any(
        marker in caller.lower()
        for marker in (
            b"boxferry_admission",
            b"boxferry dependency admission",
        )
    ):
        pin = core.revision(implementation).encode()
        caller_digest = _pinned_workflow_digest(caller, pin)
        if not (
            (caller_digest, False) in REVIEWED_CATALOGS
            or (caller_digest, True) in REVIEWED_CATALOGS
        ):
            raise core.EligibilityError("BoxFerry admission enrollment is not the reviewed caller")
        # Presence of the preparation workflow is established by the full catalog
        # proof below. This prefilter never authorizes a caller in isolation.
        fresh_binding.repository_identity(api)
        tip = core.target_revision(api, "main")
        if tip != base:
            core.require_ancestor(api, base, tip)
        try:
            workflow_catalog(api, base, base, implementation)
        except (AdmissionError, recovery.RecoveryRefused) as error:
            raise core.EligibilityError(str(error)) from error
        api.check_deadline()
        api._admission_receipt_bases[key] = True
        return True
    api.check_deadline()
    api._admission_receipt_bases[key] = False
    return False


def check_receipt_publisher_origin(api: core.GitHub, run: dict[str, Any]) -> None:
    repository_id = fresh_binding.IDENTITIES[REPOSITORY][0]
    event = run.get("event")
    if (
        api.repository != REPOSITORY
        or type(run.get("workflow_id")) is not int
        or run["workflow_id"] != LISTENER_ID
        or run.get("name") != LISTENER_NAME
        or run.get("path") != core.WORKFLOW_PATH
        or run.get("head_branch") != "main"
        or not isinstance(event, str)
        or event not in core.ALLOWED_EVENTS
        or any(
            type(run.get(key)) is not int or run[key] < 1
            for key in ("id", "run_attempt", "run_number", "check_suite_id")
        )
        or any(
            not isinstance(side, dict)
            or type(side.get("id")) is not int
            or side["id"] != repository_id
            or side.get("full_name") != REPOSITORY
            for side in (run.get("repository"), run.get("head_repository"))
        )
    ):
        raise core.EligibilityError(
            "BoxFerry admission receipt has the wrong publisher registration"
        )
    core.revision(run.get("head_sha"))


def check_receipt_registration(api: core.GitHub) -> None:
    registration = api.get(f"actions/workflows/{LISTENER_ID}")
    if (
        type(registration.get("id")) is not int
        or registration["id"] != LISTENER_ID
        or registration.get("state") != "active"
        or registration.get("name") != LISTENER_NAME
        or registration.get("path") != core.WORKFLOW_PATH
    ):
        raise core.EligibilityError("BoxFerry admission receipt listener registration changed")


def _receipt_publisher_attempt(
    api: core.GitHub,
    run: dict[str, Any],
    *,
    terminal_unusable: bool,
    registration_verified: bool,
) -> dict[str, Any]:
    check_receipt_publisher_origin(api, run)
    allowed = TERMINAL_UNUSABLE if terminal_unusable else ("success",)
    if run.get("status") != "completed" or run.get("conclusion") not in allowed:
        raise core.EligibilityError("BoxFerry admission publisher has no required terminal outcome")
    if not registration_verified:
        check_receipt_registration(api)
    exact = api.get(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}")
    check_receipt_publisher_origin(api, exact)
    return exact


def exact_receipt_publisher(
    api: core.GitHub,
    run: dict[str, Any],
    *,
    terminal_unusable: bool = False,
    registration_verified: bool = False,
    observation: core.ReceiptObservation | None = None,
) -> tuple[object, ...]:
    """Bind the completed attempt for a receipt or a terminal publication prefix."""
    exact = _receipt_publisher_attempt(
        api, run, terminal_unusable=terminal_unusable, registration_verified=registration_verified
    )
    identity = tuple(run.get(field) for field in PUBLISHER_FIELDS)
    if identity != tuple(exact.get(field) for field in PUBLISHER_FIELDS):
        if observation is not None and not terminal_unusable:
            observation._record_publisher_mismatch(run, exact)
        raise core.EligibilityError("BoxFerry admission receipt exact publisher attempt changed")
    return identity


def _queue_publisher_snapshot(run: dict[str, Any], *, include_time: bool = True) -> str:
    # Preserve JSON types even in the nested repository and workflow values.
    try:
        return json.dumps(
            {
                field: run[field]
                for field in PUBLISHER_FIELDS
                if include_time or field != "updated_at"
            },
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (KeyError, TypeError, ValueError, RecursionError) as error:
        raise core.EligibilityError("BoxFerry queue publisher snapshot is incomplete") from error


def _queue_receipt_publisher(
    api: core.GitHub,
    run: dict[str, Any],
    cutoff: datetime,
    status_created: datetime,
) -> tuple[tuple[object, ...], dict[str, Any] | None]:
    """Acquire the attempt for the newest status of an authenticated queue poll."""
    exact = _receipt_publisher_attempt(
        api, run, terminal_unusable=False, registration_verified=False
    )
    identity = tuple(run.get(field) for field in PUBLISHER_FIELDS)
    if identity == tuple(exact.get(field) for field in PUBLISHER_FIELDS):
        return identity, None
    if run.get("updated_at") == exact.get("updated_at") or _queue_publisher_snapshot(
        run, include_time=False
    ) != _queue_publisher_snapshot(exact, include_time=False):
        raise core.EligibilityError("BoxFerry admission receipt exact publisher attempt changed")
    completions = tuple(
        fresh_binding.provider_second(row.get("updated_at")) for row in (run, exact)
    )
    if max(completions) > cutoff:
        raise core.EligibilityError("BoxFerry queue publisher completion is after the poll cutoff")
    check_receipt_status_time(exact, status_created)
    if status_created > min(completions):
        raise core.EligibilityError("BoxFerry admission status is outside its publisher execution")
    return identity, exact


def check_receipt_status_time(run: dict[str, Any], status_created: datetime) -> None:
    opened = fresh_binding.provider_second(run.get("created_at"))
    started = fresh_binding.provider_second(run.get("run_started_at"))
    status_second = status_created.replace(microsecond=0)
    if not opened <= started <= status_second or (
        run.get("status") == "completed"
        and status_second > fresh_binding.provider_second(run.get("updated_at"))
    ):
        raise core.EligibilityError("BoxFerry admission status is outside its publisher execution")


def receipt_archive_listing(
    run: dict[str, Any], artifact: dict[str, Any], now: datetime
) -> ReceiptArchiveIdentity:
    """Check the live listing row's owner, digest metadata and chronology."""
    digest = artifact.get("digest")
    if (
        not isinstance(digest, str)
        or re.fullmatch(r"sha256:[a-f0-9]{64}", digest) is None
        or artifact["size_in_bytes"] <= 0
    ):
        raise core.EligibilityError(
            "BoxFerry admission receipt lacks an authenticated digest or size"
        )
    if not core.observation_archive_owner(run, artifact):
        raise core.EligibilityError("BoxFerry admission receipt archive owner changed")
    opened, started, completed, created, updated, expires = (
        fresh_binding.provider_second(value)
        for value in (
            run.get("created_at"),
            run.get("run_started_at"),
            run.get("updated_at"),
            artifact.get("created_at"),
            artifact.get("updated_at"),
            artifact.get("expires_at"),
        )
    )
    if not opened <= started <= created <= updated <= completed <= now < expires:
        raise core.EligibilityError("BoxFerry admission receipt archive chronology disagrees")
    return (artifact["id"], artifact["size_in_bytes"], digest, started, created, updated, expires)


def exact_receipt_archive(
    api: core.GitHub,
    run: dict[str, Any],
    artifact: dict[str, Any],
    now: datetime,
) -> ReceiptArchiveIdentity:
    """Prove the listing row and artifact detail agree on owner, content and chronology."""
    identity = receipt_archive_listing(run, artifact, now)
    fields = ("id", "name", "size_in_bytes", "digest", "created_at", "updated_at", "expires_at")
    exact = api.get(f"actions/artifacts/{artifact['id']}")
    if (
        exact.get("expired") is not False
        or any(
            type(exact.get(key)) is not type(artifact[key]) or exact[key] != artifact[key]
            for key in fields[:4]
        )
        or any(exact.get(key) != artifact.get(key) for key in fields[4:])
        or not core.observation_archive_owner(run, exact)
    ):
        raise core.EligibilityError("BoxFerry admission receipt archive detail or owner changed")
    return identity


def check_receipt_observation(archive: ReceiptArchiveIdentity, observed: datetime) -> None:
    _, _, _, started, created, _, _ = archive
    # The provider records archive creation to whole seconds and may truncate it.
    if not started <= observed or observed.replace(microsecond=0) > created:
        raise core.EligibilityError("BoxFerry admission receipt observation is outside its archive")


def check_run_binding(
    api: core.GitHub,
    run: dict[str, Any],
    candidate: core.Candidate,
    run_id: int,
    repository_id: int,
    workflow_id: int,
    implementation: str,
) -> None:
    pr = candidate.scope == "pull_request"
    if (
        type(run.get("id")) is not int
        or run["id"] != run_id
        or type(run.get("run_attempt")) is not int
        or run["run_attempt"] != 1
        or run.get("event") != candidate.scope
        or type(run.get("workflow_id")) is not int
        or run["workflow_id"] != workflow_id
        or (run.get("status"), run.get("conclusion")) != ("completed", "failure")
        or not core.candidate_run(api, run, candidate.source_head if pr else candidate.head)
        or any(
            type(run[side].get("id")) is not int or run[side]["id"] != repository_id
            for side in ("repository", "head_repository")
        )
    ):
        raise core.EligibilityError("BoxFerry admission run is not an exact failed first attempt")
    prs = run.get("pull_requests")
    if pr:
        if (
            not isinstance(prs, list)
            or len(prs) != 1
            or not isinstance(row := prs[0], dict)
            or type(row.get("number")) is not int
            or row["number"] != candidate.number
            or any(
                not isinstance(side := row.get(key), dict)
                or side.get("sha") != sha
                or not isinstance(repo := side.get("repo"), dict)
                or type(repo.get("id")) is not int
                or repo["id"] != repository_id
                for key, sha in (("base", candidate.base), ("head", candidate.source_head))
            )
        ):
            raise core.EligibilityError(
                "BoxFerry admission PR association disagrees with the live graph"
            )
    elif prs != [] or run.get("head_branch") != (
        f"gh-readonly-queue/main/pr-{candidate.number}-{candidate.base}"
    ):
        raise core.EligibilityError("BoxFerry admission run lacks the reviewed exact queue marker")

    refs = run.get("referenced_workflows")
    if (
        not isinstance(refs, list)
        or not 1 <= len(refs) <= 30
        or not all(isinstance(row, dict) and isinstance(row.get("path"), str) for row in refs)
    ):
        raise core.EligibilityError("BoxFerry admission references are incomplete")
    if any(row["path"].split("@", 1)[0] == fresh_binding.PLAN_PATH for row in refs):
        raise core.EligibilityError("BoxFerry native plan cannot reuse an external plan attempt")
    recovery.reader_reference(run, implementation)


def attempt_graph_current(
    api: core.GitHub,
    candidate: core.Candidate,
    retained: recovery.RetainedBinding | None,
) -> bool:
    if retained is None:
        return core.still_current(api, candidate, "main", defer_on_deadline=True)
    observed = recovery.retained_pr(api, candidate.number, "main")
    return (
        observed.historical == candidate == retained.historical
        and observed.target == retained.target
        and observed.identity == retained.identity
    )


def _suite_checks(
    api: core.GitHub, run: dict[str, Any], jobs: list[dict[str, Any]]
) -> dict[int, dict[str, Any]]:
    """Acquire one complete suite, without the provider's default latest-per-name filter."""
    suite = run.get("check_suite_id")
    if type(suite) is not int or suite < 1:
        raise core.EligibilityError("BoxFerry admission Check suite identity is missing")
    expected = {job["id"] for job in jobs}
    if not 3 <= len(expected) == len(jobs) < 100:
        raise core.EligibilityError("BoxFerry admission Check suite cannot bind the job inventory")
    checks: dict[int, dict[str, Any]] = {}
    page_size = 50
    for page in range(1, (len(expected) - 1) // page_size + 2):
        data = api.get(
            f"check-suites/{suite}/check-runs?filter=all&per_page={page_size}&page={page}"
        )
        rows = data.get("check_runs")
        if (
            type(data.get("total_count")) is not int
            or data["total_count"] != len(expected)
            or not isinstance(rows, list)
            or len(rows) != min(page_size, len(expected) - len(checks))
        ):
            raise core.EligibilityError("BoxFerry admission Check suite page is incomplete")
        for check in rows:
            identifier = check.get("id") if isinstance(check, dict) else None
            if type(identifier) is not int or identifier not in expected or identifier in checks:
                raise core.EligibilityError(
                    "BoxFerry admission Check suite has a wrong or duplicate job"
                )
            checks[identifier] = check
    return checks


def _check_exact_job_suite(
    api: core.GitHub,
    run: dict[str, Any],
    jobs: list[dict[str, Any]],
    individually_verified: frozenset[str],
) -> None:
    if len({job["name"] for job in jobs}) != len(jobs):
        raise core.EligibilityError("BoxFerry attempt job names are ambiguous")
    checks = _suite_checks(api, run, jobs)
    suite_id = run["check_suite_id"]
    for job in jobs:
        identifier = job["id"]
        check = checks[identifier]
        app = check.get("app")
        suite = check.get("check_suite")
        if (
            type(job.get("run_id")) is not int
            or job["run_id"] != run["id"]
            or type(job.get("run_attempt")) is not int
            or job["run_attempt"] != run["run_attempt"]
            or job.get("head_sha") != run["head_sha"]
            or job.get("workflow_name") != run["name"]
            or not isinstance(job.get("steps"), list)
            or job.get("check_suite_id", suite_id) != suite_id
            or job.get("check_run_url")
            != f"https://api.github.com/repos/{api.repository}/check-runs/{identifier}"
            or any(
                check.get(key) != job.get(key)
                for key in ("name", "head_sha", "status", "conclusion")
            )
            or not isinstance(suite, dict)
            or type(suite.get("id")) is not int
            or suite["id"] != suite_id
            or not isinstance(app, dict)
            or type(app.get("id")) is not int
            or app["id"] != recovery.ACTIONS_APP
            or app.get("slug") != "github-actions"
            or check.get("details_url")
            != f"https://github.com/{api.repository}/actions/runs/{run['id']}/job/{identifier}"
        ):
            raise core.EligibilityError(
                "BoxFerry suite Check lacks exact GitHub Actions provider provenance"
            )
        if job["name"] in individually_verified:
            if any(
                fresh_binding.provider_second(check.get(key))
                != fresh_binding.provider_second(job.get(key))
                for key in ("started_at", "completed_at")
            ):
                raise core.EligibilityError("BoxFerry critical suite Check chronology changed")


def prove_failed_attempt(
    api: core.GitHub,
    candidate: core.Candidate,
    run_id: int,
    implementation: str,
    *,
    retained: recovery.RetainedBinding | None = None,
    require_native_caller: bool = False,
    require_all_checks: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Qualify the new provider-visible identity, without classifying age or allowing a retry."""
    if (
        api.repository != REPOSITORY
        or candidate.scope not in ("pull_request", "merge_group")
        or type(run_id) is not int
        or run_id < 1
        or (
            retained is not None
            and (candidate.scope != "pull_request" or retained.historical != candidate)
        )
    ):
        raise core.EligibilityError("BoxFerry admission is limited to exact PR and queue failures")
    api.check_deadline()
    repository_id, workflow_id = fresh_binding.repository_identity(api)
    workflow = api.get(f"actions/workflows/{workflow_id}")
    if (
        type(workflow.get("id")) is not int
        or workflow["id"] != workflow_id
        or workflow.get("path") != CALLER
        or workflow.get("name") != "CI"
        or workflow.get("state") != "active"
        or not attempt_graph_current(api, candidate, retained)
    ):
        raise core.EligibilityError("BoxFerry admission registration or live graph changed")
    workflow_catalog(
        api,
        candidate.base,
        candidate.head,
        implementation,
        retained_excluded_jobs=retained.excluded_jobs if retained is not None else None,
        require_native_caller=require_native_caller,
    )
    recovery.reader_closure(api, implementation)

    path = f"actions/runs/{run_id}"
    run = api.get(path)
    exact = api.get(f"{path}/attempts/1")
    for item in (run, exact):
        check_run_binding(api, item, candidate, run_id, repository_id, workflow_id, implementation)
    identity_fields = (
        "head_branch",
        "check_suite_id",
        "created_at",
        "updated_at",
        "pull_requests",
        "repository",
        "head_repository",
        "referenced_workflows",
    )
    if any(run.get(key) != exact.get(key) for key in identity_fields):
        raise core.EligibilityError("BoxFerry admission exact attempt identity changed")
    route = f"{path}/attempts/1/jobs?per_page=100"
    listing = api.get(route)
    jobs = listing.get("jobs")
    if (
        not isinstance(jobs, list)
        or not 3 <= len(jobs) < 100
        or type(listing.get("total_count")) is not int
        or listing["total_count"] != len(jobs)
        or any(
            not isinstance(job, dict)
            or type(job.get("id")) is not int
            or job["id"] < 1
            or not isinstance(job.get("name"), str)
            or job["name"] in LEGACY_NAMES
            or job.get("status") != "completed"
            or job.get("conclusion") not in ("success", "skipped", "failure")
            for job in jobs
        )
        or len({job["id"] for job in jobs}) != len(jobs)
        or sorted(job["name"] for job in jobs if job["conclusion"] == "failure")
        != sorted((WAITER, "Required CI"))
    ):
        raise core.EligibilityError("BoxFerry admission has an ambiguous or additional failing job")
    if retained is not None and sorted(
        job["name"] for job in jobs if job["conclusion"] == "skipped"
    ) != sorted(retained.excluded_jobs):
        raise core.EligibilityError("BoxFerry retained admission has an unproved skipped job")
    last = fresh_binding.provider_second(run.get("created_at"))
    for name, result in (
        (NATIVE_PLAN_JOB, "success"),
        (WAITER, "failure"),
        ("Required CI", "failure"),
    ):
        job = fresh_binding.job_provider(
            api, run, name=name, conclusion=result, completed=True, jobs=jobs, strict_execution=True
        )
        started = fresh_binding.provider_second(job.get("started_at"))
        finished = fresh_binding.provider_second(job.get("completed_at"))
        if not last <= started < finished:
            raise core.EligibilityError("BoxFerry admission job chronology disagrees")
        last = finished
    if require_all_checks:
        _check_exact_job_suite(api, run, jobs, frozenset({NATIVE_PLAN_JOB, WAITER, "Required CI"}))
    if (
        last > fresh_binding.provider_second(run.get("updated_at"))
        or not attempt_graph_current(api, candidate, retained)
        or api.get(path) != run
        or api.get(f"{path}/attempts/1") != exact
        or api.get(route) != listing
    ):
        raise core.EligibilityError("BoxFerry admission evidence changed during verification")
    api.check_deadline()
    return run, jobs
