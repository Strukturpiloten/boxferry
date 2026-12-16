"""Read-only closure for reviewed migrations of protected CI callers."""

import hashlib
import time
from datetime import datetime, timedelta
from typing import Any, NamedTuple

from . import eligibility as core
from . import fresh_binding, recovery
from .fresh_binding import provider_second

RECEIPT_STEP = "Read the exact candidate receipt under A's policy"


class ReviewedTransition(NamedTuple):
    listener_id: int
    callers: tuple[str, str]
    companions: dict[str, tuple[tuple[str, str], tuple[str, str]]]


# Add only reviewed migration templates before adoption. Normalizing the exact
# installed SHA avoids a producer/consumer hash dependency.
TRANSITIONS = {
    "Strukturpiloten/podman-lens": ReviewedTransition(
        406751919,
        (
            "ab6b8a86733aa56deb14ae76466ee49d42491ed59d014dbb23518a0e25667843",
            "2c645865033971844b68d02e4d2a8ef8b3aab0b6f362f194c72d47aee9330821",
        ),
        {
            "docs/decisions/0019-shared-validation-and-dependency-automation.md": (
                ("100644", "fec67c248ccdd88e2cd4a923623d3b5557347c81"),
                ("100644", "c7439ae58e4c083a80efe72aae69df8e9f94d023"),
            ),
            "scripts/test-automation-contract.py": (
                ("100644", "070e599fbd2a6086c7af04379141dd60eb129f1b"),
                ("100644", "581509ea4ddb3b605e7f066b7f849cc24dccf7ae"),
            ),
        },
    ),
    "Strukturpiloten/compose-lens": ReviewedTransition(
        406532364,
        (
            "35f7697d44f181d7ff16d90274da34fd233656996becbc539911882cfbea1663",
            "5c37c3bf42364a66c9f23ca0ee1ccda22bddde26b11af3327a8d60be71066270",
        ),
        {
            "scripts/test-automation-contract.py": (
                ("100644", "7000c97075c98b3319218f949df3646412f3961e"),
                ("100644", "885d88c72c36a7e098ed63d86723044d37a9b23d"),
            ),
        },
    ),
    "Strukturpiloten/quadlet-lens": ReviewedTransition(
        406737216,
        (
            "cc353129ada2b44d9c864d9949fb748a18203d31202a49b9fb2697ea6571dcf7",
            "7c760088efb91d3e6248b13f2b03d17b0b399ef019f53596c3428b32db0979dc",
        ),
        {
            "scripts/test-automation-contract.py": (
                ("100755", "a350642dd8a259048e505dec2a740c6c4c27db88"),
                ("100755", "cbfb95169521ca7d40cdc9a9ea9262c6b940710f"),
            ),
        },
    ),
}


def tree(api: core.GitHub, commit: dict[str, Any]) -> dict[str, tuple[str, str]]:
    """Bind the complete entry and mode inventory to the immutable tree ID."""
    root = core.revision(commit.get("tree", {}).get("sha"))
    value = api.get(f"git/trees/{root}?recursive=1")
    rows = value.get("tree")
    if (
        value.get("sha") != root
        or value.get("truncated") is not False
        or not isinstance(rows, list)
        or not 1 <= len(rows) <= 20000
    ):
        raise core.EligibilityError("caller migration requires an exact complete tree inventory")
    entries: dict[str, tuple[str, str]] = {}
    kinds = {
        "040000": "tree",
        "100644": "blob",
        "100755": "blob",
        "120000": "blob",
        "160000": "commit",
    }
    for row in rows:
        if not isinstance(row, dict):
            raise core.EligibilityError("caller migration tree contains a malformed row")
        path, mode = row.get("path"), row.get("mode")
        if (
            not isinstance(path, str)
            or not path
            or path in entries
            or not isinstance(mode, str)
            or mode not in kinds
            or row.get("type") != kinds[mode]
        ):
            raise core.EligibilityError("caller migration tree has malformed or ambiguous entries")
        oid = core.revision(row.get("sha"))
        # Directory hashes change above an amended file. Retain the path and mode.
        entries[path] = (mode, "" if mode == "040000" else oid)
    return entries


def blob(raw: bytes) -> tuple[str, str]:
    identity = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False)
    return "100644", identity.hexdigest()


def verify_changed_files(
    before: dict[str, tuple[str, str]],
    after: dict[str, tuple[str, str]],
    caller_path: str,
    reviewed: ReviewedTransition,
) -> None:
    delta = {path for path in before.keys() | after.keys() if before.get(path) != after.get(path)}
    if delta != {caller_path, *reviewed.companions}:
        raise core.EligibilityError("caller migration changes outside the reviewed scope")
    for path, (old_entry, new_entry) in reviewed.companions.items():
        earlier, later = before.get(path), after.get(path)
        if earlier is None or later is None:
            raise core.EligibilityError(f"caller migration companion is missing: {path}")
        if (earlier[0], later[0]) != (old_entry[0], new_entry[0]):
            raise core.EligibilityError(f"caller migration companion mode disagrees: {path}")
        if (earlier, later) != (old_entry, new_entry):
            raise core.EligibilityError(f"caller migration companion blob disagrees: {path}")


def listener_identity(run: dict[str, Any]) -> tuple[object, ...]:
    return tuple(
        run.get(key)
        for key in (
            "id",
            "run_attempt",
            "workflow_id",
            "name",
            "path",
            "event",
            "head_sha",
            "head_branch",
            "repository",
            "head_repository",
            "referenced_workflows",
            "created_at",
            "status",
            "conclusion",
        )
    )


def archive_times(
    api: core.GitHub, publisher: dict[str, Any], artifact: dict[str, Any], now: datetime
) -> tuple[datetime, datetime]:
    """Corroborate the exact digest-verified ZIP's owner and live artifact row."""
    identifier = artifact["id"]
    exact = api.get(f"actions/artifacts/{identifier}")
    fields = ("name", "digest", "size_in_bytes", "created_at", "updated_at", "expires_at")
    owner = {
        "id": publisher["id"],
        "repository_id": publisher["repository"]["id"],
        "head_repository_id": publisher["head_repository"]["id"],
        "head_branch": publisher["head_branch"],
        "head_sha": publisher["head_sha"],
    }
    for row in (artifact, exact):
        run = row.get("workflow_run")
        if (
            type(row.get("id")) is not int
            or row["id"] != identifier
            or row.get("expired") is not False
            or any(row.get(key) != artifact.get(key) for key in fields)
            or not isinstance(run, dict)
            or any(
                type(run.get(key)) is not type(value) or run[key] != value
                for key, value in owner.items()
            )
        ):
            raise core.EligibilityError("caller migration artifact identity or owner disagrees")
    if not now < provider_second(artifact.get("expires_at")):
        raise core.EligibilityError("caller migration artifact retention expired")
    return provider_second(artifact.get("created_at")), provider_second(artifact.get("updated_at"))


def prove(
    api: core.GitHub,
    source: dict[str, Any],
    listener: dict[str, Any],
    commit: dict[str, Any],
    pr: dict[str, Any],
    receipt: dict[str, Any],
    implementation: str,
    branch: str,
    now: datetime,
    rules: list[dict[str, Any]],
    stable_files: dict[str, bytes],
    callers: tuple[bytes, bytes],
) -> None:
    base, head = receipt["base_sha"], receipt["candidate_sha"]
    caller_path = core.workflow_file(api.repository)
    marker = b"<automation-sha>"
    if any(marker in caller for caller in callers):
        raise core.EligibilityError("caller migration contains a reserved normalization marker")
    normalized = tuple(
        hashlib.sha256(raw.replace(implementation.encode(), marker)).hexdigest() for raw in callers
    )
    reviewed = TRANSITIONS.get(api.repository)
    if reviewed is None or normalized != reviewed.callers:
        raise core.EligibilityError("caller migration has no exact reviewed transition")
    if api.request_limit - api.requests < 30:
        raise core.EligibilityError("caller migration lacks remaining request budget")
    with api.proof_window(min(time.monotonic() + 60, api.deadline - 20)):
        old, new = callers
        recovery.reader_shape(old, implementation)
        fresh_binding.caller_shape(new, implementation)
        fresh_binding.references(source, implementation)
        verification = commit.get("verification", {})
        if (
            not isinstance(verification, dict)
            or verification.get("verified") is not True
            or verification.get("reason") != "valid"
        ):
            raise core.EligibilityError("caller migration squash lacks a valid signature")
        repository_id, workflow_id = fresh_binding.repository_identity(api)
        registration_path = "actions/workflows/dependency-eligibility.yml"
        registration = api.get(registration_path)
        listener_name = "Dependency eligibility service"
        if (
            branch != "main"
            or registration.get("id") != reviewed.listener_id
            or registration.get("state") != "active"
            or registration.get("path") != core.WORKFLOW_PATH
            or registration.get("name") != listener_name
            or listener.get("workflow_id") != registration["id"]
            or listener.get("name") != listener_name
            or listener.get("event") != "workflow_run"
            or listener.get("head_sha") not in {base, head}
            or listener.get("head_branch") != branch
            or listener.get("path") != core.WORKFLOW_PATH
            or core.service_revision(listener) != implementation
            or (listener.get("status"), listener.get("conclusion")) != ("in_progress", None)
            or type(listener.get("run_attempt")) is not int
            or listener["run_attempt"] != 1
            or type(source.get("run_attempt")) is not int
            or source["run_attempt"] != 1
            or source.get("workflow_id") != workflow_id
            or source.get("head_branch") != f"gh-readonly-queue/{branch}/pr-{pr['number']}-{base}"
            or any(
                type(side.get("id")) is not int or side["id"] != repository_id
                for side in (
                    source["repository"],
                    source["head_repository"],
                    listener["repository"],
                    listener["head_repository"],
                    pr["head"]["repo"],
                    pr["base"]["repo"],
                )
            )
        ):
            raise core.EligibilityError("caller migration has unbound workflow registration")
        parent = api.get(f"git/commits/{base}")
        if parent.get("sha") != base:
            raise core.EligibilityError("caller migration parent identity changed")
        before, after = tree(api, parent), tree(api, commit)
        verify_changed_files(before, after, caller_path, reviewed)
        if before.get(caller_path) != blob(old) or after.get(caller_path) != blob(new):
            raise core.EligibilityError("caller migration bytes disagree with the signed tree")
        listener_bytes = recovery.required_file(
            api, core.WORKFLOW_PATH, base, {path: value[1] for path, value in before.items()}
        )
        for path, raw in stable_files.items() | {core.WORKFLOW_PATH: listener_bytes}.items():
            if before.get(path) != blob(raw) or after.get(path) != blob(raw):
                raise core.EligibilityError("caller migration changed protected authority files")
        if recovery.active_queue_protection(api, branch)[0] != rules:
            raise core.EligibilityError("caller migration protection changed")
        listing = api.get(f"actions/runs/{source['id']}/attempts/1/jobs?per_page=100")
        jobs = listing.get("jobs")
        if (
            not isinstance(jobs, list)
            or not 1 <= len(jobs) < 100
            or type(listing.get("total_count")) is not int
            or listing["total_count"] != len(jobs)
            or not all(isinstance(job, dict) for job in jobs)
        ):
            raise core.EligibilityError("caller migration attempt inventory is incomplete")
        waiter = fresh_binding.job_provider(
            api,
            source,
            name="Dependency eligibility / Dependency eligibility",
            completed=True,
            jobs=jobs,
            strict_execution=True,
        )
        gate = fresh_binding.job_provider(
            api, source, name="Required CI", completed=True, jobs=jobs, strict_execution=True
        )
        started, finished = (
            provider_second(gate.get(field)) for field in ("started_at", "completed_at")
        )
        waiter_started, waiter_finished = (
            provider_second(waiter.get(field)) for field in ("started_at", "completed_at")
        )
        step = fresh_binding.successful_step(waiter, RECEIPT_STEP)
        step_started, step_finished = (
            provider_second(step.get(field)) for field in ("started_at", "completed_at")
        )
        if not waiter_started <= step_started < step_finished <= waiter_finished:
            raise core.EligibilityError("caller migration receipt step chronology is ambiguous")
        queued, ended = (
            provider_second(source.get(field)) for field in ("created_at", "updated_at")
        )
        callback = provider_second(listener.get("created_at"))
        if (
            not queued
            <= waiter_started
            <= waiter_finished
            <= started
            <= finished
            <= ended
            <= callback
            <= now
            or not finished <= provider_second(pr.get("merged_at"))
            or callback - ended > timedelta(seconds=480)
        ):
            raise core.EligibilityError("caller migration chronology is stale or contradictory")

        def verify_archive(
            publisher: dict[str, Any], artifact: dict[str, Any], observed_at: datetime
        ) -> None:
            if (
                publisher.get("workflow_id") != registration["id"]
                or publisher.get("name") != listener_name
                or publisher.get("event") != "workflow_run"
                or publisher.get("head_sha") != base
                or publisher.get("run_attempt") != 1
                or any(
                    not isinstance(side, dict)
                    or type(side.get("id")) is not int
                    or side["id"] != repository_id
                    or side.get("full_name") != api.repository
                    for side in (publisher.get("repository"), publisher.get("head_repository"))
                )
            ):
                raise core.EligibilityError("caller migration publisher changed")
            published, updated = archive_times(api, publisher, artifact, now)
            if api.get(f"actions/runs/{publisher['id']}") != publisher:
                raise core.EligibilityError("caller migration publisher moved during verification")
            if not (
                queued
                <= provider_second(publisher.get("created_at"))
                <= provider_second(publisher.get("run_started_at"))
                <= observed_at
                <= published
                <= updated
                <= provider_second(publisher.get("updated_at"))
                # GitHub reports whole seconds. A tie cannot establish availability
                # before this step finished, and this proof does not identify its ZIP.
                < step_finished
            ):
                raise core.EligibilityError(
                    "caller migration artifact chronology is contradictory "
                    "at the receipt step deadline"
                )

        selected = core.verified_candidate_receipt(
            api,
            head,
            implementation,
            branch,
            now,
            expected_base_sha=base,
            require_explicit_live_artifact=True,
            require_exact_attempt=True,
            allow_retained=False,
            verify_archive=verify_archive,
        )
        if (
            selected is None
            or selected.observed_at is None
            or selected.report != receipt
            or selected.run_attempt != 1
        ):
            raise core.EligibilityError("caller migration lacks its original queue receipt")
        if api.get(registration_path) != registration or listener_identity(
            api.get(f"actions/runs/{listener['id']}")
        ) != listener_identity(listener):
            raise core.EligibilityError("caller migration listener moved during verification")
