"""Portable, pinned evidence inputs for the disconnected native retry tests."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).with_name("fixtures") / "native-immutable"
_BASE_PIN = "ef1554bedf673b56e395b88a4876c0437cf9d0d6"


def _pinned(name: str, expected: str) -> bytes:
    raw = (FIXTURES / name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f"Native retry fixture has changed: {name}")
    return raw


def native_caller(implementation: str = _BASE_PIN) -> bytes:
    return _pinned(
        "ci-native.yml.txt",
        "74b72574d86ecad7cd7d7206b81ae6d7ebc6adb7f6b06bb702615d50052e6ae2",
    ).replace(_BASE_PIN.encode(), implementation.encode())


def preparation_workflow(implementation: str) -> bytes:
    return _pinned(
        "prepare.yml.txt",
        "155adbef58f5eae22954e055f0c01412585fec8bb18ca1f18611c3da826a43e6",
    ).replace(b"__SIGNED_DISTRIBUTED_PRODUCER_SHA__", implementation.encode())


def history_anchor() -> bytes:
    return _pinned(
        "state-1769.json.txt",
        "7b6f78d46f4867ac19ba71e6b53f38b80759fff5d6360291d982f3e536312be6",
    )


def original_job_names() -> list[str]:
    return (
        _pinned(
            "job-names-803.txt",
            "5c7b5fd8202caed2ef523efba858dc0cb298fb8be851484a3c37917b9bc5e814",
        )
        .decode()
        .splitlines()
    )


def rehearsal_writer(
    *,
    run: int,
    caller: str,
    reader: str,
    created: datetime,
    ordinal: int = 1770,
) -> dict[str, Any]:
    """Build one simulated, terminal C schedule; the test suite grants no authority."""
    from boxferry_ci import admission_job
    from boxferry_ci import eligibility as core
    from boxferry_ci import retry_native_policy as policy

    repo = {"id": policy.REPO_ID, "full_name": policy.REPO}
    return {
        "id": run,
        "run_number": ordinal,
        "run_attempt": 1,
        "workflow_id": policy.C,
        "name": admission_job.LISTENER_NAME,
        "check_suite_id": run + 10_000,
        "head_sha": caller,
        "head_branch": "main",
        "event": "schedule",
        "path": core.WORKFLOW_PATH,
        "created_at": policy._utc_key(created),
        "updated_at": policy._utc_key(created + timedelta(minutes=2)),
        "status": "completed",
        "conclusion": "cancelled",
        "repository": repo,
        "head_repository": repo,
        "actor": {"id": 31},
        "triggering_actor": {"id": 31},
        "pull_requests": [],
        "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{reader}", "sha": reader}],
    }


def enroll_rehearsal(
    record: dict[str, Any],
    row: dict[str, Any],
    *,
    bridge: dict[str, Any] | None = None,
) -> None:
    """Bind the simulated observed rehearsal before the caller hashes and pins its fixture."""
    from boxferry_ci import eligibility as core
    from boxferry_ci import retry_native_policy as policy

    assert row["head_sha"] == record["route_baseline"]
    assert policy._time(policy._PREACTIVATION_CHECKPOINT_CREATED) < policy._time(row["created_at"])
    assert policy._time(row["created_at"]) < policy._time(record["starts"])
    reader = record["reader"]
    api = core.GitHub(policy.REPO, "offline-attempt-identity-only")
    record["consumer"]["first_ordinal"] = row["run_number"]
    record["preactivation"] = {
        "run": row["id"],
        "created_at": row["created_at"],
        "attempt_digest": policy._rehearsal_attempt(row, api, reader),
        "denial_scope": policy._PREACTIVATION_DENY,
        "denial_evidence": hashlib.sha256(b"offline physical denial fixture only").hexdigest(),
        "bridge": [] if bridge is None else bridge,
    }


def rehearsal_tree(active_tree: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Preserve the exact workflow/manifest and omit all fixture activation files."""
    from boxferry_ci import retry_native_policy as policy

    return [
        dict(row) for row in active_tree if row["path"] not in policy._WRITER_ROOTS | {policy.PATH}
    ]
