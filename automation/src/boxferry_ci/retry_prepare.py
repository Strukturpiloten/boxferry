"""Protected GitHub workflow-dispatch entry point for retry preparation."""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import eligibility as core
from . import recovery, retry_prefix
from .recovery import SignedCallerInventory, signed_caller_inventory
from .retry_accounting import Refused

REPOSITORY = "Strukturpiloten/boxferry"
BRANCH = "main"
REF = "refs/heads/main"
PREPARATION_PATH = ".github/workflows/dependency-retry-prepare.yml"
PREPARATION_JOB = "Dependency retry preparation"
EPOCH_PATH = "automation/data/retry-prefix-epoch.json"
ARTIFACT = retry_prefix.ARTIFACT_NAME
MEMBER = retry_prefix.ARTIFACT_MEMBER
MAX_EVENT_BYTES = 128 * 1024
MAX_EPOCH_BYTES = 4096
MAX_REQUESTS = 120
PROOF_SECONDS = 60


def _object(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Refused("retry preparation requires an object")
    return value


def _json(raw: bytes, limit: int) -> dict[str, Any]:
    if len(raw) > limit:
        raise Refused("retry preparation input exceeds its byte limit")
    try:
        return _object(json.loads(raw.decode("utf-8"), object_pairs_hook=recovery.unique_object))
    except (ValueError, RecursionError):
        raise Refused("retry preparation input is malformed") from None


def _id(value: object) -> int:
    if type(value) is not int or not 1 <= value < 10**20:
        raise Refused("retry preparation requires a numeric provider identity")
    return value


def _runner_id(value: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]{0,19}", value):
        raise Refused("retry preparation requires a numeric runner context identity")
    return int(value)


def _protected_head(api: core.GitHub, source_sha: str) -> None:
    branch = api.get(f"branches/{BRANCH}")
    if (
        branch.get("name") != BRANCH
        or branch.get("protected") is not True
        or _object(branch.get("commit")).get("sha") != source_sha
    ):
        raise Refused("retry preparation requires the exact current protected main revision")


def _workflow(raw: object, path: str) -> retry_prefix.Workflow:
    row = _object(raw)
    job = row.get("job")
    if (
        set(row) != {"workflow_id", "path", "blob", "job"}
        or row.get("path") != path
        or not isinstance(job, str)
        or (path == PREPARATION_PATH and job != PREPARATION_JOB)
    ):
        raise Refused("unsupported protected retry workflow identity")
    return retry_prefix.Workflow(_id(row["workflow_id"]), path, core.revision(row["blob"]), job)


def _load_epoch(
    api: core.GitHub,
    source_sha: str,
    implementation: str,
    dispatch_actor_id: int | None,
    inventory: SignedCallerInventory | None,
) -> tuple[retry_prefix.Epoch, bool]:
    source_sha = core.revision(source_sha)
    implementation = core.revision(implementation)
    if api.repository != REPOSITORY or implementation == "0" * 40:
        raise Refused("retry preparation has no admitted producer")
    repository = api.get("")
    repository_id = _id(repository.get("id"))
    if repository.get("full_name") != REPOSITORY or repository.get("default_branch") != BRANCH:
        raise Refused("retry preparation requires the admitted repository and default branch")
    _protected_head(api, source_sha)
    try:
        if inventory is None:
            inventory = signed_caller_inventory(api, source_sha)
        if inventory.api is not api or inventory.source != source_sha:
            raise Refused("retry preparation inventory belongs to a different source")
        if inventory.modes.get(EPOCH_PATH) != "100644":
            raise Refused("protected retry preparation epoch is unavailable")
        raw = recovery.required_file(api, EPOCH_PATH, source_sha, inventory.files)
    except recovery.RecoveryRefused:
        raise Refused("unavailable exact protected retry preparation epoch") from None
    epoch = parse_epoch(
        raw, repository_id, implementation, inventory.files, inventory.modes, dispatch_actor_id
    )
    return epoch, inventory.retained_policy_present


def load_epoch(
    api: core.GitHub,
    source_sha: str,
    implementation: str,
    *,
    dispatch_actor_id: int | None = None,
    inventory: SignedCallerInventory | None = None,
) -> retry_prefix.Epoch:
    """Load one finite activation record at the signed current protected revision."""
    epoch, _ = _load_epoch(api, source_sha, implementation, dispatch_actor_id, inventory)
    return epoch


def parse_epoch(
    raw: bytes,
    repository_id: int,
    implementation: str,
    tree: dict[str, str],
    modes: dict[str, str],
    dispatch_actor_id: int | None = None,
    *,
    now: datetime | None = None,
) -> retry_prefix.Epoch:
    """Parse already authenticated epoch bytes against a protected workflow inventory."""
    row = _json(raw, MAX_EPOCH_BYTES)
    if set(row) != {
        "schema",
        "repository_id",
        "implementation",
        "preparation",
        "consumer",
        "dispatch_actor_id",
        "opens_at",
        "expires_at",
        "last_ordinal",
    }:
        raise Refused("unsupported protected retry preparation epoch")
    actor = _id(row["dispatch_actor_id"])
    if (
        row["schema"] != "boxferry.retry-prefix-epoch.v1"
        or _id(row["repository_id"]) != repository_id
        or row["implementation"] != implementation
        or (dispatch_actor_id is not None and actor != dispatch_actor_id)
    ):
        raise Refused("protected retry preparation epoch has a different identity")

    preparation = _workflow(row["preparation"], PREPARATION_PATH)
    consumer = _workflow(row["consumer"], core.WORKFLOW_PATH)
    opens_at = core.utc(row["opens_at"])
    expires_at = core.utc(row["expires_at"])
    last_ordinal = _id(row["last_ordinal"])
    if not opens_at <= (datetime.now(UTC) if now is None else now) < expires_at or any(
        modes.get(workflow.path) != "100644" or tree.get(workflow.path) != workflow.blob
        for workflow in (preparation, consumer)
    ):
        raise Refused("protected retry preparation epoch is expired or has different workflows")
    return retry_prefix.Epoch(
        REPOSITORY,
        repository_id,
        BRANCH,
        preparation,
        consumer,
        implementation,
        opens_at,
        expires_at,
        last_ordinal,
        dispatch_actor_id=actor,
    )


def _dispatch(env: Mapping[str, str]) -> tuple[int, int, int, bytes]:
    if (
        env.get("GITHUB_REPOSITORY") != REPOSITORY
        or env.get("GITHUB_SERVER_URL") != "https://github.com"
        or env.get("GITHUB_API_URL") != "https://api.github.com"
        or env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
        or env.get("GITHUB_REF") != REF
        or env.get("GITHUB_REF_PROTECTED") != "true"
        or env.get("GITHUB_WORKFLOW_REF") != f"{REPOSITORY}/{PREPARATION_PATH}@{REF}"
        or env.get("GITHUB_WORKFLOW_SHA") != env.get("GITHUB_SHA")
        or env.get("GITHUB_RUN_ATTEMPT") != "1"
    ):
        raise Refused("retry preparation runner context is outside the protected workflow")
    run_id = _runner_id(env["GITHUB_RUN_ID"])
    repository_id = _runner_id(env["GITHUB_REPOSITORY_ID"])
    actor_id = _runner_id(env["GITHUB_ACTOR_ID"])
    with Path(env["GITHUB_EVENT_PATH"]).open("rb") as stream:
        event = _json(stream.read(MAX_EVENT_BYTES + 1), MAX_EVENT_BYTES)
    repository = _object(event.get("repository"))
    sender = _object(event.get("sender"))
    inputs = _object(event.get("inputs"))
    if (
        event.get("ref") != REF
        or event.get("workflow") != PREPARATION_PATH
        or repository.get("full_name") != REPOSITORY
        or repository.get("default_branch") != BRANCH
        or _id(repository.get("id")) != repository_id
        or sender.get("type") != "Bot"
        or _id(sender.get("id")) != actor_id
        or sender.get("login") != env["GITHUB_ACTOR"]
        or env["GITHUB_TRIGGERING_ACTOR"] != env["GITHUB_ACTOR"]
        or set(inputs) != {"proposal"}
        or not isinstance(inputs.get("proposal"), str)
    ):
        raise Refused("retry preparation dispatch identity or inputs are unsupported")
    proposal = inputs["proposal"].encode("utf-8")
    if not 1 <= len(proposal) <= retry_prefix.MAX_INTENT_BYTES:
        raise Refused("retry preparation proposal exceeds its byte limit")
    return run_id, repository_id, actor_id, proposal


def run(api: core.GitHub, env: Mapping[str, str]) -> None:
    run_id, repository_id, actor_id, proposal = _dispatch(env)
    source_sha = core.revision(env["GITHUB_SHA"])
    implementation = core.revision(env["PREFIX_IMPLEMENTATION"])
    with api.proof_window(time.monotonic() + PROOF_SECONDS):
        api.request_limit = min(api.request_limit, MAX_REQUESTS)
        epoch, retained_policy_present = _load_epoch(
            api, source_sha, implementation, actor_id, None
        )
        if epoch.repository_id != repository_id:
            raise Refused("retry preparation repository identity changed")
        result = retry_prefix.prepare(
            api,
            epoch,
            run_id,
            proposal,
            source_sha=source_sha,
            deadline=api.deadline,
            retained_policy_present=retained_policy_present,
        )
        _protected_head(api, source_sha)
        api.check_deadline()
        if datetime.now(UTC) >= epoch.expires_at:
            raise Refused("protected retry preparation epoch expired before persistence")

    output = Path(env["RUNNER_TEMP"]) / ARTIFACT
    output.mkdir(mode=0o700)
    with (output / MEMBER).open("xb") as stream:
        stream.write(result)


def main() -> int:
    try:
        token = os.environ["GH_TOKEN"]
        if not token:
            raise Refused("retry preparation has no read token")
        run(core.GitHub(REPOSITORY, token), os.environ)
    except (
        Refused,
        core.EligibilityError,
        recovery.RecoveryRefused,
        KeyError,
        OSError,
        UnicodeError,
    ):
        print("Protected retry preparation refused or unavailable.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
