"""The scoped observation and the inert dependency result consumed by CI."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from boxferry_ci import eligibility as core
from boxferry_ci.focused_launch import (
    CALLER,
    MAX_BYTES,
    REPO,
    SHA,
    SLOTS,
    PublicAPI,
    ordinary_pr,
    parse,
    require,
    verify_slots,
)
from boxferry_ci.planner import Comparison, git_text
from boxferry_ci.policy import Policy


def observe(authority: dict[str, Any], token: str) -> dict[str, Any] | None:
    base, tested, number = (authority[key] for key in ("base", "tested", "number"))
    route = f"pulls/{number}"
    if authority["event"] == "pull_request":
        public = PublicAPI()
        pr = public(route)
        if (
            not ordinary_pr(pr, number, base, authority["source"])
            or pr["head"]["ref"] != authority["branch"]
        ):
            return None
        if public("branches/main")["commit"]["sha"] != base:
            return None
        return authority
    require(authority["event"] == "merge_group" and token)
    require(core.admission_queue_number(authority["branch"], base) == number)
    api = core.GitHub(REPO, token)
    api.request_limit = 8
    with api.proof_window(time.monotonic() + 12):
        rules = core.require_single_entry_queue(api, "main")
        if core.target_revision(api, "main") != base:
            return None
        row = core.admission_queue_row(core._queue_entries(api, "main"), tested, base, number)
        if row is None or row[0] != tested:
            return None
        source = row[1]
        pr, latest = api.get(route), api.get(route)
        if (
            not ordinary_pr(pr, number, base, source)
            or not ordinary_pr(latest, number, base, source)
            or pr["head"]["ref"] != latest["head"]["ref"]
            or core.admission_queue_row(core._queue_entries(api, "main"), tested, base, number)
            != row
            or core.target_revision(api, "main") != base
            or core.require_single_entry_queue(api, "main") != rules
        ):
            return None
        return {**authority, "source": source}


def hosted() -> None:
    token = os.environ.pop("BOXFERRY_QUEUE_READ", "")
    try:
        authority_path = Path(os.environ["RUNNER_TEMP"]) / "boxferry-focused-authority.json"
        with authority_path.open("rb") as file:
            authority = parse(file.read(MAX_BYTES + 1))
        require(
            authority["operation"] == os.environ["FOCUSED_OPERATION"]
            and authority["implementation"] == os.environ["FOCUSED_IMPLEMENTATION"]
            and str(authority["run_id"]) == os.environ["GITHUB_RUN_ID"]
            and str(authority["attempt"]) == os.environ["GITHUB_RUN_ATTEMPT"]
            and authority["event"] == os.environ["GITHUB_EVENT_NAME"]
            and authority["tested"] == os.environ["GITHUB_SHA"]
            and authority["ref"] == os.environ["GITHUB_REF"]
        )
        proof = observe(authority, token)
        if proof is not None:
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
                output.write(
                    "observation=" + json.dumps(proof, sort_keys=True, separators=(",", ":")) + "\n"
                )
    except (OSError, ValueError, KeyError, TypeError, RecursionError, AttributeError):
        print("Focused launch: ordinary live source unavailable")


def verified_path(
    root: Path,
    policy: Policy,
    comparison: Comparison,
    implementation: str,
    operation: str,
    dependency: str,
) -> str:
    """Consume only a success from the corresponding fixed protected caller slot."""
    try:
        outcome = parse(dependency.encode())
        require(outcome["result"] == "success")
        proof = parse(outcome["outputs"]["observation"].encode())
        require(
            set(proof)
            == {
                "schema",
                "operation",
                "slot",
                "job_id",
                "repository",
                "run_id",
                "attempt",
                "event",
                "ref",
                "number",
                "source",
                "branch",
                "base",
                "tested",
                "base_tree",
                "tested_tree",
                "implementation",
                "caller_blob",
                "policy_blob",
                "path",
            }
        )
        require(
            type(proof["schema"]) is int
            and proof["schema"] == 1
            and (proof["operation"], proof["slot"]) == (operation, SLOTS[operation])
            and type(proof["job_id"]) is int
            and proof["job_id"] > 0
            and type(proof["run_id"]) is int
            and str(proof["run_id"]) == os.environ["GITHUB_RUN_ID"]
            and type(proof["attempt"]) is int
            and str(proof["attempt"]) == os.environ["GITHUB_RUN_ATTEMPT"]
            and proof["ref"] == os.environ["GITHUB_REF"]
            and proof["event"] == comparison.event == os.environ["GITHUB_EVENT_NAME"]
            and proof["repository"] == policy.repository == os.environ["GITHUB_REPOSITORY"] == REPO
            and proof["tested"] == comparison.tested_sha == os.environ["GITHUB_SHA"]
            and proof["base"] == comparison.base_sha
            and proof["implementation"] == implementation
            and os.environ.get("BOXFERRY_CI_API_PURPOSE") == "development"
            and SHA.fullmatch(proof["source"])
            and proof["path"] in (".gitignore", "AGENTS.md")
        )
        if comparison.event == "pull_request":
            require(
                proof["source"] == comparison.head_sha
                and proof["ref"] == f"refs/pull/{proof['number']}/merge"
            )
        elif comparison.event == "merge_group":
            require(
                proof["ref"] == "refs/heads/" + proof["branch"]
                and comparison.head_sha == comparison.tested_sha
            )
            require(
                core.admission_queue_number(proof["branch"], comparison.base_sha) == proof["number"]
            )
        else:
            return ""
        for expected, object_name in (
            ("base_tree", f"{comparison.base_sha}^{{tree}}"),
            ("tested_tree", f"{comparison.tested_sha}^{{tree}}"),
            ("caller_blob", f"{comparison.base_sha}:{CALLER}"),
            ("policy_blob", f"{comparison.base_sha}:scripts/shared-validation-policy.json"),
        ):
            require(proof[expected] == git_text(root, "rev-parse", "--verify", object_name))
        verify_slots(git_text(root, "show", f"{comparison.base_sha}:{CALLER}"), implementation)
        return proof["path"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError, AttributeError):
        return ""


if __name__ == "__main__":
    hosted()
