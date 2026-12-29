"""Public-only admission for the immutable focused CI bootstrap. Stdlib only."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO = "Strukturpiloten/boxferry"
REPO_ID = 1318220645
CALLER_ID = 324427239
CALLER = ".github/workflows/ci.yml"
CALLEE = ".github/workflows/shared-focused-validation.yml"
MANIFEST = ".github/automation.json"
POLICY = "scripts/shared-validation-policy.json"
SLOTS = {
    "plan": "focused-plan-origin",
    "check": "focused-check-origin",
    "gate": "focused-gate-origin",
}
JOB_NAME = "Bind focused origin"
VALIDATION_JOBS = (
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
MAX_BYTES = 4 * 1024 * 1024
SHA = re.compile(r"[a-f0-9]{40}")
POSITIVE = re.compile(r"[1-9][0-9]{0,18}")


class Refused(ValueError):
    """The provider has not established focused launch authority."""


def require(condition: object) -> None:
    if not condition:
        raise Refused("focused launch identity refused")


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    require(len(value) == len(pairs))
    return value


def parse(raw: bytes) -> dict[str, Any]:
    require(len(raw) <= MAX_BYTES)
    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise Refused("expected a JSON object")
    return value


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


class LaunchDiagnostic:
    """Track fixed checkpoints without retaining any request or event data."""

    stage = "event-file"
    phase = "local"

    def mark(self, stage: str, phase: str = "identity") -> None:
        self.stage = stage
        self.phase = phase

    def failure(self, env: Mapping[str, str], error: BaseException) -> str:
        event = env.get("GITHUB_EVENT_NAME", "")
        operation = env.get("FOCUSED_OPERATION", "")
        if event not in ("pull_request", "merge_group"):
            event = "unknown"
        if operation not in SLOTS:
            operation = "unknown"

        result, status = "unknown", ""
        if self.phase == "request" and isinstance(error, OSError):
            result = "request-unavailable"
            code = getattr(error, "code", None) if isinstance(error, HTTPError) else None
            if type(code) is int and 100 <= code <= 599:
                status = f" http_status={code}"
        elif self.phase == "request-guard" and isinstance(error, Refused):
            result = "request-refused"
        elif self.phase == "decode" and isinstance(error, (ValueError, RecursionError)):
            result = "invalid-data"
        elif self.phase == "identity" and isinstance(error, Refused):
            result = "identity-refused"
        elif self.stage in ("event-file", "authority-write", "output-write") and isinstance(
            error, OSError
        ):
            result = "local-io"
        return (
            f"Focused launch: event={event} operation={operation} stage={self.stage} "
            f"result={result}{status}"
        )


class PublicAPI:
    def __init__(self, diagnostic: LaunchDiagnostic | None = None) -> None:
        self.deadline = time.monotonic() + 22
        self.remaining = 13
        self.diagnostic = diagnostic if diagnostic is not None else LaunchDiagnostic()

    def __call__(self, path: str) -> dict[str, Any]:
        self.diagnostic.phase = "request-guard"
        left = self.deadline - time.monotonic()
        require(left > 0 and self.remaining > 0 and re.fullmatch(r"[A-Za-z0-9/?&=_-]+", path))
        self.remaining -= 1
        request = Request(
            f"https://api.github.com/repos/{REPO}/{path}",
            headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
        )
        # A fresh opener excludes ambient auth and proxies as well as redirects.
        from urllib.request import ProxyHandler

        self.diagnostic.phase = "request"
        with build_opener(ProxyHandler({}), NoRedirect).open(
            request, timeout=min(5, left)
        ) as stream:
            raw = stream.read(MAX_BYTES + 1)
        self.diagnostic.phase = "request-guard"
        require(time.monotonic() < self.deadline)
        self.diagnostic.phase = "decode"
        value = parse(raw)
        self.diagnostic.phase = "identity"
        return value


def repository(value: dict[str, Any]) -> bool:
    return type(value.get("id")) is int and (value.get("full_name"), value["id"]) == (REPO, REPO_ID)


def ordinary_pr(pr: dict[str, Any], number: int, base: str, source: str) -> bool:
    head, target = pr["head"], pr["base"]
    branch = head["ref"]
    return (
        type(pr.get("number")) is int
        and (pr["number"], pr.get("state")) == (number, "open")
        and (target.get("ref"), target.get("sha")) == ("main", base)
        and repository(target["repo"])
        and repository(head["repo"])
        and head.get("sha") == source
        and isinstance(branch, str)
        and re.fullmatch(r"[^\s\x00-\x1f\x7f]{1,1024}", branch) is not None
        and not branch.lower().startswith(("release-plz-", "gh-readonly-queue/"))
    )


def slot_block(operation: str, implementation: str) -> str:
    slot = SLOTS[operation]
    main = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    profile = "fromJSON(needs.validation-plan.outputs.plan || '{}').profile"
    selected = f"({main}) || {profile} == 'root-gitignore' || {profile} == 'agent-guidance'"
    extra = {
        "plan": f"    if: ({main}) || github.event_name == 'pull_request' || "
        "github.event_name == 'merge_group'\n",
        "check": f"    needs: validation-plan\n    if: {selected}\n",
        "gate": "    needs:\n      [\n        validation-plan,\n"
        + "".join(f"        {job},\n" for job in VALIDATION_JOBS)
        + f"      ]\n    if: always() && ({selected})\n",
    }[operation]
    return (
        f"  {slot}:\n    name: {slot}\n{extra}    permissions:\n      contents: read\n"
        f"    uses: {REPO}/{CALLEE}@{implementation} # automation-v1 interface v1\n"
        f"    with:\n      operation: {operation}\n      automation_sha: {implementation}\n"
    )


def verify_slots(caller: str, implementation: str) -> None:
    require(caller.count(f"uses: {REPO}/{CALLEE}@") == len(SLOTS))
    for operation, slot in SLOTS.items():
        blocks = re.findall(rf"(?ms)^  {slot}:\n.*?(?=^  [A-Za-z0-9_-]+:\n|\Z)", caller)
        require(
            len(blocks) == 1
            and blocks[0].rstrip("\n") == slot_block(operation, implementation).rstrip("\n")
        )
    waiters = re.findall(r"(?ms)^  lockfile-release-age:\n.*?(?=^  [A-Za-z0-9_-]+:\n|\Z)", caller)
    # Keep expression openers out of the inline shell source processed by Actions.
    expression = "$" + "{{ "
    waiter = (
        "    if: needs.validation-plan.outputs.select_lockfile_release_age == 'true'\n",
        f"    uses: {REPO}/.github/workflows/shared-dependency-wait.yml@{implementation} "
        "# automation-v1 interface v1\n",
        f"      candidate_sha: {expression}github.sha }}}}\n",
        f"      automation_sha: {implementation}\n",
        f"      policy_sha: {expression}github.event.pull_request.base.sha || "
        "github.event.merge_group.base_sha || github.sha }}\n",
        "      boxferry_admission_v2: true\n",
    )
    require(len(waiters) == 1 and all(waiters[0].count(line) == 1 for line in waiter))


def tree(
    public: Callable[[str], Any], commit: str, diagnostic: LaunchDiagnostic, scope: str
) -> tuple[str, dict[str, tuple[str, str, str]], list[str]]:
    diagnostic.mark(f"{scope}-commit")
    data = public(f"git/commits/{commit}")
    tree_id = data["tree"]["sha"]
    require(data["sha"] == commit and SHA.fullmatch(tree_id))
    parents = [parent["sha"] for parent in data["parents"]]
    require(all(SHA.fullmatch(parent) for parent in parents))
    diagnostic.mark(f"{scope}-tree")
    listing = public(f"git/trees/{tree_id}?recursive=1")
    require(listing["sha"] == tree_id and listing["truncated"] is False)
    entries = {}
    require(isinstance(listing["tree"], list) and 1 <= len(listing["tree"]) <= 12000)
    modes = {
        "040000": "tree",
        "100644": "blob",
        "100755": "blob",
        "120000": "blob",
        "160000": "commit",
    }
    for row in listing["tree"]:
        path, mode, kind, oid = (row[key] for key in ("path", "mode", "type", "sha"))
        require(
            isinstance(path, str)
            and not any(part in ("", ".", "..") for part in path.split("/"))
            and path not in entries
            and modes.get(mode) == kind
            and SHA.fullmatch(oid)
        )
        entries[path] = mode, kind, oid
    return tree_id, entries, parents


def blob(
    public: Callable[[str], Any],
    entries: Mapping[str, tuple[str, str, str]],
    path: str,
    diagnostic: LaunchDiagnostic,
) -> bytes:
    mode, kind, oid = entries[path]
    require((mode, kind) == ("100644", "blob"))
    data = public(f"git/blobs/{oid}")
    require(data["sha"] == oid and data["encoding"] == "base64")
    diagnostic.phase = "decode"
    raw = base64.b64decode("".join(data["content"].split()), validate=True)
    diagnostic.phase = "identity"
    require(len(raw) == data["size"] and len(raw) <= 262144)
    require(
        hashlib.sha1(
            b"blob " + str(len(raw)).encode() + b"\0" + raw, usedforsecurity=False
        ).hexdigest()
        == oid
    )
    return raw


def admission(
    public: Callable[[str], Any],
    env: Mapping[str, str],
    payload: dict[str, Any],
    operation: str,
    implementation: str,
    diagnostic: LaunchDiagnostic | None = None,
) -> dict[str, Any]:
    diagnostic = diagnostic if diagnostic is not None else LaunchDiagnostic()
    diagnostic.mark("event-identity")
    tested, event, ref = (env[key] for key in ("GITHUB_SHA", "GITHUB_EVENT_NAME", "GITHUB_REF"))
    run_text, attempt_text = env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"]
    slot = SLOTS[operation]
    require(
        SHA.fullmatch(implementation)
        and SHA.fullmatch(tested)
        and POSITIVE.fullmatch(run_text)
        and POSITIVE.fullmatch(attempt_text)
        and env["GITHUB_REPOSITORY"] == REPO
        and env["RUNNER_ENVIRONMENT"] == "github-hosted"
        and env["GITHUB_JOB"] == "observe"
        and env["GITHUB_WORKFLOW_REF"] == f"{REPO}/{CALLER}@{ref}"
        and repository(payload["repository"])
    )
    run_id, attempt = int(run_text), int(attempt_text)
    if event == "pull_request":
        pr = payload["pull_request"]
        number, base, source, branch = (
            pr["number"],
            pr["base"]["sha"],
            pr["head"]["sha"],
            pr["head"]["ref"],
        )
        require(type(number) is int and 0 < number < 2**31 and payload["number"] == number)
        require(
            ref == f"refs/pull/{number}/merge"
            and payload["action"] in ("opened", "reopened", "synchronize")
        )
        require(ordinary_pr(pr, number, base, source) and SHA.fullmatch(source))
        provider_head = source
    else:
        group = payload["merge_group"]
        base = group["base_sha"]
        require(event == "merge_group" and payload["action"] == "checks_requested")
        require(
            SHA.fullmatch(base)
            and (group["base_ref"], group["head_ref"], group["head_sha"])
            == ("refs/heads/main", ref, tested)
        )
        match = re.fullmatch(
            rf"refs/heads/gh-readonly-queue/main/pr-([1-9][0-9]{{0,9}})-{base}", ref
        )
        if match is None or int(match[1]) >= 2**31:
            raise Refused("unsupported queue locator")
        number, source, branch, provider_head = (
            int(match[1]),
            "",
            ref.removeprefix("refs/heads/"),
            tested,
        )
    require(SHA.fullmatch(base) and tested != base and env["GITHUB_WORKFLOW_SHA"] in (base, tested))
    diagnostic.mark("workflow-registration")
    workflow = public(f"actions/workflows/{CALLER_ID}")
    require((workflow["id"], workflow["path"], workflow["state"]) == (CALLER_ID, CALLER, "active"))
    route = f"actions/runs/{run_id}/attempts/{attempt}"
    diagnostic.mark("attempt-registration")
    attempt_data = public(route)
    require(
        (
            attempt_data["id"],
            attempt_data["run_attempt"],
            attempt_data["workflow_id"],
            attempt_data["path"],
            attempt_data["event"],
            attempt_data["head_sha"],
            attempt_data["head_branch"],
            attempt_data["status"],
        )
        == (run_id, attempt, CALLER_ID, CALLER, event, provider_head, branch, "in_progress")
        and all(
            type(attempt_data[key]) is int
            for key in ("id", "run_attempt", "workflow_id", "check_suite_id")
        )
        and repository(attempt_data["repository"])
        and repository(attempt_data["head_repository"])
    )
    associations = attempt_data["pull_requests"]
    if event == "pull_request":
        require(isinstance(associations, list) and len(associations) <= 1)
        if associations:
            association = associations[0]
            require(
                (association["number"], association["head"]["sha"], association["base"]["sha"])
                == (number, source, base)
            )
        diagnostic.mark("pull-request")
        pr = public(f"pulls/{number}")
        require(ordinary_pr(pr, number, base, source) and pr["head"]["ref"] == branch)
    else:
        require(associations == [])
    diagnostic.mark("callee-reference")
    references = attempt_data["referenced_workflows"]
    require(isinstance(references, list) and len(references) <= 32)
    callee = f"{REPO}/{CALLEE}@{implementation}"
    matching = [item for item in references if item["path"].partition("@")[0] == f"{REPO}/{CALLEE}"]
    require(
        len(matching) == 1 and (matching[0]["path"], matching[0]["sha"]) == (callee, implementation)
    )

    diagnostic.mark("protected-base")
    target = public("branches/main")
    require((target["name"], target["protected"], target["commit"]["sha"]) == ("main", True, base))
    base_tree, before, _ = tree(public, base, diagnostic, "base")
    tested_tree, after, parents = tree(public, tested, diagnostic, "tested")
    diagnostic.mark("tested-graph")
    require(parents == ([base, source] if event == "pull_request" else [base]))
    changed = [path for path in before.keys() | after.keys() if before.get(path) != after.get(path)]
    require(changed in ([".gitignore"], ["AGENTS.md"]))
    path = changed[0]
    require(before[path][:2] == after[path][:2] == ("100644", "blob"))
    require(after[path][2] not in {entry[2] for entry in before.values()})
    diagnostic.mark("caller-blob")
    caller_bytes = blob(public, before, CALLER, diagnostic)
    diagnostic.phase = "decode"
    caller = caller_bytes.decode()
    diagnostic.mark("manifest-blob")
    manifest_bytes = blob(public, before, MANIFEST, diagnostic)
    diagnostic.phase = "decode"
    manifest = parse(manifest_bytes)
    diagnostic.mark("manifest-binding")
    require(
        manifest
        == {
            "schema": 1,
            "interface": 1,
            "repository": REPO,
            "revision": implementation,
            "policy": POLICY,
        }
    )
    require(before[POLICY][:2] == ("100644", "blob") and before[CALLEE][:2] == ("100644", "blob"))
    _, implementation_tree, _ = tree(public, implementation, diagnostic, "supplier")
    diagnostic.mark("caller-binding")
    require(implementation_tree[CALLEE] == before[CALLEE])
    verify_slots(caller, implementation)
    diagnostic.mark("operation-job")
    jobs = public(f"{route}/jobs?per_page=100")
    require(len(jobs["jobs"]) == jobs["total_count"] < 100)
    current = [job for job in jobs["jobs"] if job["name"] == f"{slot} / {JOB_NAME}"]
    require(len(current) == 1)
    job = current[0]
    require(
        (job["run_id"], job["run_attempt"], job["head_sha"], job["status"])
        == (run_id, attempt, provider_head, "in_progress")
    )
    require(type(job["id"]) is int and job["id"] > 0)
    return {
        "schema": 1,
        "operation": operation,
        "slot": slot,
        "job_id": job["id"],
        "repository": REPO,
        "run_id": run_id,
        "attempt": attempt,
        "event": event,
        "ref": ref,
        "number": number,
        "source": source,
        "branch": branch,
        "base": base,
        "tested": tested,
        "base_tree": base_tree,
        "tested_tree": tested_tree,
        "implementation": implementation,
        "caller_blob": before[CALLER][2],
        "policy_blob": before[POLICY][2],
        "path": path,
    }


def bootstrap() -> None:
    diagnostic = LaunchDiagnostic()
    try:
        with Path(os.environ["GITHUB_EVENT_PATH"]).open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
            diagnostic.phase = "decode"
            payload = parse(raw)
        diagnostic.mark("event-identity")
        proof = admission(
            PublicAPI(diagnostic),
            os.environ,
            payload,
            os.environ["FOCUSED_OPERATION"],
            os.environ["FOCUSED_IMPLEMENTATION"],
            diagnostic,
        )
        diagnostic.mark("authority-write", "local")
        destination = Path(os.environ["RUNNER_TEMP"]) / "boxferry-focused-authority.json"
        descriptor = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(proof, file, sort_keys=True)
        diagnostic.mark("output-write", "local")
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write("admitted=true\n")
    except (OSError, ValueError, KeyError, TypeError, RecursionError, AttributeError) as error:
        print(diagnostic.failure(os.environ, error))


if __name__ == "__main__":
    bootstrap()
