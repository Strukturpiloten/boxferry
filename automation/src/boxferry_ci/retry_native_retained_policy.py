"""Read-only protected policy proof for a moved-base native Cargo original."""

from __future__ import annotations

import base64
import json
import math
import time
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from . import admission_job, fresh_binding, recovery, retry_native_policy, retry_routes
from . import eligibility as core
from . import retry_subject as subject
from .retry_native_retained import (
    _RETAINED_ADOPTION_REQUESTS,
    AdminOnlyBypass,
    ProtectionInput,
    RetainedAuthority,
)

POLICY_PATH = retry_native_policy._RETAINED_POLICY_PATH
# The bound counts advances after P. A longer protected history needs a new price.
MAX_ADVANCES = 3
MAX_POLICY_BYTES = 128 * 1024
_SENDER = [406525455, 1, "schedule", core.WORKFLOW_PATH]
# Each protected revision costs one commit, one tree and one queue lookup.
# The shared sweep also needs one timeline, two run inventories and C pages.
# The other eleven hops cover both PR/ref samples, three blobs, the
# possibly redirected marker, ordered merge and source comparison.
MAX_REQUESTS = (
    3 * (MAX_ADVANCES + 1)
    + 14
    + retry_native_policy.MAX_WRITER_PAGES
    + retry_native_policy.PENDING_CALLBACK_REQUESTS
    + retry_native_policy.WRITER_SOURCE_REQUESTS
    + retry_native_policy.TOPIC_LINEAGE_REQUESTS
)
MAX_SECONDS = 32


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise recovery.RecoveryRefused(reason)


@dataclass(frozen=True)
class _Revision:
    sha: str
    parent: str
    protected: dict[str, tuple[str, str, str]]
    commit: dict[str, Any]
    tree: dict[str, Any]
    reused_graph_tree: bool = False


# C's independent approval and the P/C epoch are selected from protected main.
# Their complete tree entries belong to the same continuity proof as the policies.
_REQUIRED_PROTECTED_PATHS = frozenset(
    {
        POLICY_PATH,
        recovery.MANIFEST_PATH,
        admission_job.POLICY,
        admission_job.CALLER,
        core.WORKFLOW_PATH,
        retry_native_policy.PATH,
        retry_native_policy._APPROVAL_PATH,
        "automation/data/retry-prefix-epoch.json",
        ".github/renovate.json",
    }
)
_OPTIONAL_PROTECTED_PATHS = frozenset(
    {
        retry_native_policy._STAGED_RETAINED_POLICY_PATH,
        ".github/CODEOWNERS",
        "CODEOWNERS",
        "docs/CODEOWNERS",
        recovery._NATIVE_OBSERVATION_PATH,
        ".github/dependency-eligibility-cutover.json",
        ".github/dependency-retry-accounting.json",
    }
)


def _protected_path(path: str) -> bool:
    return (
        path.startswith(".github/workflows/")
        or path in _REQUIRED_PROTECTED_PATHS
        or path in _OPTIONAL_PROTECTED_PATHS
    )


def _revision(
    api: core.GitHub, sha: str, *, graph_member: bool, require_graph_tree: bool
) -> _Revision:
    commit = api.get(f"git/commits/{sha}")
    proof, parents, tree = (commit.get(field) for field in ("verification", "parents", "tree"))
    _require(
        commit.get("sha") == sha
        and isinstance(proof, dict)
        and proof.get("verified") is True
        and proof.get("reason") == "valid"
        and isinstance(parents, list)
        and 1 <= len(parents) <= 2
        and all(isinstance(parent, dict) and subject._sha(parent.get("sha")) for parent in parents)
        and len({parent["sha"] for parent in parents}) == len(parents)
        and isinstance(tree, dict)
        and subject._sha(tree.get("sha")),
        "retained protected history lacks an exact verified commit, parent or tree",
    )
    assert isinstance(tree, dict) and isinstance(parents, list)
    objects = api._retained_objects
    paid = objects.trees.get((api.repository, sha)) if graph_member and objects else None
    if paid is not None and "sha" in paid:
        _require(
            paid["sha"] == tree["sha"], "paid retained tree disagrees with the signed tree pointer"
        )
        reply = paid
    else:
        _require(not require_graph_tree, "priced retained graph tree was not freshly observed")
        reply = api.get(f"git/trees/{tree['sha']}?recursive=1")
    reused = reply is paid
    rows = reply.get("tree")
    _require(
        reply.get("sha") == tree["sha"]
        and reply.get("truncated") is False
        and isinstance(rows, list)
        and len(rows) <= 20_000,
        "retained protected history tree is changed or incomplete",
    )
    assert isinstance(rows, list)
    protected: dict[str, tuple[str, str, str]] = {}
    seen: set[str] = set()
    for entry in rows:
        _require(isinstance(entry, dict), "retained protected history tree entry is malformed")
        path = entry.get("path")
        _require(isinstance(path, str) and path not in seen, "retained history tree repeats a path")
        seen.add(path)
        if _protected_path(path):
            mode, kind, oid = (entry.get(field) for field in ("mode", "type", "sha"))
            _require(
                kind == "blob" and mode == "100644" and subject._sha(oid),
                "retained protected control path is not a regular tracked file",
            )
            protected[path] = mode, kind, oid
    _require(
        _REQUIRED_PROTECTED_PATHS <= protected.keys(),
        "retained protected policy, catalog, reader or authority root is missing",
    )
    return _Revision(sha, parents[0]["sha"], protected, commit, reply, reused)


def _continuity(
    api: core.GitHub,
    original: str,
    target: str,
    *,
    expected: tuple[str, ...] | None = None,
    expected_graph_trees: tuple[str, ...] = (),
) -> tuple[_Revision, ...]:
    _require(original != target, "retained policy requires a moved base")
    revisions: list[_Revision] = []
    sha = target
    for index in range(MAX_ADVANCES + 1 if expected is None else len(expected)):
        _require(
            expected is None or sha == expected[-1 - index],
            "retained graph changed from the priced proof",
        )
        api.check_scheduled_work()
        _require(all(sha != row.sha for row in revisions), "retained first-parent cycle")
        row = _revision(
            api,
            sha,
            graph_member=sha in (original, target),
            require_graph_tree=sha in expected_graph_trees,
        )
        if revisions:
            _require(
                row.protected == revisions[0].protected,
                "retained protected policy, catalog or reader changed on first-parent history",
            )
        revisions.append(row)
        if sha == original:
            return tuple(reversed(revisions))
        sha = row.parent
    raise recovery.RecoveryRefused("retained original is outside the bounded first-parent history")


def _require_observation_root(revision: _Revision, observation_blob: str | None) -> None:
    root = revision.protected.get(recovery._NATIVE_OBSERVATION_PATH)
    _require(
        (None if root is None else root[2]) == observation_blob,
        "retained protected observation root differs from the restored service root",
    )


def _blob(api: core.GitHub, oid: str) -> bytes:
    row = api.get(f"git/blobs/{oid}")
    content, size = row.get("content"), row.get("size")
    _require(
        row.get("sha") == oid
        and row.get("encoding") == "base64"
        and isinstance(content, str)
        and type(size) is int
        and 0 < size <= MAX_POLICY_BYTES
        and len(content) <= 2 * MAX_POLICY_BYTES,
        "retained protected record is missing or malformed",
    )
    assert isinstance(content, str)
    try:
        raw = base64.b64decode(content.replace("\n", ""), validate=True)
    except ValueError:
        raise recovery.RecoveryRefused("retained protected record has invalid encoding") from None
    _require(
        len(raw) == size and core._git_blob_id(raw) == oid,
        "retained protected record bytes disagree with the tracked blob",
    )
    return raw


def _json(raw: bytes) -> dict[str, Any]:
    try:
        row = json.loads(raw.decode("utf-8"), object_pairs_hook=recovery.unique_object)
    except (ValueError, RecursionError):
        raise recovery.RecoveryRefused("retained authority document is malformed") from None
    _require(type(row) is dict, "retained authority document is not an object")
    return row


def _opening(
    api: core.GitHub,
    candidate: core.Candidate,
    original: dict[str, Any],
    jobs: list[dict[str, Any]],
    reader: str,
) -> subject.NativeOpening:
    identifier = original.get("id")
    _require(subject._id(identifier), "retained original run identity is missing")
    assert isinstance(identifier, int)
    admission_job.check_run_binding(
        api,
        original,
        candidate,
        identifier,
        subject.NATIVE_REPOSITORY_ID,
        subject.NATIVE_CI_ID,
        reader,
    )
    actor = original.get("actor")
    _require(
        isinstance(actor, dict)
        and type(actor.get("id")) is int
        and actor["id"] == subject.NATIVE_RENOVATE_ID
        and (actor.get("login"), actor.get("type")) == ("renovate[bot]", "Bot")
        and original.get("head_branch") == subject.NATIVE_LOCKFILE_REF,
        "retained original is not the native Renovate Cargo topic",
    )
    plans = [row for row in jobs if row.get("name") == admission_job.NATIVE_PLAN_JOB]
    _require(len(plans) == 1, "retained opening lacks the qualified Validation plan job")
    plan = plans[0]
    plan_id = plan.get("id")
    _require(
        subject._id(plan_id)
        and plan.get("run_id") == identifier
        and plan.get("run_attempt") == 1
        and plan.get("check_run_url")
        == f"https://api.github.com/repos/{subject.REPOSITORY}/check-runs/{plan_id}"
        and plan.get("status") == "completed"
        and plan.get("conclusion") == "success",
        "retained opening plan does not bind the exact checked original attempt",
    )
    assert isinstance(plan_id, int)
    step = fresh_binding.successful_step(plan, subject.NATIVE_OPENING_STEP)["number"]
    opened = subject.native_opening_from_log(api.step_log(plan_id, step), reader)
    _require(
        (
            opened.repository_id,
            opened.actor_id,
            opened.number,
            opened.base,
            opened.head,
            opened.tested,
            opened.run,
            opened.reader,
        )
        == (
            subject.NATIVE_REPOSITORY_ID,
            subject.NATIVE_RENOVATE_ID,
            candidate.number,
            candidate.base,
            candidate.source_head,
            candidate.head,
            identifier,
            reader,
        )
        and opened.opened_at <= fresh_binding.provider_second(original.get("created_at")),
        "retained marker does not bind the exact original graph or opening chronology",
    )
    return opened


def _pull(
    api: core.GitHub,
    graph: recovery.RetainedBinding,
    opening: subject.NativeOpening,
) -> str:
    candidate = graph.historical
    row = api.get(f"pulls/{candidate.number}")
    identity = core.pr_identity(row, subject.REPOSITORY, candidate.number, expected_target="main")
    ref = recovery.renovate_source_ref(row, api.repository, identity)
    title = row.get("title")
    _require(
        identity == ("main", candidate.head, candidate.source_head, "renovate[bot]", "Bot")
        and ref == subject.NATIVE_LOCKFILE_REF
        and isinstance(title, str)
        and 1 <= len(title) <= 512
        and retry_routes._digest(identity, title, ref) == graph.identity
        and row.get("node_id") == opening.node
        and subject._id(row.get("id"))
        and row["id"] == opening.pr_id
        and fresh_binding.provider_second(row.get("created_at")) == opening.opened_at
        and type(row["user"].get("id")) is int
        and row["user"]["id"] == opening.actor_id
        and all(
            isinstance(row[side].get("repo"), dict)
            and type(row[side]["repo"].get("id")) is int
            and row[side]["repo"]["id"] == opening.repository_id
            and row[side]["repo"].get("full_name") == subject.REPOSITORY
            for side in ("base", "head")
        ),
        "retained opening does not bind the same live PR database identity and source",
    )
    # The GitHub PR base snapshot can lag the target ref. Keep it in the
    # mutable join at both ends while requiring its membership in the chain.
    return core.revision(row["base"].get("sha"))


def _policy_blob(api: core.GitHub, base: _Revision, path: str, reused: list[str]) -> bytes | None:
    objects = api._retained_objects
    mode, _kind, oid = base.protected[path]
    raw = None if objects is None else objects.bodies.get((api.repository, path, mode, oid))
    if raw is not None:
        api.check_scheduled_work()
        api.check_deadline()
        _require(
            type(raw) is bytes
            and 0 < len(raw) <= MAX_POLICY_BYTES
            and core._git_blob_id(raw) == oid,
            "paid retained authority bytes disagree with the signed tree",
        )
        reused.append(path)
    return raw


def _policy(
    api: core.GitHub,
    base: _Revision,
    protection: tuple[str, str] | None = None,
) -> tuple[dict[str, Any], str, retry_native_policy.ProtectedNativePolicy, tuple[str, ...]]:
    reused: list[str] = []
    oid = base.protected[POLICY_PATH][2]
    policy_bytes = _policy_blob(api, base, POLICY_PATH, reused)
    policy = _json(_blob(api, oid) if policy_bytes is None else policy_bytes)
    catalog = {
        path: record
        for path, record in base.protected.items()
        if path.startswith(".github/workflows/")
    }
    manifest = _policy_blob(api, base, recovery.MANIFEST_PATH, reused)
    reader, policy_path = recovery.parse_manifest(
        _blob(api, base.protected[recovery.MANIFEST_PATH][2]) if manifest is None else manifest
    )
    _require(
        set(policy) - {"admin_bypass"}
        == {
            "version",
            "route",
            "repository_id",
            "ci",
            "sender",
            "reader",
            "catalog",
            "protection",
            "routing_since",
            "generation",
            "cutover",
            "lineage",
            "shared_history",
        }
        and type(policy["version"]) is int
        and policy["version"] == 1
        and policy["route"] == "retained-original"
        and policy["repository_id"] == subject.NATIVE_REPOSITORY_ID
        and policy["ci"] == subject.NATIVE_CI_ID
        and policy["sender"] == _SENDER
        and policy["reader"] == reader
        and policy_path == admission_job.POLICY
        and policy["catalog"] == retry_routes._digest(catalog)
        and subject._sha(policy["protection"], 64)
        and all(subject._sha(policy[key], 64) for key in ("generation", "cutover", "lineage")),
        "retained prospective authority differs from the protected reader, sender or catalog",
    )
    anchor = policy["shared_history"]
    _require(
        type(anchor) is dict
        and set(anchor) == {"owner_evidence", "source_inventory", "record"}
        and all(subject._sha(sha, 64) for sha in anchor.values()),
        "retained authority lacks the exact shared inherited restriction source",
    )
    # All revisions, including the authenticated live caller, share this
    # regular entry. Compare its object ID to the exact ordinary approval
    # schema without fetching a redundant copy of the protected blob.
    approval = {**anchor, "schema": "boxferry.native-retry-approval.v1"}
    compact = json.dumps(approval, sort_keys=True, separators=(",", ":")).encode()
    formatted = (json.dumps(approval, sort_keys=True, indent=2) + "\n").encode()
    _require(
        base.protected[retry_native_policy._APPROVAL_PATH][2]
        in (core._git_blob_id(compact), core._git_blob_id(formatted)),
        "retained shared history differs from the independent native approval",
    )
    shared = retry_native_policy.read_native_policy(
        api,
        base=base.sha,
        approval=retry_native_policy.PolicyApproval(
            anchor["owner_evidence"],
            anchor["source_inventory"],
            anchor["record"],
        ),
        commit=base.commit,
        tree=base.tree,
        paid_record=_policy_blob(api, base, retry_native_policy.PATH, reused),
    )
    _require(
        (shared.opening.reader, shared.opening.generation, shared.record)
        == (reader, policy["generation"], policy["cutover"])
        and shared.consumer_job == fresh_binding.LISTENER_JOB,
        "retained and ordinary history do not share the exact generation and accounting root",
    )
    if protection is not None:
        _require(
            "admin_bypass" not in policy and shared.retained_admin_bypass_sha256 is None,
            "retained administrator-only review needs a policy-selected protection read",
        )
        _require_protection(protection, policy, shared)
    return policy, oid, shared, tuple(sorted(reused))


def _require_protection(
    protection: tuple[str, str],
    policy: dict[str, Any],
    shared: retry_native_policy.ProtectedNativePolicy,
) -> None:
    _require(
        type(protection) is tuple
        and len(protection) == 2
        and protection[1] == policy["protection"],
        "retained prospective authority differs from the protected reader, sender or catalog",
    )
    _require(
        protection[0] == shared.opening.protection,
        "retained and ordinary history do not share the exact generation and accounting root",
    )


def _recorded_slots(context: recovery.ServiceContext) -> frozenset[str]:
    previous = context.previous
    _require(type(previous) is dict, "retained route lacks an authenticated observation checkpoint")
    assert previous is not None
    prior = previous.get("recovery_frontier")
    _require(type(prior) is dict, "retained route lacks inherited suspension history")
    assert isinstance(prior, dict)
    slots: set[str] = set()
    for frontier in (prior, context.frontier):
        gaps, pending = frontier.get("observation_gaps", []), frontier.get("pending", [])
        _require(
            type(gaps) is list
            and all(subject._id(run) for run in gaps)
            and type(pending) is list
            and all(
                type(row) is dict
                and subject._id(row.get("run_id"))
                and subject._id(row.get("run_attempt"))
                for row in pending
            )
            and not any(
                frontier.get(key)
                for key in (
                    "pending_overflow",
                    "observation_gap_overflow",
                    "cutover_refused",
                )
            ),
            "retained suspension history is malformed or incomplete",
        )
        unresolved = {f"gap:{run}" for run in gaps}
        unresolved.update(
            f"pending:{row['run_id']}:{row['run_attempt']}"
            for row in pending
            if (row["run_id"], row["run_attempt"]) != (context.run_id, context.attempt)
        )
        slots.update(unresolved)
    return frozenset(slots)


def _exclude(
    context: recovery.ServiceContext,
    policy: retry_native_policy.ProtectedNativePolicy,
    birth: subject.Subject,
    candidate: core.Candidate,
    aliases: frozenset[subject.Alias],
) -> None:
    aliases |= frozenset(
        {
            subject.Alias(subject.AliasKind.HEAD, birth.base),
            subject.Alias(subject.AliasKind.TESTED, birth.base),
        }
    )
    _require(
        aliases.isdisjoint(policy.fixed_targets)
        and all(
            row.kind is subject.RestrictionKind.AUDITED_LEGACY
            or (row.aliases and row.aliases.isdisjoint(aliases))
            for row in policy.restrictions
        ),
        "a retained historical denial or shared cap overlaps this subject",
    )
    previous = context.previous
    assert previous is not None
    for kind in ("reruns", "recoveries", "ordinary_subjects"):
        _require(type(previous.get(kind)) is dict, "retained shared spend inventory is incomplete")
    tested = {alias.value for alias in aliases if alias.kind is subject.AliasKind.TESTED}
    recoveries = previous["recoveries"]
    _require(
        not recovery.spent_ordinary(previous, birth.run, candidate)
        and not recovery.spent_reservation(recoveries, birth.run, candidate, label=True)
        and tested.isdisjoint(previous["reruns"])
        and all(
            row["phase"] == "prepared" or row.get("hinted_candidate_sha") not in tested
            for row in recoveries.values()
        ),
        "retained original intersects existing ordinary or historical spend",
    )


def acquire(
    api: core.GitHub,
    context: recovery.ServiceContext,
    graph: recovery.RetainedBinding,
    original: dict[str, Any],
    jobs: list[dict[str, Any]],
    protection: ProtectionInput,
    challenge: str,
    deadline: float,
    *,
    expected_writer_depth: int | None = None,
    expected_protected_bases: tuple[str, ...] | None = None,
    expected_graph_trees: tuple[str, ...] = (),
    expected_policy_blobs: tuple[str, ...] = (),
    expected_retained_adoption: tuple[str, datetime] | None = None,
) -> RetainedAuthority:
    """Acquire one cold retained policy and history inside the stock visit and meter."""
    candidate = graph.historical
    requests = MAX_REQUESTS
    permitted = {POLICY_PATH, recovery.MANIFEST_PATH, retry_native_policy.PATH}
    _require(
        type(expected_policy_blobs) is tuple
        and len(expected_policy_blobs) <= len(permitted)
        and all(path in permitted for path in expected_policy_blobs)
        and len(set(expected_policy_blobs)) == len(expected_policy_blobs)
        and (not expected_policy_blobs or expected_protected_bases is not None),
        "invalid priced retained policy blob set",
    )
    _require(
        type(expected_graph_trees) is tuple
        and len(expected_graph_trees) <= 2
        and len(set(expected_graph_trees)) == len(expected_graph_trees)
        and all(sha in (candidate.base, graph.target) for sha in expected_graph_trees)
        and (not expected_graph_trees or expected_protected_bases is not None),
        "invalid priced retained graph tree set",
    )
    if expected_protected_bases is not None or expected_writer_depth is not None:
        _require(
            type(expected_protected_bases) is tuple
            and 2 <= len(expected_protected_bases) <= MAX_ADVANCES + 1
            and expected_protected_bases[0] == candidate.base
            and expected_protected_bases[-1] == graph.target
            and len(set(expected_protected_bases)) == len(expected_protected_bases)
            and all(subject._sha(sha) for sha in expected_protected_bases)
            and type(expected_writer_depth) is int
            and len(expected_protected_bases)
            <= expected_writer_depth
            <= retry_native_policy.MAX_WRITER_BASES,
            "invalid priced retained writer interval",
        )
        assert expected_protected_bases is not None and expected_writer_depth is not None
        graph_depth = len(expected_protected_bases)
        requests -= 3 * (MAX_ADVANCES + 1 - graph_depth)
        requests -= retry_native_policy.WRITER_SOURCE_REQUESTS
        requests += 2 * (expected_writer_depth + 1 - graph_depth) + 1
        requests -= len(expected_graph_trees) + len(expected_policy_blobs)
        if expected_retained_adoption is not None:
            requests += _RETAINED_ADOPTION_REQUESTS
    else:
        _require(expected_retained_adoption is None, "retained adoption price lacks a graph")
    _require(
        api.repository == subject.REPOSITORY
        and context.attempt == 1
        and context.can_effect is False
        and context.can_prepare is False
        and context.retry_accounting is None
        and context.frontier.get("observation_only") is True
        and candidate.scope == "pull_request"
        and (
            callable(protection)
            or (
                type(protection) is tuple
                and len(protection) == 2
                and all(subject._sha(digest, 64) for digest in protection)
            )
        )
        and subject._sha(challenge, 64)
        and type(deadline) in {int, float}
        and math.isfinite(deadline),
        "retained policy requires the observation-only protected listener",
    )
    with retry_routes.scoped_proof_window(api, deadline), ExitStack() as policy_window:
        policy_end = time.monotonic() + MAX_SECONDS
        policy_window.enter_context(api.proof_window(policy_end))
        start = api.requests
        outer_limit = api.request_limit
        _require(
            start + requests <= outer_limit,
            "retained policy has insufficient request headroom",
        )
        api.check_scheduled_work(reserve_requests=requests - 1)
        api.request_limit = start + requests
        _require(core.target_revision(api, "main") == graph.target, "retained target moved")
        chain = _continuity(
            api,
            candidate.base,
            graph.target,
            expected=expected_protected_bases,
            expected_graph_trees=expected_graph_trees,
        )
        staged = retry_native_policy._STAGED_RETAINED_POLICY_PATH in chain[0].protected
        _require(
            expected_protected_bases is None or staged == (expected_retained_adoption is not None),
            "retained adoption does not match the priced proof",
        )
        policy, oid, shared, reused_policy = _policy(api, chain[0])
        observation = recovery.native_observation_proof(
            api, context, graph.target, shared.opening.reader
        )
        observation_blob = None if observation is None else observation.blob
        _require_observation_root(chain[-1], observation_blob)
        _require(
            not expected_policy_blobs or reused_policy == expected_policy_blobs,
            "priced retained policy blobs were not freshly rebound",
        )
        epoch = retry_native_policy.require_epoch(
            shared, chain[0].tree, created_at=context.created_at, now=datetime.now(UTC)
        )
        admin_bypass = (
            AdminOnlyBypass.from_record(policy["admin_bypass"])
            if "admin_bypass" in policy
            else None
        )
        _require(
            (None if admin_bypass is None else admin_bypass.commitment)
            == shared.retained_admin_bypass_sha256,
            "retained administrator-only review differs from the independent native approval",
        )
        lease = min(shared.expires, epoch.expires_at)
        if admin_bypass is not None:
            _require(
                callable(protection) and datetime.now(UTC) < admin_bypass.expires_at <= lease,
                "retained administrator-only review is expired or unbound from this epoch",
            )
            lease = admin_bypass.expires_at
        protection_requests = 0
        if isinstance(protection, tuple):
            live_protection = protection
        else:
            # Protection was already charged to the enclosing provider budget
            # before policy selection moved inside this proof. Keep its spend
            # and time separate from the policy/history allowance. The enclosing
            # proof window remains active and also clips the resumed deadline.
            protection_start = api.requests
            api.request_limit = outer_limit
            policy_window.close()
            protection_clock = time.monotonic()
            live_protection = protection(admin_bypass)
            policy_end += time.monotonic() - protection_clock
            policy_window.enter_context(api.proof_window(policy_end))
            protection_requests = api.requests - protection_start
            _require(
                start + requests + protection_requests <= outer_limit,
                "retained policy has insufficient request headroom after protection",
            )
            api.request_limit = start + requests + protection_requests
        _require_protection(live_protection, policy, shared)
        opening = _opening(api, candidate, original, jobs, policy["reader"])
        routing_since = fresh_binding.provider_second(policy["routing_since"])
        _require(
            shared.opening.routing_since
            <= routing_since
            < opening.opened_at
            <= datetime.now(UTC)
            < shared.expires
            and fresh_binding.provider_second(original.get("updated_at")) < context.created_at,
            "retained protected authority did not precede the original opening",
        )
        _require(candidate.number is not None, "retained candidate has no PR number")
        birth = subject.Subject(
            subject.REPOSITORY,
            opening.repository_id,
            candidate.number,
            opening.node,
            subject.NATIVE_LOCKFILE_REF,
            opening.head,
            opening.base,
            opening.tested,
            opening.run,
            1,
        )
        pr_base = _pull(api, graph, opening)
        _require(
            pr_base in {row.sha for row in chain}, "retained PR base is outside protected history"
        )
        recovery.ordered_merge(api, birth.tested, birth.base, birth.head)
        comparison = api.get(f"compare/{birth.base}...{birth.head}")
        files, comparison_base = comparison.get("files"), comparison.get("base_commit")
        _require(
            isinstance(comparison_base, dict)
            and comparison_base.get("sha") == birth.base
            and comparison.get("status") in {"ahead", "diverged"}
            and type(files) is list
            and len(files) == 1
            and isinstance(files[0], dict)
            and files[0].get("filename") == "Cargo.lock"
            and files[0].get("status") == "modified",
            "retained native opening is not a Cargo.lock-only modification",
        )
        bases = tuple(row.sha for row in chain)
        original_attempt = retry_routes.attempt_digest(original)
        writer_depth: list[int] = []
        adoptions: list[tuple[str, datetime]] = []
        aliases, association = retry_native_policy.read_provider_history(
            api,
            shared,
            birth,
            opening,
            current_run_id=context.run_id,
            protected_bases=bases,
            original_attempt_digest=original_attempt,
            recorded_slots=_recorded_slots(context),
            original_failures=frozenset(
                row["name"] for row in jobs if row["conclusion"] == "failure"
            ),
            paid_writer_revisions=tuple((row.commit, row.tree) for row in chain),
            expected_writer_depth=expected_writer_depth,
            attest_writer_depth=writer_depth.append,
            attest_retained_adoption=adoptions.append,
            topic_checkpoint=context.previous,
            retained_pr_base=pr_base,
            observation_blob=observation_blob,
            observation_checkpoint=None if observation is None else observation.checkpoint,
        )
        adoption = adoptions[0] if adoptions else None
        _require(
            (adoption is not None) == staged
            and (adoption is None or epoch.opens_at <= adoption[1] < epoch.expires_at)
            and (expected_protected_bases is None or adoption == expected_retained_adoption),
            "retained adoption differs from its priced proof or epoch",
        )
        _exclude(context, shared, birth, candidate, aliases)
        _require(
            _pull(api, graph, opening) == pr_base
            and core.target_revision(api, "main") == graph.target
            and datetime.now(UTC) < lease,
            "retained PR, protected target or owner control window moved during proof",
        )
        api.check_scheduled_work()
        api.check_deadline()
        assert api.requests - start - protection_requests <= requests
        return RetainedAuthority(
            birth,
            graph.target,
            policy["reader"],
            live_protection[1],
            retry_routes._digest("boxferry:native-retained-policy:v1", oid),
            policy["cutover"],
            policy["generation"],
            policy["lineage"],
            retry_routes._digest(
                "boxferry:native-retained-history:v1",
                oid,
                shared.record,
                association,
                bases,
                pr_base,
                graph.identity,
                opening.event_digest,
                original_attempt,
                sorted((alias.kind, alias.value) for alias in aliases),
            ),
            challenge,
            lease,
            epoch_digest=epoch.digest,
            protected_bases=bases,
            writer_depth=writer_depth[0],
            reused_graph_trees=tuple(item.sha for item in chain if item.reused_graph_tree),
            reused_policy_blobs=reused_policy,
            retained_adoption=adoption,
        )
