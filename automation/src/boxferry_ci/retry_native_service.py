"""Finite preparation and one stock opener for a qualified scheduled visit."""

from __future__ import annotations

import json
import math
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from secrets import token_hex
from threading import Lock
from typing import TYPE_CHECKING, Any

from . import eligibility as core
from . import recovery, retry_prefix, retry_routes, retry_selection
from . import retry_accounting as accounting
from .eligibility_state import accounting_digest

if TYPE_CHECKING:
    from . import retry_native_ordinary, retry_native_policy, retry_native_retained


_CONSUMER_READS = 5
_AUTHORIZE_FIXED_READS = 7
_AUTHORIZE_SLOT_READS = 10
_FINAL_EFFECT_REQUESTS = 2
_C_DISPATCH_LOCK = Lock()
_C_DISPATCHED: set[tuple[int, int, int]] = set()


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise recovery.RecoveryRefused(reason)


@contextmanager
def _phase(api: core.GitHub, ceiling: int, deadline: float) -> Generator[None]:
    previous = api.request_limit
    api.request_limit = min(previous, api.requests + ceiling)
    try:
        with api.proof_window(deadline):
            yield
    finally:
        api.request_limit = previous


def charge_and_retry(
    api: core.GitHub,
    epoch: retry_prefix.Epoch,
    initial: retry_routes.RouteProof,
    reprove: Callable[[], retry_routes.RouteProof],
    record_charge: Callable[[accounting.Binding], None],
    *,
    caller: str,
    deadline: float,
    authority_expires: datetime,
    reproof_cost: accounting.Cost,
    preparation_wait: accounting.Cost,
    authorize_seconds: float,
    cutoff_seconds: float,
    source_proof: recovery.NativeSourceProof | None = None,
) -> None:
    """Drive P only after the actual protected caller independently qualifies C.

    The caller must first bind the activation to this immutable C source and
    qualify the complete scoped origin, issuer and history. Reproof obtains
    distinct complete paid route evidence each time. This function consumes
    neither a grant nor an API admission from any other visit.
    """
    scope = initial.scope
    _require(
        api.repository == core.PRODUCER_REPOSITORY
        and retry_selection.source_policy(api.repository)
        is retry_selection.ProducerPolicy.NATIVE_PREFIX
        and type(epoch) is retry_prefix.Epoch
        and type(initial) is retry_routes.RouteProof
        and scope.caller_sha == caller
        and scope.attempt == 1
        and initial.binding.live_base == caller
        and scope.repository == epoch.repository == api.repository
        and scope.repository_id == epoch.repository_id
        and scope.implementation == epoch.implementation
        and authority_expires.tzinfo is UTC
        and type(deadline) is float
        and math.isfinite(deadline)
        and math.isfinite(authorize_seconds)
        and authorize_seconds > 0
        and math.isfinite(cutoff_seconds)
        and cutoff_seconds > 0
        and preparation_wait.requests <= 20,
        "native retry requires the exact priced producer and immutable activation scope",
    )
    observation = core._native_retry_observation(api)
    work = api._scheduled_work
    _require(work is not None and not work.deferred, "native retry requires live scheduled work")
    assert work is not None
    if source_proof is not None:
        _require(
            initial.binding.route == accounting.Route.RETAINED_ORIGINAL
            and type(source_proof) is recovery.NativeSourceProof
            and source_proof.covers(
                api,
                scope.implementation,
                caller,
                (*recovery._RETRY_PREFIX_READER_CLOSURE, recovery._NATIVE_LINEAGE_SOURCE),
            ),
            "native retained source proof is missing or belongs to another visit",
        )
    clock = time.monotonic()
    stop = min(
        deadline,
        api.deadline,
        work.deadline - core.RECEIPT_SERVICE_SECONDS,
        clock + (min(epoch.expires_at, authority_expires) - datetime.now(UTC)).total_seconds(),
    )
    # Reserve for the largest eligible ordinal before the response identifies P.
    authorization_reads = _AUTHORIZE_FIXED_READS + _AUTHORIZE_SLOT_READS * epoch.last_ordinal
    final_source_requests = recovery.NATIVE_FINAL_SOURCE_REQUESTS if source_proof is None else 1
    remaining_requests = (
        preparation_wait.requests
        + final_source_requests
        + reproof_cost.requests
        + authorization_reads
        + _CONSUMER_READS
        + _FINAL_EFFECT_REQUESTS
    )
    dispatch_requests = (recovery.RETRY_PREFIX_SOURCE_REQUESTS if source_proof is None else 1) + 1
    preflight_requests = retry_prefix.preflight_requests(epoch)
    ceiling = min(api.request_limit, work.request_limit - core.RECEIPT_SERVICE_REQUESTS)
    after_poll_seconds = reproof_cost.seconds + authorize_seconds + cutoff_seconds
    dispatch_by = stop - preparation_wait.seconds - after_poll_seconds
    if (
        api.requests + _CONSUMER_READS + preflight_requests + dispatch_requests + remaining_requests
        > ceiling
        or clock >= dispatch_by
    ):
        if observation is not None:
            observation.deferral = "budget"
        raise recovery.AccountingPreclaimDeferred(
            "native retry lacks complete preparation and final headroom"
        )

    with retry_routes.scoped_proof_window(api, dispatch_by):
        writer = retry_prefix.bind_consumer(api, epoch, scope, deadline=dispatch_by)
        proposal = retry_prefix.Proposal.from_proof(initial)
        with _phase(api, preflight_requests, dispatch_by):
            retry_prefix.preflight(api, epoch, writer, proposal, deadline=dispatch_by)
    nonce = token_hex(32)
    intent = retry_prefix.encode_intent(writer, proposal, nonce)
    with _C_DISPATCH_LOCK:
        slot = writer.scope.slot
        _require(slot not in _C_DISPATCHED, "native C/1 preparation was already attempted")
        _require(len(_C_DISPATCHED) < 64, "native C/1 dispatch inventory reached its bound")
        _C_DISPATCHED.add(slot)
    with core._native_effect_request(api, dispatch_by, intent=intent):
        selected = api._dispatch_retry_preparation(
            intent,
            caller=caller,
            implementation=scope.implementation,
            deadline=dispatch_by,
            reserve_requests=remaining_requests,
            **({"source_proof": source_proof} if source_proof is not None else {}),
        )

    if observation is not None:
        observation.preparation_run = selected

    poll_start = time.monotonic()
    poll_end = min(stop - after_poll_seconds, poll_start + preparation_wait.seconds)
    reply_margin = min(core.MAX_API_SOCKET_SECONDS, (poll_end - poll_start) / 3)
    last_poll = poll_end - reply_margin
    with retry_routes.scoped_proof_window(api, poll_end):
        for count in range(preparation_wait.requests):
            due = (
                last_poll
                if preparation_wait.requests == 1
                else poll_start + (last_poll - poll_start) * count / (preparation_wait.requests - 1)
            )
            delay = due - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            status = api.get(f"actions/runs/{selected}")
            _require(
                type(status.get("id")) is int
                and status["id"] == selected
                and type(status.get("workflow_id")) is int
                and status["workflow_id"] == epoch.preparation.workflow_id
                and type(status.get("run_attempt")) is int
                and status["run_attempt"] == 1
                and status.get("event") == "workflow_dispatch"
                and status.get("head_sha") == caller,
                "dispatched preparation identity changed",
            )
            if status.get("status") == "completed":
                _require(
                    status.get("conclusion") == "success", "native preparation did not succeed"
                )
                break
            _require(
                status.get("status") in {"queued", "requested", "waiting", "pending", "in_progress"}
                and "conclusion" in status
                and status["conclusion"] is None,
                "native preparation has an unsupported status",
            )
        else:
            raise recovery.RecoveryRefused(
                "native preparation did not complete inside its paid window"
            )

    with retry_routes.scoped_proof_window(api, stop):
        authorize_by = stop - reproof_cost.seconds - cutoff_seconds
        with _phase(api, final_source_requests + authorization_reads, authorize_by):
            if source_proof is None:
                recovery.native_final_reader_closure(api, scope.implementation, caller)
            else:
                try:
                    recovery.native_final_reader_closure(
                        api, scope.implementation, caller, source_proof=source_proof
                    )
                finally:
                    source_proof.close()
            permit = retry_prefix.authorize(
                api, epoch, selected, writer, initial, nonce=nonce, deadline=stop
            )
        # The archive is the debit. The listener output is only a mirror.
        if observation is not None:
            observation.charged = True
        record_charge(initial.binding)
        reprove_by = stop - cutoff_seconds
        with _phase(api, reproof_cost.requests, reprove_by):
            final = reprove()
            _require(final == initial, "native retry proof changed after debit")
        with _phase(api, _CONSUMER_READS + _FINAL_EFFECT_REQUESTS, stop):
            checked = retry_prefix.bind_consumer(api, epoch, scope, deadline=stop)
            _require(writer == checked, "native retry active consumer changed before its opener")
            original_run = initial.binding.original_run
            latest = api.get(f"actions/runs/{original_run}")
            _require(
                retry_routes.attempt_digest(latest) == initial.original_attempt_digest,
                "native retry original attempt changed at the last read",
            )
            expires_at = min(
                permit.expires_at,
                authority_expires,
                datetime.now(UTC) + timedelta(seconds=stop - time.monotonic()),
            )
            with core._native_effect_request(api, stop, original_run=original_run):
                post = api.scoped_retry_post(
                    original_run, lambda: permit.consume(api, final, latest)
                )
                post(expires_at)


_APPROVAL_PATH = "automation/data/retry-native-approval.json"
_PREPARATION_WAIT = accounting.Cost(4, 100.0)
_AUTHORIZATION_SECONDS = 55.0
_CUTOFF_SECONDS = 30.0


def _approval(api: core.GitHub, caller: str) -> retry_native_policy.PolicyApproval | None:
    """Read the exact reviewed approval selected by the signed C caller."""
    from . import retry_native_policy

    commit = api.get(f"git/commits/{caller}")
    verification = commit.get("verification")
    _require(
        commit.get("sha") == caller
        and isinstance(verification, dict)
        and verification.get("verified") is True
        and verification.get("reason") == "valid",
        "native policy approval is outside the verified caller",
    )
    tree_sha = core.revision(commit.get("tree", {}).get("sha"))
    modes: dict[str, str] = {}
    files = recovery.inventory(api, tree_sha, modes=modes)
    if _APPROVAL_PATH not in files:
        return None
    _require(modes.get(_APPROVAL_PATH) == "100644", "native policy approval is not a regular file")
    raw = recovery.required_file(api, _APPROVAL_PATH, caller, files)
    _require(0 < len(raw) <= 1024, "native policy approval exceeds its exact bound")
    try:
        row = json.loads(raw.decode("utf-8"), object_pairs_hook=recovery.unique_object)
    except (ValueError, RecursionError):
        raise recovery.RecoveryRefused("native policy approval is malformed") from None
    _require(
        isinstance(row, dict)
        and row.keys() == {"schema", "owner_evidence", "source_inventory", "record"}
        and row["schema"] == "boxferry.native-retry-approval.v1"
        and all(
            accounting_digest(row[key]) for key in ("owner_evidence", "source_inventory", "record")
        ),
        "native policy approval does not bind the exact reviewed policy",
    )
    return retry_native_policy.PolicyApproval(
        owner_evidence_sha256=row["owner_evidence"],
        source_inventory_sha256=row["source_inventory"],
        record_sha256=row["record"],
    )


def _authenticated_history(
    context: recovery.ServiceContext,
) -> retry_native_ordinary.AuthenticatedHistory:
    """Keep live verified predecessor denials and separately enumerate unresolved identities."""
    from . import retry_native_ordinary, retry_subject

    previous = context.previous
    _require(isinstance(previous, dict), "native retry has no authenticated predecessor")
    assert previous is not None
    prior = previous.get("recovery_frontier")
    _require(isinstance(prior, dict), "native retry has no inherited authority boundary")
    assert isinstance(prior, dict)
    slots: set[str] = set()
    for frontier in (prior, context.frontier):
        _require(
            not any(
                frontier.get(key)
                for key in (
                    "pending_overflow",
                    "observation_gap_overflow",
                    "observation_metadata_since",
                )
            ),
            "native retry cannot price unidentified historical writer coverage",
        )
        slots.update(f"gap:{run}" for run in frontier.get("observation_gaps", []))
        slots.update(
            f"pending:{row['run_id']}:{row['run_attempt']}"
            for row in frontier.get("pending", [])
            if (row["run_id"], row["run_attempt"]) != (context.run_id, context.attempt)
        )
    restrictions: dict[str, retry_subject.Restriction] = {}
    for head, run in previous.get("reruns", {}).items():
        key = retry_routes._digest("previous-rerun", head, run)
        aliases = frozenset(
            (
                retry_subject.Alias(retry_subject.AliasKind.TESTED, head),
                retry_subject.Alias(retry_subject.AliasKind.RUN, str(run)),
            )
        )
        restrictions[key] = retry_subject.Restriction(
            key, retry_subject.RestrictionKind.DENIAL, aliases
        )
    for run in set(previous.get("ordinary_subjects", {}).values()):
        key = retry_routes._digest("previous-ordinary", run)
        aliases = frozenset((retry_subject.Alias(retry_subject.AliasKind.RUN, str(run)),))
        restrictions[key] = retry_subject.Restriction(
            key, retry_subject.RestrictionKind.DENIAL, aliases
        )
    for record in previous.get("recoveries", {}).values():
        key = retry_routes._digest("previous-recovery", record)
        aliases = {
            retry_subject.Alias(retry_subject.AliasKind.RUN, str(record["original_run_id"])),
            retry_subject.Alias(retry_subject.AliasKind.HEAD, record["source_head_sha"]),
        }
        if "pull_request" in record:
            aliases.add(
                retry_subject.Alias(retry_subject.AliasKind.PR, str(record["pull_request"]))
            )
        if "hinted_candidate_sha" in record:
            aliases.add(
                retry_subject.Alias(retry_subject.AliasKind.TESTED, record["hinted_candidate_sha"])
            )
        restrictions[key] = retry_subject.Restriction(
            key, retry_subject.RestrictionKind.DENIAL, frozenset(aliases)
        )
    return retry_native_ordinary.AuthenticatedHistory(
        tuple(restrictions.values()), frozenset(slots)
    )


def ordinary_visit(
    api: core.GitHub,
    context: recovery.ServiceContext,
    original: core.Candidate,
    receipt: core.VerifiedCandidateReceipt,
    caller: str,
    implementation: str,
    record_charge: Callable[[accounting.Binding], None],
    require_unspent: Callable[[accounting.Binding], None],
) -> None:
    from . import retry_native_ordinary, retry_prepare, retry_subject

    deadline = api.deadline
    try:
        with retry_routes.scoped_proof_window(api, deadline):
            epoch = retry_prepare.load_epoch(
                api, caller, implementation, inventory=context.native_caller_inventory
            )
            approval = _approval(api, caller)
            try:
                history = _authenticated_history(context)
            except recovery.RecoveryRefused:
                if (observation := core._native_retry_observation(api)) is not None:
                    observation.deferral = "history"
                raise
            ready = retry_native_ordinary.prepare_ordinary(
                api,
                context,
                original,
                receipt,
                epoch,
                approval=approval,
                history=history,
                deadline=deadline,
            )
            require_unspent(ready.initial.binding)

        def reprove() -> retry_routes.RouteProof:
            current = ready.reprove()
            require_unspent(current.binding)
            return current

        charge_and_retry(
            api,
            ready.epoch,
            ready.initial,
            reprove,
            record_charge,
            caller=caller,
            deadline=deadline,
            authority_expires=ready.authority_expires,
            reproof_cost=ready.reproof_cost,
            preparation_wait=_PREPARATION_WAIT,
            authorize_seconds=_AUTHORIZATION_SECONDS,
            cutoff_seconds=_CUTOFF_SECONDS,
        )
    except (accounting.Refused, retry_subject.Refused) as error:
        if isinstance(error, retry_subject.Refused):
            if (observation := core._native_retry_observation(api)) is not None:
                observation.deferral = "subject"
        raise recovery.RecoveryRefused(str(error)) from error


def retained_visit(
    api: core.GitHub,
    context: recovery.ServiceContext,
    number: int,
    implementation: str,
    now: datetime,
    dependency_state: dict[str, Any],
    record_charge: Callable[[accounting.Binding], None],
    *,
    caller: str,
    preparation_run: int | None,
    source_proof: recovery.NativeSourceProof,
) -> tuple[dict[str, Any], retry_native_retained.Publication | None]:
    from . import retry_native_retained, retry_subject

    deadline = api.deadline
    reuse_source = False
    try:
        try:
            result = retry_native_retained.prepared_retained_visit(
                api,
                context,
                number,
                implementation,
                now,
                dependency_state,
                caller=caller,
                deadline=deadline,
                preparation_run=preparation_run,
                source_proof=source_proof,
            )
            reuse_source = (
                isinstance(result, retry_native_retained.RetainedRetry)
                and result.reuse_source_proof
            )
        finally:
            if not reuse_source:
                source_proof.close()
        if not isinstance(result, retry_native_retained.RetainedRetry):
            return dependency_state, result

        def reprove() -> retry_routes.RouteProof:
            return result.reprove()

        charge_and_retry(
            api,
            result.epoch,
            result.initial,
            reprove,
            record_charge,
            caller=caller,
            deadline=deadline,
            authority_expires=result.authority_expires,
            reproof_cost=result.reproof_cost,
            preparation_wait=_PREPARATION_WAIT,
            authorize_seconds=_AUTHORIZATION_SECONDS,
            cutoff_seconds=_CUTOFF_SECONDS,
            **({"source_proof": source_proof} if reuse_source else {}),
        )
        return result.dependency_state, None
    except (accounting.Refused, retry_subject.Refused) as error:
        if isinstance(error, retry_subject.Refused):
            if (observation := core._native_retry_observation(api)) is not None:
                observation.deferral = "subject"
        raise recovery.RecoveryRefused(str(error)) from error
    finally:
        if reuse_source:
            source_proof.close()
