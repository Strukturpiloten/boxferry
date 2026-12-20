"""Read-only qualification of a prospective same-base native Cargo retry."""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from secrets import token_hex
from typing import Any

from . import eligibility as core
from . import (
    fresh_binding,
    recovery,
    retry_prefix,
    scoped_retry,
)
from . import retry_accounting as accounting
from . import retry_native_policy as policy
from . import retry_routes as routes
from . import retry_subject as subject


# 108 cold reads include one writer page, one suite page and three signed
# archives. Reserve the full census, an extra suite page, three signed log
# redirects, the pending callback and both possible topic incarnations.
def _proof_cost(writer_depth: int) -> accounting.Cost:
    routes._require(
        type(writer_depth) is int and 1 <= writer_depth <= policy.MAX_WRITER_BASES,
        "ordinary writer source depth is not independently bounded",
    )
    # The protected policy already buys P. Each other activated revision
    # and the activation parent cost a commit and tree, plus one live main read.
    requests = (
        111
        + policy.MAX_WRITER_PAGES
        + policy.PENDING_CALLBACK_REQUESTS
        + policy.TOPIC_LINEAGE_REQUESTS
        + 2 * writer_depth
        + 1
    )
    return accounting.Cost(requests, 90)


@dataclass(frozen=True, slots=True)
class AuthenticatedHistory:
    """Current stock checkpoint restrictions verified by the protected caller."""

    restrictions: tuple[subject.Restriction, ...]
    unresolved_slots: frozenset[str]


@dataclass(frozen=True, slots=True)
class PreparedOrdinary:
    initial: routes.RouteProof
    epoch: retry_prefix.Epoch
    authority_expires: datetime
    reprove: Callable[[], routes.RouteProof]
    reproof_cost: accounting.Cost


@dataclass(slots=True)
class _HistoryReader:
    protected: policy.ProtectedNativePolicy
    ordinary: scoped_retry.OrdinaryEvidence
    inherited: AuthenticatedHistory
    topic_checkpoint: dict[str, Any] | None
    expected_writer_depth: int | None
    observation: recovery.NativeObservationProof | None
    writer_depth: int | None = None
    commitment: str | None = None

    def read_history(
        self,
        api: core.GitHub,
        catalog: subject.ProtectedCatalog,
        opening: subject.NativeOpening,
        challenge: str,
        deadline: float,
    ) -> subject.VerifiedSubject:
        s, evidence = catalog.subject, self.ordinary
        routes._require(
            time.monotonic() < deadline
            and (opening.pr_id, opening.node, s.ref)
            == (evidence.pr_id, evidence.pr_node, evidence.source_ref),
            "native opening differs from the paid ordinary PR identity",
        )
        # The paired stock proof checked each exact numeric Job and Check.
        jobs = tuple(
            subject.Job(row["id"], row["id"], row["name"], row["conclusion"])
            for row in evidence.jobs
        )
        # The protected verifier must acquire lifecycle and alias coverage before
        # returning these candidate facts to the opening verifier.
        facts = subject.VerifiedSubject(
            challenge=challenge,
            catalog_revision=catalog.revision,
            generation=catalog.generation,
            subject=s,
            opened_at=opening.opened_at,
            ref_created_at=None,
            routing_since=catalog.routing_since,
            route_baseline=catalog.route_baseline,
            writer_inventory=catalog.writer_inventory,
            ordinary=catalog.ordinary,
            queue=catalog.queue,
            protection=catalog.protection,
            lifecycle=("opened",),
            queue_groups=(),
            parent_shas=(s.base, s.head),
            changed_paths=("Cargo.lock",),
            prior_aliases=(),
            attempts=(subject.Attempt(s, "pull_request", catalog.ordinary, jobs),),
            restrictions=(),
            native=subject.NativeSubjectProof(
                opening,
                subject.LegacyRouteCoverage(catalog.ordinary, frozenset(), frozenset()),
                subject.LegacyRouteCoverage(catalog.queue, frozenset(), frozenset()),
            ),
        )
        proved = policy.verify_native_history(
            api,
            self.protected,
            catalog,
            facts,
            witnessed=policy.WitnessedHistory(
                accounting.Writer(evidence.writer, evidence.writer_job),
                fresh_binding.LISTENER_JOB,
                evidence.original_attempt_digest,
                self.inherited.restrictions,
                self.inherited.unresolved_slots,
                topic_checkpoint=self.topic_checkpoint,
                observation_blob=None if self.observation is None else self.observation.blob,
                observation_checkpoint=None
                if self.observation is None
                else self.observation.checkpoint,
            ),
            expected_writer_depth=self.expected_writer_depth,
        )
        self.commitment = proved.commitment
        self.writer_depth = proved.writer_depth
        return proved.facts


def _read_proof(
    api: core.GitHub,
    context: recovery.ServiceContext,
    original: core.Candidate,
    receipt: core.VerifiedCandidateReceipt,
    epoch: retry_prefix.Epoch,
    approval: policy.PolicyApproval,
    history: AuthenticatedHistory,
    deadline: float,
    *,
    expected_writer_depth: int | None = None,
) -> tuple[routes.RouteProof, datetime, int]:
    depth_limit = (
        policy.MAX_WRITER_BASES if expected_writer_depth is None else expected_writer_depth
    )
    cost = _proof_cost(depth_limit)
    end = min(deadline, time.monotonic() + cost.seconds)
    with routes.scoped_proof_window(api, end):
        api.request_limit = min(api.request_limit, api.requests + cost.requests)
        commit = api.get(f"git/commits/{original.base}")
        pointer = commit.get("tree")
        if type(pointer) is not dict:
            raise recovery.RecoveryRefused("protected native source lacks its exact tree")
        tree_id = core.revision(pointer.get("sha"))
        tree = api.get(f"git/trees/{tree_id}?recursive=1")
        protected = policy.read_native_policy(
            api, base=original.base, approval=approval, commit=commit, tree=tree
        )
        expires = min(epoch.expires_at, protected.expires)
        now = datetime.now(UTC)
        routes._require(
            epoch.opens_at <= context.created_at <= now < expires,
            "native owner or epoch window is unavailable",
        )
        policy.require_epoch(
            protected, tree, created_at=context.created_at, now=now, expected=epoch
        )
        with api.proof_window(
            min(api.deadline, end, time.monotonic() + (expires - datetime.now(UTC)).total_seconds())
        ):
            # Both passes start with empty positive Git objects. Only immutable
            # ancestry and tree-backed contents are reused inside one pass.
            with core._ordinary_immutable_scope(api, True), scoped_retry.reader_scope(api):
                objects = api._ordinary_objects
                assert objects is not None
                objects.selected_original = original
                with core._ordinary_ancestry_scope(api, original.number):
                    evidence = scoped_retry.authenticate_ordinary(
                        api,
                        context,
                        original,
                        receipt,
                        epoch.implementation,
                        epoch.default_branch,
                        batch_reader=True,
                    )
            routes._require(
                evidence.protection_digest == protected.opening.protection
                and (
                    evidence.writer.repository,
                    evidence.repository_id,
                    evidence.writer.workflow,
                    evidence.writer.workflow_id,
                    evidence.writer.caller_sha,
                    evidence.writer.implementation,
                    evidence.writer.attempt,
                )
                == (
                    epoch.repository,
                    epoch.repository_id,
                    epoch.consumer.path,
                    epoch.consumer.workflow_id,
                    original.base,
                    epoch.implementation,
                    1,
                ),
                "native C identity or protected branch rules changed",
            )
            current = api.get(f"actions/runs/{evidence.writer.run}")
            history_reader = _HistoryReader(
                protected,
                evidence,
                history,
                context.previous,
                expected_writer_depth,
                recovery.native_observation_proof(
                    api, context, original.base, epoch.implementation
                ),
            )
            native = subject.acquire_native_subject(
                api,
                protected.opening,
                context,
                current,
                original,
                evidence.original_run,
                (evidence.run, evidence.jobs),
                history_reader,
                token_hex(32),
                api.deadline,
            )
            api.check_deadline()
            routes._require(
                history_reader.commitment is not None
                and history_reader.writer_depth is not None
                and datetime.now(UTC) < expires,
                "native owner history is unavailable or expired",
            )
    binding = accounting.Binding(
        route=accounting.Route.ORDINARY,
        original_run=evidence.original_run,
        original_attempt=1,
        original_workflow_id=evidence.original_workflow_id,
        original=accounting.Graph.from_candidate(original),
        live_base=original.base,
        target_branch=epoch.default_branch,
        live=None,
        receipts=(evidence.receipt,),
        failure_proof=evidence.original_attempt_digest,
        graph_proof=routes._digest(
            evidence.graph_digest, evidence.jobs_digest, evidence.writer_job, evidence.hint_digest
        ),
        policy_proof=routes._digest(evidence.policy_digest, protected.record, epoch.digest),
        protection_proof=evidence.protection_digest,
        history_proof=routes._digest(
            native.commitment,
            history_reader.commitment,
            evidence.waited_until.isoformat(),
            evidence.mature_at.isoformat(),
        ),
    )
    assert history_reader.writer_depth is not None
    return (
        routes.RouteProof(
            evidence.writer, binding, protected.opening.cutover, binding.failure_proof
        ),
        expires,
        history_reader.writer_depth,
    )


def prepare_ordinary(
    api: core.GitHub,
    context: recovery.ServiceContext,
    original: core.Candidate,
    receipt: core.VerifiedCandidateReceipt,
    epoch: retry_prefix.Epoch,
    *,
    approval: policy.PolicyApproval | None,
    history: AuthenticatedHistory | None,
    deadline: float,
) -> PreparedOrdinary:
    """Qualify the currently published ordinary result and bind one fresh same-client reproof."""
    if (
        type(approval) is not policy.PolicyApproval
        or approval.record_sha256 is None
        or type(history) is not AuthenticatedHistory
    ):
        raise recovery.RecoveryRefused("protected native owner policy or checkpoint is unavailable")
    work = api._scheduled_work
    routes._require(
        type(epoch) is retry_prefix.Epoch
        and epoch.repository == api.repository == policy.REPO
        and type(deadline) is float
        and math.isfinite(deadline)
        and work is not None
        and not work.deferred
        and context.retry_accounting is None
        and context.can_effect is False
        and context.can_prepare is False
        and type(context.run_id) is int
        and type(context.attempt) is int
        and context.attempt == 1,
        "native ordinary admission requires the protected scheduled C/1 visit",
    )
    initial, expires, writer_depth = _read_proof(
        api, context, original, receipt, epoch, approval, history, deadline
    )
    final_cost = _proof_cost(writer_depth)
    used = False

    def reprove() -> routes.RouteProof:
        nonlocal used
        routes._require(not used, "native ordinary final proof is already consumed")
        used = True
        routes._require(api._scheduled_work is work, "native ordinary scheduled visit ended")
        proof, current_expires, current_depth = _read_proof(
            api,
            context,
            original,
            receipt,
            epoch,
            approval,
            history,
            deadline,
            expected_writer_depth=writer_depth,
        )
        routes._require(
            proof == initial and current_expires == expires and current_depth == writer_depth,
            "native ordinary proof or owner window changed after preparation",
        )
        return proof

    return PreparedOrdinary(initial, epoch, expires, reprove, final_cost)
