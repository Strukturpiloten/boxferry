"""Build the scoped host's expected approval from installed, caller-free ports."""

from __future__ import annotations

import hashlib
import json
import math
import os
import secrets
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from hmac import digest
from types import MethodType
from typing import Any

from . import (
    admission_job,
    recovery,
    retained_quote,
    retry_cutover,
    retry_routes,
    retry_selection,
    retry_subject,
)
from . import eligibility as core
from . import retry_accounting as ledger
from . import retry_subject_selection as subject
from .eligibility_state import scoped_report_digest
from .retry_ledger_records import require
from .retry_ledger_scoped import Bound, Selection
from .retry_ledger_scoped_bridge import (
    ApprovedSelection,
    ColdRetainedVisit,
    LocalScope,
    Principal,
    RetainedExecutionOwner,
    RetainedScope,
    RetainedSuccessorAuthority,
    _RetainedExpectation,
    _visit_owner,
)
from .scoped_preparation import (
    CompletedObservation,
    Stage,
    WriterEvidence,
    _matches_historical,
    read_observation,
)

type PolicyInput = tuple[str, str, bytes]


@dataclass(frozen=True)
class LeafAuthority:
    """Current ordered admission facts from the protected controller."""

    writer: ledger.Writer
    invocation: str
    generation: str
    minimum: ledger.Checkpoint
    history_proof: str
    deadline: datetime
    expires_at: datetime


@dataclass(frozen=True)
class OrdinaryEvidence:
    candidate: core.Candidate
    original_run: dict[str, Any]
    receipt: core.VerifiedCandidateReceipt
    protection: tuple[list[dict[str, Any]], str]


@dataclass(frozen=True)
class RetainedEvidence:
    writer: WriterEvidence
    pull: dict[str, Any]
    protection: dict[str, Any]


@dataclass(frozen=True)
class ApprovalInputs:
    """A single authenticated current view for the supplied challenge."""

    challenge: str
    issue_deadline: float
    record: subject.ScopedSubjectRecord
    live: subject.VerifiedLiveSubject
    leaf: LeafAuthority
    policy: PolicyInput
    evidence: OrdinaryEvidence | RetainedEvidence


@dataclass(frozen=True)
class ApprovalPorts:
    read: Callable[[str, retry_routes.RequestMeter, float], ApprovalInputs | None]
    # The same-process receiver owns this object. This port cannot perform I/O.
    receiver: Callable[[], recovery.ServiceContext | None]


@dataclass(frozen=True)
class _Receipt:
    publisher: tuple[object, ...]
    archive: admission_job.ReceiptArchiveIdentity


class ApprovalSource:
    """Inactive until a trusted host installs both protected sources."""

    def __init__(self, ports: ApprovalPorts, *, issue_deadline: float, cost: ledger.Cost) -> None:
        require(
            type(issue_deadline) is float
            and math.isfinite(issue_deadline)
            and type(cost) is ledger.Cost
            and cost.requests == 1
            and cost.seconds <= retry_subject.MAX_READ_SECONDS,
            "approval requires an exact deadline and one bounded protected read",
        )
        self.__ports, self.__deadline, self.__cost = ports, issue_deadline, cost
        self.__pid = os.getpid()

    @property
    def issue_deadline(self) -> float:
        return self.__deadline

    def stage_retained_successor(
        self,
        authority: RetainedSuccessorAuthority,
        owner: RetainedExecutionOwner,
        principal: Principal,
        api: core.GitHub,
        live_base: str,
        preparation: ledger.RunScope,
        *,
        approve_cold: Callable[[ColdRetainedVisit], bool] | None = None,
    ) -> None:
        """Stage W using the installed facts reader and the protected stock receiver slot."""
        receiver = self.__ports.receiver
        require(
            type(self) is ApprovalSource
            and type(authority) is RetainedSuccessorAuthority
            and type(receiver) is MethodType
            and receiver.__self__ is authority
            and receiver.__func__ is RetainedSuccessorAuthority.receiver
            and os.getpid() == self.__pid
            and type(principal) is Principal
            and type(principal.scope) is LocalScope
            and type(principal.scope.proposer) is ledger.Writer
            and type(principal.scope.retained) is RetainedScope
            and principal.scope.deadline == self.issue_deadline
            and time.monotonic() < self.issue_deadline
            and type(api) is core.GitHub
            and api.repository == principal.scope.proposer.scope.repository
            and type(preparation) is ledger.RunScope
            and api.repository == preparation.repository
            and retry_subject._sha(live_base)
            and principal.scope.proposer.scope.caller_sha == live_base
            and principal.scope.retained.publisher.caller_sha == live_base
            and (approve_cold is None or approve_cold is retained_quote.approve_cold_retained),
            "protected retained staging lacks its exact writer, transport, or approval source",
        )
        # Query the installed owner before entering the slot order.
        binding = getattr(owner, "retained_allocation", None)
        require(callable(binding), "retained owner lacks an ordered withdrawal allocation")
        assert callable(binding)
        allocation = binding(principal)
        key = secrets.token_bytes(32)
        authority._stage(
            _RetainedExpectation(
                authority,
                self,
                owner,
                principal,
                api,
                live_base,
                preparation,
                self.authenticate,
                approve_cold,
                _visit_owner(),
                key,
                digest(key, f"Bearer {api.token}".encode(), "sha256"),
            ),
            allocation,
        )

    def authenticate(
        self, challenge: str, meter: retry_routes.RequestMeter, /
    ) -> ApprovedSelection | None:
        headroom = meter.require_headroom
        require(
            os.getpid() == self.__pid
            and retry_subject._sha(challenge, 64)
            and headroom is not None
            and time.monotonic() + self.__cost.seconds < self.issue_deadline,
            "approval lacks the live challenge, deadline or metered headroom",
        )
        assert headroom is not None
        headroom(self.__cost)
        window = Bound(self.__cost.requests, self.__cost.seconds).within(meter)
        context = self.__ports.receiver()
        if context is None:
            return None
        hops = 0

        def charge() -> float:
            nonlocal hops
            timeout = window.charge()
            hops += 1
            return timeout

        before = time.monotonic()
        try:
            facts = self.__ports.read(
                challenge,
                retry_routes.RequestMeter(charge, window.check_deadline),
                self.issue_deadline,
            )
        except OSError as error:
            raise recovery.AccountingPreclaimDeferred(
                "independent selection read unavailable"
            ) from error
        window.check_deadline()
        if facts is None:
            return None
        require(
            hops == 1
            and type(facts) is ApprovalInputs
            and type(context) is recovery.ServiceContext
            and retry_subject._sha(facts.challenge, 64)
            and facts.challenge == challenge
            and type(facts.issue_deadline) is float
            and facts.issue_deadline == self.issue_deadline,
            "protected selection challenge or issue deadline differs",
        )
        try:
            approved = _build(facts, context, challenge, before)
        except (ledger.Refused, retry_subject.Refused, recovery.RecoveryRefused):
            raise
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ledger.Refused("malformed protected approval facts") from error
        window.check_deadline()
        require(
            self.__ports.receiver() is context
            and subject.live_deadline(approved.grant) == self.issue_deadline
            and datetime.now(UTC) < approved.selection.admission.deadline,
            "selection receiver moved or approval expired before return",
        )
        retry_selection.require_subject_settlement(
            context,
            approved.grant.subject_boundary,
            approved.grant.writer.scope,
            prior=approved.grant.settlement,
        )
        window.check_deadline()
        return approved


def _receipt(
    receipt: core.VerifiedCandidateReceipt,
    catalog: retry_subject.ProtectedCatalog,
    live: subject.VerifiedLiveSubject,
    now: datetime,
) -> _Receipt:
    require(type(receipt) is core.VerifiedCandidateReceipt, "expected exact completed receipt")
    identity, metadata, artifact = (
        receipt.publisher_identity,
        receipt.enrolled_metadata,
        receipt.artifact_identity,
    )
    require(
        type(identity) is tuple
        and len(identity) == 12
        and type(metadata) is tuple
        and len(metadata) == 2
        and type(artifact) is tuple
        and len(artifact) == 3,
        "receipt lacks exact publisher and archive identities",
    )
    assert identity is not None and metadata is not None and artifact is not None
    publisher, archive = metadata
    require(
        type(publisher) is tuple
        and len(publisher) == len(admission_job.PUBLISHER_FIELDS)
        and type(archive) is tuple
        and len(archive) == 7
        and archive[:3] == artifact,
        "receipt archive metadata differs",
    )
    assert isinstance(publisher, tuple) and isinstance(archive, tuple)
    run = dict(zip(admission_job.PUBLISHER_FIELDS, publisher, strict=True))
    birth, writer = catalog.subject, live.writer.scope
    observed = receipt.observed_at
    if type(observed) is not datetime:
        raise ledger.Refused("receipt lacks an exact observation instant")
    require(
        core.receipt_publisher_identity(run) == identity
        and identity[:4] == (receipt.run_id, 1, writer.workflow_id, core.WORKFLOW_PATH)
        and writer.workflow_id == admission_job.LISTENER_ID
        and run["name"] == admission_job.LISTENER_NAME
        and all(retry_subject._id(run[key]) for key in ("run_number", "check_suite_id"))
        and identity[5] == "main"
        and identity[6] in core.ALLOWED_EVENTS
        and identity[9:] == (catalog.ordinary.reader, birth.repository, birth.repository_id)
        and (run["status"], run["conclusion"]) == ("completed", "success")
        and run["head_repository"] == run["repository"]
        and retry_subject._sha(identity[4])
        and retry_subject._id(receipt.run_id)
        and type(receipt.run_attempt) is int
        and receipt.run_attempt == 1
        and receipt.run_id < writer.run
        and type(receipt.artifact_id) is int
        and retry_subject._id(receipt.artifact_id)
        and artifact[0] == receipt.artifact_id
        and type(artifact[1]) is int
        and 0 < artifact[1] <= core.MAX_STATE_BYTES
        and type(artifact[2]) is str
        and artifact[2].startswith("sha256:")
        and retry_subject._sha(artifact[2][7:], 64)
        and all(retry_subject._utc(value) for value in archive[3:])
        and retry_subject._utc(observed),
        "receipt reader, provider registration, chronology or archive differs",
    )
    opened, completed = core.utc(run["created_at"]), core.utc(run["updated_at"])
    started, created, updated, expires = archive[3:]
    require(
        live.original_created_at
        <= opened
        <= started
        <= created
        <= updated
        <= completed
        < live.writer_created_at
        and started <= observed
        and observed.replace(microsecond=0) <= created
        and completed <= now < expires
        and core.utc(run["run_started_at"]) == started,
        "receipt is stale or outside the earlier publisher interval",
    )
    page = receipt.status_page
    require(type(page) is tuple and 0 < len(page) <= 100, "receipt lacks a complete status page")
    assert page is not None
    require(
        all(
            type(row) is core.StatusIdentity
            and retry_subject._id(row.identifier)
            and retry_subject._utc(row.created_at)
            for row in page
        ),
        "invalid receipt status identity",
    )
    context = core.admission_status_name(catalog.ordinary.reader, "pull_request", birth.pr)
    core.require_admission_status_spelling(page, context)
    status = next((row for row in page if row.context == context), None)
    require(
        status is not None
        and status.state == "success"
        and status.creator == "github-actions[bot]"
        and status.target == f"https://github.com/{birth.repository}/actions/runs/{receipt.run_id}"
        and retry_subject._utc(status.created_at)
        and started <= status.created_at.replace(microsecond=0) <= completed,
        "receipt does not bind the authenticated PR status and publisher",
    )
    return _Receipt(publisher, archive)


def _archive_at(raw: bytes, entry: CompletedObservation) -> dict[str, Any]:
    require(
        type(raw) is bytes
        and 0 < len(raw) <= core.MAX_STATE_BYTES + 65536
        and hashlib.sha256(raw).hexdigest() == entry.archive_digest,
        "protected S/R bytes differ from authenticated archive digests",
    )
    payload = core.decode_artifact(raw)
    require(
        read_observation(payload) == entry.observation, "protected S/R archive observation differs"
    )
    return payload


def _retained(
    evidence: RetainedEvidence,
    record: subject.ScopedSubjectRecord,
    live: subject.VerifiedLiveSubject,
    now: datetime,
    excluded: tuple[str, ...],
) -> tuple[core.Candidate, dict[str, Any], ledger.ReceiptBinding, str, datetime]:
    birth = record.catalog.subject
    data = evidence.writer
    require(
        type(data) is WriterEvidence and type(evidence.protection) is dict,
        "retained approval lacks independently verified S/R inputs",
    )
    preparation = live.preparation
    require(type(preparation) is subject.ScopedPreparationProof, "retained preparation unavailable")
    assert preparation is not None
    commitment = data.commitment
    earlier, later = commitment.preparation, commitment.historical
    prepared, historical = earlier.observation, later.observation
    retained = data.retained
    receipt = data.receipt
    snapshot = _receipt(receipt, record.catalog, live, now)
    binding = historical.binding
    pull = evidence.pull
    identity = core.pr_identity(pull, birth.repository, birth.pr, expected_target="main")
    ref = recovery.renovate_source_ref(pull, birth.repository, identity)
    title = pull.get("title")
    require(
        ref == birth.ref
        and pull.get("node_id") == birth.node
        and identity[1:3] == (birth.tested, birth.head)
        and type(title) is str
        and 0 < len(title) <= 512,
        "retained PR lacks its exact current ownership and identity",
    )
    pr_identity = hashlib.sha256(
        json.dumps([identity, title, ref], separators=(",", ":")).encode()
    ).hexdigest()
    restrictions = sorted(
        (
            row.key,
            row.kind.value,
            sorted((alias.kind.value, alias.value) for alias in row.aliases),
            row.selector_inventory,
        )
        for row in live.birth.restrictions
    )
    history = retry_routes._digest(
        record.catalog.revision,
        record.catalog.writer_inventory,
        record.catalog.route_baseline,
        restrictions,
        excluded,
        live.ancestry,
    )
    require(
        data.writer == live.writer.scope
        and prepared.stage is Stage.PREPARATION
        and historical.stage is Stage.HISTORICAL
        and prepared.binding == binding
        and (binding.birth, binding.record, binding.cutover, binding.generation, binding.lineage)
        == (
            birth,
            record.digest,
            live.subject_boundary.cutover,
            record.catalog.generation,
            record.lineage,
        )
        and binding.target == retained.target == live.live_base == data.writer.caller_sha
        and binding.pr_identity == retained.identity == pr_identity
        and binding.history == history
        and binding.protection == retry_routes._digest(evidence.protection)
        and preparation.archive == earlier.archive_digest
        and preparation.prepared_at == prepared.observed_at
        and preparation.publisher_completed_at == earlier.completed
        and preparation.publisher == prepared.publisher
        and preparation.preparation_entry == commitment.preparation_entry
        and preparation.prepared == commitment.digest
        and historical.preparation == earlier.commitment
        and live.original_created_at
        <= earlier.created
        <= earlier.started
        <= prepared.observed_at
        <= earlier.completed
        < later.started
        <= historical.observed_at
        <= later.completed
        < live.writer_created_at
        and earlier.observation.publisher.run < receipt.run_id < data.writer.run
        and historical.publisher.run == receipt.run_id
        and historical.publisher.attempt == receipt.run_attempt
        and subject._scope(historical.publisher, birth)
        and historical.publisher.workflow_id == live.writer.scope.workflow_id
        and historical.publisher.implementation == record.catalog.ordinary.reader
        and historical.publisher.caller_sha == snapshot.publisher[8]
        and later.archive_id == receipt.artifact_id
        and snapshot.archive[2] == "sha256:" + later.archive_digest
        and later.started == snapshot.archive[3]
        and later.created == core.utc(snapshot.publisher[13])
        and later.completed == core.utc(snapshot.publisher[15])
        and historical.observed_at == receipt.observed_at
        and historical.report == scoped_report_digest(receipt.report)
        and data.historical_archive_expires_at == snapshot.archive[-1]
        and retry_subject._utc(data.historical_archive_expires_at)
        and _matches_historical(receipt.report, birth, record.catalog.ordinary.reader),
        "retained S/R, durable preparation, historic receipt or current route differs",
    )
    _archive_at(data.preparation_archive, earlier)
    archive = _archive_at(data.historical_archive, later)
    require(
        archive["reports"][birth.tested] == receipt.report, "R archive report differs from receipt"
    )
    return (
        retained.historical,
        data.original_run,
        ledger.ReceiptBinding.from_receipt(
            live.subject_boundary.original,
            record.catalog.ordinary.reader,
            receipt,
            commitment.digest,
        ),
        binding.original_attempt,
        data.historical_archive_expires_at,
    )


def _ordinary(
    evidence: OrdinaryEvidence,
    record: subject.ScopedSubjectRecord,
    live: subject.VerifiedLiveSubject,
    now: datetime,
) -> tuple[ledger.ReceiptBinding, str, datetime]:
    receipt, original = evidence.receipt, evidence.candidate
    snapshot = _receipt(receipt, record.catalog, live, now)
    require(
        live.protection_proof == retry_routes._digest(evidence.protection)
        and recovery.report_matches(receipt.report, original)
        and core.admission_report_context(receipt.report)
        == core.admission_status_name(
            record.catalog.ordinary.reader, "pull_request", original.number
        )
        and not {"ordinary_receipt_context", "evidence_kind", "fresh_binding"}
        & receipt.report.keys()
        and not receipt.report.get("protected_queue_required"),
        "ordinary protection, original graph or receipt role differs",
    )
    digest = retry_routes._digest(
        receipt.publisher_identity,
        receipt.artifact_identity,
        snapshot.publisher,
        tuple(value.isoformat() for value in snapshot.archive[3:]),
        [
            (
                row.identifier,
                row.context,
                row.state,
                row.target,
                row.creator,
                row.created_at.isoformat(),
            )
            for row in receipt.status_page or ()
        ],
    )
    return (
        ledger.ReceiptBinding.from_receipt(
            ledger.Graph.from_candidate(original), record.catalog.ordinary.reader, receipt, digest
        ),
        retry_routes._digest(asdict(original), None, live.live_base),
        snapshot.archive[-1],
    )


def _build(
    facts: ApprovalInputs,
    context: recovery.ServiceContext,
    challenge: str,
    before: float,
) -> ApprovedSelection:
    record, live, leaf = facts.record, facts.live, facts.leaf
    require(
        type(record) is subject.ScopedSubjectRecord
        and type(live) is subject.VerifiedLiveSubject
        and type(leaf) is LeafAuthority
        and type(record.catalog) is retry_subject.ProtectedCatalog
        and type(record.routes) is tuple
        and 0 < len(record.routes) <= 2
        and all(type(route) is ledger.Route and route in subject._ROUTES for route in record.routes)
        and len(set(record.routes)) == len(record.routes)
        and type(live.route) is ledger.Route
        and live.route in record.routes
        and type(live.writer) is ledger.Writer
        and retry_subject._sha(record.digest, 64)
        and retry_subject._sha(record.lineage, 64)
        and retry_subject._sha(live.live_base)
        and live.record == record.digest,
        "protected record or live route differs",
    )
    catalog = record.catalog
    birth = catalog.subject
    boundary = live.subject_boundary
    now = datetime.now(UTC)
    require(
        type(boundary) is retry_cutover.SubjectBoundary
        and subject._scope(live.writer.scope, birth)
        and live.writer.scope.implementation == catalog.ordinary.reader
        and live.writer.scope.run > birth.run
        and retry_subject._id(live.writer.job)
        and retry_subject._sha(live.invocation, 64)
        and live.writer == leaf.writer
        and live.invocation == leaf.invocation
        and leaf.generation == catalog.generation
        and boundary.record == record.digest
        and boundary.generation == catalog.generation
        and type(leaf.minimum) is ledger.Checkpoint
        and leaf.minimum == boundary.minimum
        and leaf.minimum.lineage == record.lineage
        and boundary.original == ledger.Graph(birth.pr, birth.head, birth.tested, birth.base)
        and (
            boundary.original_run,
            boundary.original_attempt,
            boundary.original_workflow,
            boundary.branch,
        )
        == (birth.run, birth.attempt, catalog.ordinary.registration, "main")
        and all(
            retry_subject._utc(value)
            for value in (
                leaf.deadline,
                leaf.expires_at,
                live.expires_at,
                live.original_created_at,
                live.writer_created_at,
            )
        )
        and live.original_created_at <= live.writer_created_at == context.created_at
        and leaf.deadline <= leaf.expires_at,
        "protected leaf, exact receiver boundary, or admission lease differs",
    )
    exclusion = retry_subject.verify_subject_snapshot(
        catalog,
        live.birth,
        challenge,
        extra_base=live.live_base if live.route is ledger.Route.RETAINED_ORIGINAL else None,
    )
    require(
        live.birth.opened_at <= live.original_created_at, "failed attempt predates subject birth"
    )
    subject._live_route(live, catalog, record.digest, record.lineage)
    settlement = retry_selection.require_subject_settlement(context, boundary, live.writer.scope)
    observer = context.claim_observer
    assert observer is not None
    history = subject._history_proof(record, live, exclusion.excluded_restrictions, settlement)
    require(
        history == leaf.history_proof, "controller approval differs from exact retained settlement"
    )

    policy = facts.policy
    require(
        type(policy) is tuple
        and len(policy) == 3
        and policy[0] == catalog.ordinary.reader
        and type(policy[1]) is str
        and 0 < len(policy[1]) <= 4096
        and type(policy[2]) is bytes
        and 0 < len(policy[2]) <= 65536,
        "protected original reader policy differs",
    )
    policy_digest = retry_routes._digest(policy[0], policy[1], policy[2].hex())
    retained_expiry = None
    if live.route is ledger.Route.ORDINARY:
        evidence = facts.evidence
        if type(evidence) is not OrdinaryEvidence:
            raise ledger.Refused("ordinary approval lacks ordinary receipt inputs")
        original, original_run = evidence.candidate, evidence.original_run
        receipt, graph, archive_expiry = _ordinary(evidence, record, live, now)
        protection = retry_routes._digest(evidence.protection)
        retained_attempt = None
    else:
        evidence = facts.evidence
        if type(evidence) is not RetainedEvidence:
            raise ledger.Refused("retained approval lacks protected historic inputs")
        original, original_run, receipt, retained_attempt, retained_expiry = _retained(
            evidence, record, live, now, exclusion.excluded_restrictions
        )
        graph = evidence.writer.retained.identity
        protection = retry_routes._digest(evidence.protection)
        archive_expiry = retained_expiry
    attempt = retry_routes.attempt_digest(original_run)
    require(
        original
        == core.Candidate(
            birth.base, birth.tested, birth.pr, birth.head, "renovate[bot]", "Bot", "pull_request"
        )
        and original_run["id"] == birth.run
        and original_run["workflow_id"] == catalog.ordinary.registration
        and original_run["head_sha"] == birth.head
        and original_run["path"] == retry_subject.CI_PATH
        and type(original_run["pull_requests"]) is list
        and len(original_run["pull_requests"]) == 1
        and type(original_run["pull_requests"][0]) is dict
        and type(original_run["pull_requests"][0].get("number")) is int
        and original_run["pull_requests"][0]["number"] == birth.pr
        and all(
            type(association) is dict
            and association.get("sha") == sha
            and type(association.get("repo")) is dict
            and type(association["repo"].get("id")) is int
            and association["repo"]["id"] == birth.repository_id
            for key, sha in (("base", birth.base), ("head", birth.head))
            for association in (original_run["pull_requests"][0].get(key),)
        )
        and core.utc(original_run["created_at"]) == live.original_created_at
        and all(
            type(original_run[side]) is dict
            and original_run[side].get("id") == birth.repository_id
            and original_run[side].get("full_name") == birth.repository
            for side in ("repository", "head_repository")
        )
        and attempt == live.original_attempt == live.failure_proof
        and (retained_attempt is None or retained_attempt == attempt)
        and graph == live.graph_proof
        and policy_digest == live.policy_proof
        and protection == live.protection_proof,
        "independent original attempt, graph, policy or protection differs from the live snapshot",
    )
    recovery.reader_reference(original_run, catalog.ordinary.reader)
    expires = min(live.expires_at, settlement.expires_at, observer.deadline)
    remaining = min(expires, leaf.deadline, leaf.expires_at, archive_expiry)
    require(
        leaf.deadline <= expires
        and time.monotonic()
        < facts.issue_deadline
        < min(settlement.visit_deadline, before + (remaining - now).total_seconds()),
        "common issue deadline exceeds an authenticated lease",
    )
    prepared = live.preparation
    grant = subject.ScopedSubjectGrant(
        exclusion,
        record.digest,
        history,
        record.lineage,
        live.writer,
        live.invocation,
        expires,
        facts.issue_deadline,
        facts.issue_deadline,
        live.route,
        live.live_base,
        catalog.ordinary.registration,
        catalog.ordinary.reader,
        attempt,
        attempt,
        graph,
        policy_digest,
        protection,
        prepared,
        live.original_created_at,
        live.writer_created_at,
        boundary,
        settlement,
    )
    binding = ledger.Binding(
        live.route,
        birth.run,
        birth.attempt,
        catalog.ordinary.registration,
        boundary.original,
        live.live_base,
        "main",
        None,
        (receipt,),
        attempt,
        graph,
        policy_digest,
        protection,
        history,
        None if prepared is None else prepared.prepared,
    )
    proof = retry_routes.RouteProof(
        live.writer.scope, binding, record.digest, attempt, retained_expiry
    )
    subject._check_route(grant, proof)
    admission = ledger.Admission(
        leaf.writer,
        leaf.invocation,
        binding,
        leaf.generation,
        leaf.deadline,
        leaf.expires_at,
    )
    return ApprovedSelection(
        grant, Selection(proof, admission, record.lineage, facts.issue_deadline), record, live
    )
