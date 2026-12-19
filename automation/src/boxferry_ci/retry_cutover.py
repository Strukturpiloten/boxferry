"""Read a protected, bounded transition between dependency effect writers."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Never, Protocol
from urllib.parse import quote

from . import eligibility as core
from . import recovery
from .eligibility_state import (
    MAX_OBSERVATION_GAPS,
    MAX_PENDING,
    accounting_digest,
    bound_accounting_pending,
)

if TYPE_CHECKING:
    from . import retry_accounting as accounting
    from . import retry_routes

PATH = ".github/dependency-eligibility-cutover.json"
MAX_RECORD_BYTES = 16_384
WORKFLOW_RUNS = "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
LEGACY_ANCHORS = frozenset(
    {
        "79833af33f6bd48c8989ab36c3353b26c7005995",
        "0aece357141870375bb872d5fd258a4e12961850",
    }
)
WRITER_FILES = frozenset(
    {
        ".github/workflows/shared-dependency-eligibility.yml",
        ".github/actions/shared-python/action.yml",
        "automation/pyproject.toml",
        "automation/uv.lock",
        "automation/uv-artifacts.json",
        "automation/src/boxferry_ci/retry_cutover.py",
        "automation/src/boxferry_ci/recovery.py",
        "automation/src/boxferry_ci/eligibility.py",
        "automation/src/boxferry_ci/retry_evidence.py",
    }
)


@dataclass(frozen=True)
class Cutover:
    identity: str
    workflow: int
    mode: str
    freeze_at: datetime
    freeze_sha: str
    freeze_source: str
    anchor_run: int
    anchor_number: int
    anchor_source: str
    anchor_head: str
    anchor_digest: str
    denials: dict[str, Any]
    writer_contracts: frozenset[str]
    workflow_catalogs: frozenset[str]
    frozen_caller: bytes
    repository_id: int | None = None


@dataclass(frozen=True)
class StatusQuiescence:
    """Independent proof that the retired scope cannot leave a conflicting status."""

    close: accounting.CloseRecord
    cutover: str
    evidence_digest: str
    challenge: str


class StatusWitness(Protocol):
    def verify_quiescence(
        self, close: accounting.CloseRecord, cutover: str, challenge: str
    ) -> StatusQuiescence | None:
        """Authenticate the challenge, exact close and cutover with a fresh status proof.

        Base the proof on independent coverage of conflicting status publishers and
        outstanding sends. A previously observed result must never receive a new echo.
        """
        ...


@dataclass(frozen=True)
class AccountingEnrollment:
    """Complete current membership supplied by independent protected selection."""

    cutover: str
    generation: str
    lineage: str
    scopes: tuple[accounting.RunScope, ...]

    def verified_slots(
        self, api: core.GitHub, cutover: Cutover
    ) -> dict[tuple[int, int, int], accounting.RunScope]:
        from . import retry_accounting as accounting

        if (
            not all(
                accounting_digest(item) for item in (self.cutover, self.generation, self.lineage)
            )
            or self.cutover != cutover.identity
            or type(self.scopes) is not tuple
            or len(self.scopes) > MAX_PENDING
        ):
            raise recovery.RecoveryRefused("predecessor enrollment does not bind the cutover")
        slots = {}
        for scope in self.scopes:
            if (
                type(scope) is not accounting.RunScope
                or _scope_binding(scope) is None
                or scope.repository != api.repository
                or scope.repository_id != cutover.repository_id
                or scope.workflow_id != cutover.workflow
                or scope.slot in slots
            ):
                raise recovery.RecoveryRefused("predecessor enrollment has invalid slot membership")
            slots[scope.slot] = scope
        return slots


@dataclass(frozen=True)
class VerifiedPredecessorInterval:
    """Process-local reconciliation result. This carries no sender authority."""

    writer: accounting.RunScope
    checkpoint: accounting.RunScope
    checkpoint_run_number: int
    interval: core.MetadataCoverage
    cutover: str
    generation: str
    lineage: str


@dataclass(frozen=True)
class PredecessorAccounting:
    """Pre-acquired, bounded read-only inputs from independent trusted witnesses.

    No provider or store operations belong in these callbacks inside reconciliation.
    The minimum is verifier-owned and authenticated outside this process.
    """

    minimum: accounting.Checkpoint
    closes: tuple[accounting.CloseRecord, ...]
    witness: accounting.Witness
    statuses: StatusWitness
    generation: str

    def matches(self, enrollment: AccountingEnrollment) -> bool:
        from . import retry_accounting as accounting

        return (
            accounting_digest(self.generation)
            and self.generation == enrollment.generation
            and type(self.minimum) is accounting.Checkpoint
            and accounting_digest(self.minimum.lineage)
            and self.minimum.lineage == enrollment.lineage
        )

    def close_for(self, scope: accounting.RunScope) -> accounting.CloseRecord | None:
        from . import retry_accounting as accounting

        if type(self.closes) is not tuple or len(self.closes) > 100:
            raise recovery.RecoveryRefused("predecessor accounting proof exceeds its scope bound")
        result = None
        for close in self.closes:
            if (
                type(close) is not accounting.CloseRecord
                or type(close.scope) is not accounting.RunScope
                or _status_close_binding(close) is None
            ):
                raise recovery.RecoveryRefused("predecessor accounting close is malformed")
            if close.scope.slot == scope.slot:
                if close.scope != scope or result is not None:
                    raise recovery.RecoveryRefused("predecessor accounting run slot changed")
                result = close
        return result


def _repository_identity(run: dict[str, Any]) -> tuple[str | None, int | None]:
    repo = run.get("repository")
    if not isinstance(repo, dict) or type(repo.get("id")) is not int:
        return None, None
    return repo.get("full_name"), repo["id"]


def _predecessor_scope(
    api: core.GitHub, cutover: Cutover, run: dict[str, Any], source: str, branch: str
) -> accounting.RunScope:
    from . import retry_accounting as accounting

    api.check_deadline()
    repository, repository_id = _repository_identity(run)
    if (
        repository_id is None
        or repository_id != cutover.repository_id
        or repository != api.repository
        or run.get("path") != core.WORKFLOW_PATH
        or run.get("head_branch") != branch
        or run.get("event") not in {"schedule", "workflow_run"}
    ):
        raise recovery.RecoveryRefused("predecessor accounting registration changed")
    try:
        return accounting.RunScope(
            api.repository,
            repository_id,
            core.WORKFLOW_PATH,
            run["workflow_id"],
            core.revision(run.get("head_sha")),
            source,
            run["id"],
            run["run_attempt"],
        )
    except accounting.Refused as error:
        raise recovery.RecoveryRefused("predecessor accounting registration changed") from error


def _accounted_predecessor(
    api: core.GitHub, scope: accounting.RunScope, proof: PredecessorAccounting
) -> tuple[accounting.CloseRecord, tuple[accounting.ChargeRecord, ...]]:
    return _accounted_close(api, scope, proof, proof.witness)


def _accounted_close(
    api: core.GitHub,
    scope: accounting.RunScope,
    proof: PredecessorAccounting,
    witness: accounting.Witness,
) -> tuple[accounting.CloseRecord, tuple[accounting.ChargeRecord, ...]]:
    from . import retry_accounting as accounting

    api.check_deadline()
    try:
        close = proof.close_for(scope)
        if close is None:
            raise recovery.RecoveryRefused("predecessor accounting lacks a retained exact close")
        charges = accounting.closed_charges(witness, close, proof.minimum)
    except accounting.Refused as error:
        raise recovery.RecoveryRefused("predecessor accounting proof was refused") from error
    if charges is None:
        raise recovery.RecoveryRefused("predecessor accounting lacks complete sender charges")
    if len(charges) > 4096:
        raise recovery.RecoveryRefused("predecessor accounting spend exceeds its state bound")
    api.check_deadline()
    return close, charges


def _scope_binding(scope: object) -> tuple[str | int, ...] | None:
    from . import retry_accounting as accounting

    if type(scope) is not accounting.RunScope:
        return None
    try:
        numbers = (scope.repository_id, scope.workflow_id, scope.run, scope.attempt)
        strings = (scope.repository, scope.workflow, scope.caller_sha, scope.implementation)
    except AttributeError:
        return None
    if (
        any(type(value) is not int or not 0 < value < 10**20 for value in numbers)
        or any(type(value) is not str for value in strings)
        or strings[0] not in core.REPOSITORIES
        or strings[1] != core.WORKFLOW_PATH
        or any(re.fullmatch(r"[a-f0-9]{40}", value) is None for value in strings[2:])
    ):
        return None
    return (*numbers, *strings)


def _status_close_binding(close: object) -> tuple[str | int, ...] | None:
    """Extract canonical primitives before comparing an untrusted status echo."""
    from . import retry_accounting as accounting

    if type(close) is not accounting.CloseRecord:
        return None
    scope = _scope_binding(getattr(close, "scope", None))
    entry = getattr(close, "entry", None)
    if scope is None or type(entry) is not accounting.Checkpoint:
        return None
    try:
        sequence, digest, lineage = entry.sequence, entry.digest, entry.lineage
    except AttributeError:
        return None
    if (
        type(sequence) is not int
        or not 0 < sequence < 10**20
        or not accounting_digest(digest)
        or not accounting_digest(lineage)
    ):
        return None
    return (*scope, sequence, digest, lineage)


def _verify_predecessor_status(
    api: core.GitHub,
    cutover: Cutover,
    proof: PredecessorAccounting,
    close: accounting.CloseRecord,
    *,
    status_scope: str | None = None,
) -> str:
    api.check_deadline()
    binding = _status_close_binding(close)
    if binding is None:
        raise recovery.RecoveryRefused("predecessor statuses remain unresolved")
    cutover_id = cutover.identity if status_scope is None else status_scope
    challenge = secrets.token_hex(32)
    status = proof.statuses.verify_quiescence(close, cutover_id, challenge)
    if (
        type(status) is not StatusQuiescence
        or type(getattr(status, "challenge", None)) is not str
        or status.challenge != challenge
        or type(getattr(status, "cutover", None)) is not str
        or status.cutover != cutover_id
        or _status_close_binding(getattr(status, "close", None)) != binding
        or type(getattr(status, "evidence_digest", None)) is not str
        or re.fullmatch(r"[a-f0-9]{64}", status.evidence_digest) is None
    ):
        raise recovery.RecoveryRefused("predecessor statuses remain unresolved")
    api.check_deadline()
    return status.evidence_digest


def _accounted_spend(
    settled: dict[int, tuple[accounting.ChargeRecord, ...]],
    existing: dict[str, Any],
) -> dict[str, Any]:
    """Project permanent charges onto the existing shared retry denial ledgers."""
    seen: set[str] = set()
    reruns: dict[str, int] = {}
    subjects: dict[str, int] = {}
    originals: set[int] = set()
    for charges in settled.values():
        for charge in charges:
            keys = charge.request.allowance_keys
            if seen.intersection(keys):
                raise recovery.RecoveryRefused("predecessor closes contain duplicate allowances")
            seen.update(keys)
            original = next(int(key[4:]) for key in keys if key.startswith("run:"))
            originals.add(original)
            for key in keys:
                if key.startswith("tested:"):
                    reruns[key[7:]] = original
                elif key.startswith("subject:"):
                    subjects[key[8:]] = original
    for ledger, aliases in (("reruns", reruns), ("ordinary_subjects", subjects)):
        if any(
            original in originals and aliases.get(alias) != original
            for alias, original in existing.get(ledger, {}).items()
        ):
            raise recovery.RecoveryRefused("predecessor accounting conflicts with a retained spend")
    return {
        "reruns": reruns,
        "ordinary_subjects": subjects,
        "dependency_state": {"first_seen": {}},
    }


def _check_successful_claim_spend(
    state: dict[str, Any],
    charges: tuple[accounting.ChargeRecord, ...],
    authoritative_prior: dict[str, Any],
    denials: dict[str, Any],
    earlier_spend: dict[str, Any],
) -> None:
    """Check a local mirror using only the baseline and independently ordered debits."""
    closed_spend = _accounted_spend({state["run_id"]: charges}, {})
    for ledger in ("reruns", "ordinary_subjects"):
        baseline = {**authoritative_prior.get(ledger, {}), **denials.get(ledger, {})}
        if any(
            closed_spend[ledger].get(key) != original
            and baseline.get(key) != original
            and earlier_spend.get(ledger, {}).get(key) != original
            for key, original in state.get(ledger, {}).items()
        ):
            raise recovery.RecoveryRefused(
                "successful observer spend disagrees with complete predecessor accounting"
            )


@dataclass(frozen=True)
class _QuietPredecessor:
    close: accounting.CloseRecord
    run_number: int
    cancelled: bool


def _ordered_observer_spend(
    api: core.GitHub,
    anchor: dict[str, Any],
    cutover: Cutover,
    enrollment: AccountingEnrollment,
    evidence: dict[int, tuple[dict[str, Any], dict[str, Any]]],
    charges: dict[int, tuple[accounting.ChargeRecord, ...]],
    quiet_closes: dict[int, _QuietPredecessor],
    settled: set[int],
) -> str | None:
    """Check same-generation cumulative mirrors after fresh close and status reads."""
    verified_prior: dict[int, _QuietPredecessor] = {}
    refusal = None
    # Sorting by the verified ledger position only makes earlier facts
    # available. The comparison still requires the exact provider order.
    ordered = sorted(quiet_closes.items(), key=lambda row: row[1].close.entry.sequence)
    for identifier, writer in ordered:
        own = charges[identifier]
        same_generation = all(charge.request.generation == enrollment.generation for charge in own)
        if not writer.cancelled:
            saved = evidence.get(identifier)
            if saved is None:
                refusal = refusal or "successful predecessor lost its enrolled observation"
                continue
            _, state = saved
            observer = state["recovery_frontier"].get("accounting_observer")
            if observer is None:
                refusal = refusal or "successful predecessor lost its enrolled observation"
                continue
            if any(charge.request.generation != observer["generation"] for charge in own):
                refusal = refusal or "successful observer charge generation disagrees"
                continue
            same_generation = observer["generation"] == enrollment.generation
            # A charged writer has an authenticated debit boundary. For an
            # empty writer, retirement orders earlier denials only. It does
            # not prove that the writer knew those denials at admission.
            boundary = own[0].entry if own else writer.close.entry
            inherited = (
                {
                    earlier: charges[earlier]
                    for earlier, prior in verified_prior.items()
                    if prior.run_number < writer.run_number
                    and prior.close.entry.lineage == boundary.lineage
                    and prior.close.entry.sequence < boundary.sequence
                }
                if same_generation
                else {}
            )
            try:
                api.check_deadline()
                _check_successful_claim_spend(
                    state, own, anchor, cutover.denials, _accounted_spend(inherited, {})
                )
            except (core.EligibilityError, recovery.RecoveryRefused) as error:
                refusal = refusal or str(error)
                continue
        # A cancelled writer has no mirror. Its exact enrolled retirement,
        # complete charges and independent status proof suffice for denials.
        if own and same_generation:
            verified_prior[identifier] = writer
        settled.add(identifier)
    return refusal


@dataclass(frozen=True)
class SubjectBoundary:
    """Independent pre-sender observation edge and exact subject identity."""

    observer: accounting.RunScope
    run_number: int
    established_at: datetime
    cutover: str
    generation: str
    minimum: accounting.Checkpoint
    record: str
    original: accounting.Graph
    original_run: int
    original_workflow: int
    original_attempt: int
    branch: str
    pr_role: str
    queue_role: str

    def digest(self) -> str:
        from . import retry_accounting as ledger

        edge = _scope_binding(self.observer)
        minimum = self.minimum
        graph = self.original
        if (
            edge is None
            or not _utc_time(self.established_at)
            or not _checkpoint_binding(minimum)
            or type(graph) is not ledger.Graph
            or any(
                type(value) is not str or re.fullmatch(r"[a-f0-9]{40}", value) is None
                for value in (graph.source, graph.tested, graph.base)
            )
            or any(
                type(value) is not int or not 0 < value < 10**20
                for value in (self.run_number, graph.pr, self.original_run, self.original_workflow)
            )
            or type(self.original_attempt) is not int
            or self.original_attempt != 1
            or type(self.branch) is not str
            or not self.branch
            or not all(
                accounting_digest(value)
                for value in (
                    self.cutover,
                    self.generation,
                    self.record,
                    self.pr_role,
                    self.queue_role,
                )
            )
            or self.pr_role == self.queue_role
        ):
            raise recovery.RecoveryRefused("invalid subject observation boundary")
        return _subject_digest(
            "boundary",
            edge,
            self.run_number,
            self.established_at.isoformat(),
            self.cutover,
            self.generation,
            (minimum.lineage, minimum.sequence, minimum.digest),
            self.record,
            (graph.pr, graph.source, graph.tested, graph.base),
            (self.original_run, self.original_workflow, self.original_attempt),
            self.branch,
            (self.pr_role, self.queue_role),
        )


@dataclass(frozen=True)
class SubjectCoverage:
    boundary: str
    receiver: accounting.RunScope
    inventory: str
    challenge: str
    evidence_digest: str
    writers: tuple[accounting.RunScope, ...]
    excluded: tuple[accounting.RunScope, ...]
    admissions: tuple[accounting.Admission, ...]
    historical_exclusions: tuple[accounting.RunScope, ...] = ()


class SubjectWitness(Protocol):
    def verify_subject(
        self,
        boundary: SubjectBoundary,
        receiver: accounting.RunScope,
        inventory: str,
        challenge: str,
        meter: retry_routes.RequestMeter,
    ) -> SubjectCoverage | None:
        """Authenticate the retained edge, minimum, and complete scope classification.

        Verify the subject record, exact PR/ref and original graph, both distinct
        status roles, all possible legacy senders (including late operations,
        labels and queue routes), and every applicable shared restriction.
        Classify every intervening writer as potentially intersecting or
        positively excluded. Authenticate any older pending/gap identities
        explicitly before excluding them. Bind all charges to their admissions. A
        digest echo or a negative provider lookup is insufficient. Meter each read.
        """
        ...


@dataclass(frozen=True)
class SubjectStatusQuiescence:
    boundary: str
    receiver: accounting.RunScope
    inventory: str
    pr_role: str
    queue_role: str
    challenge: str
    evidence_digest: str


class SubjectStatusWitness(Protocol):
    def verify_subject_quiescence(
        self,
        boundary: SubjectBoundary,
        receiver: accounting.RunScope,
        inventory: str,
        challenge: str,
        meter: retry_routes.RequestMeter,
    ) -> SubjectStatusQuiescence | None:
        """Independently prove both exact roles quiet, including external or late writers.

        This is a new bounded read for the live receiver even on an empty
        predecessor interval. Prove coverage of outstanding publishers/requests
        for both roles. Meter I/O and never re-echo a retained status result.
        """
        ...


type SubjectClosureRead = Callable[
    [accounting.CloseRecord, accounting.Checkpoint, str, retry_routes.RequestMeter],
    accounting.VerifiedClosed | None,
]


@dataclass(frozen=True)
class SubjectAccounting:
    """Scoped observation inputs with an optional independent metered closure port."""

    boundary: SubjectBoundary
    predecessor: PredecessorAccounting
    witness: SubjectWitness
    deadline: datetime
    statuses: SubjectStatusWitness
    # A configured reader must independently verify closure and complete sender
    # coverage for the exact close and minimum under this visit's meter. Expose
    # only the read operation. Status quiescence still has its own witnesses.
    # Omission retains the predecessor's pre-acquired local evidence-only contract.
    read_closed: SubjectClosureRead | None = None


@dataclass(frozen=True)
class _MeteredSubjectClosure:
    read: SubjectClosureRead
    meter: retry_routes.RequestMeter
    deadline: datetime

    def verify_closed(
        self, close: accounting.CloseRecord, minimum: accounting.Checkpoint, challenge: str
    ) -> accounting.VerifiedClosed | None:
        self.meter.check_deadline()
        if _subject_expired(self.deadline):
            return None
        result = self.read(close, minimum, challenge, self.meter)
        self.meter.check_deadline()
        return None if _subject_expired(self.deadline) else result

    def verify_claim(
        self, ack: accounting.ClaimAck, minimum: accounting.Checkpoint, challenge: str
    ) -> None:
        return None


@dataclass(frozen=True)
class SubjectRetirement:
    close: accounting.CloseRecord
    charges: tuple[accounting.ChargeRecord, ...]
    status_evidence: str

    def binding(self) -> tuple[object, ...]:
        return (
            _status_close_binding(self.close),
            tuple(
                (
                    charge.entry.sequence,
                    charge.entry.lineage,
                    charge.entry.digest,
                    charge.request.writer.job,
                    charge.request.invocation,
                    charge.request.nonce,
                    charge.request.binding_digest,
                    charge.request.deadline.isoformat(),
                    charge.request.generation,
                    charge.request.allowance_keys,
                )
                for charge in self.charges
            ),
            self.status_evidence,
        )


@dataclass(frozen=True)
class SubjectSettlement:
    """One visit's complete accounting observation, with no sender authority."""

    boundary: SubjectBoundary
    receiver: accounting.RunScope
    inventory: str
    excluded: tuple[accounting.RunScope, ...]
    coverage_evidence: str
    status_evidence: str
    retirements: tuple[SubjectRetirement, ...]
    spent_aliases: tuple[str, ...]
    expires_at: datetime
    visit_deadline: float
    retained: str

    def __reduce__(self) -> Never:
        raise TypeError("subject settlement belongs to one live receiver")

    @property
    def settled(self) -> tuple[accounting.RunScope, ...]:
        return tuple(item.close.scope for item in self.retirements)

    @property
    def commitment(self) -> str:
        return _subject_digest(
            "settlement",
            self.boundary.digest(),
            _scope_binding(self.receiver),
            self.inventory,
            tuple(_scope_binding(scope) for scope in self.excluded),
            self.coverage_evidence,
            self.status_evidence,
            tuple(item.binding() for item in self.retirements),
            self.spent_aliases,
            self.expires_at.isoformat(),
            self.retained,
        )


def _utc_time(value: object) -> bool:
    return type(value) is datetime and value.tzinfo is UTC


def _subject_expired(deadline: datetime) -> bool:
    return not _utc_time(deadline) or datetime.now(UTC) >= deadline


def _checkpoint_binding(value: object) -> bool:
    from . import retry_accounting as ledger

    return (
        type(value) is ledger.Checkpoint
        and type(value.sequence) is int
        and 0 <= value.sequence < 10**20
        and accounting_digest(value.digest)
        and accounting_digest(value.lineage)
    )


def _subject_digest(kind: str, *parts: object) -> str:
    encoded = json.dumps(parts, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(f"boxferry:subject-observation:{kind}:v1\0{encoded}".encode()).hexdigest()


def _subject_rows(
    api: core.GitHub,
    cutover: Cutover,
    boundary: SubjectBoundary,
    current: dict[str, Any],
    receiver: accounting.RunScope,
    retain: Callable[[dict[str, Any]], None],
) -> tuple[dict[accounting.RunScope, dict[str, Any]], str]:
    edge = api.get(f"actions/runs/{boundary.observer.run}")
    start = core.utc(edge.get("created_at"))
    if (
        _predecessor_scope(
            api, cutover, edge, recovery.immutable_service_source(edge), boundary.branch
        )
        != boundary.observer
        or type(edge.get("run_number")) is not int
        or edge["run_number"] != boundary.run_number
        or edge.get("status") != "completed"
        or edge.get("conclusion") != "success"
        or not start <= core.utc(edge.get("updated_at")) <= boundary.established_at
        or verified_caller(api, cutover, boundary.observer.caller_sha)
        != boundary.observer.implementation
    ):
        raise recovery.RecoveryRefused("subject observation edge changed")
    verify_interval(api, cutover, boundary.observer.caller_sha, receiver.caller_sha)
    edge_state = saved_checkpoint(api, cutover, edge, boundary.branch, boundary.established_at)
    retain(edge_state)
    edge_frontier = edge_state["recovery_frontier"]
    if (
        edge_frontier.get("observation_only") is not True
        or edge_frontier.get("authority") is not False
        or edge_frontier.get("pending_overflow") is not None
        or edge_frontier.get("observation_gap_overflow") is True
    ):
        raise recovery.RecoveryRefused("subject edge is not a bounded observation")
    records = recovery.history_runs(api, start)
    contiguous(cutover, edge, current, records)
    by_id = {row["id"]: row for row in records}
    if len(by_id) != len(records) or any(
        not _same_writer_identity(by_id[row["id"]], row)
        or _repository_identity(by_id[row["id"]]) != _repository_identity(row)
        for row in (edge, current)
    ):
        raise recovery.RecoveryRefused("subject observation writer rows disagree")

    rows = {}
    committed = []
    last_created = start
    for row in sorted(records, key=lambda item: item["run_number"]):
        source = recovery.immutable_service_source(row)
        scope = _predecessor_scope(api, cutover, row, source, boundary.branch)
        number = row["run_number"]
        instant = core.utc(row.get("created_at"))
        if (
            scope.attempt != 1
            or scope in rows
            or not boundary.run_number <= number <= current["run_number"]
            or (scope != boundary.observer and instant <= boundary.established_at)
            or not last_created <= instant <= core.utc(current.get("created_at"))
            or (scope != receiver and row.get("status") != "completed")
            or row.get("conclusion")
            not in {"success", "cancelled", "skipped", "failure", "timed_out", "neutral", None}
            or (scope != receiver and row.get("conclusion") is None)
        ):
            raise recovery.RecoveryRefused("subject writer sequence remains unresolved")
        last_created = instant
        rows[scope] = row
        committed.append(
            (_scope_binding(scope), number, instant.isoformat(), row["event"], row["conclusion"])
        )
    return rows, _subject_digest("inventory", committed)


def _subject_charges(
    boundary: SubjectBoundary,
    admissions: dict[accounting.RunScope, accounting.Admission],
    scope: accounting.RunScope,
    close: accounting.CloseRecord,
    charges: tuple[accounting.ChargeRecord, ...],
) -> None:
    from . import retry_accounting as ledger

    if (
        close.entry.lineage != boundary.minimum.lineage
        or close.entry.sequence <= boundary.minimum.sequence
        or len(charges) > 1
    ):
        raise recovery.RecoveryRefused(
            "subject accounting is outside its retained starting minimum"
        )
    admission = admissions.pop(scope, None)
    if not charges:
        return
    (charge,) = charges
    binding = admission.binding if admission is not None else None
    if (
        admission is None
        or type(binding) is not ledger.Binding
        or type(binding.route) is not ledger.Route
        or binding.route not in (ledger.Route.ORDINARY, ledger.Route.RETAINED_ORIGINAL)
        or type(binding.original) is not ledger.Graph
        or binding.original != boundary.original
        or binding.original_run != boundary.original_run
        or binding.original_workflow_id != boundary.original_workflow
        or binding.original_attempt != boundary.original_attempt
        or binding.target_branch != boundary.branch
        or admission.generation != boundary.generation
        or not ledger.matches_admission(charge.request, admission)
        or charge.entry.sequence <= boundary.minimum.sequence
    ):
        raise recovery.RecoveryRefused("charge does not bind the exact enrolled subject admission")


def _subject_mirror(state: dict[str, Any], boundary: SubjectBoundary) -> dict[str, Any]:
    """The subject check cannot validate or discard unrelated mirror facts."""
    subject = recovery.ordinary_subject(boundary.original.pr, boundary.original.source)
    return {
        **state,
        "reruns": {
            head: run
            for head, run in state.get("reruns", {}).items()
            if head == boundary.original.tested or run == boundary.original_run
        },
        "ordinary_subjects": {
            key: run
            for key, run in state.get("ordinary_subjects", {}).items()
            if key == subject or run == boundary.original_run
        },
    }


def _subject_reservation(state: dict[str, Any], boundary: SubjectBoundary) -> bool:
    # Scoped S/R is an independently authenticated archive-only role. No
    # generic reservation, including prepared, can stand in for it.
    return any(
        item["original_run_id"] == boundary.original_run
        or item.get("hinted_candidate_sha") == boundary.original.tested
        or (
            item.get("pull_request") in (None, boundary.original.pr)
            and (
                item.get("source_head_sha") == boundary.original.source
                or item["kind"] in {"handoff", "native-legacy-handoff"}
            )
        )
        for item in state.get("recoveries", {}).values()
    )


def _subject_retention(
    context: recovery.ServiceContext,
    frontier: dict[str, Any],
    receiver: accounting.RunScope,
) -> str:
    previous = context.previous or {}
    # Staging this live writer's own pair is permitted during the same visit.
    # All other retained restrictions must still match the completed read.
    inherited = {
        **frontier,
        "pending": [
            item
            for item in frontier["pending"]
            if (item["run_id"], item["run_attempt"]) != (receiver.run, receiver.attempt)
        ],
    }
    return _subject_digest(
        "retention",
        inherited,
        {key: previous.get(key, {}) for key in ("reruns", "ordinary_subjects", "recoveries")},
    )


_ARCHIVE_BUDGET_LIMIT = 4096


def _compact(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


class _DenialState(dict[str, Any]):
    """Internal priority and retirement evidence. JSON serializes only the maps."""

    baseline: dict[str, Any] | None = None
    retired: frozenset[tuple[int, int]] = frozenset()
    since: datetime | None = None


class _DenialSpace:
    def __init__(self, shell: dict[str, Any]) -> None:
        self.bytes = len(_compact(shell)) + 1  # newline written by the service

    def retain(self, *groups: tuple[dict[str, Any], dict[str, Any]]) -> bool:
        # Count independent map-member fragments. The braces are already in the
        # shell, and ordering keys changes neither their sizes nor separators.
        delta = 0
        for saved, incoming in groups:
            if not incoming:
                continue
            delta += len(_compact(incoming)) - 2
            if saved:
                delta += 1
            for key in incoming.keys() & saved.keys():
                delta -= len(_compact({key: saved[key]})) - 1
        if self.bytes + delta > core.MAX_STATE_BYTES:
            return False
        self.bytes += delta
        for saved, incoming in groups:
            saved.update(incoming)
        return True


def _retain_entries(
    space: _DenialSpace | None, *groups: tuple[dict[str, Any], dict[str, Any]]
) -> bool:
    if space is not None:
        return space.retain(*groups)
    for saved, incoming in groups:
        saved.update(incoming)
    return True


def _retain_rerun_groups(
    retained: dict[str, Any],
    archived: dict[str, Any],
    issues: set[str],
    space: _DenialSpace | None,
) -> None:
    reruns = retained["reruns"]
    subjects = retained["ordinary_subjects"]
    heads_by_run: dict[int, list[str]] = {}
    subjects_by_run: dict[int, list[str]] = {}
    for head, run in archived["reruns"].items():
        heads_by_run.setdefault(run, []).append(head)
    for alias, run in archived.get("ordinary_subjects", {}).items():
        subjects_by_run.setdefault(run, []).append(alias)
    for run in sorted(heads_by_run.keys() | subjects_by_run.keys()):
        heads = heads_by_run.get(run, [])
        aliases = subjects_by_run.get(run, [])
        if any(head in reruns and reruns[head] != run for head in heads):
            issues.add("same-C history has conflicting normal retry budgets")
        if any(alias in subjects and subjects[alias] != run for alias in aliases):
            issues.add("history has conflicting ordinary retry aliases")
        new_heads = [head for head in heads if head not in reruns]
        new_aliases = [alias for alias in aliases if alias not in subjects]
        if new_aliases and not (new_heads or any(reruns.get(head) == run for head in heads)):
            issues.add("ordinary retry alias lacks a representable tested-head debit")
            continue
        if (
            len(reruns) + len(new_heads) > _ARCHIVE_BUDGET_LIMIT
            or len(subjects) + len(new_aliases) > _ARCHIVE_BUDGET_LIMIT
            or not _retain_entries(
                space,
                (reruns, dict.fromkeys(new_heads, run)),
                (subjects, dict.fromkeys(new_aliases, run)),
            )
        ):
            issues.add("archive budget exceeds the retained denial bound")


def _merge_archive_budgets(
    basis: dict[str, Any], archives: list[dict[str, Any]], *, fit_output: bool = False
) -> tuple[_DenialState, set[str]]:
    """Retain the first archive's denials before fitting any new complete groups."""
    result = _DenialState(
        {
            **basis,
            "reruns": {},
            "ordinary_subjects": {},
            "recoveries": {},
            "dependency_state": {**basis["dependency_state"], "first_seen": {}},
        }
    )
    space = _DenialSpace(result) if fit_output else None
    issues: set[str] = set()
    reservations = result["recoveries"]
    first_seen = result["dependency_state"]["first_seen"]
    for archived in archives:
        _retain_rerun_groups(result, archived, issues, space)
        for key, instant in sorted(
            archived["dependency_state"]["first_seen"].items(),
            key=lambda pair: (core.utc(pair[1]), pair[0]),
        ):
            if key in first_seen and core.utc(instant) >= core.utc(first_seen[key]):
                continue
            if (
                key not in first_seen and len(first_seen) >= _ARCHIVE_BUDGET_LIMIT
            ) or not _retain_entries(space, (first_seen, {key: instant})):
                issues.add("archive budget exceeds the retained first-seen bound")
        for key, entry in sorted(
            archived.get("recoveries", {}).items(),
            key=lambda pair: (pair[1]["phase"] == "prepared", pair[0]),
        ):
            if key in reservations:
                earlier = {
                    "recoveries": {key: reservations[key]},
                    "dependency_state": {"first_seen": {}},
                }
                incoming = {"recoveries": {key: entry}, "dependency_state": {"first_seen": {}}}
                try:
                    entry = recovery.merge_budgets(earlier, [incoming])["recoveries"][key]
                except recovery.RecoveryRefused as error:
                    issues.add(str(error))
                    continue
            elif len(reservations) >= _ARCHIVE_BUDGET_LIMIT:
                issues.add("archive budget exceeds the retained denial bound")
                continue
            if not _retain_entries(space, (reservations, {key: deepcopy(entry)})):
                issues.add("archive budget exceeds the retained denial bound")
    return result, issues


def _denial_baseline(state: dict[str, Any] | None) -> dict[str, Any] | None:
    return (
        state.baseline if isinstance(state, _DenialState) and state.baseline is not None else state
    )


def _denial_since(state: dict[str, Any]) -> datetime:
    if isinstance(state, _DenialState) and state.since is not None:
        return state.since
    frontier = state.get("recovery_frontier") or {}
    return core.utc(frontier.get("service_created_at") or state["observed_at"])


def receiver_denials_over_count(state: dict[str, Any]) -> bool:
    return any(
        len(items) > _ARCHIVE_BUDGET_LIMIT
        for items in (
            state["reruns"],
            state["ordinary_subjects"],
            state["recoveries"],
            state["dependency_state"]["first_seen"],
        )
    )


def _denial_overflow(frontier: dict[str, Any], runs: set[int], since: datetime) -> None:
    frontier.update(
        authority=False,
        observation_only=True,
        cutover_terminal=True,
        observation_gap_overflow=True,
    )
    frontier["fence"] = frontier.get("fence") or "receiver denial history exceeds its archive bound"
    frontier["observation_gaps"] = sorted(set(frontier.get("observation_gaps", [])) | runs)[
        :MAX_OBSERVATION_GAPS
    ]
    previous = frontier.get("observation_metadata_since")
    frontier["observation_metadata_since"] = min(
        since,
        core.utc(previous) if previous is not None else since,
        core.utc(frontier["service_created_at"]),
    ).isoformat()


def encode_receiver_output(
    payload: dict[str, Any], previous: dict[str, Any] | None
) -> tuple[dict[str, Any], bytes]:
    """Fit the final enrolled observation against its complete persisted envelope."""
    encoded = _compact(payload) + b"\n"
    if len(encoded) <= core.MAX_STATE_BYTES and not receiver_denials_over_count(payload):
        return payload, encoded
    frontier = dict(payload["recovery_frontier"])
    runs = {payload["run_id"]}
    since = core.utc(frontier["service_created_at"])
    if previous is not None:
        runs.add(previous["run_id"])
        since = min(since, _denial_since(previous))
    if isinstance(previous, _DenialState) and previous.retired:
        pending = {
            (row["run_id"], row["run_attempt"]) for row in frontier["pending"]
        } | previous.retired
        bound_accounting_pending(frontier, pending)
        runs.update(run for run, _ in previous.retired)
    _denial_overflow(frontier, runs, since)
    fenced = {**payload, "recovery_frontier": frontier, "state_source": "incomplete-observation"}
    baseline = _denial_baseline(previous)
    archives = [payload] if baseline is None else [baseline, payload]
    fitted, _ = _merge_archive_budgets(fenced, archives, fit_output=True)
    return fitted, _compact(fitted) + b"\n"


RECEIVER_DETAIL_DEFERRED = (
    "Receiver checkpoint capacity deferred optional report or diagnostic detail"
)


def receiver_report_bytes(head: str, report: dict[str, Any]) -> int:
    # Compact member with its separator. One extra byte for the first member
    # is harmless in the staging limit. Final fitting uses the actual envelope.
    return len(_compact({head: report})) - 1


def fit_enrolled_output(
    payload: dict[str, Any], previous: dict[str, Any] | None
) -> tuple[dict[str, Any], bytes]:
    """Keep the mandatory checkpoint before accepting whole optional output."""
    diagnostics = payload["infrastructure_errors"]
    bounded = [line[:240] for line in diagnostics[:64]]
    if diagnostics != bounded:
        bounded.append(RECEIVER_DETAIL_DEFERRED)
    candidate: dict[str, Any] = {**payload, "infrastructure_errors": bounded}
    compact = _compact(candidate) + b"\n"
    if len(compact) <= core.MAX_STATE_BYTES and not receiver_denials_over_count(candidate):
        return candidate, compact
    # Deferred/no-action rows carry the callback's exact disposition. Reserve
    # their bytes with the mandatory checkpoint before fitting denial maps.
    shell = {**candidate, "reports": {}, "infrastructure_errors": [RECEIVER_DETAIL_DEFERRED]}
    mandatory, encoded = encode_receiver_output(shell, previous)
    space = _DenialSpace(mandatory)
    space.bytes = len(encoded)
    for head, report in candidate["reports"].items():
        space.retain((mandatory["reports"], {head: report}))
    details = [
        RECEIVER_DETAIL_DEFERRED,
        *(line for line in candidate["infrastructure_errors"] if line != RECEIVER_DETAIL_DEFERRED),
    ]
    delta = len(_compact(details)) - len(_compact(mandatory["infrastructure_errors"]))
    if space.bytes + delta <= core.MAX_STATE_BYTES:
        mandatory["infrastructure_errors"] = details
    return mandatory, _compact(mandatory) + b"\n"


class _DenialValidationRefused(recovery.RecoveryRefused):
    """A composite denial map could not be retained."""


def _validate_denial_union(state: dict[str, Any], now: datetime) -> None:
    # Each source archive was authenticated at its own observation time. The
    # composite proof concerns the map values as of this visit, while the
    # original report envelope retains the exact publisher and observation.
    proof = {**state, "observed_at": now.isoformat(), "reports": {}}
    proof.pop("scoped_retained_observation", None)
    try:
        recovery.validate_state(
            proof,
            repository=state["repository"],
            run_id=state["run_id"],
            implementation=state["implementation_revision"],
            now=now,
        )
    except (core.EligibilityError, recovery.RecoveryRefused) as error:
        raise _DenialValidationRefused(str(error)) from error


@dataclass
class _SubjectArchiveIntake:
    context: recovery.ServiceContext
    history: core.ObservationHistory
    now: datetime
    pending: set[tuple[int, int]]
    gaps: set[int]

    def _unknown(self, since: datetime, through: datetime) -> None:
        self.history.unidentified_gap = True
        self.history.retain_metadata_interval(since, through)

    def retain(self, state: dict[str, Any]) -> None:
        frontier = self.context.frontier
        saved = state["recovery_frontier"]
        self.pending.update((item["run_id"], item["run_attempt"]) for item in saved["pending"])
        self.gaps.update(saved.get("observation_gaps", ()))
        self.history.read_metadata_frontier(saved)
        if saved.get("observation_gaps") == [] and "observation_metadata_since" not in saved:
            self._unknown(core.utc(saved["service_created_at"]), self.context.created_at)
        if saved.get("pending_overflow") is not None:
            frontier.setdefault("pending_overflow", saved["pending_overflow"])
        self.history.overflow |= saved.get("observation_gap_overflow") is True
        for key in ("cutover_refused", "cutover_terminal"):
            if saved.get(key) is True:
                frontier[key] = True
        inherited_fence = saved.get("legacy_fence")
        if inherited_fence is None and (
            saved.get("accounting_observer") != frontier.get("accounting_observer")
            or saved.get("cutover_terminal") is True
            or saved.get("cutover_refused") is True
        ):
            inherited_fence = saved.get("fence")
        if inherited_fence is not None:
            if frontier.get("legacy_fence") is None:
                frontier["legacy_fence"] = inherited_fence
            elif frontier["legacy_fence"] != inherited_fence:
                self._unknown(core.utc(saved["service_created_at"]), self.context.created_at)
        self._retain_budgets(state)

    def _retain_budgets(self, state: dict[str, Any]) -> None:
        basis: dict[str, Any]
        previous = self.context.previous
        if previous is None or core.utc(previous["observed_at"]) < core.utc(state["observed_at"]):
            basis = {**state, "reports": {}}
            if previous is not None and "scan_cursor" in previous:
                basis["scan_cursor"] = previous["scan_cursor"]
            # Historic S/R remains in its exact originating archive.
            basis.pop("scoped_retained_observation", None)
        else:
            basis = previous
        archived = [state] if previous is None else [previous, state]
        combined, issues = _merge_archive_budgets(basis, archived)
        combined.baseline = _denial_baseline(previous) or state
        combined.since = min(_denial_since(item) for item in archived)
        if isinstance(previous, _DenialState):
            combined.retired = previous.retired
        if len(_compact(combined)) + 1 > core.MAX_STATE_BYTES:
            issues.add("archive budget exceeds the retained byte bound")
        try:
            _validate_denial_union(combined, self.now)
            self.context.previous = combined
        except (core.EligibilityError, recovery.RecoveryRefused) as error:
            # The newly authenticated archive itself still supplies a valid
            # checkpoint if the assembled view cannot be represented.
            self.context.previous = previous if previous is not None else state
            issues.add(str(error))
        if issues:
            frontier = self.context.frontier
            frontier["cutover_terminal"] = True
            if frontier.get("legacy_fence") is None:
                frontier["legacy_fence"] = "; ".join(sorted(issues))
            # The exact discarded denial cannot be carried in the existing
            # schema. Keep the durable overflow fence as well as the interval.
            self.history.overflow = True
            self.gaps.add(state["run_id"])
            self._unknown(
                core.utc(state["recovery_frontier"]["service_created_at"]), self.context.created_at
            )

    def flush(self, *, retired: set[tuple[int, int]] | None = None) -> None:
        frontier = self.context.frontier
        self.pending.update((item["run_id"], item["run_attempt"]) for item in frontier["pending"])
        if retired is not None:
            self.pending.difference_update(retired)
        bound_accounting_pending(frontier, self.pending)
        self.history.overflow |= frontier.get("observation_gap_overflow") is True
        self.gaps.update(frontier.get("observation_gaps", ()))
        self.gaps.update(self.history.gaps or ())
        self.history.read_metadata_frontier(frontier)
        self.history.record_gaps(
            self.gaps,
            incomplete=bool(self.gaps)
            or self.history.unidentified_gap
            or self.history.metadata_since is not None,
        )
        self.history.write_gaps(frontier)


def _require_subject_quiet(
    subject: SubjectAccounting,
    receiver: accounting.RunScope,
    inventory: str,
    meter: retry_routes.RequestMeter,
) -> str:
    boundary = subject.boundary
    meter.check_deadline()
    challenge = secrets.token_hex(32)
    result = subject.statuses.verify_subject_quiescence(
        boundary, receiver, inventory, challenge, meter
    )
    meter.check_deadline()
    if (
        type(result) is not SubjectStatusQuiescence
        or _scope_binding(result.receiver) != _scope_binding(receiver)
        or not all(
            accounting_digest(item)
            for item in (
                result.boundary,
                result.inventory,
                result.challenge,
                result.evidence_digest,
                result.pr_role,
                result.queue_role,
            )
        )
        or (result.boundary, result.inventory, result.challenge, result.pr_role, result.queue_role)
        != (boundary.digest(), inventory, challenge, boundary.pr_role, boundary.queue_role)
    ):
        raise recovery.RecoveryRefused("subject status roles remain unresolved")
    return result.evidence_digest


def _settle_subject(
    api: core.GitHub,
    current: dict[str, Any],
    context: recovery.ServiceContext,
    cutover: Cutover,
    enrollment: AccountingEnrollment,
    receiver: accounting.RunScope,
    subject: SubjectAccounting,
    *,
    meter: retry_routes.RequestMeter,
    branch: str,
    now: datetime,
    observations: core.ObservationHistory | None,
) -> SubjectSettlement | None:
    """Reconcile the subject independently after the global decision is final."""
    from . import retry_accounting as ledger

    frontier = context.frontier
    pending = {(item["run_id"], item["run_attempt"]) for item in frontier["pending"]}
    intake = None
    if observations is not None:
        intake = _SubjectArchiveIntake(
            context,
            observations,
            now,
            pending,
            observations.retained_gaps
            | set(observations.gaps or ())
            | set(frontier.get("observation_gaps", ())),
        )
        observations.read_metadata_frontier(frontier)
        if frontier.get("observation_gaps") == [] and observations.metadata_since is None:
            intake._unknown(context.created_at, context.created_at)
    try:
        if (
            type(subject) is not SubjectAccounting
            or type(subject.boundary) is not SubjectBoundary
            or type(subject.predecessor) is not PredecessorAccounting
            or _subject_expired(subject.deadline)
            or context.can_effect
            or context.can_prepare
            or context.retry_accounting is not None
            or (context.run_id, context.attempt) != (receiver.run, receiver.attempt)
            or frontier.get("authority") is not False
            or frontier.get("observation_only") is not True
            or frontier.get("pending_overflow") is not None
            or frontier.get("observation_gap_overflow") is True
            or frontier.get("accounting_observer")
            != {"lineage": enrollment.lineage, "generation": enrollment.generation}
            or intake is None
            or observations is None
            or observations.unavailable is not None
            or observations.unidentified_gap
            or observations.overflow
        ):
            return None
        boundary = subject.boundary
        digest = boundary.digest()
        proof = subject.predecessor
        read_closed = subject.read_closed
        if read_closed is not None and not callable(read_closed):
            return None
        closure_witness = (
            proof.witness
            if read_closed is None
            else _MeteredSubjectClosure(read_closed, meter, subject.deadline)
        )
        slots = enrollment.verified_slots(api, cutover)
        if (
            boundary.cutover != cutover.identity
            or frontier.get("cutover") != cutover.identity
            or boundary.branch != branch
            or boundary.generation != enrollment.generation
            or boundary.minimum.lineage != enrollment.lineage
            or not _checkpoint_binding(proof.minimum)
            or proof.minimum != boundary.minimum
            or not proof.matches(enrollment)
            or slots.get(receiver.slot) != receiver
            or receiver.attempt != 1
            or receiver
            != _predecessor_scope(api, cutover, current, receiver.implementation, branch)
            or current.get("status") != "in_progress"
            or "conclusion" not in current
            or current["conclusion"] is not None
            or boundary.established_at >= context.created_at
            or verified_caller(api, cutover, receiver.caller_sha) != receiver.implementation
        ):
            return None
        meter.check_deadline()
        rows, inventory = _subject_rows(api, cutover, boundary, current, receiver, intake.retain)
        meter.check_deadline()
        challenge = secrets.token_hex(32)
        coverage = subject.witness.verify_subject(boundary, receiver, inventory, challenge, meter)
        meter.check_deadline()
        if (
            type(coverage) is not SubjectCoverage
            or _scope_binding(coverage.receiver) != _scope_binding(receiver)
            or not all(
                accounting_digest(item)
                for item in (
                    coverage.boundary,
                    coverage.inventory,
                    coverage.challenge,
                    coverage.evidence_digest,
                )
            )
            or (coverage.boundary, coverage.inventory, coverage.challenge)
            != (digest, inventory, challenge)
            or type(coverage.writers) is not tuple
            or len(coverage.writers) > MAX_PENDING
            or type(coverage.excluded) is not tuple
            or len(coverage.excluded) > MAX_PENDING
            or type(coverage.historical_exclusions) is not tuple
            or len(coverage.historical_exclusions) > MAX_PENDING
            or type(coverage.admissions) is not tuple
            or len(coverage.admissions) > len(coverage.writers)
        ):
            return None
        writers: set[accounting.RunScope] = set()
        for scope in coverage.writers:
            if (
                _scope_binding(scope) is None
                or scope in (receiver, boundary.observer)
                or scope not in rows
                or scope in writers
                or slots.get(scope.slot) != scope
            ):
                return None
            writers.add(scope)
        excluded: set[accounting.RunScope] = set()
        for scope in coverage.excluded:
            if _scope_binding(scope) is None or scope in excluded or scope in writers:
                return None
            excluded.add(scope)
        if writers | excluded != rows.keys() - {boundary.observer, receiver}:
            return None
        historical: set[accounting.RunScope] = set()
        historical_ids: set[int] = set()
        for scope in coverage.historical_exclusions:
            if (
                _scope_binding(scope) is None
                or scope.repository != receiver.repository
                or scope.repository_id != receiver.repository_id
                or scope.run >= boundary.observer.run
                or scope.run in historical_ids
                or any(scope.run == row.run for row in rows)
            ):
                return None
            historical.add(scope)
            historical_ids.add(scope.run)
        admissions: dict[accounting.RunScope, accounting.Admission] = {}
        for admission in coverage.admissions:
            if (
                type(admission) is not ledger.Admission
                or type(admission.writer) is not ledger.Writer
                or _scope_binding(admission.writer.scope) is None
                or admission.writer.scope not in writers
                or admission.writer.scope in admissions
            ):
                return None
            admissions[admission.writer.scope] = admission
        pending.update((scope.run, scope.attempt) for scope in writers)
        status_scope = _subject_digest("status", digest, _scope_binding(receiver), inventory)
        charged: dict[int, tuple[accounting.ChargeRecord, ...]] = {}
        quiet: dict[int, _QuietPredecessor] = {}
        mirrors: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}
        retirements: list[SubjectRetirement] = []
        for scope in sorted(writers, key=lambda item: rows[item]["run_number"]):
            if scope.run in observations.unbound_accounting:
                return None
            row = rows[scope]
            record = core.file_bytes(api, PATH, scope.caller_sha)
            if (
                record is None
                or hashlib.sha256(record).hexdigest() != cutover.identity
                or verified_caller(api, cutover, scope.caller_sha) != scope.implementation
                or row["conclusion"] not in {"success", "cancelled"}
            ):
                return None
            saved_pending: set[tuple[int, int]] = set()
            if row["conclusion"] == "success":
                try:
                    state = saved_checkpoint(api, cutover, row, branch, now)
                except (ValueError, OSError):
                    intake.gaps.add(scope.run)
                    raise
                intake.retain(state)
                saved = state["recovery_frontier"]
                if scope.run in saved.get("observation_gaps", []):
                    return None
                saved_pending = {(item["run_id"], item["run_attempt"]) for item in saved["pending"]}
                if (
                    saved.get("accounting_observer")
                    != {"lineage": enrollment.lineage, "generation": enrollment.generation}
                    or saved.get("authority") is not False
                    or saved.get("observation_only") is not True
                    or saved.get("pending_overflow") is not None
                    or saved.get("observation_gap_overflow") is True
                ):
                    return None
                mirrors[scope.run] = (row, _subject_mirror(state, boundary))
            elif (
                scope.run in observations.writers
                or (context.previous or {}).get("run_id") == scope.run
            ):
                return None
            close, charges = _accounted_close(api, scope, proof, closure_witness)
            _subject_charges(boundary, admissions, scope, close, charges)
            if charges and scope.run in mirrors and (scope.run, scope.attempt) not in saved_pending:
                return None
            status = _verify_predecessor_status(
                api, cutover, proof, close, status_scope=status_scope
            )
            retirements.append(SubjectRetirement(close, charges, status))
            charged[scope.run] = charges
            quiet[scope.run] = _QuietPredecessor(close, row["run_number"], scope.run not in mirrors)

        intake.flush()
        excluded.update(historical)
        excluded_pairs = {(scope.run, scope.attempt) for scope in excluded}
        retiring_pairs = {(scope.run, scope.attempt) for scope in writers}
        settled: set[int] = set()
        if (
            admissions
            or len(pending) > MAX_PENDING
            or frontier.get("pending_overflow") is not None
            or observations.overflow
            or observations.unidentified_gap
            or observations.metadata_since is not None
            or not intake.gaps <= {scope.run for scope in excluded}
            or pending - retiring_pairs - {(receiver.run, receiver.attempt)} - excluded_pairs
            or _ordered_observer_spend(
                api, {}, replace(cutover, denials={}), enrollment, mirrors, charged, quiet, settled
            )
            is not None
            or settled != {scope.run for scope in writers}
        ):
            return None
        retained = _subject_retention(context, frontier, receiver)
        status_evidence = _require_subject_quiet(subject, receiver, inventory, meter)
        # A late read cannot overwrite or silently bypass a new restriction.
        if (
            _subject_retention(context, context.frontier, receiver) != retained
            or observations.overflow
            or observations.unidentified_gap
            or observations.metadata_since is not None
            or set(observations.gaps or ()) - {scope.run for scope in excluded}
        ):
            return None
        previous = context.previous
        if previous is None:
            return None
        # A local mirror can retain a denial but cannot attest to a debit.
        # Any already-known intersection must agree with the exact closed spend.
        spend = _accounted_spend(charged, previous)
        for state in (previous, cutover.denials):
            mirror = _subject_mirror(state, boundary)
            if any(
                spend[name].get(alias) != run
                for name in ("reruns", "ordinary_subjects")
                for alias, run in mirror[name].items()
            ) or _subject_reservation(state, boundary):
                return None
        stored, spend_issues = _merge_archive_budgets(previous, [previous, spend])
        try:
            _validate_denial_union(stored, now)
        except _DenialValidationRefused as error:
            spend_issues.add(str(error))
            intake.gaps.update(scope.run for scope in writers)
            intake._unknown(_denial_since(previous), context.created_at)
            observations.overflow = True
            frontier["cutover_terminal"] = True
            return None
        stored.baseline = _denial_baseline(previous)
        stored.since = min(
            [_denial_since(previous), *(core.utc(rows[scope]["created_at"]) for scope in writers)]
        )
        if isinstance(previous, _DenialState):
            stored.retired = previous.retired
        meter.check_deadline()
        if _subject_expired(subject.deadline):
            return None
        if spend_issues or len(_compact(stored)) + 1 > core.MAX_STATE_BYTES:
            intake.gaps.update(scope.run for scope in writers)
            intake._unknown(stored.since, context.created_at)
            observations.overflow = True
            frontier["cutover_terminal"] = True
            context.previous = stored
            return None
        effective_expiry = min(
            subject.deadline,
            datetime.now(UTC) + timedelta(seconds=max(0.0, api.deadline - time.monotonic())),
        )
        intake.flush(retired=retiring_pairs)
        stored.retired |= retiring_pairs
        context.previous = stored
        return SubjectSettlement(
            boundary,
            receiver,
            inventory,
            tuple(sorted(excluded, key=lambda scope: scope.slot)),
            coverage.evidence_digest,
            status_evidence,
            tuple(retirements),
            tuple(
                sorted(
                    key
                    for charges in charged.values()
                    for charge in charges
                    for key in charge.request.allowance_keys
                )
            ),
            effective_expiry,
            api.deadline,
            _subject_retention(context, frontier, receiver),
        )
    except (ValueError, OSError, AttributeError, core.ScheduledBudgetDeferred):
        return None
    finally:
        if intake is not None:
            intake.flush()


def writer_contract(api: core.GitHub, source: str) -> str:
    """Hash the canonical writer workflow, local setup and complete Python package."""
    api.check_deadline()
    if source in api._writer_contracts:
        core._require_blob_memo_scope(api)
        return api._writer_contracts[source]
    tree = (
        api.request("GET", f"/repos/Strukturpiloten/boxferry/git/trees/{source}?recursive=1")
        if api._ordinary_objects is None
        else core.immutable_tree(api, source, canonical=True)
    )
    if not isinstance(tree, dict) or tree.get("truncated") is not False:
        raise recovery.RecoveryRefused("canonical writer tree is incomplete")
    rows = tree.get("tree")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 20_000:
        raise recovery.RecoveryRefused("canonical writer inventory is outside its bound")
    entries = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str):
            raise recovery.RecoveryRefused("canonical writer tree is malformed")
        path = row["path"]
        if path not in WRITER_FILES and not path.startswith("automation/src/boxferry_ci/"):
            continue
        if row.get("type") == "tree" and path not in WRITER_FILES:
            continue
        if path in entries or row.get("type") != "blob" or row.get("mode") != "100644":
            raise recovery.RecoveryRefused("canonical writer source is not a unique regular file")
        entries[path] = core.revision(row.get("sha"))
    if not WRITER_FILES <= entries.keys() or len(entries) > 160:
        raise recovery.RecoveryRefused("canonical writer contract is incomplete")
    digest = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode())
    api.check_deadline()
    api._writer_contracts[source] = digest.hexdigest()
    return digest.hexdigest()


def normalized_caller(content: bytes, source: str) -> bytes:
    jobs = recovery.job_blocks(content)
    job = jobs.get("eligibility", "")
    exact_use = f"    uses: {core.SHARED_WORKFLOW_PATH}@{source}".encode()
    exact_input = f"      automation-sha: {source}\n".encode()
    if (
        set(jobs) != {"eligibility"}
        or content.count(exact_use) != 1
        or content.count(exact_input) != 1
        or re.findall(r"(?m)^    uses: ([^\s#]+)", job) != [f"{core.SHARED_WORKFLOW_PATH}@{source}"]
        or re.search(rb"(?m)^\s+(?:secrets|steps|run|env):", content) is not None
    ):
        raise recovery.RecoveryRefused("dependency writer caller is outside the protected contract")
    return content.replace(exact_use, exact_use.replace(source.encode(), b"<revision>")).replace(
        exact_input, b"      automation-sha: <revision>\n"
    )


def workflow_catalog(api: core.GitHub, head: str, normalized: bytes) -> str:
    api.check_deadline()
    core._require_blob_memo_scope(api)
    if head not in api._writer_catalogs:
        modes: dict[str, str] = {}
        tree = recovery.inventory(api, head, modes=modes)
        files = {
            path: (blob, modes[path])
            for path, blob in tree.items()
            if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path)
        }
        if core.WORKFLOW_PATH not in files or len(files) > 100:
            raise recovery.RecoveryRefused("protected workflow catalog is incomplete")
        if any(mode != "100644" for _, mode in files.values()):
            raise recovery.RecoveryRefused("protected workflow catalog has a nonregular workflow")
        files[core.WORKFLOW_PATH] = (hashlib.sha256(normalized).hexdigest(), "100644")
        encoded = json.dumps(files, separators=(",", ":"), sort_keys=True).encode()
        api._writer_catalogs[head] = hashlib.sha256(encoded).hexdigest()
    api.check_deadline()
    return api._writer_catalogs[head]


def verified_caller(
    api: core.GitHub,
    cutover: Cutover,
    head: str,
    *,
    allow_legacy: bool = False,
) -> str:
    caller = core.file_bytes(api, core.WORKFLOW_PATH, head)
    match = re.search(
        rf"(?m)^    uses: {re.escape(core.SHARED_WORKFLOW_PATH)}@([a-f0-9]{{40}})(?: |$)".encode(),
        caller or b"",
    )
    if caller is None or match is None:
        raise recovery.RecoveryRefused("protected commit has no immutable dependency writer caller")
    source = match[1].decode()
    normalized = normalized_caller(caller, source)
    if normalized != cutover.frozen_caller:
        raise recovery.RecoveryRefused("protected dependency writer caller contract changed")
    if workflow_catalog(api, head, normalized) not in cutover.workflow_catalogs:
        raise recovery.RecoveryRefused("protected workflow catalog has not been reviewed")
    if not (allow_legacy and source == cutover.anchor_source and source in LEGACY_ANCHORS):
        if writer_contract(api, source) not in cutover.writer_contracts:
            raise recovery.RecoveryRefused("canonical writer closure is unsupported by this record")
    return source


def load(api: core.GitHub, current: dict[str, Any], branch: str) -> Cutover | None:
    raw = core.file_bytes(api, PATH, core.revision(current.get("head_sha")))
    if raw is None:
        return None
    if len(raw) > MAX_RECORD_BYTES:
        raise recovery.RecoveryRefused("protected dependency cutover record exceeds its byte bound")
    try:
        value = json.loads(raw, object_pairs_hook=recovery.unique_object)
    except (ValueError, RecursionError) as error:
        raise recovery.RecoveryRefused(
            "protected dependency cutover record is malformed"
        ) from error
    if (
        not isinstance(value, dict)
        or set(value)
        != {
            "schema",
            "repository",
            "repository_id",
            "workflow_id",
            "mode",
            "freeze_pr",
            "freeze_sha",
            "freeze_source",
            "anchor",
            "denials",
            "writer_contracts",
            "workflow_catalogs",
        }
        or type(value["schema"]) is not int
        or value["schema"] != 2
        or value["repository"] != api.repository
        or value["mode"]
        not in (
            "first-enablement",
            "continuing",
        )
    ):
        raise recovery.RecoveryRefused("protected dependency cutover identity is unsupported")
    contracts, catalogs = value["writer_contracts"], value["workflow_catalogs"]
    for hashes in (contracts, catalogs):
        if (
            not isinstance(hashes, list)
            or not 1 <= len(hashes) <= 8
            or any(
                not isinstance(item, str) or re.fullmatch(r"[a-f0-9]{64}", item) is None
                for item in hashes
            )
            or len(hashes) != len(set(hashes))
        ):
            raise recovery.RecoveryRefused("cutover has no bounded reviewed writer contract")
    anchor = value["anchor"]
    if (
        not isinstance(anchor, dict)
        or set(anchor) != {"run_id", "run_number", "source", "head", "sha256"}
        or any(
            type(item) is not int or item < 1
            for item in (
                value["repository_id"],
                value["workflow_id"],
                value["freeze_pr"],
                anchor.get("run_id"),
                anchor.get("run_number"),
            )
        )
    ):
        raise recovery.RecoveryRefused("protected dependency cutover anchor is incomplete")
    digest = anchor["sha256"]
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise recovery.RecoveryRefused("protected dependency cutover archive has no exact digest")
    repository = api.get("")
    if (
        repository.get("id") != value["repository_id"]
        or repository.get("full_name") != api.repository
    ):
        raise recovery.RecoveryRefused("protected cutover repository identity changed")
    denials = value["denials"]
    if (
        not isinstance(denials, dict)
        or set(denials) != {"reruns", "recoveries"}
        or not all(isinstance(item, dict) for item in denials.values())
    ):
        raise recovery.RecoveryRefused("protected cutover denial ledger is malformed")
    workflow = api.get("actions/workflows/dependency-eligibility.yml")
    if (
        workflow.get("id") != value["workflow_id"]
        or current.get("workflow_id") != value["workflow_id"]
        or workflow.get("path") != core.WORKFLOW_PATH
    ):
        raise recovery.RecoveryRefused("cutover does not bind the registered dependency writer")
    protected = api.get(f"branches/{quote(branch, safe='')}")
    head = core.target_revision(api, branch)
    if (
        protected.get("protected") is not True
        or protected.get("name") != branch
        or core.file_bytes(api, PATH, head) != raw
    ):
        raise recovery.RecoveryRefused("cutover record is absent from the current protected target")
    frozen = core.revision(value["freeze_sha"])
    core.require_ancestor(api, frozen, head)
    observer = core.revision(value["freeze_source"])
    caller = core.file_bytes(api, core.WORKFLOW_PATH, frozen)
    if (
        caller is None
        or writer_contract(api, observer) not in contracts
        or core.file_bytes(api, PATH, frozen) is not None
    ):
        raise recovery.RecoveryRefused(
            "cutover freeze does not bind the closed observation-only caller"
        )
    normalized = normalized_caller(caller, observer)
    if workflow_catalog(api, frozen, normalized) not in catalogs:
        raise recovery.RecoveryRefused("cutover freeze has an unreviewed full workflow catalog")
    pr = api.get(f"pulls/{value['freeze_pr']}")
    base = pr.get("base")
    if (
        not isinstance(base, dict)
        or not isinstance(base.get("repo"), dict)
        or (
            pr.get("number"),
            pr.get("state"),
            pr.get("merged"),
            pr.get("merge_commit_sha"),
            base.get("ref"),
            base["repo"].get("full_name"),
        )
        != (value["freeze_pr"], "closed", True, frozen, branch, api.repository)
    ):
        raise recovery.RecoveryRefused("cutover freeze lacks its exact protected merge identity")
    return Cutover(
        hashlib.sha256(raw).hexdigest(),
        value["workflow_id"],
        value["mode"],
        core.utc(pr.get("merged_at")),
        frozen,
        observer,
        anchor["run_id"],
        anchor["run_number"],
        core.revision(anchor["source"]),
        core.revision(anchor["head"]),
        digest,
        denials,
        frozenset(contracts),
        frozenset(catalogs),
        normalized,
        repository_id=value["repository_id"],
    )


def contiguous(
    cutover: Cutover, anchor: dict[str, Any], current: dict[str, Any], runs: list[dict[str, Any]]
) -> None:
    first, last = anchor.get("run_number"), current.get("run_number")
    if (
        type(first) is not int
        or type(last) is not int
        or not cutover.anchor_number <= first < last <= first + 99
    ):
        raise recovery.RecoveryRefused("cutover is outside the bounded writer sequence")
    numbers: dict[int, int] = {}
    for run in runs:
        number = run.get("run_number")
        if type(number) is not int or run.get("workflow_id") != cutover.workflow:
            raise recovery.RecoveryRefused(
                "cutover history does not identify one registered workflow sequence"
            )
        if number in numbers:
            raise recovery.RecoveryRefused(
                "cutover history contains duplicate writer sequence numbers"
            )
        numbers[number] = run["id"]
    if (
        numbers.get(first) != anchor["id"]
        or numbers.get(last) != current["id"]
        or any(number not in numbers for number in range(first, last + 1))
    ):
        raise recovery.RecoveryRefused("cutover history has a missing writer execution")


def bootstrap(
    api: core.GitHub, cutover: Cutover, branch: str, now: datetime
) -> tuple[dict[str, Any], dict[str, Any]]:
    run = api.get(f"actions/runs/{cutover.anchor_run}")
    if (
        run.get("id"),
        run.get("run_number"),
        run.get("run_attempt"),
        run.get("workflow_id"),
        run.get("head_sha"),
    ) != (
        cutover.anchor_run,
        cutover.anchor_number,
        1,
        cutover.workflow,
        cutover.anchor_head,
    ) or not core.trusted_run(api, run, cutover.anchor_source, branch):
        raise recovery.RecoveryRefused(
            "cutover anchor is not the exact completed protected attempt"
        )
    state = recovery.checkpoint_payload(
        api,
        run,
        cutover.anchor_source,
        branch,
        recovery.effect_floor(api, cutover.anchor_source),
        now,
        expected_digest=cutover.anchor_digest,
    )
    frontier = state["recovery_frontier"]
    if cutover.mode == "continuing":
        if (
            cutover.anchor_source not in LEGACY_ANCHORS
            or verified_caller(api, cutover, run["head_sha"], allow_legacy=True)
            != cutover.anchor_source
            or frontier.get("pending")
            or frontier.get("fence")
            or frontier.get("authority") is not True
            or core.utc(run["created_at"]) > cutover.freeze_at
        ):
            raise recovery.RecoveryRefused(
                "cutover lacks a clean continuing budget before the freeze"
            )
    else:
        if (
            cutover.anchor_source != cutover.freeze_source
            or frontier.get("observation_only") is not True
            or "observation_gaps" in frontier
            or core.utc(run["created_at"]) <= cutover.freeze_at
            or core.file_bytes(api, PATH, run["head_sha"]) is not None
            or verified_caller(api, cutover, run["head_sha"]) != cutover.freeze_source
        ):
            raise recovery.RecoveryRefused(
                "cutover lacks the required post-freeze observation boundary"
            )
        verify_interval(api, cutover, cutover.freeze_sha, run["head_sha"])
        if cutover.anchor_number != 1 or state["reruns"] or state.get("recoveries"):
            raise recovery.RecoveryRefused(
                "first enablement requires observation of the original registered run"
            )
    return run, state


def verify_interval(api: core.GitHub, cutover: Cutover, lower: str, head: str) -> None:
    if head == lower:
        return
    comparison = api.get(f"compare/{lower}...{head}")
    commits = comparison.get("commits")
    base = comparison.get("merge_base_commit")
    if (
        not isinstance(base, dict)
        or base.get("sha") != lower
        or comparison.get("status") != "ahead"
        or not isinstance(commits, list)
        or not 1 <= len(commits) <= 50
        or comparison.get("total_commits") != len(commits)
    ):
        raise recovery.RecoveryRefused(
            "cutover observation interval lacks complete protected ancestry"
        )
    activated = core.file_bytes(api, PATH, lower) is not None
    for entry in commits:
        if not isinstance(entry, dict):
            raise recovery.RecoveryRefused("protected writer history has malformed commits")
        version = core.revision(entry.get("sha"))
        source = verified_caller(api, cutover, version)
        record = core.file_bytes(api, PATH, version)
        if record is None:
            if activated or source != cutover.freeze_source:
                raise recovery.RecoveryRefused("an alternate writer entered the observation window")
        elif hashlib.sha256(record).hexdigest() != cutover.identity:
            raise recovery.RecoveryRefused("protected cutover records are immutable")
        else:
            activated = True


def import_ordinary_subjects(api: core.GitHub, previous: dict[str, Any]) -> None:
    """Reconstruct legacy PR aliases from positive provider evidence or refuse activation."""
    subjects = previous["ordinary_subjects"]
    unresolved = set(previous["reruns"].values()) - set(subjects.values())
    if len(unresolved) > 20:
        raise recovery.RecoveryRefused("legacy ordinary spends exceed the alias proof bound")
    for identifier in sorted(unresolved):
        run = api.get(f"actions/runs/{identifier}")
        source = core.revision(run.get("head_sha"))
        if run.get("id") != identifier or not core.candidate_run(api, run, source):
            raise recovery.RecoveryRefused("legacy ordinary spend no longer has its original run")
        if run["event"] == "merge_group":
            continue
        prs = run.get("pull_requests")
        if (
            not isinstance(prs, list)
            or len(prs) != 1
            or not isinstance(prs[0], dict)
            or type(prs[0].get("number")) is not int
            or prs[0]["number"] < 1
            or not isinstance(prs[0].get("head"), dict)
            or prs[0]["head"].get("sha") != source
        ):
            raise recovery.RecoveryRefused("legacy ordinary spend lacks an authenticated PR alias")
        subject = recovery.ordinary_subject(prs[0]["number"], source)
        if subject in subjects and subjects[subject] != identifier:
            raise recovery.RecoveryRefused("legacy ordinary spend has a conflicting PR alias")
        subjects[subject] = identifier


def authoritative(state: dict[str, Any], cutover: Cutover) -> bool:
    frontier = state["recovery_frontier"]
    return (
        frontier.get("cutover") == cutover.identity
        and frontier.get("authority") is True
        and not frontier.get("pending")
        and not frontier.get("fence")
    )


def saved_checkpoint(
    api: core.GitHub,
    cutover: Cutover,
    run: dict[str, Any],
    branch: str,
    now: datetime,
) -> dict[str, Any]:
    source = recovery.immutable_service_source(run)
    head = core.revision(run.get("head_sha"))
    record = core.file_bytes(api, PATH, head)
    if record is None or hashlib.sha256(record).hexdigest() != cutover.identity:
        raise recovery.RecoveryRefused("protected cutover records are immutable")
    if run.get("workflow_id") != cutover.workflow or verified_caller(api, cutover, head) != source:
        raise recovery.RecoveryRefused("prior writer does not match the protected caller")
    state = recovery.checkpoint_payload(
        api, run, source, branch, recovery.effect_floor(api, source), now
    )
    if state["recovery_frontier"].get("cutover") != cutover.identity:
        raise recovery.RecoveryRefused("checkpoint does not bind the exact cutover record")
    return state


def select_anchor(
    api: core.GitHub,
    cutover: Cutover,
    current: dict[str, Any],
    branch: str,
    now: datetime,
    evidence: dict[int, tuple[dict[str, Any], dict[str, Any]]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Search this writer's recent successes across compatible pins in either direction."""
    items = api.get(WORKFLOW_RUNS).get("workflow_runs")
    if (
        not isinstance(items, list)
        or len(items) > 30
        or not all(isinstance(item, dict) for item in items)
    ):
        raise recovery.RecoveryRefused("cutover checkpoint discovery is incomplete")
    checked = set()
    for item in items:
        identifier = item.get("id")
        if (
            type(identifier) is not int
            or identifier < 1
            or identifier in checked
            or type(item.get("run_number")) is not int
        ):
            raise recovery.RecoveryRefused(
                "cutover checkpoint discovery has ambiguous run identities"
            )
        checked.add(identifier)
    for item in sorted(items, key=lambda row: row["run_number"], reverse=True):
        if item["run_number"] >= current["run_number"]:
            continue
        identifier = item["id"]
        run = api.get(f"actions/runs/{identifier}")
        if (
            run.get("id") != identifier
            or run.get("workflow_id") != cutover.workflow
            or run.get("run_number") != item["run_number"]
        ):
            raise recovery.RecoveryRefused("cutover checkpoint discovery changed writer identity")
        record = core.file_bytes(api, PATH, core.revision(run.get("head_sha")))
        if record is None:
            continue
        if hashlib.sha256(record).hexdigest() != cutover.identity:
            raise recovery.RecoveryRefused("protected cutover records are immutable")
        try:
            state = saved_checkpoint(api, cutover, run, branch, now)
        except (core.EligibilityError, recovery.RecoveryRefused):
            # The full interval scan still has to reconcile this exact execution.
            continue
        evidence[run["id"]] = (run, state)
        if authoritative(state, cutover):
            return run, state
        last_anchor = state["recovery_frontier"].get("predecessor_run_id")
        if (
            last_anchor is not None
            and last_anchor not in checked
            and last_anchor != cutover.anchor_run
        ):
            older = api.get(f"actions/runs/{last_anchor}")
            if (
                older.get("id") != last_anchor
                or type(older.get("run_number")) is not int
                or older["run_number"] >= run["run_number"]
            ):
                raise recovery.RecoveryRefused("stored cutover predecessor changed identity")
            old_state = saved_checkpoint(api, cutover, older, branch, now)
            if authoritative(old_state, cutover):
                evidence[last_anchor] = (older, old_state)
                return older, old_state
    return bootstrap(api, cutover, branch, now)


def context(
    api: core.GitHub,
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    implementation: str,
    branch: str,
    now: datetime,
    floor: datetime,
    cutover: Cutover,
    *,
    observations: core.ObservationHistory | None = None,
    accounting_enrollment: AccountingEnrollment | None = None,
    accounting_proof: PredecessorAccounting | None = None,
    accounting_result: Callable[[VerifiedPredecessorInterval], None] | None = None,
) -> recovery.ServiceContext:
    limit, deadline = api.request_limit, api.deadline
    api.request_limit = limit - 32
    api.deadline = min(time.monotonic() + 180, deadline - 40)
    try:
        return reconcile(
            api,
            current,
            previous,
            implementation,
            branch,
            now,
            floor,
            cutover,
            observations=observations,
            accounting_enrollment=accounting_enrollment,
            accounting_proof=accounting_proof,
            accounting_result=accounting_result,
        )
    finally:
        api.request_limit, api.deadline = limit, deadline


def _same_writer_identity(left: dict[str, Any], right: dict[str, Any]) -> bool:
    """Compare the exact fields shared by the fresh and pending writer reads."""
    identity = (
        "id",
        "run_attempt",
        "run_number",
        "created_at",
        "head_sha",
        "workflow_id",
        "event",
        "head_branch",
        "path",
        "referenced_workflows",
        "status",
        "conclusion",
    )
    if not all(
        type(left.get(key)) is int for key in ("id", "run_attempt", "run_number", "workflow_id")
    ):
        return False
    return all(
        key in left
        and key in right
        and type(left[key]) is type(right[key])
        and left[key] == right[key]
        for key in identity
    )


def reconcile(
    api: core.GitHub,
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    implementation: str,
    branch: str,
    now: datetime,
    floor: datetime,
    cutover: Cutover,
    *,
    observations: core.ObservationHistory | None = None,
    accounting_enrollment: AccountingEnrollment | None = None,
    accounting_proof: PredecessorAccounting | None = None,
    accounting_result: Callable[[VerifiedPredecessorInterval], None] | None = None,
) -> recovery.ServiceContext:
    """Reconcile all executions since the last authoritative checkpoint."""
    created = core.utc(current.get("created_at"))
    prior = (previous or {}).get("recovery_frontier", {})
    previous_record = prior.get("cutover")
    evidence: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}
    pending = {(item["run_id"], item["run_attempt"]) for item in prior.get("pending", [])}
    # Typed archives make earlier claim attempts durable even when there was no
    # local spend mirror. No later provider outcome can remove such a pair alone.
    accounting_pending = set(pending) if "accounting_observer" in prior else set()
    accounting_candidates: dict[int, tuple[dict[str, Any], str]] = {}
    unread_checkpoints = set() if observations is None else set(observations.unbound_accounting)
    accounting_requested = (
        "accounting_observer" in prior
        or bool(unread_checkpoints)
        or accounting_enrollment is not None
        or accounting_proof is not None
        or accounting_result is not None
    )
    enrollment = None
    slots: dict[tuple[int, int, int], accounting.RunScope] = {}
    carried_overflow = prior.get("pending_overflow")
    checkpoint = None
    transient = None
    terminal = (
        prior.get("fence") or "prior cutover has unresolved effect history"
        if accounting_requested and prior.get("cutover_terminal") is True
        else None
    )
    if accounting_requested and (
        prior.get("cutover_refused") is True or prior.get("legacy_fence") is not None
    ):
        terminal = terminal or "prior cutover has unresolved legacy history"
    admitted = False
    verified_interval = None
    settled_checkpoints: set[int] = set()
    settled_skips: set[int] = set()
    accounted: dict[int, tuple[accounting.ChargeRecord, ...]] = {}
    pending_read: dict[int, dict[str, Any]] = {}
    status_quiet: set[int] = set()
    retired_pairs: set[tuple[int, int]] = set()
    try:
        if accounting_enrollment is not None:
            if type(accounting_enrollment) is not AccountingEnrollment:
                raise recovery.RecoveryRefused("predecessor enrollment is malformed")
            slots = accounting_enrollment.verified_slots(api, cutover)
            enrollment = accounting_enrollment
        if accounting_proof is not None and (
            enrollment is None
            or type(accounting_proof) is not PredecessorAccounting
            or not accounting_proof.matches(enrollment)
        ):
            transient = "predecessor accounting proof does not bind the enrolled generation"
            accounting_proof = None
        retained_observer = prior.get("accounting_observer")
        if (
            enrollment is not None
            and retained_observer is not None
            and retained_observer["lineage"] != enrollment.lineage
        ):
            terminal = terminal or "prior enrolled observation uses another ledger lineage"
        if previous_record is not None and previous_record != cutover.identity:
            raise recovery.RecoveryRefused("protected cutover records are immutable")
        if (
            type(current.get("run_number")) is not int
            or current.get("run_attempt") != 1
            or created < floor
        ):
            raise recovery.RecoveryRefused("cutover writer and predecessor are out of sequence")
        head = core.revision(current.get("head_sha"))
        if verified_caller(api, cutover, head) != implementation:
            raise recovery.RecoveryRefused("current cutover run did not use the protected caller")
        checkpoint, anchor_state = select_anchor(api, cutover, current, branch, now, evidence)
        evidence[checkpoint["id"]] = (checkpoint, anchor_state)
        settled_checkpoints.add(checkpoint["id"])
        admitted = authoritative(anchor_state, cutover)
        if core.utc(checkpoint["created_at"]) > created or checkpoint["id"] >= current["id"]:
            raise recovery.RecoveryRefused("cutover writer and predecessor are out of sequence")
        interval_start = checkpoint["head_sha"] if admitted else cutover.freeze_sha
        verify_interval(api, cutover, interval_start, head)
        start = core.utc(checkpoint["created_at"])
        records = recovery.history_runs(api, start)
        contiguous(cutover, checkpoint, current, records)
        observed_by_id = {run["id"]: run for run in records}
        # The proof window uses the same exact anchor and executing attempt
        # returned by the registered sequence, not merely its run numbers.
        if (
            current.get("status") == "in_progress"
            and "conclusion" in current
            and current["conclusion"] is None
            and all(
                _same_writer_identity(observed_by_id[run["id"]], run)
                for run in (checkpoint, current)
            )
            and all(core.utc(run.get("created_at")) >= start for run in records)
        ):
            verified_interval = core.MetadataCoverage(start, created)
        if prior.get("cutover_terminal") is True:
            terminal = prior.get("fence") or "prior cutover has unresolved effect history"
        if accounting_requested and any(
            front.get("cutover_refused") is True or front.get("legacy_fence") is not None
            for front in (prior, anchor_state["recovery_frontier"])
        ):
            terminal = terminal or "prior cutover has unresolved legacy history"
        for _, observed_state in evidence.values():
            frontier = observed_state["recovery_frontier"]
            observed_pending = {
                (item["run_id"], item["run_attempt"]) for item in frontier.get("pending", [])
            }
            pending.update(observed_pending)
            if "accounting_observer" in frontier:
                accounting_pending.update(observed_pending)
            if frontier.get("cutover_terminal") is True:
                terminal = (
                    terminal or frontier.get("fence") or "prior cutover has unresolved effects"
                )
        known = {run["id"]: run for run in records}
        # A recorded pending actor is an independent identity, even if a later
        # query no longer returns it. A missing actor supplies no such closure.
        for identifier, attempt in sorted(pending):
            try:
                run = api.get(f"actions/runs/{identifier}")
            except core.MissingResource:
                terminal = "a recorded pending writer is missing; retry budget remains suspended"
                continue
            if (
                run.get("id") != identifier
                or run.get("run_attempt") != attempt
                or run.get("workflow_id") != cutover.workflow
            ):
                terminal = "a recorded pending writer changed its provider identity"
            elif identifier not in known:
                terminal = "the bounded writer sequence omits a recorded pending execution"
            elif identifier == checkpoint["id"]:
                if (
                    (identifier, attempt) not in accounting_pending
                    and verified_interval is not None
                    and _same_writer_identity(run, checkpoint)
                ):
                    pending.discard((identifier, attempt))
                else:
                    transient = transient or prior.get("fence")
                    if verified_interval is not None:
                        transient = (
                            transient or "the pending predecessor changed during verification"
                        )
            else:
                known[identifier] = run
                if enrollment is not None:
                    pending_read[identifier] = run
        observer_seen = cutover.mode == "first-enablement" or admitted
        newer_completed = False
        for run in sorted(known.values(), key=lambda item: item["run_number"]):
            if run["id"] in (checkpoint["id"], current["id"]):
                continue
            try:
                source = recovery.immutable_service_source(run)
                run_head = core.revision(run.get("head_sha"))
                legacy = not admitted and core.utc(run.get("created_at")) <= cutover.freeze_at
                if verified_caller(api, cutover, run_head, allow_legacy=legacy) != source:
                    raise recovery.RecoveryRefused("intervening execution used another writer")
                record = core.file_bytes(api, PATH, run_head)
                if run.get("run_attempt") != 1:
                    terminal = "cutover history contains an ambiguous earlier attempt"
                    continue
                pair_key = (run["id"], run["run_attempt"])
                if run.get("status") != "completed":
                    pending.add(pair_key)
                    continue
                if run["run_number"] > current["run_number"]:
                    newer_completed = True
                if run.get("conclusion") == "skipped" and recovery.skipped_service(
                    api, run, source, branch
                ):
                    pending.discard(pair_key)
                    settled_skips.add(run["id"])
                    continue
                protected_predecessor = (
                    enrollment is not None
                    and (cutover.repository_id, *pair_key) in slots
                    and admitted
                    and not legacy
                    and record is not None
                    and hashlib.sha256(record).hexdigest() == cutover.identity
                    and checkpoint["run_number"] < run["run_number"] < current["run_number"]
                )
                if run.get("conclusion") != "success":
                    if protected_predecessor and run.get("conclusion") == "cancelled":
                        # A known cancellation or claim marker is unresolved until
                        # the accounting merge and validation succeed.
                        accounting_pending.add(pair_key)
                        pending.add(pair_key)
                        accounting_candidates[run["id"]] = (run, source)
                    else:
                        terminal = "a prior writer ended without a completed checkpoint"
                    continue
                if record is not None:
                    pair = evidence.get(run["id"])
                    if (
                        pair is not None
                        and (
                            accounting_requested
                            or "accounting_observer" in pair[1]["recovery_frontier"]
                        )
                        and (
                            not _same_writer_identity(pair[0], run)
                            or _repository_identity(pair[0]) != _repository_identity(run)
                        )
                    ):
                        del evidence[run["id"]]
                        unread_checkpoints.add(run["id"])
                        raise recovery.RecoveryRefused(
                            "intervening checkpoint and current writer rows disagree"
                        )
                    state = (
                        pair[1]
                        if pair is not None
                        else saved_checkpoint(api, cutover, run, branch, now)
                    )
                else:
                    state = recovery.checkpoint_payload(
                        api, run, source, branch, recovery.effect_floor(api, source), now
                    )
                    frontier = state["recovery_frontier"]
                    if legacy and source == cutover.anchor_source:
                        if (
                            frontier.get("fence")
                            or frontier.get("pending")
                            or frontier.get("authority") is not True
                        ):
                            terminal = (
                                "legacy writer history is unresolved before protected cutover"
                            )
                    elif (
                        not admitted
                        and source == cutover.freeze_source
                        and frontier.get("observation_only") is True
                    ):
                        inherited = recovery.merge_budgets(
                            anchor_state, [item for _, item in evidence.values()]
                        )
                        if any(
                            inherited.get(ledger, {}).get(key) != value
                            for ledger in ("reruns", "recoveries")
                            for key, value in state.get(ledger, {}).items()
                        ):
                            terminal = "the observer checkpoint introduces an unaccounted spend"
                        elif "observation_gaps" not in frontier:
                            observer_seen = True
                    else:
                        terminal = "an unreconciled writer executed outside the protected record"
                evidence[run["id"]] = (run, state)
                frontier = state["recovery_frontier"]
                # A writer can publish useful facts while still carrying its own
                # unresolved execution. That payload cannot settle the writer.
                recorded_pending = {
                    (item["run_id"], item["run_attempt"]) for item in frontier.get("pending", [])
                }
                observer = frontier.get("accounting_observer")
                if observer is not None:
                    accounting_pending.update(recorded_pending)
                    pending.update(recorded_pending)
                if observer is not None and pair_key in recorded_pending:
                    if (
                        protected_predecessor
                        and enrollment is not None
                        and (observer["lineage"] == enrollment.lineage)
                    ):
                        accounting_candidates[run["id"]] = (run, source)
                    else:
                        transient = transient or "pending observer lacks exact protected enrollment"
                elif run["id"] not in frontier.get("observation_gaps", []):
                    settled_checkpoints.add(run["id"])
                    pending.discard(pair_key)
                if frontier.get("cutover_terminal") is True:
                    terminal = (
                        terminal or frontier.get("fence") or "prior cutover has unresolved effects"
                    )
                if accounting_requested and (
                    frontier.get("cutover_refused") is True
                    or frontier.get("legacy_fence") is not None
                ):
                    terminal = terminal or "prior cutover has unresolved legacy history"
                for item in frontier.get("pending", []):
                    actor = known.get(item["run_id"])
                    if actor is None or actor.get("run_attempt") != item["run_attempt"]:
                        if accounting_requested:
                            pending.add((item["run_id"], item["run_attempt"]))
                        terminal = (
                            "a saved pending identity escaped the verified checkpoint interval"
                        )
            except (core.EligibilityError, recovery.RecoveryRefused) as error:
                transient = str(error)
                if isinstance(error, core.UnboundAccountingArchive) or (
                    accounting_requested and run.get("conclusion") == "success"
                ):
                    unread_checkpoints.add(run["id"])
                pending.add((run["id"], 1))
        pending.update(accounting_pending)
        if enrollment is not None:
            quiet_closes: dict[int, _QuietPredecessor] = {}
            for identifier, (run, source) in accounting_candidates.items():
                if identifier in unread_checkpoints:
                    continue
                try:
                    detail = pending_read.get(identifier)
                    if detail is None:
                        detail = api.get(f"actions/runs/{identifier}")
                    listed = observed_by_id[identifier]
                    if (
                        not _same_writer_identity(listed, detail)
                        or not _same_writer_identity(run, detail)
                        or _repository_identity(listed) != _repository_identity(detail)
                    ):
                        raise recovery.RecoveryRefused("predecessor accounting rows disagree")
                    if detail["conclusion"] == "cancelled" and (
                        identifier in evidence
                        or (observations is not None and identifier in observations.writers)
                    ):
                        raise recovery.RecoveryRefused(
                            "cancelled predecessor contradicts a successful observation"
                        )
                    scope = _predecessor_scope(api, cutover, detail, source, branch)
                    if slots.get(scope.slot) != scope:
                        terminal = "the predecessor writer differs from protected enrollment"
                        continue
                    if verified_interval is None or accounting_proof is None:
                        transient = transient or "predecessor accounting evidence is unavailable"
                        continue
                    close, charges = _accounted_predecessor(api, scope, accounting_proof)
                    accounted[identifier] = charges
                    _verify_predecessor_status(api, cutover, accounting_proof, close)
                    quiet_closes[identifier] = _QuietPredecessor(
                        close, detail["run_number"], detail["conclusion"] == "cancelled"
                    )
                except (core.EligibilityError, recovery.RecoveryRefused) as error:
                    transient = transient or str(error)
            refusal = _ordered_observer_spend(
                api,
                anchor_state,
                cutover,
                enrollment,
                evidence,
                accounted,
                quiet_closes,
                status_quiet,
            )
            transient = transient or refusal
        if not observer_seen:
            transient = (
                "continuing activation has no authenticated observation-only writer after freeze"
            )
        if newer_completed:
            transient = "a newer execution completed before this writer could reconcile"
    except (core.EligibilityError, recovery.RecoveryRefused) as error:
        transient = str(error)

    selected = previous
    candidates = [state for _, state in evidence.values()]
    if candidates:
        nearest = max(candidates, key=lambda state: state["run_id"])
        selected = (
            nearest if selected is None or nearest["run_id"] >= selected["run_id"] else selected
        )
    denial_issues: set[str] = set()
    retain_denials = enrollment is not None or "accounting_observer" in prior
    denial_baseline = None
    if selected is not None:
        try:
            if retain_denials:
                # The exact published baseline gets priority over newly found
                # rows and over the generic pre-restore union.
                earlier = selected if previous is None else previous
                denial_baseline = evidence.get(earlier["run_id"], (current, earlier))[1]
                bounded, denial_issues = _merge_archive_budgets(
                    selected, [denial_baseline, earlier, *candidates]
                )
                _validate_denial_union(bounded, now)
                selected = bounded
            else:
                selected = recovery.merge_budgets(selected, candidates)
            denied = {**selected, **cutover.denials, "ordinary_subjects": {}}
            if retain_denials:
                _validate_denial_union(denied, now)
            else:
                denied = recovery.validate_state(
                    denied,
                    repository=api.repository,
                    run_id=selected["run_id"],
                    implementation=selected["implementation_revision"],
                    now=now,
                )
            if any(entry["phase"] == "prepared" for entry in denied["recoveries"].values()):
                raise recovery.RecoveryRefused(
                    "approved denial record contains a prepared reservation"
                )
            if retain_denials:
                selected, denied_issues = _merge_archive_budgets(selected, [selected, denied])
                denial_issues.update(denied_issues)
                if len(_compact(selected)) + 1 > core.MAX_STATE_BYTES:
                    denial_issues.add("archive budget exceeds the retained byte bound")
                if denial_issues:
                    terminal = terminal or "; ".join(sorted(denial_issues))
            else:
                selected = recovery.merge_budgets(selected, [denied])
            if (
                cutover.mode == "continuing"
                and not admitted
                and not (terminal or transient or pending)
            ):
                import_ordinary_subjects(api, selected)
            for entry in selected["recoveries"].values():
                if entry["phase"] == "prepared" and entry["authority"] != implementation:
                    entry["phase"] = "suspended"
            if selected["implementation_revision"] != implementation:
                selected["reports"] = {}
            if accounted:
                spend = _accounted_spend(accounted, selected)
                if retain_denials:
                    projected, spend_issues = _merge_archive_budgets(selected, [selected, spend])
                    denial_issues.update(spend_issues)
                    if len(_compact(projected)) + 1 > core.MAX_STATE_BYTES:
                        denial_issues.add("predecessor spend exceeds the retained byte bound")
                    if denial_issues:
                        terminal = terminal or "; ".join(sorted(denial_issues))
                        status_quiet.clear()
                else:
                    projected = recovery.merge_budgets(selected, [spend])
                if retain_denials:
                    _validate_denial_union(projected, now)
                    verified_spend = projected
                else:
                    verified_spend = recovery.validate_state(
                        projected,
                        repository=api.repository,
                        run_id=selected["run_id"],
                        implementation=selected["implementation_revision"],
                        now=now,
                    )
                api.check_deadline()
                selected = verified_spend
                # Even a complete bound close can import denials. It cannot
                # remove obligations from a saturated, lossy union.
                if (
                    carried_overflow is not None
                    or len(pending) > MAX_PENDING
                    or (
                        retain_denials
                        and (
                            prior.get("observation_gap_overflow") is True
                            or any(
                                item.get("recovery_frontier", {}).get("observation_gap_overflow")
                                is True
                                for _, item in evidence.values()
                            )
                        )
                    )
                    or any(
                        state["recovery_frontier"].get("pending_overflow") is not None
                        for _, state in evidence.values()
                    )
                ):
                    status_quiet.clear()
                for identifier in status_quiet:
                    pair = (identifier, observed_by_id[identifier]["run_attempt"])
                    if pair in pending:
                        retired_pairs.add(pair)
                    pending.discard(pair)
                    saved = evidence.get(identifier)
                    if saved is not None and identifier not in saved[1]["recovery_frontier"].get(
                        "observation_gaps", []
                    ):
                        settled_checkpoints.add(identifier)
        except _DenialValidationRefused as error:
            denial_issues.add(str(error))
            terminal = terminal or str(error)
        except (core.EligibilityError, recovery.RecoveryRefused) as error:
            transient = transient or str(error)
    if retain_denials and selected is not None:
        stored = _DenialState(selected)
        stored.baseline = denial_baseline or _denial_baseline(previous) or selected
        stored.since = min(
            [
                _denial_since(previous or selected),
                *(core.utc(row["created_at"]) for row, _ in evidence.values()),
            ]
        )
        stored.retired = frozenset(retired_pairs)
        selected = stored
    history = observations if observations is not None else core.ObservationHistory()
    if denial_issues:
        history.overflow = True
        history.retain_metadata_interval(
            min(
                (core.utc(row["created_at"]) for row, _ in evidence.values()),
                default=created,
            ),
            created,
        )
        history.retained_gaps.update(evidence)
        history.retained_gaps.update(accounted)
    known_gaps = history.retained_gaps | set(prior.get("observation_gaps", [])) | unread_checkpoints
    unidentified_gap = history.gaps == [] or prior.get("observation_gaps") == []
    history.overflow |= prior.get("observation_gap_overflow") is True
    for _run, state in sorted(
        evidence.values(), key=lambda pair: pair[0]["run_number"], reverse=True
    ):
        saved = state["recovery_frontier"]
        if carried_overflow is None:
            carried_overflow = saved.get("pending_overflow")
        saved_observer = saved.get("accounting_observer")
        if (
            enrollment is not None
            and saved_observer is not None
            and saved_observer["lineage"] != enrollment.lineage
        ):
            terminal = terminal or "prior enrolled observation uses another ledger lineage"
        history.read_metadata_frontier(saved)
        known_gaps.update(saved.get("observation_gaps", []))
        unidentified_gap |= saved.get("observation_gaps") == []
        history.overflow |= saved.get("observation_gap_overflow") is True
    if carried_overflow is not None or (accounting_requested and len(pending) > MAX_PENDING):
        history.overflow = True
        terminal = terminal or "prior pending writer identities exceeded their bound"
    if history.overflow:
        known_gaps.update(history.gaps or [])
        terminal = terminal or "prior observation gap identities exceeded their bound"
    try:
        api.check_deadline()
    except core.ProofDeadline as error:
        transient = transient or str(error)
    complete_interval = (
        verified_interval if not (terminal or transient or pending or unread_checkpoints) else None
    )
    if complete_interval is not None:
        history.cover_metadata_interval(complete_interval, created)
        # The time range only proves enumeration. Clear exact IDs separately
        # where this sequence authenticated a checkpoint or a guarded skip.
        known_gaps -= settled_checkpoints | settled_skips
    if history.metadata_since is not None or complete_interval is None:
        known_gaps.update(history.gaps or [])
    history.record_gaps(
        known_gaps,
        incomplete=bool(known_gaps)
        or history.metadata_since is not None
        or (complete_interval is None and unidentified_gap),
    )
    if history.metadata_since is not None or history.gaps:
        transient = transient or "protected writer proof leaves unresolved observation history"
    if verified_interval is None:
        transient = transient or "protected writer proof lacks a fresh exact interval"
    fence = terminal or transient
    if (
        accounting_result is not None
        and enrollment is not None
        and admitted
        and checkpoint is not None
        and complete_interval is not None
        and fence is None
        and not any(cutover.denials.values())
        and observations is not None
        and not history.unidentified_gap
        and history.gaps is None
        and history.unavailable is None
        and history.metadata_since is None
        and not history.overflow
        and recovery.immutable_service_source(checkpoint) == implementation
    ):
        try:
            writer = _predecessor_scope(api, cutover, current, implementation, branch)
            checkpoint_scope = _predecessor_scope(api, cutover, checkpoint, implementation, branch)
            api.check_deadline()
        except (core.EligibilityError, recovery.RecoveryRefused) as error:
            fence = str(error)
        else:
            if slots.get(writer.slot) == writer:
                accounting_result(
                    VerifiedPredecessorInterval(
                        writer,
                        checkpoint_scope,
                        checkpoint["run_number"],
                        complete_interval,
                        enrollment.cutover,
                        enrollment.generation,
                        enrollment.lineage,
                    )
                )
    # The disconnected participant can settle accounting and retain proof of
    # the exact interval. Only the existing effect path can authorize a sender.
    if accounting_requested:
        fence = fence or "scoped predecessor accounting is observation-only"
    authority = (
        verified_interval is not None and checkpoint is not None and fence is None and not pending
    )
    can_effect = (
        authority
        and admitted
        and checkpoint is not None
        and recovery.immutable_service_source(checkpoint) == implementation
    )
    retained_anchor = prior.get("predecessor_run_id") if checkpoint is None else checkpoint["id"]
    frontier = {
        "protocol": 1,
        "floor": floor.isoformat(),
        "service_created_at": created.isoformat(),
        "authority": authority,
        "fence": fence,
        "pending": [],
        "predecessor_run_id": retained_anchor,
        "cutover": previous_record if previous_record is not None else cutover.identity,
        "cutover_terminal": terminal is not None,
        "observation_only": not can_effect,
    }
    if enrollment is not None:
        frontier["accounting_observer"] = {
            "generation": enrollment.generation,
            "lineage": enrollment.lineage,
        }
    if accounting_requested:
        restored = (prior, *(state["recovery_frontier"] for _, state in evidence.values()))
        if any(saved.get("cutover_refused") is True for saved in restored):
            frontier["cutover_refused"] = True
        inherited_legacy = next(
            (saved["legacy_fence"] for saved in restored if saved.get("legacy_fence") is not None),
            None,
        )
        if inherited_legacy is not None:
            frontier["legacy_fence"] = inherited_legacy
    history.write_gaps(frontier)
    if carried_overflow is not None:
        frontier["pending_overflow"] = carried_overflow
    if accounting_requested or carried_overflow is not None:
        bound_accounting_pending(frontier, pending)
    else:
        frontier["pending"] = [
            {"run_id": run, "run_attempt": attempt} for run, attempt in sorted(pending)
        ]
    return recovery.ServiceContext(
        selected,
        frontier,
        created,
        current["id"],
        current["run_attempt"],
        can_effect,
        can_effect,
        checkpoint,
    )
