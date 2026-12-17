"""Default-off accounting for the shared failed-jobs allowance.

Persistence and independent witness authentication are adapter obligations.
This module exposes no effect transport and creates no durable send permission.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum
from itertools import pairwise
from threading import RLock
from typing import Protocol

from . import eligibility as core
from .recovery import ordinary_subject
from .retry_evidence import report_digest


class Refused(ValueError):
    """The accounting proof did not establish a safe next step."""


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise Refused(reason)


def _identity(value: object, size: int = 64) -> None:
    _require(
        isinstance(value, str) and len(value) == size and re.fullmatch("[0-9a-f]+", value),
        "invalid accounting identity",
    )


def _number(value: object) -> None:
    _require(type(value) is int and 0 < value < 10**20, "invalid accounting number")


def _utc(value: datetime) -> None:
    offset = value.utcoffset() if isinstance(value, datetime) else None
    _require(offset is not None and offset.total_seconds() == 0, "accounting time must be UTC")


@dataclass(frozen=True, slots=True)
class RunScope:
    repository: str
    repository_id: int
    workflow: str
    workflow_id: int
    caller_sha: str
    implementation: str
    run: int
    attempt: int

    def __post_init__(self) -> None:
        _require(
            isinstance(self.repository, str) and self.repository in core.REPOSITORIES,
            "unknown accounting repository",
        )
        _require(self.workflow == core.WORKFLOW_PATH, "unknown accounting writer workflow")
        for value in (self.repository_id, self.workflow_id, self.run, self.attempt):
            _number(value)
        _identity(self.caller_sha, 40)
        _identity(self.implementation, 40)

    @property
    def slot(self) -> tuple[int, int, int]:
        """The authoritative key still requires an exact whole-scope match."""
        return self.repository_id, self.run, self.attempt


@dataclass(frozen=True, slots=True)
class Writer:
    scope: RunScope
    job: int

    def __post_init__(self) -> None:
        _number(self.job)
        _require(type(self.scope) is RunScope, "writer lacks an exact registered run scope")
        _require(self.scope.attempt == 1, "repeated writer attempt cannot claim")


class Route(StrEnum):
    ORDINARY = "ordinary"
    RETAINED_ORIGINAL = "retained-original"
    RETAINED_GRAPH = "retained-graph"


@dataclass(frozen=True, slots=True)
class Graph:
    pr: int
    source: str
    tested: str
    base: str

    def __post_init__(self) -> None:
        _number(self.pr)
        for value in (self.source, self.tested, self.base):
            _identity(value, 40)

    @classmethod
    def from_candidate(cls, candidate: core.Candidate) -> Graph:
        _require(
            candidate.scope == "pull_request" and candidate.queue_target == "",
            "queue is outside this accounting route",
        )
        return cls(candidate.number, candidate.source_head, candidate.head, candidate.base)


@dataclass(frozen=True, slots=True)
class ReceiptBinding:
    graph: Graph
    reader: str
    publisher_run: int
    publisher_attempt: int
    artifact: int
    report: str
    proof: str

    def __post_init__(self) -> None:
        _identity(self.reader, 40)
        for value in (self.publisher_run, self.publisher_attempt, self.artifact):
            _number(value)
        for value in (self.report, self.proof):
            _identity(value)

    @classmethod
    def from_receipt(
        cls, graph: Graph, reader: str, receipt: core.VerifiedCandidateReceipt, proof: str
    ) -> ReceiptBinding:
        report = receipt.report
        _require(
            report.get("status") == "pass"
            and report.get("scope") == "pull_request"
            and type(report.get("pull_request")) is int
            and report["pull_request"] == graph.pr
            and report.get("source_head_sha") == graph.source
            and report.get("candidate_sha") == graph.tested
            and report.get("base_sha") == graph.base
            and "fresh_binding" not in report,
            "receipt does not bind the exact ordinary or retained graph",
        )
        attempt, artifact = receipt.run_attempt, receipt.artifact_id
        publisher, identity = receipt.publisher_identity, receipt.artifact_identity
        if (
            attempt is None
            or artifact is None
            or receipt.observed_at is None
            or not receipt.status_page
            or not publisher
            or len(publisher) != 12
            or publisher[:2] != (receipt.run_id, attempt)
            or publisher[9] != reader
            or not identity
            or identity[0] != artifact
        ):
            raise Refused("receipt is missing exact live evidence or uses a different reader")
        return cls(graph, reader, receipt.run_id, attempt, artifact, report_digest(report), proof)


@dataclass(frozen=True, slots=True)
class Binding:
    """Immutable final-route comparison. Evidence digests come from qualified adapters."""

    route: Route
    original_run: int
    original_attempt: int
    original_workflow_id: int
    original: Graph
    live_base: str
    target_branch: str
    live: Graph | None
    receipts: tuple[ReceiptBinding, ...]
    failure_proof: str
    graph_proof: str
    policy_proof: str
    protection_proof: str
    history_proof: str
    preparation: str | None = None

    def __post_init__(self) -> None:
        _require(isinstance(self.route, Route), "unsupported accounting route")
        for value in (self.original_run, self.original_attempt, self.original_workflow_id):
            _number(value)
        _require(self.original_attempt == 1, "only an original first attempt can claim")
        _identity(self.live_base, 40)
        _require(
            isinstance(self.target_branch, str)
            and 0 < len(self.target_branch) <= 255
            and self.target_branch == self.target_branch.strip()
            and all(part not in {"", ".", ".."} for part in self.target_branch.split("/"))
            and self.target_branch.isprintable(),
            "invalid protected target branch",
        )
        for value in (
            self.failure_proof,
            self.graph_proof,
            self.policy_proof,
            self.protection_proof,
            self.history_proof,
        ):
            _identity(value)
        if self.route == Route.ORDINARY:
            _require(
                self.preparation is None
                and self.live is None
                and self.original.base == self.live_base,
                "ordinary claim does not bind the current exact graph",
            )
        else:
            _identity(self.preparation)
            _require(
                (self.live is not None) == (self.route == Route.RETAINED_GRAPH),
                "retained preparation lacks its required graph roles",
            )
        if self.live is not None:
            _require(
                (self.live.pr, self.live.source, self.live.base)
                == (self.original.pr, self.original.source, self.live_base),
                "current graph changed PR, source or live base",
            )
        expected = (self.original,) if self.live is None else (self.original, self.live)
        _require(
            type(self.receipts) is tuple and tuple(row.graph for row in self.receipts) == expected,
            "claim does not bind every required completed receipt",
        )

    @property
    def digest(self) -> str:
        # This is a local binding commitment, not an external journal encoding.
        data = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"), allow_nan=False)
        return hashlib.sha256(f"boxferry:failed-jobs:v1\0{data}".encode()).hexdigest()

    @property
    def allowance_keys(self) -> tuple[str, ...]:
        keys = {
            f"run:{self.original_run}",
            f"tested:{self.original.tested}",
            f"subject:{ordinary_subject(self.original.pr, self.original.source)}",
        }
        if self.live is not None:
            keys.add(f"tested:{self.live.tested}")
        return tuple(sorted(keys))


@dataclass(frozen=True, slots=True)
class ClaimRequest:
    writer: Writer
    invocation: str
    nonce: str
    binding_digest: str
    allowance_keys: tuple[str, ...]
    deadline: datetime
    generation: str

    def __post_init__(self) -> None:
        _require(type(self.writer) is Writer, "request lacks an exact writer")
        for value in (self.invocation, self.nonce, self.binding_digest, self.generation):
            _identity(value)
        _require(self.invocation != self.nonce, "claim nonce must be distinct from invocation")
        _utc(self.deadline)
        keys = self.allowance_keys
        _require(
            type(keys) is tuple and 3 <= len(keys) <= 4 and keys == tuple(sorted(set(keys))),
            "claim aliases are incomplete or not canonical",
        )
        kinds = []
        for key in keys:
            kind, _, value = key.partition(":")
            kinds.append(kind)
            if kind == "run":
                _require(re.fullmatch(r"[1-9][0-9]{0,19}", value), "invalid original run alias")
            elif kind in {"subject", "tested"}:
                _identity(value, 64 if kind == "subject" else 40)
            else:
                raise Refused("unsupported allowance alias")
        _require(
            kinds.count("run") == kinds.count("subject") == 1,
            "claim requires one run and one subject allowance",
        )


@dataclass(frozen=True, slots=True)
class Admission:
    """Canonical route facts supplied by an independently authenticated admission."""

    writer: Writer
    invocation: str
    binding: Binding
    generation: str
    deadline: datetime
    leaf_expires_at: datetime

    def __post_init__(self) -> None:
        _require(type(self.writer) is Writer, "admission lacks an exact writer")
        _require(type(self.binding) is Binding, "admission lacks an exact route binding")
        _identity(self.invocation)
        _identity(self.generation)
        _utc(self.deadline)
        _utc(self.leaf_expires_at)
        _require(self.deadline <= self.leaf_expires_at, "approved deadline exceeds the leaf lease")
        scope = self.writer.scope
        _require(self.binding.original_run != scope.run, "writer cannot target itself")
        # Same-pin failed-jobs routes require the original admitted reader
        # and the current reader to match. Legacy handoff is a separate action.
        _require(
            all(receipt.reader == scope.implementation for receipt in self.binding.receipts),
            "claim receipt uses an unadmitted original or current reader",
        )


def matches_admission(request: ClaimRequest, admission: Admission) -> bool:
    """Recompute every claimed allowance from authenticated admission at commit time."""
    return (
        type(request) is ClaimRequest
        and type(admission) is Admission
        and request.writer == admission.writer
        and request.invocation == admission.invocation
        and request.generation == admission.generation
        and request.deadline == admission.deadline
        and request.binding_digest == admission.binding.digest
        and request.allowance_keys == admission.binding.allowance_keys
    )


@dataclass(frozen=True, slots=True)
class Checkpoint:
    sequence: int
    digest: str
    lineage: str

    def __post_init__(self) -> None:
        _require(
            type(self.sequence) is int and 0 <= self.sequence < 10**20,
            "invalid checkpoint sequence",
        )
        _identity(self.digest)
        _identity(self.lineage)

    def covers(self, prior: Checkpoint) -> bool:
        # The independent witness must also authenticate continuity between entries.
        return self.lineage == prior.lineage and (self.sequence > prior.sequence or self == prior)


@dataclass(frozen=True, slots=True)
class ChargeRecord:
    """Durable debit. Neither a live ACK nor evidence of delivery."""

    request: ClaimRequest
    entry: Checkpoint

    def __post_init__(self) -> None:
        _number(self.entry.sequence)


@dataclass(frozen=True, slots=True)
class ClaimAck:
    """Direct definitive committed-new reply, never reconstructed on readback."""

    request: ClaimRequest
    entry: Checkpoint

    def __post_init__(self) -> None:
        _number(self.entry.sequence)

    @property
    def charge(self) -> ChargeRecord:
        return ChargeRecord(self.request, self.entry)


@dataclass(frozen=True, slots=True)
class VerifiedClaim:
    charge: ChargeRecord
    checkpoint: Checkpoint
    writer_open: bool
    admission: Admission
    challenge: str


@dataclass(frozen=True, slots=True)
class CloseRecord:
    scope: RunScope
    entry: Checkpoint

    def __post_init__(self) -> None:
        _number(self.entry.sequence)


@dataclass(frozen=True, slots=True)
class VerifiedClosed:
    close: CloseRecord
    checkpoint: Checkpoint
    charges: tuple[ChargeRecord, ...]
    complete_senders: bool
    challenge: str


class Ledger(Protocol):
    """One linearizable order. Ambiguity must never be reported as committed-new."""

    def claim(self, request: ClaimRequest) -> ClaimAck | None:
        """Verify current canonical admission, denials, expiry and aliases in the transaction."""
        ...

    def close_writer(self, scope: RunScope) -> CloseRecord | None:
        """Close leaf admission and claims atomically, returning the original close on retry."""
        ...


class Witness(Protocol):
    """Independently authenticate records, complete scope and checkpoint continuity."""

    def verify_claim(
        self, ack: ClaimAck, minimum: Checkpoint, challenge: str
    ) -> VerifiedClaim | None:
        """Fresh independent state, authenticating the unique challenge and request.

        A direct trusted read may bind the challenge to its own fresh result.
        A remote witness must authenticate it in the returned proof.
        """
        ...

    def verify_closed(
        self, close: CloseRecord, minimum: Checkpoint, challenge: str
    ) -> VerifiedClosed | None:
        """Fresh challenge-bound retirement, sender coverage and complete charge set."""
        ...


def closed_charges(
    witness: Witness, close: CloseRecord, minimum: Checkpoint
) -> tuple[ChargeRecord, ...] | None:
    """Return accounting observations only. An unknown result never releases a fence."""
    if (
        type(close) is not CloseRecord
        or type(close.scope) is not RunScope
        or type(close.entry) is not Checkpoint
        or type(minimum) is not Checkpoint
    ):
        return None
    challenge = secrets.token_hex(32)
    proof = witness.verify_closed(close, minimum, challenge)
    if (
        type(proof) is not VerifiedClosed
        or type(proof.challenge) is not str
        or proof.challenge != challenge
        or type(proof.checkpoint) is not Checkpoint
        or type(proof.close) is not CloseRecord
        or proof.close != close
        or proof.complete_senders is not True
        or type(proof.charges) is not tuple
        or not proof.checkpoint.covers(minimum)
        or not proof.checkpoint.covers(close.entry)
    ):
        return None
    seen: set[tuple[Writer, str, str]] = set()
    keys: set[str] = set()
    sequence = 0
    sender = None
    for charge in proof.charges:
        if (
            type(charge) is not ChargeRecord
            or type(charge.request) is not ClaimRequest
            or type(charge.entry) is not Checkpoint
        ):
            return None
        request = charge.request
        pair = request.writer, request.invocation
        identity = (*pair, request.nonce)
        if (
            type(request.writer) is not Writer
            or type(request.writer.scope) is not RunScope
            or request.writer.scope != close.scope
            or (sender is not None and pair != sender)
            or charge.entry.lineage != close.entry.lineage
            or identity in seen
            or keys.intersection(request.allowance_keys)
            or not sequence < charge.entry.sequence < close.entry.sequence
        ):
            return None
        sender = pair
        sequence = charge.entry.sequence
        seen.add(identity)
        keys.update(request.allowance_keys)
    return proof.charges


@dataclass(frozen=True, slots=True)
class Cost:
    requests: int
    seconds: float

    def __post_init__(self) -> None:
        _number(self.requests)
        _require(
            type(self.seconds) in {int, float} and math.isfinite(self.seconds) and self.seconds > 0,
            "accounting cost must be positively bounded",
        )


@dataclass(frozen=True, slots=True)
class Limits:
    before_claim: Cost
    after_claim: Cost
    before_reproof: Cost
    before_confirmation: Cost
    before_effect: Cost

    def __post_init__(self) -> None:
        stages = (
            self.before_claim,
            self.after_claim,
            self.before_reproof,
            self.before_confirmation,
            self.before_effect,
        )
        _require(
            all(a.requests > b.requests and a.seconds > b.seconds for a, b in pairwise(stages)),
            "accounting phases require separate cumulative reserves",
        )


@dataclass(frozen=True, slots=True)
class Budget:
    deadline: float
    monotonic: Callable[[], float]
    utc_now: Callable[[], datetime]
    remaining_requests: Callable[[], int]

    def require(self, cost: Cost, expiry: datetime) -> None:
        now = self.utc_now()
        _utc(now)
        monotonic = self.monotonic()
        _require(
            math.isfinite(self.deadline) and math.isfinite(monotonic),
            "accounting requires a finite monotonic deadline",
        )
        seconds = min(self.deadline - monotonic, (expiry - now).total_seconds())
        remaining = self.remaining_requests()
        _require(
            math.isfinite(seconds)
            and cost.seconds < seconds
            and type(remaining) is int
            and remaining >= cost.requests,
            "accounting budget or proof validity cannot cover the remaining path",
        )


class ClaimSession:
    """One live claim. A resumed or parallel session cannot redeem an old charge."""

    def __init__(
        self,
        ledger: Ledger,
        witness: Witness,
        admission: Admission,
        checkpoint: Checkpoint | None,
        budget: Budget,
        limits: Limits | None,
        *,
        enabled: bool = False,
    ) -> None:
        _require(type(admission) is Admission, "claim lacks exact typed admission")
        _require(checkpoint is None or type(checkpoint) is Checkpoint, "invalid checkpoint")
        self._ledger = ledger
        self._witness = witness
        self._admission = admission
        self._request = ClaimRequest(
            admission.writer,
            admission.invocation,
            secrets.token_hex(32),
            admission.binding.digest,
            admission.binding.allowance_keys,
            admission.deadline,
            admission.generation,
        )
        self._checkpoint = checkpoint
        self._budget = budget
        self._limits = limits
        self._enabled = enabled is True
        self._pid = os.getpid()
        self._lock = RLock()
        self._started = False
        self._cancelled = False
        self._ack: ClaimAck | None = None

    def __copy__(self) -> ClaimSession:
        raise Refused("a live claim session cannot be copied")

    def __deepcopy__(self, _memo: dict[int, object]) -> ClaimSession:
        raise Refused("a live claim session cannot be copied")

    def _process(self) -> None:
        _require(os.getpid() == self._pid, "claim belongs to a different process")

    def _active(self) -> None:
        self._process()
        _require(not self._cancelled, "live invocation has been cancelled")

    def cancel(self) -> None:
        self._process()
        with self._lock:
            self._cancelled = True
            self._ack = None

    def _verify(self, ack: ClaimAck, minimum: Checkpoint) -> Checkpoint:
        challenge = secrets.token_hex(32)
        proof = self._witness.verify_claim(ack, minimum, challenge)
        if (
            type(proof) is not VerifiedClaim
            or type(proof.challenge) is not str
            or proof.challenge != challenge
            or type(proof.charge) is not ChargeRecord
            or type(proof.charge.request) is not ClaimRequest
            or type(proof.charge.entry) is not Checkpoint
            or type(proof.checkpoint) is not Checkpoint
            or type(proof.admission) is not Admission
            or proof.charge != ack.charge
            or proof.writer_open is not True
            or proof.admission != self._admission
            or not matches_admission(ack.request, proof.admission)
            or not proof.checkpoint.covers(minimum)
            or not proof.checkpoint.covers(ack.entry)
        ):
            raise Refused("no independent fresh proof of the exact open-writer charge")
        return proof.checkpoint

    def claim(self) -> None:
        """Attempt one durable charge and arm only after independent verification."""
        self._process()
        with self._lock:
            self._active()
            _require(not self._started, "this live claim already attempted accounting")
            self._started = True
        minimum, limits = self._checkpoint, self._limits
        if not self._enabled or minimum is None or limits is None:
            raise Refused("durable accounting is disabled or lacks qualified bounds")
        request = self._request
        self._budget.require(limits.before_claim, request.deadline)
        ack = self._ledger.claim(request)
        if (
            type(ack) is not ClaimAck
            or type(ack.request) is not ClaimRequest
            or type(ack.entry) is not Checkpoint
            or ack.request != request
            or ack.entry.lineage != minimum.lineage
            or ack.entry.sequence <= minimum.sequence
        ):
            raise Refused("no definitive committed-new reply for this live claim")
        self._budget.require(limits.after_claim, request.deadline)
        checkpoint = self._verify(ack, minimum)
        self._budget.require(limits.before_reproof, request.deadline)
        with self._lock:
            self._active()
            self._checkpoint = checkpoint
            self._ack = ack

    def consume(self, final_reproof: Callable[[], Binding]) -> None:
        """Enter the same live one-use path, consume first, then reprove and check expiry.

        Success is a local control-flow decision. It returns no ticket and cannot
        reopen a cancelled, ambiguous or restarted invocation.
        """
        self._process()
        with self._lock:
            self._active()
            ack, self._ack = self._ack, None
        minimum, limits = self._checkpoint, self._limits
        if ack is None or minimum is None or limits is None:
            raise Refused("no verified unconsumed claim in this live invocation")
        expiry = min(self._request.deadline, self._admission.leaf_expires_at)
        self._budget.require(limits.before_reproof, expiry)
        final = final_reproof()
        _require(
            type(final) is Binding and final == self._admission.binding,
            "final effect binding changed",
        )
        self._budget.require(limits.before_confirmation, expiry)
        self._verify(ack, minimum)
        self._budget.require(limits.before_effect, expiry)
        with self._lock:
            self._active()
