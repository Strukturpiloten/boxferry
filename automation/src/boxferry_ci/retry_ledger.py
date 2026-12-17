"""Opt-in local durable retry accounting. No runtime or provider wiring."""

from __future__ import annotations

import math
import re
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from . import retry_accounting as core
from .recovery import AccountingPreclaimDeferred, RecoveryRefused
from .retry_ledger_records import Policy, State, require
from .retry_ledger_sqlite import Storage
from .retry_routes import QualifiedAdmission, RequestMeter, RouteProof

_STORAGE_REFUSALS = (
    sqlite3.Error,
    OSError,
    ValueError,
    TypeError,
    KeyError,
    OverflowError,
    RecursionError,
)
_CHALLENGE = re.compile(r"[0-9a-f]{64}")


def utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Approval:
    """Externally authenticated route decision and measured end-to-end bounds."""

    admission: core.Admission
    cutover: str
    limits: core.Limits
    storage_seconds: float


def bounded_meter(meter: RequestMeter, seconds: float, requests: int | None = None) -> RequestMeter:
    deadline = time.monotonic() + seconds
    used = 0

    def check() -> None:
        meter.check_deadline()
        if time.monotonic() >= deadline:
            raise AccountingPreclaimDeferred("qualified ledger window expired")

    def charge() -> float:
        nonlocal used
        check()
        if requests is not None and used >= requests:
            raise RecoveryRefused("qualified ledger hop limit exceeded")
        used += 1
        timeout = meter.charge()
        check()
        remaining = min(timeout, deadline - time.monotonic())
        if not 0 < remaining < math.inf:
            raise AccountingPreclaimDeferred("qualified ledger hop expired")
        return remaining

    return RequestMeter(charge, check)


@dataclass(frozen=True)
class AdmissionBounds:
    """Independently configured maxima available without performing authorization."""

    authorization_requests: int
    authorization_seconds: float
    storage_seconds: float
    limits: core.Limits

    def __post_init__(self) -> None:
        require(
            type(self.authorization_requests) is int
            and 0 <= self.authorization_requests < 10**20
            and type(self.limits) is core.Limits
            and all(
                type(seconds) in (float, int) and 0 < seconds < math.inf
                for seconds in (self.authorization_seconds, self.storage_seconds)
            ),
            "invalid authenticated admission bounds",
        )

    def headroom(self) -> core.Cost:
        return core.Cost(
            self.authorization_requests + 2 + self.limits.before_claim.requests,
            self.authorization_seconds + self.storage_seconds + self.limits.before_claim.seconds,
        )


class Controller:
    def __init__(self, storage: Storage, meter: RequestMeter) -> None:
        self.__storage, self.__meter = storage, meter

    def set_policy(self, policy: Policy) -> core.Checkpoint | None:
        try:
            return self.__storage.set_policy(policy, self.__meter)
        except _STORAGE_REFUSALS:
            return None

    def enroll(self, approval: core.Admission) -> core.Checkpoint | None:
        try:
            return self.__storage.enroll(approval, self.__meter)
        except _STORAGE_REFUSALS:
            return None

    def reserve_scope(self, scope: core.RunScope) -> core.Checkpoint | None:
        try:
            return self.__storage.reserve_scope(scope, self.__meter)
        except _STORAGE_REFUSALS:
            return None

    def close_writer(self, scope: core.RunScope) -> core.CloseRecord | None:
        try:
            return self.__storage.close_writer(scope, self.__meter)
        except _STORAGE_REFUSALS:
            return None

    def recover_order(self) -> core.Checkpoint | None:
        """Recover an exact durable seal without issuing any live proof or ACK."""
        try:
            return self.__storage.recover(self.__meter)
        except _STORAGE_REFUSALS:
            return None


class IndependentWitness:
    """Read-only verifier. Sender coverage is a separate trusted controller fact."""

    def __init__(
        self,
        snapshot: Callable[[RequestMeter], State],
        meter: RequestMeter,
        coverage: Callable[[core.RunScope, tuple[core.Writer, str] | None], bool],
        *,
        clock: Callable[[], datetime] = utc_now,
        storage_seconds: float | None = None,
    ) -> None:
        self.__snapshot, self.__meter = snapshot, meter
        self.__coverage, self.__clock = coverage, clock
        self.__storage_seconds = storage_seconds

    def _meter(self) -> RequestMeter:
        if self.__storage_seconds is None:
            return self.__meter
        return bounded_meter(self.__meter, self.__storage_seconds, 2)

    def _read(
        self, entry: core.Checkpoint, minimum: core.Checkpoint, challenge: str, meter: RequestMeter
    ) -> State:
        require(type(challenge) is str and _CHALLENGE.fullmatch(challenge), "invalid challenge")
        snapshot = self.__snapshot(meter)
        require(snapshot.includes(entry) and snapshot.includes(minimum), "unproved continuity")
        return snapshot

    def verify_claim(
        self,
        ack: core.ClaimAck,
        minimum: core.Checkpoint,
        challenge: str,
    ) -> core.VerifiedClaim | None:
        if type(ack) is not core.ClaimAck:
            return None
        try:
            meter = self._meter()
            state = self._read(ack.entry, minimum, challenge, meter)
            req = ack.request
            require(ack.charge in state.charges.get(req.writer.scope, ()), "exact charge missing")
            approved = state.approved(req, self.__clock())
            meter.check_deadline()
            require(
                self.__clock() < min(req.deadline, approved.leaf_expires_at),
                "witness reply expired",
            )
            return core.VerifiedClaim(ack.charge, state.tip, True, approved, challenge)
        except _STORAGE_REFUSALS:
            return None

    def verify_closed(
        self,
        close: core.CloseRecord,
        minimum: core.Checkpoint,
        challenge: str,
    ) -> core.VerifiedClosed | None:
        if type(close) is not core.CloseRecord:
            return None
        try:
            meter = self._meter()
            state = self._read(close.entry, minimum, challenge, meter)
            require(state.closed.get(close.scope) == close, "exact ordered closure missing")
            require(
                self.__coverage(close.scope, state.senders.get(close.scope)) is True,
                "independent sender coverage unavailable",
            )
            meter.check_deadline()
            return core.VerifiedClosed(
                close,
                state.tip,
                tuple(state.charges.get(close.scope, ())),
                True,
                challenge,
            )
        except _STORAGE_REFUSALS:
            return None


class RouteLedger:
    """Public route handle for a single qualified binding."""

    def __init__(
        self,
        claim: Callable[[core.ClaimRequest, RequestMeter], core.ClaimAck],
        meter: RequestMeter,
        approval: core.Admission,
        *,
        storage_seconds: float | None = None,
    ) -> None:
        self.__claim, self.__meter, self.__approval = claim, meter, approval
        self.__storage_seconds = storage_seconds

    def claim(self, request: core.ClaimRequest) -> core.ClaimAck | None:
        if not core.matches_admission(request, self.__approval):
            return None
        try:
            meter = (
                self.__meter
                if self.__storage_seconds is None
                else bounded_meter(self.__meter, self.__storage_seconds, 2)
            )
            return self.__claim(request, meter)
        except _STORAGE_REFUSALS:
            return None

    def close_writer(self, scope: core.RunScope) -> core.CloseRecord | None:
        return None


class HostAdmission:
    """Opt-in seam for a bounded, independently authenticated local admission."""

    def __init__(
        self,
        storage: Storage,
        authorize: Callable[[RouteProof, RequestMeter], Approval | None],
        bounds: AdmissionBounds,
        *,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.__storage, self.__authorize, self.__clock = storage, authorize, clock
        self.__bounds = bounds

    def admit(self, proof: RouteProof, meter: RequestMeter) -> QualifiedAdmission | None:
        if (
            type(proof) is not RouteProof
            or type(proof.scope) is not core.RunScope
            or type(proof.binding) is not core.Binding
            or type(proof.cutover) is not str
            or not _CHALLENGE.fullmatch(proof.cutover)
            or proof.original_attempt_digest != proof.binding.failure_proof
        ):
            raise RecoveryRefused("invalid host ledger route proof")
        reserve = meter.require_headroom
        if reserve is None:
            raise AccountingPreclaimDeferred("independent ledger requires admission headroom")
        bounds = self.__bounds
        reserve(bounds.headroom())
        admission_meter = bounded_meter(
            meter,
            bounds.authorization_seconds + bounds.storage_seconds,
            bounds.authorization_requests + 2,
        )
        authorization = bounded_meter(
            admission_meter, bounds.authorization_seconds, bounds.authorization_requests
        )
        try:
            authorization.check_deadline()
            approval = self.__authorize(proof, authorization)
            authorization.check_deadline()
            if approval is None:
                return None
            return self._qualified(proof, approval, meter, admission_meter)
        except RecoveryRefused:
            raise
        except sqlite3.OperationalError as error:
            code = getattr(error, "sqlite_errorcode", None)
            if isinstance(code, int) and code & 255 in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
                return None
            raise RecoveryRefused("invalid independent ledger storage") from error
        except _STORAGE_REFUSALS as error:
            raise RecoveryRefused("independent ledger admission was refused") from error

    def _qualified(
        self,
        proof: RouteProof,
        approval: Approval,
        meter: RequestMeter,
        admission_meter: RequestMeter,
    ) -> QualifiedAdmission:
        require(type(approval) is Approval, "trusted approval has the wrong type")
        candidate = approval.admission
        require(
            type(candidate) is core.Admission
            and type(approval.limits) is core.Limits
            and approval.limits == self.__bounds.limits
            and proof.cutover == approval.cutover
            and proof.scope == candidate.writer.scope
            and proof.binding == candidate.binding
            and proof.original_attempt_digest == candidate.binding.failure_proof,
            "trusted approval does not bind this exact route",
        )
        limits = approval.limits
        duration = approval.storage_seconds
        require(
            limits.before_claim.requests - limits.after_claim.requests >= 2
            and limits.after_claim.requests - limits.before_reproof.requests >= 2
            and limits.before_confirmation.requests - limits.before_effect.requests >= 2
            and limits.before_effect.requests >= 2,
            "qualified budget omits accounting connections or provider tail",
        )
        require(
            type(duration) in (float, int)
            and 0
            < duration
            <= min(
                self.__bounds.storage_seconds,
                limits.before_claim.seconds - limits.after_claim.seconds,
                limits.after_claim.seconds - limits.before_reproof.seconds,
                limits.before_confirmation.seconds - limits.before_effect.seconds,
            ),
            "qualified time reserve omits a storage operation",
        )
        expiry = min(candidate.deadline, candidate.leaf_expires_at)
        available = (expiry - self.__clock()).total_seconds()
        require(available > 0, "route enrollment has expired")
        if available <= duration + limits.before_claim.seconds:
            raise AccountingPreclaimDeferred("ledger lease cannot cover its bounded route")
        storage_meter = bounded_meter(admission_meter, duration, 2)
        snapshot = self.__storage.snapshot(storage_meter)
        scope = candidate.writer.scope
        require(
            scope not in snapshot.closed
            and snapshot.admitted.get(scope, {}).get(candidate.binding.digest) == candidate
            and snapshot.policy is not None
            and snapshot.policy.permits(candidate)
            and self.__clock() < expiry,
            "route does not have a current enrolled approval",
        )
        storage_meter.check_deadline()
        return QualifiedAdmission(
            candidate,
            snapshot.tip,
            limits,
            RouteLedger(self.__storage.claim, meter, candidate, storage_seconds=duration),
            IndependentWitness(
                self.__storage.snapshot,
                meter,
                lambda _scope, _leaf: False,
                clock=self.__clock,
                storage_seconds=duration,
            ),
        )
