"""Earlier inert preparation and its separate historical publication."""

from __future__ import annotations

import hashlib
import secrets
import time
from collections.abc import Generator
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol, cast

from . import admission_job, fresh_binding, recovery, retry_evidence, retry_routes
from . import eligibility as core
from . import retry_accounting as ledger
from . import retry_subject as subject
from . import retry_subject_selection as selection
from .eligibility_state import SCOPED_RETAINED_OBSERVATION as ARCHIVE_FIELD
from .eligibility_state import decode_scoped_observation, scoped_report_digest
from .scoped_retry import _run_scope


class Stage(StrEnum):
    PREPARATION = "preparation"
    HISTORICAL = "historical"
    DISPATCH = "dispatch"


@dataclass(frozen=True)
class ProtectedObservation:
    record: selection.ScopedSubjectRecord
    witness: subject.VerifiedSubject
    publisher: ledger.RunScope
    stage: Stage
    cutover: str
    protection: str
    ancestry: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class DurablePreparation:
    commitment: str
    challenge: str
    entry: ledger.Checkpoint


class PreparationAuthority(Protocol):
    """Protected reads may raise OSError for transport or storage unavailability."""

    def read_current(
        self,
        birth: subject.Subject,
        publisher: ledger.RunScope,
        stage: Stage,
        target: str,
        challenge: str,
        meter: retry_routes.RequestMeter,
        deadline: float,
    ) -> ProtectedObservation | None:
        """Authenticate current ownership, stage, cutover and complete subject restrictions."""
        ...

    def confirm_preparation(
        self,
        observation: CompletedObservation,
        challenge: str,
        meter: retry_routes.RequestMeter,
        deadline: float,
    ) -> DurablePreparation | None:
        """Return the unique original ordered entry for this exact S commitment.

        Prove independent custody and continuity. Refuse ambiguous, duplicate
        or unproved entries, including substitutes in the same lineage.
        """
        ...


class ObservationGitHub(core.GitHub):
    """The observation has no mutation operation. Hosted custody is external."""

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        _require(method == "GET" and data is None, "observation client is read-only")
        return super().request(method, path)


class HistoricalGitHub(ObservationGitHub):
    """Allow one historical status during the checked publication sequence."""

    def __init__(self, repository: str, token: str) -> None:
        super().__init__(repository, token)
        self.__publication: tuple[str, str, str] | None = None
        self.__published = False

    def post(self, suffix: str, data: dict[str, Any]) -> object:
        _require(
            not self.__published
            and self.__publication == (suffix, data.get("context"), data.get("target_url"))
            and data.get("state") == "success",
            "historical client lacks this one-use status publication",
        )
        self.__published = True
        return core.GitHub.request(self, "POST", f"/repos/{self.repository}/{suffix}", data)

    def _publish(
        self,
        observation: Observation,
        report: dict[str, Any],
        before: tuple[core.StatusIdentity, ...],
    ) -> None:
        birth = observation.binding.birth
        run = observation.publisher.run
        _require(
            observation.stage is Stage.HISTORICAL
            and observation.report == scoped_report_digest(report)
            and _matches_historical(report, birth, observation.publisher.implementation),
            "status publication lacks the exact historical role",
        )
        self.__publication = (
            f"statuses/{report['candidate_sha']}",
            core.report_status_context(report),
            f"https://github.com/{self.repository}/actions/runs/{run}",
        )
        try:
            accepted, _ = core.confirm_or_publish_candidate_pass(self, report, run, before, None)
            _require(accepted, "historical publication was unconfirmed")
        finally:
            self.__publication = None


@dataclass(frozen=True)
class Binding:
    birth: subject.Subject
    target: str
    record: str
    cutover: str
    generation: str
    lineage: str
    history: str
    original_attempt: str
    pr_identity: str
    protection: str


@dataclass(frozen=True)
class Observation:
    stage: Stage
    binding: Binding
    publisher: ledger.RunScope
    observed_at: datetime
    preparation: str | None = None
    report: str | None = None

    def wire(self) -> dict[str, Any]:
        value = asdict(self)
        value["stage"] = self.stage.value
        value["observed_at"] = self.observed_at.isoformat()
        return value


@dataclass(frozen=True)
class CompletedObservation:
    observation: Observation
    archive_id: int
    archive_digest: str
    created: datetime
    started: datetime
    completed: datetime

    @property
    def commitment(self) -> str:
        return retry_routes._digest(
            self.observation.wire(),
            self.archive_id,
            self.archive_digest,
            self.created.isoformat(),
            self.started.isoformat(),
            self.completed.isoformat(),
        )


@dataclass(frozen=True)
class HistoricalResult:
    observation: Observation | None
    report: dict[str, Any] | None
    dependency_state: dict[str, Any]
    reused: CompletedObservation | None = None


@dataclass(frozen=True)
class HistoricalCommitment:
    preparation: CompletedObservation
    preparation_entry: ledger.Checkpoint
    historical: CompletedObservation

    @property
    def digest(self) -> str:
        return retry_routes._digest(
            self.preparation.commitment, asdict(self.preparation_entry), self.historical.commitment
        )


@dataclass(frozen=True)
class WriterEvidence:
    writer: ledger.RunScope
    commitment: HistoricalCommitment
    dependency_state: dict[str, Any]
    preparation_archive: bytes
    historical_archive: bytes
    receipt: core.VerifiedCandidateReceipt
    retained: recovery.RetainedBinding
    original_run: dict[str, Any]
    historical_archive_expires_at: datetime


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise recovery.RecoveryRefused(reason)


def read_observation(payload: dict[str, Any]) -> Observation:
    """Materialize typed evidence from the admitted reader's pure decoder."""
    raw = decode_scoped_observation(payload)
    bound = raw["binding"]
    return Observation(
        Stage(raw["stage"]),
        Binding(
            subject.Subject(**bound["birth"]), **{k: v for k, v in bound.items() if k != "birth"}
        ),
        ledger.RunScope(**raw["publisher"]),
        core.utc(raw["observed_at"]),
        raw["preparation"],
        raw["report"],
    )


def add_observation(payload: dict[str, Any], observation: Observation) -> dict[str, Any]:
    _require(ARCHIVE_FIELD not in payload, "archive already has a scoped observation")
    result = {**payload, ARCHIVE_FIELD: observation.wire()}
    read_observation(result)
    return result


def _candidate(birth: subject.Subject) -> core.Candidate:
    return core.Candidate(
        birth.base, birth.tested, birth.pr, birth.head, "renovate[bot]", "Bot", "pull_request"
    )


def _matches_historical(report: dict[str, Any], birth: subject.Subject, reader: str) -> bool:
    return (
        recovery.report_matches(report, _candidate(birth))
        and report.get("evidence_kind") == recovery.HISTORICAL_REPORT
        and report.get("protected_queue_required") is True
        and core.admission_report_context(report)
        == core.admission_status_name(reader, "pull_request", birth.pr)
    )


def _owned(api: core.GitHub, retained: recovery.RetainedBinding, birth: subject.Subject) -> None:
    pr = api.get(f"pulls/{birth.pr}")
    head = pr.get("head")
    _require(
        retained.historical == _candidate(birth)
        and pr.get("node_id") == birth.node
        and isinstance(head, dict)
        and head.get("ref") == birth.ref
        and head.get("sha") == birth.head,
        "retained original or owned ref changed",
    )


def _unchanged(api: core.GitHub, graph: recovery.RetainedBinding, birth: subject.Subject) -> bool:
    current = recovery.retained_pr(api, birth.pr, "main")
    _owned(api, current, birth)
    return current == recovery.RetainedBinding(graph.historical, graph.target, graph.identity)


def _active(
    api: core.GitHub,
    birth: subject.Subject,
    context: recovery.ServiceContext,
    implementation: str,
    now: datetime,
) -> tuple[ledger.RunScope, datetime]:
    _require(
        not context.can_effect
        and not context.can_prepare
        and context.retry_accounting is None
        and context.frontier.get("authority") is False
        and context.frontier.get("observation_only") is True
        and api.repository == birth.repository == core.PRODUCER_REPOSITORY,
        "scoped preparation requires an observation-only service actor",
    )
    actor = api.get(f"actions/runs/{context.run_id}")
    scope = _run_scope(api, actor, birth)
    _require(
        scope.run == context.run_id
        and scope.attempt == context.attempt == 1
        and scope.implementation == implementation
        and scope.run > birth.run,
        "scoped observation publisher scope changed",
    )
    exact = api.get(f"actions/runs/{scope.run}/attempts/{scope.attempt}")
    admission_job.check_receipt_registration(api)
    for metadata in (actor, exact):
        admission_job.check_receipt_publisher_origin(api, metadata)
    started = fresh_binding.provider_second(actor.get("run_started_at"))
    _require(
        all(
            field in exact and exact[field] == actor.get(field)
            for field in admission_job.PUBLISHER_FIELDS
        )
        and actor.get("status") == "in_progress"
        and "conclusion" in actor
        and actor["conclusion"] is None
        and fresh_binding.provider_second(actor.get("created_at")) == context.created_at
        and context.created_at <= started <= now
        and core.trusted_run(api, actor, implementation, "main", require_success=False),
        "scoped observation has no exact live publisher",
    )
    return scope, started


def _history(
    api: core.GitHub,
    port: PreparationAuthority,
    birth: subject.Subject,
    scope: ledger.RunScope,
    stage: Stage,
    target: str,
    protection: str,
) -> tuple[str, str, str, str, str]:
    end = min(api.deadline, time.monotonic() + subject.MAX_READ_SECONDS)
    meter = retry_routes.request_meter(api, authorization_deadline=end)
    challenge = secrets.token_hex(32)
    try:
        profile = api._retained_quote
        with profile.port() if profile is not None else nullcontext():
            facts = port.read_current(birth, scope, stage, target, challenge, meter, end)
    except OSError as error:
        raise recovery.AccountingPreclaimDeferred(
            "protected observation read unavailable"
        ) from error
    _require(
        type(facts) is ProtectedObservation
        and facts.publisher == scope
        and facts.stage is stage
        and subject._sha(facts.cutover, 64),
        "protected observation ownership is unavailable",
    )
    assert facts is not None
    _require(facts.protection == protection, "protected observation rules changed")
    ancestry = facts.ancestry
    _require(type(ancestry) is tuple and 0 < len(ancestry) <= 50, "retained ancestry is unbounded")
    cursor, seen = target, {birth.tested, birth.head}
    for edge in ancestry:
        _require(
            type(edge) is tuple
            and len(edge) == 2
            and edge[0] == cursor
            and cursor not in seen
            and subject._sha(edge[1]),
            "retained first-parent ancestry is discontinuous",
        )
        seen.add(cursor)
        cursor = edge[1]
    _require(cursor == birth.base and cursor not in seen, "retained ancestry does not reach P")
    record = facts.record
    _require(
        type(record) is selection.ScopedSubjectRecord
        and type(record.catalog) is subject.ProtectedCatalog
        and record.catalog.subject == birth
        and record.catalog.ordinary.reader == scope.implementation
        and type(record.routes) is tuple
        and 0 < len(record.routes) <= 2
        and all(type(route) is ledger.Route for route in record.routes)
        and len(set(record.routes)) == len(record.routes)
        and set(record.routes) <= {ledger.Route.ORDINARY, ledger.Route.RETAINED_ORIGINAL}
        and ledger.Route.RETAINED_ORIGINAL in record.routes
        and subject._sha(record.digest, 64)
        and subject._sha(record.lineage, 64),
        "protected record does not cover this retained original",
    )
    exclusion = subject.verify_subject_snapshot(
        record.catalog, facts.witness, challenge, extra_base=target
    )
    restrictions = sorted(
        (
            row.key,
            row.kind.value,
            sorted((alias.kind.value, alias.value) for alias in row.aliases),
            row.selector_inventory,
        )
        for row in facts.witness.restrictions
    )
    history = retry_routes._digest(
        record.catalog.revision,
        record.catalog.writer_inventory,
        record.catalog.route_baseline,
        restrictions,
        exclusion.excluded_restrictions,
        ancestry,
    )
    meter.check_deadline()
    return record.digest, facts.cutover, record.catalog.generation, record.lineage, history


def _binding(
    api: core.GitHub,
    port: PreparationAuthority,
    birth: subject.Subject,
    scope: ledger.RunScope,
    stage: Stage,
    started: datetime,
) -> tuple[Binding, recovery.RetainedBinding, dict[str, Any]]:
    graph = recovery.retained_proof(
        api, birth.pr, scope.implementation, "main", boxferry_admission=True
    )
    _require(scope.caller_sha == graph.target, "observer caller does not run at the live target")
    _owned(api, graph, birth)
    protection = retry_routes._digest(recovery.protection(api, "main"))
    run = retry_evidence.prove_boxferry_age_failure(
        api, graph.historical, birth.run, scope.implementation, retained=graph
    )
    hint = recovery.candidate_hint(api, run, graph.historical)
    _require(
        (hint["candidate_sha"], hint["base_sha"]) == (birth.tested, birth.base)
        and fresh_binding.provider_second(run.get("updated_at")) < started,
        "retained attempt or preparation chronology changed",
    )
    record, cutover, generation, lineage, history = _history(
        api, port, birth, scope, stage, graph.target, protection
    )
    _require(
        _unchanged(api, graph, birth),
        "retained owner or graph changed during scoped observation",
    )
    return (
        Binding(
            birth,
            graph.target,
            record,
            cutover,
            generation,
            lineage,
            history,
            retry_routes.attempt_digest(run),
            graph.identity,
            protection,
        ),
        graph,
        run,
    )


@dataclass(frozen=True)
class _LoadedArchive:
    scope: ledger.RunScope
    run: dict[str, Any]
    publisher: tuple[object, ...]
    archive: admission_job.ReceiptArchiveIdentity
    raw: bytes
    payload: dict[str, Any]

    def completed(self) -> CompletedObservation:
        observation = read_observation(self.payload)
        admission_job.check_receipt_observation(self.archive, observation.observed_at)
        _require(
            observation.publisher == self.scope, "scoped archive names a different observation"
        )
        return CompletedObservation(
            observation,
            self.archive[0],
            self.archive[2][7:],
            fresh_binding.provider_second(self.run.get("created_at")),
            self.archive[3],
            fresh_binding.provider_second(self.run.get("updated_at")),
        )


def _load_archive(
    api: core.GitHub,
    birth: subject.Subject,
    run_id: int,
    reader: str,
    now: datetime,
    *,
    raw: bytes | None = None,
) -> _LoadedArchive:
    with api.receipt_budget():
        run = api.get(f"actions/runs/{run_id}")
        scope = _run_scope(api, run, birth)
        _require(
            scope.run == run_id
            and scope.implementation == reader
            and core.trusted_run(api, run, reader, "main"),
            "scoped archive producer identity changed or publisher remains active",
        )
        publisher = admission_job.exact_receipt_publisher(api, run)
        inventory = api.get(f"actions/runs/{run_id}/artifacts?per_page=100")
        artifact = core.state_artifact_entry(inventory, require_explicit_live_artifact=True)
        metadata = admission_job.exact_receipt_archive(api, run, artifact, now)
        if raw is None:
            raw = api.artifact(metadata[0])
        if (
            type(raw) is not bytes
            or len(raw) > core.MAX_STATE_BYTES + 65536
            or f"sha256:{hashlib.sha256(raw).hexdigest()}" != metadata[2]
        ):
            raise core.EligibilityError(
                "scoped archive bytes do not match the authenticated digest"
            )
        payload = core.validate_state(
            core.decode_artifact(raw),
            repository=api.repository,
            run_id=run_id,
            implementation=reader,
            now=now,
        )
        _require(payload.get("run_attempt") == scope.attempt, "scoped archive attempt changed")
        return _LoadedArchive(scope, run, publisher, metadata, raw, payload)


def _earlier(
    api: core.GitHub,
    port: PreparationAuthority,
    binding: Binding,
    scope: ledger.RunScope,
    reader: str,
    before: datetime,
    now: datetime,
    *,
    raw: bytes | None = None,
    live_writer: bool = False,
) -> tuple[CompletedObservation, ledger.Checkpoint, bytes]:
    _require(scope.implementation == reader, "preparation publisher does not use admitted A")
    checked_at = max(now, datetime.now(UTC)) if live_writer else now
    loaded = _load_archive(api, binding.birth, scope.run, reader, checked_at, raw=raw)
    earlier = loaded.completed()
    _require(
        loaded.scope == scope
        and earlier.observation.stage is Stage.PREPARATION
        and earlier.observation.binding == binding
        and earlier.completed < before,
        "preparation is stale or did not complete before the historical visit",
    )
    end = min(api.deadline, time.monotonic() + subject.MAX_READ_SECONDS)
    meter = retry_routes.request_meter(api, authorization_deadline=end)
    challenge = secrets.token_hex(32)
    try:
        profile = api._retained_quote
        with profile.port() if profile is not None else nullcontext():
            confirmed = port.confirm_preparation(earlier, challenge, meter, end)
    except OSError as error:
        raise recovery.AccountingPreclaimDeferred(
            "protected preparation read unavailable"
        ) from error
    _require(
        type(confirmed) is DurablePreparation
        and confirmed.challenge == challenge
        and confirmed.commitment == earlier.commitment
        and type(confirmed.entry) is ledger.Checkpoint
        and confirmed.entry.lineage == binding.lineage
        and confirmed.entry.sequence > 0,
        "protected ledger does not independently confirm this exact preparation",
    )
    assert confirmed is not None
    meter.check_deadline()
    if live_writer:
        _require(
            max(now, datetime.now(UTC)) < loaded.archive[-1],
            "scoped preparation archive expired during protected confirmation",
        )
    return earlier, confirmed.entry, loaded.raw


def observe(
    api: ObservationGitHub,
    port: PreparationAuthority,
    birth: subject.Subject,
    context: recovery.ServiceContext,
    implementation: str,
    now: datetime,
) -> Observation:
    _require(type(api) is ObservationGitHub, "preparation requires an inert client")
    with retry_routes.scoped_proof_window(api, api.deadline):
        scope, started = _active(api, birth, context, implementation, now)
        binding, _, _ = _binding(api, port, birth, scope, Stage.PREPARATION, started)
        return Observation(Stage.PREPARATION, binding, scope, now)


def _visible_historical(
    api: HistoricalGitHub,
    scope: ledger.RunScope,
    binding: Binding,
    earlier: CompletedObservation,
    before: tuple[core.StatusIdentity, ...],
    started: datetime,
    now: datetime,
) -> CompletedObservation | None:
    birth = binding.birth
    context = core.admission_status_name(scope.implementation, "pull_request", birth.pr)
    core.require_admission_status_spelling(before, context)
    _require(len(before) < 100, "historical status page may be incomplete")
    status = next((row for row in before if row.context == context), None)
    if status is None:
        return None
    run_id, state = core.candidate_status_link(
        api.repository,
        {"target_url": status.target, "creator": {"login": status.creator}, "state": status.state},
    )
    _require(
        run_id < scope.run and status.created_at <= now, "ambiguous historical status chronology"
    )
    visible = _load_archive(api, birth, run_id, scope.implementation, now)
    admission_job.check_receipt_status_time(visible.run, status.created_at)
    report = visible.payload["reports"].get(birth.tested)
    _require(
        recovery.report_matches(
            report, _candidate(birth), frozenset({"pass", "waiting", "failure"})
        )
        and core.admission_report_context(report) == context
        and {"pass": "success", "waiting": "pending", "failure": "failure"}[report["status"]]
        == state,
        "visible scoped status does not bind an exact completed report",
    )
    if ARCHIVE_FIELD not in visible.payload:
        _require(
            "evidence_kind" not in report and "protected_queue_required" not in report,
            "visible historical status has no scoped preparation",
        )
        return None
    historical = visible.completed()
    _require(
        historical.observation.stage is Stage.HISTORICAL
        and historical.observation.binding == binding
        and historical.observation.preparation == earlier.commitment
        and earlier.completed < historical.started
        and historical.completed < started,
        "visible historical receipt does not bind the exact earlier preparation",
    )
    return historical


@dataclass
class _Evaluation:
    state: dict[str, Any] | None = None


@contextmanager
def _evaluation_window(api: core.GitHub) -> Generator[_Evaluation]:
    observed = _Evaluation()
    try:
        with retry_routes.scoped_proof_window(api, api.deadline):
            yield observed
    except (
        *core.PROOF_TIMEOUTS,
        recovery.AccountingPreclaimDeferred,
        core.ScheduledBudgetDeferred,
    ) as error:
        if observed.state is None:
            raise
        raise recovery.RecoveryProofDeferred(str(error), observed.state) from error
    except ValueError as error:
        if observed.state is None:
            raise
        raise recovery.RecoveryRefusedAfterObservation(str(error), observed.state) from error


def publish_historical(
    api: HistoricalGitHub,
    port: PreparationAuthority,
    birth: subject.Subject,
    context: recovery.ServiceContext,
    implementation: str,
    now: datetime,
    preparation_scope: ledger.RunScope,
    dependency_state: dict[str, Any],
) -> HistoricalResult:
    _require(type(api) is HistoricalGitHub, "historical visit requires a status-only client")
    _require(selection._scope(preparation_scope, birth), "invalid earlier preparation publisher")
    with _evaluation_window(api) as observed:
        scope, started = _active(api, birth, context, implementation, now)
        binding, graph, _ = _binding(api, port, birth, scope, Stage.HISTORICAL, started)
        _require(preparation_scope.run < scope.run, "preparation is not an earlier visit")
        earlier, _, _ = _earlier(
            api, port, binding, preparation_scope, implementation, started, now
        )
        before = core.observe_receipt_status_page(api, birth.tested)
        if isinstance(before, core.PROOF_TIMEOUTS):
            raise before
        _require(type(before) is tuple, "historical status page is unavailable")
        assert isinstance(before, tuple)
        report = core.evaluate(api, graph.historical, dependency_state, now, historical=True)
        state = observed.state = report.pop("state")
        _require(
            recovery.report_matches(report, graph.historical),
            "historical evaluation is not a pass",
        )
        _require(
            core.admission_report_context(report) is None
            and admission_job.enrolled_receipt_base(api, birth.base, implementation),
            "historical evaluation lacks the exact enrolled context",
        )
        reused = _visible_historical(api, scope, binding, earlier, before, started, now)
        _require(
            _unchanged(api, graph, birth)
            and retry_routes._digest(recovery.protection(api, "main")) == binding.protection
            and _history(
                api, port, birth, scope, Stage.HISTORICAL, graph.target, binding.protection
            )
            == (
                binding.record,
                binding.cutover,
                binding.generation,
                binding.lineage,
                binding.history,
            ),
            "historical evaluation authority changed",
        )
        if reused is not None:
            core.require_unchanged_admission_status(
                api,
                birth.tested,
                core.admission_status_name(implementation, "pull_request", birth.pr),
                before,
            )
            return HistoricalResult(None, None, state, reused)
        report["evidence_kind"] = recovery.HISTORICAL_REPORT
        report["protected_queue_required"] = True
        report[core.ADMISSION_RECEIPT_CONTEXT] = core.admission_status_name(
            implementation, "pull_request", birth.pr
        )
        observation = Observation(
            Stage.HISTORICAL,
            binding,
            scope,
            now,
            earlier.commitment,
            scoped_report_digest(report),
        )
        api._publish(observation, report, before)
        return HistoricalResult(observation, report, state)


def _discover_historical(
    api: core.GitHub, birth: subject.Subject, implementation: str, now: datetime
) -> tuple[core.VerifiedCandidateReceipt, _LoadedArchive]:
    # Qualify the immutable base outside the receipt's narrower window.
    _require(
        admission_job.enrolled_receipt_base(api, birth.base, implementation),
        "scoped historical base is not enrolled",
    )
    acquired: list[_LoadedArchive] = []

    def capture(receipt: core.VerifiedCandidateReceipt, run: dict[str, Any], raw: bytes) -> None:
        scope = _run_scope(api, run, birth)
        identity = receipt.enrolled_metadata
        _require(
            identity is not None
            and scope.run == receipt.run_id
            and scope.attempt == receipt.run_attempt
            and scope.implementation == implementation
            and run.get("status") == "completed"
            and run.get("conclusion") == "success",
            "scoped historical discovery lacks the exact completed publisher",
        )
        assert identity is not None
        publisher, archive = identity
        assert isinstance(publisher, tuple) and isinstance(archive, tuple)
        payload = core.validate_state(
            core.decode_artifact(raw),
            repository=api.repository,
            run_id=receipt.run_id,
            implementation=implementation,
            now=now,
        )
        acquired.append(
            _LoadedArchive(
                scope,
                run,
                publisher,
                cast(admission_job.ReceiptArchiveIdentity, archive),
                raw,
                payload,
            )
        )

    with api.receipt_budget():
        receipt = core.verified_candidate_receipt(
            api,
            birth.tested,
            implementation,
            "main",
            now,
            expected_base_sha=birth.base,
            strict_discovery=True,
            admission_context=core.admission_status_name(implementation, "pull_request", birth.pr),
            admission_source=(birth.pr, birth.head),
            _observe_exact_receipt=capture,
        )
    if receipt is None or len(acquired) != 1:
        raise recovery.RecoveryRefused("no exact completed scoped historical receipt")
    return receipt, acquired[0]


@contextmanager
def _exact_graph_window(api: core.GitHub) -> Generator[None]:
    previous = api._retained_graph_proof
    api._retained_graph_proof = {}
    try:
        yield
    finally:
        api._retained_graph_proof = previous


def verify_historical(
    api: core.GitHub,
    port: PreparationAuthority,
    birth: subject.Subject,
    context: recovery.ServiceContext,
    implementation: str,
    now: datetime,
    preparation_scope: ledger.RunScope,
    receipt: core.VerifiedCandidateReceipt | None,
    *,
    dependency_state: dict[str, Any],
    prior: WriterEvidence | None = None,
    snapshots: core._HistoricalSnapshots | None = None,
) -> WriterEvidence:
    """Fresh read-only W proof. Only authenticated archive bytes can be shared across phases."""
    _require(
        selection._scope(preparation_scope, birth)
        and (receipt is None or type(receipt) is core.VerifiedCandidateReceipt)
        and (prior is None or type(prior) is WriterEvidence),
        "invalid scoped preparation or historical receipt identity",
    )
    with _evaluation_window(api) as observed, _exact_graph_window(api):
        acquired = None
        if receipt is None:
            if prior is None:
                receipt, acquired = _discover_historical(api, birth, implementation, now)
                profile = api._retained_quote
                if profile is not None:
                    profile.begin_recurring()
            else:
                receipt = prior.receipt
        _require(
            subject._id(receipt.run_id) and type(receipt.run_attempt) is int,
            "invalid scoped historical receipt identity",
        )
        scope, started = _active(api, birth, context, implementation, now)
        _require(
            prior is None or scope == prior.writer, "scoped archive cache belongs to another writer"
        )
        binding, graph, original = _binding(api, port, birth, scope, Stage.DISPATCH, started)
        report = (
            core.evaluate(api, graph.historical, dependency_state, now, historical=True)
            if snapshots is None
            else core.evaluate(
                api, graph.historical, dependency_state, now, historical=True, snapshots=snapshots
            )
        )
        state = observed.state = report.pop("state")
        _require(
            recovery.report_matches(report, graph.historical)
            and _unchanged(api, graph, birth)
            and retry_routes._digest(recovery.protection(api, "main")) == binding.protection,
            "writer historical evaluation or exact graph changed",
        )
        loaded = acquired
        if prior is None:
            loaded = loaded or _load_archive(api, birth, receipt.run_id, implementation, now)
            started_before = loaded.completed().started
        else:
            # The prior R start bounds the S lookup. The live R sampled below
            # must still agree and independently preserve S-before-R ordering.
            prior_historical = prior.commitment.historical
            _require(
                prior_historical.observation.binding == binding,
                "historical receipt does not bind the exact earlier completed scoped visit",
            )
            started_before = prior_historical.started
        earlier, entry, raw = _earlier(
            api,
            port,
            binding,
            preparation_scope,
            implementation,
            started_before,
            now,
            raw=None if prior is None else prior.preparation_archive,
            live_writer=True,
        )
        _require(
            _unchanged(api, graph, birth)
            and retry_routes._digest(recovery.protection(api, "main")) == binding.protection
            and _history(api, port, birth, scope, Stage.DISPATCH, graph.target, binding.protection)
            == (
                binding.record,
                binding.cutover,
                binding.generation,
                binding.lineage,
                binding.history,
            ),
            "scoped historical owner, target or restrictions changed after exact receipt proof",
        )
        if prior is not None:
            loaded = _load_archive(
                api,
                birth,
                receipt.run_id,
                implementation,
                max(now, datetime.now(UTC)),
                raw=prior.historical_archive,
            )
        assert loaded is not None
        historical = loaded.completed()
        exact = historical.observation
        _require(
            exact.preparation == earlier.commitment
            and earlier.completed < historical.started
            and preparation_scope.run < receipt.run_id < scope.run
            and historical.completed < context.created_at
            and exact.stage is Stage.HISTORICAL
            and exact.binding == binding
            and receipt.run_attempt == loaded.scope.attempt
            and receipt.artifact_identity == loaded.archive[:3]
            and receipt.publisher_identity == core.receipt_publisher_identity(loaded.run)
            and receipt.enrolled_metadata == (loaded.publisher, loaded.archive)
            and receipt.observed_at == exact.observed_at
            and receipt.report == loaded.payload["reports"][birth.tested],
            "historical receipt does not bind the exact earlier completed scoped visit",
        )
        with api.receipt_budget():
            page = core.receipt_status_page(
                api.items(f"commits/{birth.tested}/statuses?per_page=100")
            )
            name = core.admission_status_name(implementation, "pull_request", birth.pr)
            core.require_admission_status_spelling(page, name)
            visible = next((row for row in page if row.context == name), None)
            _require(
                page == receipt.status_page
                and visible is not None
                and core.status_names_pass(api, visible, name, receipt.run_id),
                "completed historical receipt moved",
            )
            assert visible is not None
            admission_job.check_receipt_status_time(loaded.run, visible.created_at)
            if prior is not None:
                _require(
                    max(now, datetime.now(UTC)) < loaded.archive[-1],
                    "completed historical receipt expired during final proof",
                )
        commitment = HistoricalCommitment(earlier, entry, historical)
        _require(prior is None or commitment == prior.commitment, "scoped commitment changed")
        return WriterEvidence(
            scope, commitment, state, raw, loaded.raw, receipt, graph, original, loaded.archive[-1]
        )
