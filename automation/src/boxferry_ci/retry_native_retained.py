"""Retained-original stages of the native scheduled retry service."""

from __future__ import annotations

import hashlib
import secrets
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING, Any, Protocol, cast

from . import admission_job, fresh_binding, recovery, retry_evidence, retry_routes
from . import eligibility as core
from . import retry_accounting as ledger
from . import retry_subject as subject
from . import scoped_preparation as prep
from .scoped_retry import _earliest_original, reader_scope

if TYPE_CHECKING:
    from .recovery import NativeSourceProof
    from .retry_prefix import Epoch

_PREPARATION_RUN = "native_retained_preparation_run"
_EVALUATE = "Evaluate authoritative candidate metadata and persist first-seen evidence"
_UPLOAD = "Retain trusted state and candidate reports"
_REF = "renovate/cargo-lock-file-maintenance"
RETAINED_PREPARATION_LOCATOR = "native_retained_preparation_locator"
_POLICY_MODULES = (
    "automation/src/boxferry_ci/retry_native_retained_policy.py",
    "automation/src/boxferry_ci/retry_native_policy.py",
)
_RETAINED_POLICY_RECORDS = (
    "automation/data/retry-native-policy.json",
    ".github/dependency-native-retained-policy.json",
)
_LINEAGE_MODULE = "automation/src/boxferry_ci/retry_native_lineage.py"
_RETAINED_MODULE = "automation/src/boxferry_ci/retry_native_retained.py"
_MAX_PROTECTED_BASES = 4
_MAX_WRITER_DEPTH = 10
_EXTRA_WRITER_PAGES = 7
_TOPIC_LINEAGE_REQUESTS = 9
_RETAINED_ADOPTION_REQUESTS = 2
# Includes the 154-request cold W reproof, fresh retained caller/source and both
# protected policy module reads, bounded receipt drift, and one pending callback.
_FINAL_COST = ledger.Cost(166, 145)
_ADMIN_RULESETS = (
    (17023551, "Organization", "Strukturpiloten"),
    (26438060, "Repository", core.PRODUCER_REPOSITORY),
)
_ADMIN_ACTORS = (
    ("OrganizationAdmin", None, "always"),
    ("RepositoryRole", 5, "always"),
)
_ADMIN_BYPASS_MODE = "owner-reviewed-admin-only-v1"
# W rechecks protection twice. Its legacy baseline prices one detail per bracket.
_ADMIN_FINAL_REQUESTS = 2


@dataclass(frozen=True)
class AdminOnlyBypass:
    """The owner-reviewed bypass roster for one protected retained epoch."""

    commitment: str
    expires_at: datetime

    @classmethod
    def from_record(cls, row: object) -> AdminOnlyBypass:
        prep._require(
            type(row) is dict and set(row) == {"mode", "evidence", "expires"},
            "retained administrator-only review is malformed",
        )
        assert isinstance(row, dict)
        prep._require(
            row["mode"] == _ADMIN_BYPASS_MODE and subject._sha(row["evidence"], 64),
            "retained administrator-only mode or evidence digest is invalid",
        )
        expires = fresh_binding.provider_second(row["expires"])
        prep._require(
            row["expires"] == expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "retained administrator-only expiry is not canonical UTC",
        )
        return cls(
            retry_routes._digest(
                "boxferry:native-retained-admin-bypass:v1",
                subject.NATIVE_REPOSITORY_ID,
                "retained-original",
                _REF,
                row,
                _ADMIN_RULESETS,
                _ADMIN_ACTORS,
            ),
            expires,
        )


@dataclass(frozen=True)
class _ProtectionReadback:
    ordinary: str
    retained: str
    admin_bypass: AdminOnlyBypass | None

    def recheck(self, api: core.GitHub) -> bool:
        return _read_protection(api, self.admin_bypass) == (self.ordinary, self.retained)


type ProtectionReader = Callable[[AdminOnlyBypass | None], tuple[str, str]]
type ProtectionInput = tuple[str, str] | ProtectionReader


@dataclass(frozen=True)
class RetainedAuthority:
    """Same-visit retained-only protected policy and complete historical exclusion."""

    birth: subject.Subject
    target: str
    reader: str
    protection: str
    policy: str
    cutover: str
    generation: str
    lineage: str
    history: str
    challenge: str
    lease_expires_at: datetime
    alternate_tested: tuple[str, ...] = ()
    protected_bases: tuple[str, ...] = ()
    writer_depth: int = 0
    reused_graph_trees: tuple[str, ...] = ()
    reused_policy_blobs: tuple[str, ...] = ()
    epoch_digest: str | None = None
    retained_adoption: tuple[str, datetime] | None = None


@dataclass(frozen=True)
class _ProtectedDepth:
    bases: tuple[str, ...]
    writer_depth: int
    reused_graph_trees: tuple[str, ...] = ()
    reused_policy_blobs: tuple[str, ...] = ()
    retained_adoption: tuple[str, datetime] | None = None

    @classmethod
    def from_authority(cls, authority: RetainedAuthority) -> _ProtectedDepth | None:
        bases, depth = authority.protected_bases, authority.writer_depth
        reusable = authority.reused_graph_trees
        blobs = authority.reused_policy_blobs
        adoption = authority.retained_adoption
        if (
            type(bases) is tuple
            and bases == ()
            and type(depth) is int
            and depth == 0
            and not reusable
            and not blobs
            and adoption is None
        ):
            return None
        prep._require(
            type(bases) is tuple
            and 2 <= len(bases) <= _MAX_PROTECTED_BASES
            and all(subject._sha(sha) for sha in bases)
            and len(set(bases)) == len(bases)
            and bases[0] == authority.birth.base
            and bases[-1] == authority.target
            and type(depth) is int
            and len(bases) <= depth <= _MAX_WRITER_DEPTH
            and type(reusable) is tuple
            and reusable == tuple(sha for sha in (bases[0], bases[-1]) if sha in reusable)
            and type(blobs) is tuple
            and blobs
            == tuple(
                path
                for path in sorted((*_RETAINED_POLICY_RECORDS, recovery.MANIFEST_PATH))
                if path in blobs
            )
            and (
                adoption is None
                or (
                    type(adoption) is tuple
                    and len(adoption) == 2
                    and subject._sha(adoption[0])
                    and subject._utc(adoption[1])
                    and adoption[1] < authority.lease_expires_at
                )
            ),
            "retained authority has an invalid protected history price",
        )
        return cls(bases, depth, reusable, blobs, adoption)

    def additional_requests(self) -> int:
        # Keep the mutable writer pages and callback provision at their maxima.
        # The old quote already includes three writer pages and one callback.
        bases = len(self.bases)
        return (
            -3 * (_MAX_PROTECTED_BASES - bases)
            + 2 * (self.writer_depth + 1 - bases)
            + 1
            + _EXTRA_WRITER_PAGES
            + _TOPIC_LINEAGE_REQUESTS
            + (0 if self.retained_adoption is None else _RETAINED_ADOPTION_REQUESTS)
            - len(self.reused_graph_trees)
            - len(self.reused_policy_blobs)
        )


type Acquire = Callable[
    [
        core.GitHub,
        recovery.ServiceContext,
        recovery.RetainedBinding,
        dict[str, Any],
        list[dict[str, Any]],
        ProtectionInput,
        str,
        float,
    ],
    RetainedAuthority,
]


class _PricedAcquire(Protocol):
    def __call__(
        self,
        api: core.GitHub,
        context: recovery.ServiceContext,
        graph: recovery.RetainedBinding,
        original: dict[str, Any],
        jobs: list[dict[str, Any]],
        protection: ProtectionInput,
        challenge: str,
        deadline: float,
        /,
        *,
        expected_writer_depth: int,
        expected_protected_bases: tuple[str, ...],
        expected_graph_trees: tuple[str, ...] = (),
        expected_policy_blobs: tuple[str, ...] = (),
        expected_retained_adoption: tuple[str, datetime] | None = None,
    ) -> RetainedAuthority: ...


@dataclass(frozen=True)
class Publication:
    """Write the singleton observation to the stock state file before publishing its status."""

    observation: prep.Observation
    dependency_state: dict[str, Any]
    report: dict[str, Any] | None
    preparation_run: int | None
    _publish: Callable[[], None] | None

    def apply(self, payload: dict[str, Any]) -> dict[str, Any]:
        prep._require(
            payload.get("reports") == {} and _PREPARATION_RUN not in payload,
            "native retained visit requires a dedicated state payload",
        )
        result = {**payload, "dependency_state": self.dependency_state}
        if self.report is not None:
            result["reports"] = {self.observation.binding.birth.tested: self.report}
            result[_PREPARATION_RUN] = self.preparation_run
            result.pop(RETAINED_PREPARATION_LOCATOR, None)
        else:
            result[RETAINED_PREPARATION_LOCATOR] = PreparationLocator.from_observation(
                self.observation
            ).wire()
        return prep.add_observation(result, self.observation)

    def publish(self) -> None:
        if self._publish is not None:
            self._publish()


@dataclass(frozen=True)
class PreparationLocator:
    """An untrusted pointer carried between successful scheduled observations."""

    implementation: str
    run: int
    attempt: int
    pr: int
    original: int
    target: str

    def wire(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def read(cls, raw: object) -> PreparationLocator:
        if (
            not isinstance(raw, dict)
            or set(raw) != {"implementation", "run", "attempt", "pr", "original", "target"}
            or not subject._sha(raw["implementation"])
            or not subject._sha(raw["target"])
            or not all(subject._id(raw[key]) for key in ("run", "attempt", "pr", "original"))
            or raw["attempt"] != 1
            or raw["pr"] >= 2**31
            or raw["original"] >= raw["run"]
        ):
            raise recovery.RecoveryRefused("invalid native retained preparation locator")
        return cls(**raw)

    @classmethod
    def from_observation(cls, observation: prep.Observation) -> PreparationLocator:
        prep._require(
            observation.stage is prep.Stage.PREPARATION,
            "only an inert preparation can originate a native locator",
        )
        birth = observation.binding.birth
        caller = observation.publisher
        return cls.read(
            {
                "implementation": caller.implementation,
                "run": caller.run,
                "attempt": caller.attempt,
                "pr": birth.pr,
                "original": birth.run,
                "target": observation.binding.target,
            }
        )


@dataclass(frozen=True)
class Evidence:
    proof: retry_routes.RouteProof
    dependency_state: dict[str, Any]
    _preparation_archive: bytes
    _historical_archive: bytes
    _receipt: core.VerifiedCandidateReceipt
    _inputs: _WriterInputs
    _protected_depth: _ProtectedDepth | None
    admin_bypass: AdminOnlyBypass | None = None


@dataclass(frozen=True)
class _Graph:
    retained: recovery.RetainedBinding
    original: dict[str, Any]
    jobs: list[dict[str, Any]]
    mature_at: datetime


def _graph(api: core.GitHub, number: int, original_run: int, reader: str) -> _Graph:
    graph = recovery.retained_proof(api, number, reader, "main", boxferry_admission=True)
    candidate = graph.historical
    age = retry_evidence.boxferry_age_failure(
        api,
        candidate,
        original_run,
        reader,
        retained=graph,
        require_all_checks=True,
        require_native_caller=True,
    )
    run, jobs = age.run, age.jobs
    hint = recovery.candidate_hint(api, run, candidate)
    prep._require(
        (hint["candidate_sha"], hint["base_sha"]) == (candidate.head, candidate.base),
        "retained original failed attempt hint identifies another graph",
    )
    return _Graph(graph, run, jobs, age.mature_at)


type _ReaderDigests = dict[tuple[str, str, str, str, str], bytes]
type _BlobBodies = dict[tuple[str, str, str, str], bytes]


@dataclass(frozen=True)
class _WriterInputs:
    api: core.GitHub
    context: recovery.ServiceContext
    work: object
    credential: bytes
    deadline: float
    snapshots: core._HistoricalSnapshots
    reader: _ReaderDigests
    bodies: _BlobBodies

    def require_current(
        self, api: core.GitHub, context: recovery.ServiceContext, deadline: float
    ) -> None:
        prep._require(
            self.api is api
            and self.context is context
            and self.work is api._scheduled_work
            and self.credential == hashlib.sha256(api.token.encode()).digest()
            and deadline <= self.deadline,
            "retained final immutable inputs belong to another scheduled visit",
        )


@contextmanager
def _writer_objects(api: core.GitHub, prior: Evidence | None) -> Generator[core._RetainedObjects]:
    # The protected initial wrapper supplies its bound cache when two paid
    # native queries are available. Final starts with an empty inventory.
    outer = (
        core._retained_immutable_scope(api, True)
        if prior is not None or api._retained_objects is None
        else nullcontext()
    )
    with outer, reader_scope(api):
        objects = api._retained_objects
        digests = api._retained_reader_digests
        assert objects is not None and digests is not None
        if prior is not None:
            bodies = prior._inputs.bodies
            prep._require(
                len(bodies) <= 128 and sum(map(len, bodies.values())) <= 8 * core.MAX_FILE_BYTES,
                "retained final immutable body cache exceeds its bounds",
            )
            for (repo, _path, mode, blob), data in bodies.items():
                prep._require(
                    repo == api.repository
                    and mode in {"100644", "100755"}
                    and type(data) is bytes
                    and len(data) <= core.MAX_FILE_BYTES
                    and core._git_blob_id(data) == blob,
                    "retained final immutable blob changed",
                )
            objects.bodies.update(bodies)
            objects.body_bytes = sum(map(len, bodies.values()))
            digests.update(prior._inputs.reader)
        yield objects


def _evaluate_writer(
    api: core.GitHub,
    candidate: core.Candidate,
    state: dict[str, Any],
    now: datetime,
    objects: core._RetainedObjects,
    prior: Evidence | None,
) -> tuple[dict[str, Any], core._HistoricalSnapshots]:
    snapshots = (
        core._HistoricalSnapshots(api, candidate) if prior is None else prior._inputs.snapshots
    )
    # Reconcile optional dependency paths with this phase's graph inventories.
    for head in (candidate.base, candidate.head, candidate.source_head):
        key = api.repository, head
        objects.optional_rows[key] = None
        core.immutable_tree(api, head)
    return (
        core.evaluate(api, candidate, state, now, historical=True, snapshots=snapshots),
        snapshots,
    )


def _publisher_job(api: core.GitHub, run: dict[str, Any], name: str, *, completed: bool) -> None:
    prep._require(run.get("event") == "schedule", "retained publisher must be a schedule")
    if completed:
        job = fresh_binding.job_provider(api, run, name=name, completed=True, strict_execution=True)
        evaluate = fresh_binding.successful_step(job, _EVALUATE)
        upload = fresh_binding.successful_step(job, _UPLOAD)
        prep._require(
            evaluate["number"] < upload["number"],
            "retained archive was not uploaded after the exact evaluation step",
        )
    else:
        fresh_binding.job_provider(api, run, name=name, active_states=frozenset({"in_progress"}))


def _protection_digests(
    api: core.GitHub, admin_bypass: AdminOnlyBypass | None = None
) -> tuple[str, str]:
    if admin_bypass is None:
        facts, rules = recovery.protection_with_rules(api, "main")
        return retry_routes._digest((rules, facts["required_ci_binding"])), retry_routes._digest(
            facts
        )

    prep._require(
        api.repository == core.PRODUCER_REPOSITORY and datetime.now(UTC) < admin_bypass.expires_at,
        "retained administrator-only review is out of scope or expired",
    )
    rules, binding = recovery.active_queue_protection(api, "main")
    expected = frozenset(_ADMIN_RULESETS)
    identities = [
        (row.get("ruleset_id"), row.get("ruleset_source_type"), row.get("ruleset_source"))
        for row in rules
    ]
    prep._require(
        all(
            type(identifier) is int and isinstance(kind, str) and isinstance(source, str)
            for identifier, kind, source in identities
        )
        and set(identities) == expected,
        "retained administrator-only effective ruleset identities changed",
    )
    for identifier, source_type, source in _ADMIN_RULESETS:
        detail = api.get(f"rulesets/{identifier}?includes_parents=true")
        prep._require(
            isinstance(detail, dict)
            and type(detail.get("id")) is int
            and (detail["id"], detail.get("source_type"), detail.get("source"))
            == (identifier, source_type, source)
            and (detail.get("target"), detail.get("enforcement")) == ("branch", "active"),
            "retained administrator-only ruleset detail changed",
        )
        if "bypass_actors" in detail:
            actors = recovery._validate_ruleset_bypasses(
                detail, identifier, f"ruleset {identifier}"
            )
            prep._require(
                len(actors) == len(_ADMIN_ACTORS)
                and {(row["actor_type"], row["actor_id"], row["bypass_mode"]) for row in actors}
                == set(_ADMIN_ACTORS),
                "retained administrator-only visible bypass roster changed",
            )
    prep._require(
        recovery.active_queue_protection(api, "main") == (rules, binding)
        and datetime.now(UTC) < admin_bypass.expires_at,
        "retained administrator-only effective rules changed or review expired",
    )
    return (
        retry_routes._digest((rules, binding)),
        retry_routes._digest(
            {"required_ci_binding": binding, "admin_bypass": admin_bypass.commitment}
        ),
    )


def _read_protection(api: core.GitHub, admin_bypass: AdminOnlyBypass | None) -> tuple[str, str]:
    if admin_bypass is None:
        return _protection_digests(api)
    return _protection_digests(api, admin_bypass)


def _binding(
    api: core.GitHub,
    context: recovery.ServiceContext,
    evidence: _Graph,
    reader: str,
    now: datetime,
    acquire: Acquire,
    publisher_job: str,
    *,
    expected_epoch: Epoch | None = None,
) -> tuple[
    prep.Binding, ledger.RunScope, datetime, datetime, _ProtectedDepth | None, _ProtectionReadback
]:
    graph, original = evidence.retained, evidence.original
    candidate = graph.historical
    observed: _ProtectionReadback | None = None

    def read_protection(admin_bypass: AdminOnlyBypass | None) -> tuple[str, str]:
        nonlocal observed
        prep._require(observed is None, "retained protection was already acquired")
        ordinary, retained = _read_protection(api, admin_bypass)
        observed = _ProtectionReadback(ordinary, retained, admin_bypass)
        return ordinary, retained

    challenge = secrets.token_hex(32)
    authority = acquire(
        api,
        context,
        graph,
        original,
        evidence.jobs,
        read_protection,
        challenge,
        api.deadline,
    )
    api.check_deadline()
    api.check_scheduled_work()
    prep._require(observed is not None, "retained protection was not acquired")
    assert observed is not None
    prep._require(
        type(authority) is RetainedAuthority
        and type(authority.birth) is subject.Subject
        and authority.challenge == challenge
        and authority.target == graph.target
        and authority.reader == reader
        and authority.protection == observed.retained
        and (expected_epoch is None or authority.epoch_digest == expected_epoch.digest)
        and all(
            subject._sha(value, 64)
            for value in (
                authority.policy,
                authority.cutover,
                authority.generation,
                authority.lineage,
                authority.history,
            )
        )
        and authority.alternate_tested == ()
        and type(authority.lease_expires_at) is datetime
        and authority.lease_expires_at.tzinfo is UTC
        and max(now, datetime.now(UTC)) < authority.lease_expires_at,
        "retained policy is unavailable or an alternate tested alias lacks an atomic charge",
    )
    birth = authority.birth
    prep._require(
        birth.repository == api.repository == core.PRODUCER_REPOSITORY
        and birth.ref == _REF
        and birth.run == original["id"]
        and birth.attempt == original["run_attempt"] == 1
        and prep._candidate(birth) == candidate,
        "retained policy identifies another original or reader",
    )
    scope, started = prep._active(api, birth, context, reader, now)
    actor = api.get(f"actions/runs/{scope.run}")
    admission_job.check_receipt_publisher_origin(api, actor)
    _publisher_job(api, actor, publisher_job, completed=False)
    prep._require(
        scope.caller_sha == graph.target
        and prep._run_scope(api, actor, birth) == scope
        and (actor.get("status"), actor.get("conclusion")) == ("in_progress", None)
        and fresh_binding.provider_second(actor.get("created_at")) == context.created_at
        and fresh_binding.provider_second(actor.get("run_started_at")) == started
        and fresh_binding.provider_second(original.get("updated_at")) < context.created_at
        and prep._unchanged(api, graph, birth)
        and api.get(f"actions/runs/{birth.run}") == original,
        "retained graph, publisher or original moved during qualification",
    )
    return (
        prep.Binding(
            birth,
            graph.target,
            retry_routes._digest("boxferry:native-retained:v1", authority.policy, publisher_job),
            authority.cutover,
            authority.generation,
            authority.lineage,
            authority.history,
            retry_routes.attempt_digest(original),
            graph.identity,
            observed.retained,
        ),
        scope,
        started,
        authority.lease_expires_at,
        _ProtectedDepth.from_authority(authority),
        observed,
    )


def preparation_hint(
    previous: dict[str, Any] | None, number: int, original_run: int, target: str
) -> int | None:
    """Locate S from normal trusted checkpoint discovery. R authenticates it independently."""
    if previous is None:
        return None
    if RETAINED_PREPARATION_LOCATOR in previous:
        locator = PreparationLocator.read(previous[RETAINED_PREPARATION_LOCATOR])
    elif prep.ARCHIVE_FIELD in previous:
        observation = prep.read_observation(previous)
        if observation.stage is not prep.Stage.PREPARATION:
            return None
        locator = PreparationLocator.from_observation(observation)
    else:
        return None
    if (
        (locator.pr, locator.original, locator.target) == (number, original_run, target)
        and locator.implementation == previous.get("implementation_revision")
        and type(previous.get("run_id")) is int
        and locator.run <= previous["run_id"]
    ):
        return locator.run
    return None


def _preparation(
    api: core.GitHub,
    binding: prep.Binding,
    reader: str,
    run: int,
    before: datetime,
    now: datetime,
    publisher_job: str,
    *,
    raw: bytes | None = None,
) -> tuple[prep.CompletedObservation, prep._LoadedArchive]:
    loaded = prep._load_archive(api, binding.birth, run, reader, now, raw=raw)
    earlier = loaded.completed()
    prep._require(
        earlier.observation.stage is prep.Stage.PREPARATION
        and earlier.observation.binding == binding
        and earlier.completed < before
        and _PREPARATION_RUN not in loaded.payload,
        "retained preparation does not bind this earlier exact protected observation",
    )
    _publisher_job(api, loaded.run, publisher_job, completed=True)
    prep._require(
        api.get(f"actions/runs/{run}") == loaded.run
        and max(now, datetime.now(UTC)) < loaded.archive[-1],
        "retained preparation publisher changed or its archive expired",
    )
    return earlier, loaded


def prepare_visit(
    api: core.GitHub,
    context: recovery.ServiceContext,
    number: int,
    original_run: int,
    implementation: str,
    now: datetime,
    dependency_state: dict[str, Any],
    acquire: Acquire,
    *,
    publisher_job: str,
    deadline: float,
    preparation_run: int | None = None,
) -> Publication:
    """Prepare an inert S archive or stage an exact historical R receipt for output."""
    with (
        retry_routes.scoped_proof_window(api, deadline),
        prep._evaluation_window(api) as observed,
        prep._exact_graph_window(api),
        reader_scope(api),
    ):
        graph = _graph(api, number, original_run, implementation)
        if preparation_run is None:
            binding, scope, _, _, _, _ = _binding(
                api, context, graph, implementation, now, acquire, publisher_job
            )
            return Publication(
                prep.Observation(prep.Stage.PREPARATION, binding, scope, now),
                dependency_state,
                None,
                None,
                None,
            )
        prep._require(
            subject._id(preparation_run) and original_run < preparation_run < context.run_id,
            "historical visit must name an earlier preparation",
        )
        candidate = graph.retained.historical
        prep._require(now >= graph.mature_at, "original age-only hold has not matured")
        before = core.observe_receipt_status_page(api, candidate.head)
        if isinstance(before, core.PROOF_TIMEOUTS):
            raise before
        prep._require(
            isinstance(before, tuple) and len(before) < 100, "historical status page is incomplete"
        )
        assert isinstance(before, tuple)
        report = core.evaluate(api, candidate, dependency_state, now, historical=True)
        state = observed.state = report.pop("state")
        prep._require(
            recovery.report_matches(report, candidate)
            and core.admission_report_context(report) is None
            and "fresh_binding" not in report
            and admission_job.enrolled_receipt_base(api, candidate.base, implementation),
            "historical evaluation is not an exact enrolled pass",
        )
        binding, scope, started, lease, depth, protection_readback = _binding(
            api, context, graph, implementation, now, acquire, publisher_job
        )
        earlier, loaded = _preparation(
            api, binding, implementation, preparation_run, context.created_at, now, publisher_job
        )
        name = core.admission_status_name(implementation, "pull_request", number)
        # This shared helper only reads and authenticates a visible publisher.
        visible = prep._visible_historical(
            cast(prep.HistoricalGitHub, api), scope, binding, earlier, before, started, now
        )
        prep._require(
            visible is None, "visible historical receipt must use the authentication stage"
        )
        report.update(
            evidence_kind=recovery.HISTORICAL_REPORT,
            protected_queue_required=True,
        )
        report[core.ADMISSION_RECEIPT_CONTEXT] = name
        observation = prep.Observation(
            prep.Stage.HISTORICAL,
            binding,
            scope,
            now,
            earlier.commitment,
            prep.scoped_report_digest(report),
        )
        attempted = False

        def publish() -> None:
            nonlocal attempted
            prep._require(
                not attempted and observation.report == prep.scoped_report_digest(report),
                "historical publication has been attempted or changed",
            )
            attempted = True
            with retry_routes.scoped_proof_window(api, deadline), prep._exact_graph_window(api):
                current = _binding(api, context, graph, implementation, now, acquire, publisher_job)
                prep._require(
                    current[:3] == (binding, scope, started)
                    and current[4:] == (depth, protection_readback)
                    and max(now, datetime.now(UTC)) < min(lease, current[3], loaded.archive[-1]),
                    "historical publication authority changed or preparation expired",
                )
                accepted, _ = core.confirm_or_publish_candidate_pass(
                    api, report, scope.run, before, None
                )
                prep._require(accepted, "historical publication was unconfirmed")

        return Publication(observation, state, report, preparation_run, publish)


@dataclass(frozen=True)
class _SelectedHistorical:
    """One already paid exact receipt, within the same initial scheduled proof."""

    api: core.GitHub
    context: recovery.ServiceContext
    work: object
    token_digest: bytes
    deadline: float
    graph: recovery.RetainedBinding
    original_run: int
    implementation: str
    receipt: core.VerifiedCandidateReceipt
    run: dict[str, Any]
    raw: bytes
    objects: core._RetainedObjects
    graph_cache: dict[tuple[str, str, str, str], str]

    def require_current(
        self,
        api: core.GitHub,
        context: recovery.ServiceContext,
        number: int,
        original_run: int,
        implementation: str,
    ) -> None:
        prep._require(
            self.api is api
            and self.context is context
            and self.work is api._scheduled_work
            and self.token_digest == hashlib.sha256(api.token.encode()).digest()
            and api.deadline <= self.deadline
            and (self.graph.historical.number, self.original_run, self.implementation)
            == (number, original_run, implementation),
            "selected historical publication is outside its initial proof",
        )
        api.check_scheduled_work()
        api.check_deadline()

    def archive_for(self, birth: subject.Subject, now: datetime) -> prep._LoadedArchive:
        scope = prep._run_scope(self.api, self.run, birth)
        identity = self.receipt.enrolled_metadata
        prep._require(
            identity is not None
            and scope.run == self.receipt.run_id
            and scope.attempt == self.receipt.run_attempt
            and scope.caller_sha == self.graph.target
            and scope.implementation == self.implementation,
            "selected historical publication has another publisher scope",
        )
        assert identity is not None
        publisher, archive = identity
        assert isinstance(publisher, tuple) and isinstance(archive, tuple)
        payload = core.validate_state(
            core.decode_artifact(self.raw),
            repository=self.api.repository,
            run_id=scope.run,
            implementation=scope.implementation,
            now=now,
        )
        return prep._LoadedArchive(
            scope,
            self.run,
            publisher,
            cast(admission_job.ReceiptArchiveIdentity, archive),
            self.raw,
            payload,
        )


_INITIAL_HISTORICAL: ContextVar[_SelectedHistorical | None] = ContextVar(
    "native_initial_historical",
    default=None,
)


def _historical(
    api: core.GitHub,
    birth: subject.Subject,
    implementation: str,
    now: datetime,
    prior: Evidence | None,
) -> tuple[core.VerifiedCandidateReceipt, prep._LoadedArchive]:
    if prior is None:
        return prep._discover_historical(api, birth, implementation, now)
    # The same immutable R bytes may be reused, but the live publisher,
    # exact attempt, archive detail and status must all be checked again.
    receipt = prior._receipt
    prep._require(
        admission_job.enrolled_receipt_base(api, birth.base, implementation),
        "retained final receipt base is no longer enrolled",
    )
    loaded = prep._load_archive(
        api, birth, receipt.run_id, implementation, now, raw=prior._historical_archive
    )
    prep._require(
        receipt.run_attempt == loaded.scope.attempt
        and receipt.publisher_identity == core.receipt_publisher_identity(loaded.run)
        and receipt.artifact_identity == loaded.archive[:3]
        and receipt.enrolled_metadata == (loaded.publisher, loaded.archive),
        "retained final receipt publisher or archive changed",
    )
    return receipt, loaded


def authenticate(
    api: core.GitHub,
    context: recovery.ServiceContext,
    number: int,
    original_run: int,
    implementation: str,
    now: datetime,
    dependency_state: dict[str, Any],
    acquire: Acquire,
    *,
    publisher_job: str,
    deadline: float,
    prior: Evidence | None = None,
    _final_reader_tree: dict[str, Any] | None = None,
    expected_epoch: Epoch | None = None,
) -> Evidence:
    """Fresh W proof for the common native precharge, with both artifacts authenticated."""
    if prior is not None:
        prior._inputs.require_current(api, context, deadline)
        old = prior.proof
        prep._require(
            (old.binding.original.pr, old.binding.original_run, old.scope.implementation)
            == (number, original_run, implementation),
            "retained final proof identifies another original or reader",
        )
    with (
        retry_routes.scoped_proof_window(api, deadline),
        prep._evaluation_window(api) as observed,
        prep._exact_graph_window(api),
        _writer_objects(api, prior) as objects,
    ):
        selected = _INITIAL_HISTORICAL.get()
        if selected is not None:
            prep._require(
                prior is None, "initial historical selection cannot authorize final proof"
            )
            selected.require_current(api, context, number, original_run, implementation)
            # These inventories and bodies were checked at exact immutable
            # revisions by the stock receipt reader on this same initial visit.
            # No selector run, job, PR, status or branch reply enters these caches.
            if objects.trees or objects.entries or objects.bodies:
                raise recovery.RecoveryRefused("initial retained graph cache is already populated")
            objects.trees.update(selected.objects.trees)
            objects.entries.update(selected.objects.entries)
            objects.bodies.update(selected.objects.bodies)
            objects.body_bytes = selected.objects.body_bytes
            assert api._retained_graph_proof is not None
            api._retained_graph_proof.update(selected.graph_cache)
        if _final_reader_tree is None:
            graph = _graph(api, number, original_run, implementation)
        else:
            prep._require(
                prior is not None and api._ordinary_objects is None,
                "fresh retained reader tree escaped its one final graph proof",
            )
            # The stock canonical reader can consume its own exact immutable
            # inventory. No ordinary ancestry, body or observation is shared.
            with core._ordinary_immutable_scope(api, True):
                reader = api._ordinary_objects
                assert reader is not None
                reader.trees[api.repository, implementation] = _final_reader_tree
                graph = _graph(api, number, original_run, implementation)
        candidate = graph.retained.historical
        if selected is not None:
            prep._require(
                (candidate, graph.retained.target, graph.retained.identity)
                == (selected.graph.historical, selected.graph.target, selected.graph.identity),
                "selected retained graph moved before authentication",
            )
        prep._require(now >= graph.mature_at, "original age-only hold has not matured")
        report, snapshots = _evaluate_writer(api, candidate, dependency_state, now, objects, prior)
        state = observed.state = report.pop("state")
        prep._require(
            recovery.report_matches(report, candidate), "historical re-evaluation is not a pass"
        )
        binding, scope, _, lease, depth, protection_readback = _binding(
            api,
            context,
            graph,
            implementation,
            now,
            acquire,
            publisher_job,
            expected_epoch=expected_epoch,
        )
        prep._require(
            prior is None
            or (depth, protection_readback.admin_bypass)
            == (prior._protected_depth, prior.admin_bypass),
            "retained protected ancestry changed between qualification and final proof",
        )
        birth = binding.birth
        if selected is None:
            receipt, historical = _historical(api, birth, implementation, now, prior)
        else:
            receipt, historical = selected.receipt, selected.archive_for(birth, now)
        prep._require(
            prep._matches_historical(receipt.report, birth, implementation)
            and "fresh_binding" not in receipt.report,
            "visible receipt does not have the retained historical role",
        )
        completed = historical.completed()
        observation = completed.observation
        prep._require(
            observation.stage is prep.Stage.HISTORICAL
            and observation.binding == binding
            and completed.completed < context.created_at
            and receipt.run_id < scope.run
            and receipt.observed_at == observation.observed_at
            and receipt.report == historical.payload["reports"][birth.tested],
            "visible receipt does not bind a completed retained historical visit",
        )
        _publisher_job(api, historical.run, publisher_job, completed=True)
        preparation_run = historical.payload.get(_PREPARATION_RUN)
        if type(preparation_run) is not int or not original_run < preparation_run < receipt.run_id:
            raise recovery.RecoveryRefused(
                "historical archive lacks its exact earlier preparation locator"
            )
        earlier, loaded = _preparation(
            api,
            binding,
            implementation,
            preparation_run,
            completed.created,
            now,
            publisher_job,
            raw=None if prior is None else prior._preparation_archive,
        )
        prep._require(
            observation.preparation == earlier.commitment
            and api.get(f"actions/runs/{receipt.run_id}") == historical.run
            and prep._unchanged(api, graph.retained, birth)
            and protection_readback.recheck(api),
            "historical preparation, original or protection moved during receipt verification",
        )
        core.require_unchanged_admission_status(
            api, birth.tested, core.report_status_context(receipt.report), receipt.status_page
        )
        if selected is not None:
            # The stock selector paid for the exact first publisher attempt
            # and archive body. Check that the selected live archive is still
            # unique and has the exact owner, digest, size and expiry.
            with api.receipt_budget():
                inventory = api.get(f"actions/runs/{receipt.run_id}/artifacts?per_page=100")
                artifact = core.state_artifact_entry(inventory, require_explicit_live_artifact=True)
                latest = admission_job.exact_receipt_archive(
                    api, historical.run, artifact, max(now, datetime.now(UTC))
                )
            prep._require(latest == historical.archive, "selected historical archive moved")
        expires = min(lease, loaded.archive[-1], historical.archive[-1])
        if prior is not None and prior.proof.retained_archive_expires_at is not None:
            expires = min(expires, prior.proof.retained_archive_expires_at)
        prep._require(
            max(now, datetime.now(UTC)) < expires, "retained receipt or preparation expired"
        )
        commitment = retry_routes._digest(
            "boxferry:native-historical-receipt:v1",
            earlier.commitment,
            completed.commitment,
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
        original = ledger.Graph.from_candidate(candidate)
        proof = retry_routes.RouteProof(
            scope,
            ledger.Binding(
                ledger.Route.RETAINED_ORIGINAL,
                birth.run,
                birth.attempt,
                graph.original["workflow_id"],
                original,
                binding.target,
                "main",
                None,
                (
                    ledger.ReceiptBinding.from_receipt(
                        original, implementation, receipt, commitment
                    ),
                ),
                binding.original_attempt,
                binding.pr_identity,
                binding.record,
                binding.protection,
                binding.history,
                commitment,
            ),
            binding.cutover,
            binding.original_attempt,
            retained_archive_expires_at=expires,
        )
        prep._require(prior is None or prior.proof == proof, "retained final proof changed")
        api.check_scheduled_work()
        api.check_deadline()
        digests = api._retained_reader_digests
        assert digests is not None
        inputs = (
            _WriterInputs(
                api,
                context,
                api._scheduled_work,
                hashlib.sha256(api.token.encode()).digest(),
                deadline,
                snapshots,
                dict(digests),
                dict(objects.bodies),
            )
            if prior is None
            else prior._inputs
        )
        return Evidence(
            proof,
            state,
            loaded.raw,
            historical.raw,
            receipt,
            inputs,
            depth,
            protection_readback.admin_bypass,
        )


@dataclass(frozen=True)
class RetainedRetry:
    """One current C/1 input to the common charge and one-use effect engine."""

    epoch: Epoch
    initial: retry_routes.RouteProof
    reprove: Callable[[], retry_routes.RouteProof]
    dependency_state: dict[str, Any]
    authority_expires: datetime
    reproof_cost: ledger.Cost
    initial_cost: ledger.Cost
    reuse_source_proof: bool = False


def _policy_paths(tree: dict[str, str] | None = None) -> tuple[str, ...]:
    source = Path(__file__).resolve().parents[3] / _LINEAGE_MODULE
    registered = tree is not None and _LINEAGE_MODULE in tree
    if registered or source.exists() or source.is_symlink():
        return (*_POLICY_MODULES, _LINEAGE_MODULE)
    return _POLICY_MODULES


def _load_retained_policy(
    api: core.GitHub,
    implementation: str,
    *,
    caller: str | None = None,
    source_proof: NativeSourceProof | None = None,
) -> Acquire:
    if type(source_proof) is not recovery.NativeSourceProof or caller is None:
        raise recovery.RecoveryRefused("native retained startup policy source was not proved")
    tree, _ = source_proof.inventory(api, implementation, caller)
    paths = (*_policy_paths(tree), *recovery._RETRY_PREFIX_READER_CLOSURE)
    if not source_proof.covers(api, implementation, caller, paths):
        raise recovery.RecoveryRefused("native retained startup policy source was not proved")
    api.check_deadline()
    from .retry_native_retained_policy import acquire

    return acquire


@dataclass(frozen=True)
class _FinalSource:
    paths: tuple[str, ...]
    paid: tuple[tuple[str, str, bytes], ...]

    @classmethod
    def capture(
        cls,
        api: core.GitHub,
        implementation: str,
        caller: str,
        source_proof: NativeSourceProof | None,
    ) -> _FinalSource:
        prefix = (*recovery._RETRY_PREFIX_READER_CLOSURE, _RETAINED_MODULE)
        if type(source_proof) is not recovery.NativeSourceProof:
            return cls((*prefix, *_policy_paths()), ())
        root = Path(__file__).resolve().parents[3]
        tree, modes = source_proof.inventory(api, implementation, caller)
        paths = (*prefix, *_policy_paths(tree))
        paid = []
        for path in paths:
            if not source_proof.covers(api, implementation, caller, (path,)):
                continue
            local = root / path
            prep._require(
                modes.get(path) == "100644" and not local.is_symlink() and local.is_file(),
                "retained final source lacks a regular file",
            )
            data = local.read_bytes()
            prep._require(
                core._git_blob_id(data) == tree[path],
                "retained source bytes changed during qualification",
            )
            paid.append((path, tree[path], hashlib.sha256(data).digest()))
        return cls(paths, tuple(paid))

    def additional_requests(self) -> int:
        # Replace the previous two source trees, the common reader's
        # duplicate C tree, five files and one main read.
        return 2 + len(self.paths) - len(self.paid) - 9

    def prove(
        self,
        api: core.GitHub,
        implementation: str,
        caller: str,
    ) -> dict[str, Any]:
        root = Path(__file__).resolve().parents[3]
        paid = {path: (oid, digest) for path, oid, digest in self.paid}
        modes: dict[str, str] = {}
        with core._ordinary_immutable_scope(api, False), core._retained_immutable_scope(api, False):
            reader_tree = core.immutable_tree(api, implementation)
            tree = recovery._inventory_from_tree(reader_tree, modes)
            prep._require(
                _LINEAGE_MODULE not in tree or _LINEAGE_MODULE in self.paths,
                "retained final policy source roster changed",
            )
            for path in self.paths:
                local = root / path
                prep._require(
                    modes.get(path) == "100644" and not local.is_symlink() and local.is_file(),
                    "retained final source lacks a regular file",
                )
                data = local.read_bytes()
                if path in paid:
                    prep._require(
                        (tree[path], hashlib.sha256(data).digest()) == paid[path],
                        "retained final source identity changed",
                    )
                else:
                    prep._require(
                        recovery.required_file(api, path, implementation, tree) == data,
                        "retained final source differs from the protected reader",
                    )
        recovery._require_native_source_main(api, caller)
        return reader_tree


def _prefetch_historical_source(
    api: core.GitHub, base: str, objects: core._RetainedObjects
) -> None:
    """Pay once for the exact catalog bytes required by the retained receipt reader."""
    core.immutable_tree(api, base)
    required = {*admission_job.PINNED_WORKFLOWS, recovery.MANIFEST_PATH, admission_job.POLICY}
    for path in _RETAINED_POLICY_RECORDS:
        if (api.repository, base, path) in objects.entries:
            required.add(path)
    if (api.repository, base, admission_job.PREPARATION_WORKFLOW) in objects.entries:
        required.add(admission_job.PREPARATION_WORKFLOW)
    selected = {
        path: objects.entries[api.repository, base, path]
        for path in required
        if (api.repository, base, path) in objects.entries
    }
    # The unmodified catalog proof reports absent or irregular source entries.
    if len(selected) != len(required) or any(mode != "100644" for mode, _ in selected.values()):
        return
    bodies = core._read_native_immutable_blobs(api, base, selected, deadline=api.deadline)
    measured = sum(map(len, bodies.values()))
    prep._require(
        len(objects.bodies) + len(bodies) <= 128
        and objects.body_bytes + measured <= 8 * core.MAX_FILE_BYTES,
        "retained historical source exceeds its immutable cache bounds",
    )
    for path, body in bodies.items():
        objects.bodies[api.repository, path, *selected[path]] = body
    objects.body_bytes += measured


def _visible_retained(
    api: core.GitHub,
    context: recovery.ServiceContext,
    graph: recovery.RetainedBinding,
    original_run: int,
    implementation: str,
    now: datetime,
) -> _SelectedHistorical | None:
    candidate = graph.historical
    name = core.admission_status_name(implementation, "pull_request", candidate.number)
    before = core.observe_receipt_status_page(api, candidate.head)
    if isinstance(before, core.PROOF_TIMEOUTS):
        raise before
    prep._require(
        isinstance(before, tuple) and len(before) < 100, "retained status inventory is incomplete"
    )
    assert isinstance(before, tuple)
    core.require_admission_status_spelling(before, name)
    status = next((row for row in before if row.context == name), None)
    if status is None or status.state != "success":
        return None

    # An ordinary pass and a retained pass use the same PR status name.
    # Only the completed archive with the original v2 context may select W.
    captured: list[tuple[core.VerifiedCandidateReceipt, dict[str, Any], bytes]] = []

    def capture(ready: core.VerifiedCandidateReceipt, run: dict[str, Any], raw: bytes) -> None:
        captured.append((ready, run, raw))

    with core._retained_immutable_scope(api, True):
        objects = api._retained_objects
        assert objects is not None
        _prefetch_historical_source(api, candidate.base, objects)
        prep._require(
            admission_job.enrolled_receipt_base(api, candidate.base, implementation),
            "visible retained selector has no exact enrolled reader",
        )
        with api.receipt_budget():
            receipt = core.verified_candidate_receipt(
                api,
                candidate.head,
                implementation,
                "main",
                now,
                expected_base_sha=candidate.base,
                strict_discovery=True,
                admission_context=name,
                admission_source=(candidate.number, candidate.source_head),
                expected_status_page=before,
                _observe_exact_receipt=capture,
            )
    prep._require(
        receipt is not None
        and receipt.status_page == before
        and recovery.report_matches(receipt.report, candidate)
        and "fresh_binding" not in receipt.report,
        "visible retained selector has no exact completed PR receipt",
    )
    assert receipt is not None
    if "evidence_kind" not in receipt.report:
        prep._require(
            "protected_queue_required" not in receipt.report,
            "visible PR receipt identifies an unsupported route",
        )
        return None
    prep._require(
        receipt.report.get("evidence_kind") == recovery.HISTORICAL_REPORT
        and receipt.report.get("protected_queue_required") is True,
        "visible PR receipt identifies an unsupported historical route",
    )
    prep._require(
        len(captured) == 1 and captured[0][0] == receipt,
        "visible historical receipt did not yield one authenticated archive",
    )
    _, run, raw = captured[0]
    return _SelectedHistorical(
        api,
        context,
        api._scheduled_work,
        hashlib.sha256(api.token.encode()).digest(),
        api.deadline,
        graph,
        original_run,
        implementation,
        receipt,
        run,
        raw,
        objects,
        dict(api._retained_graph_proof or {}),
    )


def prepared_retained_visit(
    api: core.GitHub,
    context: recovery.ServiceContext,
    number: int,
    implementation: str,
    now: datetime,
    dependency_state: dict[str, Any],
    *,
    caller: str,
    deadline: float,
    preparation_run: int | None = None,
    source_proof: NativeSourceProof | None = None,
) -> Publication | RetainedRetry | None:
    """Select S, R or W for the first exact native original at the retained PR."""
    from .retry_selection import ProducerPolicy, source_policy

    if (
        api.repository != core.PRODUCER_REPOSITORY
        or source_policy(api.repository) is not ProducerPolicy.NATIVE_PREFIX
        or api._scheduled_work is None
        or context.attempt != 1
        or context.can_prepare
        or context.can_effect
        or context.retry_accounting is not None
        or context.frontier.get("observation_only") is not True
        or context.frontier.get("authority") is not False
    ):
        return None

    initial_start, paid = time.monotonic(), api.requests
    publisher_job = fresh_binding.LISTENER_JOB
    with retry_routes.scoped_proof_window(api, deadline), prep._exact_graph_window(api):
        observed = recovery.retained_pr(api, number, "main")
        prep._require(observed.target == caller, "retained selector does not match the live caller")
        candidate = observed.historical
        repo, workflow = fresh_binding.repository_identity(api)
        original = _earliest_original(api, candidate, repo, workflow, _REF)
        identifier = original["id"]
        admission_job.check_run_binding(
            api,
            original,
            candidate,
            identifier,
            repo,
            workflow,
            implementation,
        )
        acquire = _load_retained_policy(
            api, implementation, caller=caller, source_proof=source_proof
        )
        selected = _visible_retained(api, context, observed, identifier, implementation, now)
        if selected is None:
            publication = prepare_visit(
                api,
                context,
                number,
                identifier,
                implementation,
                now,
                dependency_state,
                acquire,
                publisher_job=publisher_job,
                deadline=deadline,
                preparation_run=preparation_run,
            )
            if publication._publish is None:
                return publication

            work = api._scheduled_work
            credential = hashlib.sha256(api.token.encode()).digest()

            legacy_timeline = _LINEAGE_MODULE not in _policy_paths()

            def publish() -> None:
                prep._require(
                    api._scheduled_work is work
                    and hashlib.sha256(api.token.encode()).digest() == credential,
                    "historical publication escaped its scheduled work",
                )
                scope = (
                    core._native_timeline_scope(api, number, deadline)
                    if legacy_timeline
                    else nullcontext()
                )
                with scope:
                    publication.publish()

            return replace(publication, _publish=publish)

    token = _INITIAL_HISTORICAL.set(selected)
    try:
        epoch, _writer, evidence = recovery.native_retained_initial(
            api,
            context,
            number,
            identifier,
            implementation,
            now,
            dependency_state,
            acquire,
            caller=caller,
            publisher_job=publisher_job,
            deadline=deadline,
            source_proof=source_proof,
        )
    finally:
        _INITIAL_HISTORICAL.reset(token)
    prep._require(
        evidence.proof.binding.original == ledger.Graph.from_candidate(candidate)
        and evidence.proof.original_attempt_digest == retry_routes.attempt_digest(original),
        "earliest retained original changed during initial qualification",
    )
    expiry = evidence.proof.retained_archive_expires_at
    if expiry is None:
        raise recovery.RecoveryRefused("retained W lacks a bounded authority and archive lease")

    final_source = _FinalSource.capture(api, implementation, caller, source_proof)
    depth = evidence._protected_depth
    reproof_cost = ledger.Cost(
        _FINAL_COST.requests
        + (_ADMIN_FINAL_REQUESTS if evidence.admin_bypass is not None else 0)
        + final_source.additional_requests()
        + (0 if depth is None else depth.additional_requests()),
        _FINAL_COST.seconds,
    )
    lock = Lock()
    attempted = False

    def reprove() -> retry_routes.RouteProof:
        nonlocal attempted
        with lock:
            prep._require(not attempted, "retained final proof has already been attempted")
            attempted = True
        with retry_routes.scoped_proof_window(api, deadline):
            evidence._inputs.require_current(api, context, deadline)
            reader_tree = final_source.prove(api, implementation, caller)
            from .retry_native_retained_policy import acquire as fresh_acquire

            active_acquire: Acquire = (
                fresh_acquire
                if depth is None
                else partial(
                    cast(_PricedAcquire, fresh_acquire),
                    expected_writer_depth=depth.writer_depth,
                    expected_protected_bases=depth.bases,
                    **(
                        {"expected_graph_trees": depth.reused_graph_trees}
                        if depth.reused_graph_trees
                        else {}
                    ),
                    **(
                        {"expected_policy_blobs": depth.reused_policy_blobs}
                        if depth.reused_policy_blobs
                        else {}
                    ),
                    **(
                        {"expected_retained_adoption": depth.retained_adoption}
                        if depth.retained_adoption is not None
                        else {}
                    ),
                )
            )
            return authenticate(
                api,
                context,
                number,
                identifier,
                implementation,
                max(now, datetime.now(UTC)),
                evidence.dependency_state,
                active_acquire,
                publisher_job=publisher_job,
                deadline=deadline,
                prior=evidence,
                _final_reader_tree=reader_tree,
                expected_epoch=epoch,
            ).proof

    return RetainedRetry(
        epoch,
        evidence.proof,
        reprove,
        evidence.dependency_state,
        expiry,
        reproof_cost,
        ledger.Cost(api.requests - paid, time.monotonic() - initial_start),
        reuse_source_proof=depth is not None and depth.retained_adoption is not None,
    )
