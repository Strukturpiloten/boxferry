"""Structural exclusion for one named BoxFerry ordinary retry before queue entry.

The trusted process supplies two authenticated readers. Candidate payloads, job
inputs, and archived proofs cannot serve as either reader. This module has no
provider, ledger, or receipt authority.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import time
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from . import eligibility as core
    from . import recovery

REPOSITORY = "Strukturpiloten/boxferry"
CI_PATH = ".github/workflows/ci.yml"
NATIVE_REPOSITORY_ID = 1318220645
NATIVE_CI_ID = 324427239
NATIVE_RENOVATE_ID = 29139614
NATIVE_LOCKFILE_REF = "renovate/cargo-lock-file-maintenance"
NATIVE_OPENING_STEP = "Record the native Cargo opening"
NATIVE_EVENT_MARKER = b"boxferry-native-opening-v1 "
LEGACY_BASELINE = "e244ef71768399c96a40ba417551f1cba8fe2ab7"
LEGACY_JOBS = frozenset(
    {
        "Lockfile release age",
        "Dependency eligibility",
        "lockfile-release-age",
        "Dependency eligibility / Dependency eligibility",
    }
)
GATE = "Required CI"
# Both events use this same composite from the reviewed v2 producer/caller.
WAITER_CALLER = "BoxFerry dependency admission v2"
WAITER_LEAF = "Exact dependency receipt v2"
WAITER = f"{WAITER_CALLER} / {WAITER_LEAF}"
UNSUPPORTED_JOB_FOLDS = frozenset(
    name.casefold() for name in LEGACY_JOBS | {WAITER_CALLER, WAITER_LEAF}
)
MAX_READ_SECONDS = 30
MAX_JOBS = 100
MAX_RESTRICTIONS = 100


class Refused(ValueError):
    """The verifier could not establish the scoped exclusion."""


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise Refused(reason)


def _sha(value: object, size: int = 40) -> bool:
    return (
        type(value) is str
        and len(value) == size
        and re.fullmatch(r"[a-f0-9]+", value) is not None
        and value != "0" * size
    )


def _id(value: object) -> bool:
    return type(value) is int and 0 < value < 10**20


def _utc(value: datetime) -> bool:
    return type(value) is datetime and value.tzinfo is UTC


def _strings(items: tuple[str, ...]) -> bool:
    return type(items) is tuple and all(type(item) is str for item in items)


@dataclass(frozen=True, slots=True)
class Subject:
    repository: str
    repository_id: int
    pr: int
    node: str
    ref: str
    head: str
    base: str
    tested: str
    run: int
    attempt: int

    def __post_init__(self) -> None:
        _require(
            _strings((self.repository, self.node, self.ref, self.head, self.base, self.tested))
            and all(_id(value) for value in (self.repository_id, self.pr, self.run))
            and _id(self.attempt)
            and self.attempt == 1,
            "subject identifiers do not bind one original attempt",
        )


@dataclass(frozen=True, slots=True)
class Route:
    registration: int
    path: str
    caller_digest: str
    reader: str  # Exact admitted event-base implementation A.
    waiter_name: str
    status_context: str

    def __post_init__(self) -> None:
        _require(
            _id(self.registration)
            and _strings(
                (self.path, self.caller_digest, self.reader, self.waiter_name, self.status_context)
            ),
            "invalid provider route fields",
        )


@dataclass(frozen=True, slots=True)
class ProtectedCatalog:
    subject: Subject
    revision: str
    generation: str
    route_baseline: str
    routing_since: datetime
    # Digest of a protected, independently reviewed writer/selector inventory.
    writer_inventory: str
    legacy_baseline: str
    ordinary: Route
    queue: Route
    # Exact effective rules and trust configuration, including Required CI provider.
    protection: str
    # Owner opt-in for the verified numeric database ID of the new PR.
    native_pr_id: int | None = None


class RestrictionKind(StrEnum):
    AUDITED_LEGACY = "audited-legacy"
    DENIAL = "denial"
    SHARED_CAP = "shared-cap"


class AliasKind(StrEnum):
    PR = "pr"
    NODE = "node"
    REF = "ref"
    HEAD = "head"
    TESTED = "tested"
    RUN = "run"


@dataclass(frozen=True, slots=True)
class Alias:
    kind: AliasKind
    value: str

    def __post_init__(self) -> None:
        _require(type(self.kind) is AliasKind, "unknown restriction alias kind")
        _require(type(self.value) is str, "restriction alias is not a string")
        if self.kind in {AliasKind.PR, AliasKind.RUN}:
            valid = re.fullmatch(r"[1-9][0-9]{0,19}", self.value) is not None
        elif self.kind in {AliasKind.HEAD, AliasKind.TESTED}:
            valid = _sha(self.value)
        elif self.kind is AliasKind.NODE:
            valid = re.fullmatch(r"[A-Za-z0-9_=-]{1,128}", self.value) is not None
        else:
            valid = re.fullmatch(r"[A-Za-z0-9._/-]{1,255}", self.value) is not None
        _require(valid, "malformed restriction alias")


@dataclass(frozen=True, slots=True)
class Restriction:
    key: str
    kind: RestrictionKind
    # Empty means repository-wide. Multiple aliases denote a union.
    aliases: frozenset[Alias]
    selector_inventory: str | None = None


@dataclass(frozen=True, slots=True)
class Job:
    job_id: int
    check_id: int
    name: str
    conclusion: str


@dataclass(frozen=True, slots=True)
class Attempt:
    subject: Subject
    event: str
    route: Route
    jobs: tuple[Job, ...]


@dataclass(frozen=True, slots=True)
class NativeOpening:
    repository_id: int
    actor_id: int
    pr_id: int
    number: int
    node: str
    head: str
    base: str
    opened_at: datetime
    run: int
    tested: str
    reader: str
    event_digest: str


def native_opening_from_log(log: bytes, reader: str) -> NativeOpening:
    """Parse the observation from an already authenticated native CI bootstrap step.

    The caller must independently verify the exact attempt, plan job, Check and
    immutable workflow references before passing the fixed step log.
    The immutable reader comes from those qualified references, not the marker.
    """
    _require(type(log) is bytes and len(log) <= 128 * 1024, "oversized native opening log")
    # Match the provider prefix, never the workflow's echoed shell script.
    markers = re.findall(
        rb"(?m)^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z " + NATIVE_EVENT_MARKER + rb"([^\r\n]*)\r?$",
        log,
    )
    _require(
        len(markers) == 1 and len(markers[0]) <= 1024,
        "missing, ambiguous or oversized native opening marker",
    )
    try:
        row = json.loads(markers[0].decode("ascii"))
        if type(row) is not list or len(row) != 11:
            raise ValueError
        stamp = row[7]
        if type(stamp) is not str or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", stamp
        ):
            raise ValueError
        row[7] = datetime.fromisoformat(stamp)
        observation = NativeOpening(*row[:10], reader, row[10])
    except (ValueError, RecursionError):
        raise Refused("malformed native opening marker") from None
    _validate_native_opening(observation)
    return observation


def _validate_native_opening(opening: NativeOpening) -> None:
    _require(
        type(opening) is NativeOpening
        and all(_id(value) for value in (opening.repository_id, opening.actor_id))
        and (opening.repository_id, opening.actor_id) == (NATIVE_REPOSITORY_ID, NATIVE_RENOVATE_ID)
        and all(_id(value) for value in (opening.pr_id, opening.number, opening.run))
        and type(opening.node) is str
        and re.fullmatch(r"[A-Za-z0-9_=-]{1,128}", opening.node) is not None
        and _utc(opening.opened_at)
        and all(
            _sha(value) for value in (opening.head, opening.base, opening.tested, opening.reader)
        )
        and len({opening.head, opening.base, opening.tested}) == 3
        and _sha(opening.event_digest, 64),
        "native opening observation has noncanonical origin identifiers",
    )


@dataclass(frozen=True, slots=True)
class LegacyRouteCoverage:
    """Complete relevant target coverage authenticated by the independent witness.

    Include aliases from alternate ordinary attempts or queue associations, even
    where a queue association did not produce CI. Listed restriction keys must
    have been proved unreachable by the audited legacy issuers on this route.
    """

    route: Route
    aliases: frozenset[Alias]
    excluded: frozenset[str]


@dataclass(frozen=True, slots=True)
class NativeSubjectProof:
    opening: NativeOpening
    ordinary: LegacyRouteCoverage
    queue: LegacyRouteCoverage


@dataclass(frozen=True, slots=True)
class VerifiedSubject:
    challenge: str
    catalog_revision: str
    generation: str
    subject: Subject
    opened_at: datetime
    ref_created_at: datetime | None
    routing_since: datetime
    route_baseline: str
    writer_inventory: str
    ordinary: Route
    queue: Route
    protection: str
    # Complete lifecycle, including any close/reopen, label or source/base edits.
    lifecycle: tuple[str, ...]
    # Complete bindings to queue groups, including before CI is issued.
    queue_groups: tuple[str, ...]
    parent_shas: tuple[str, ...]
    changed_paths: tuple[str, ...]
    # Any other PR, ref, run or tested-object association that can inherit a restriction.
    prior_aliases: tuple[Alias, ...]
    attempts: tuple[Attempt, ...]
    restrictions: tuple[Restriction, ...]
    native: NativeSubjectProof | None = None


class CatalogReader(Protocol):
    def read_current(self, deadline: float) -> ProtectedCatalog | None:
        """Authenticate current owner-approved catalog bytes from protected storage."""
        ...


class SubjectWitness(Protocol):
    def read_complete(
        self, catalog: ProtectedCatalog, challenge: str, deadline: float
    ) -> VerifiedSubject | None:
        """Read an authenticated, coherent snapshot after the challenge.

        Authenticate Renovate ownership, same-repository PR and ref birth, and
        the live graph with exact Git objects, current main and a retained
        regular Cargo.lock modification. Authenticate complete lifecycle,
        alias and queue history, attempt jobs and corresponding GitHub Actions
        checks, including completed status. Apply the producer's independent
        provider qualification for the original attempt, including the native
        plan, exact protected waiter and Required CI job and Check bindings.
        Verify captured provider job and Check rendering of the v2 composite
        for both event routes and uninterrupted exclusive routing from the
        protected baseline through birth and use. Prove the protected merge_group
        route applies even without a current subject group and preserves the
        full independent ALLGREEN one-build/one-merge queue and Required CI.
        Authenticate the two actual receipt contexts for this scope and the
        protected authority that owns them. A job name does not bind a context.

        Authenticate the current ledger generation and all applicable restrictions.
        AUDITED_LEGACY covers unresolved targets from only the reviewed installed
        legacy selectors, never known spend, a shared cap, or an unrestricted
        unknown. Verify inventory coverage of delayed/alternate issuers, label and
        ref writers, status publishers and all shared caps, with any unclassified
        reachable scope represented as a denial. Each AUDITED_LEGACY row must
        bind its positive classification to the exact reviewed writer inventory.
        Widen scopes the alias model cannot express to a repository-wide denial.
        Refuse gaps in inventory, retention, coverage or protection. Authenticate
        the challenge, catalog and exact snapshot together. A cached reply cannot be
        rewrapped with a fresh challenge. Obey the passed monotonic deadline.

        For an owner-enabled native birth, instead authenticate the provider
        opening marker from the exact immutable original CI attempt and numeric
        plan job/Check, the current REST PR's numeric database ID, and positive
        protected routing before the new PR opened. Ref creation is unspecified.
        Keep complete lifecycle, applicable prior restrictions and both receipt
        roles. Explicitly cover legacy reach on both ordinary and queue routes,
        including prior PR/ref associations, alternate selectable runs and queue
        aliases. Neither the marker nor a current listing proves completeness.
        """
        ...


@dataclass(frozen=True, slots=True)
class SubjectExclusion:
    subject: Subject
    catalog_revision: str
    generation: str
    waiter: Job
    gate: Job
    excluded_restrictions: tuple[str, ...]
    native: NativeSubjectProof | None = None


def _validate_catalog(catalog: ProtectedCatalog) -> None:
    subject = catalog.subject
    _require(
        type(subject) is Subject
        and subject.repository == REPOSITORY
        and re.fullmatch(r"[A-Za-z0-9_=-]{1,128}", subject.node) is not None,
        "catalog does not name one original BoxFerry PR attempt",
    )
    _require(
        re.fullmatch(r"renovate/[A-Za-z0-9][A-Za-z0-9._-]{0,100}", subject.ref) is not None
        and ".." not in subject.ref
        and all(_sha(value) for value in (subject.head, subject.base, subject.tested))
        and len({subject.head, subject.base, subject.tested}) == 3,
        "catalog ref or graph is outside the lockfile route",
    )
    _require(
        type(catalog.legacy_baseline) is str
        and catalog.legacy_baseline == LEGACY_BASELINE
        and _sha(catalog.revision)
        and _sha(catalog.route_baseline)
        and _utc(catalog.routing_since)
        and all(
            _sha(value, 64)
            for value in (catalog.generation, catalog.writer_inventory, catalog.protection)
        ),
        "catalog lacks protected source, generation or selector coverage",
    )
    ordinary, queue = catalog.ordinary, catalog.queue
    _require(
        type(ordinary) is Route and type(queue) is Route,
        "catalog contains noncanonical protected routes",
    )
    _require(
        ordinary.registration == queue.registration
        and ordinary.caller_digest == queue.caller_digest
        and ordinary.reader == queue.reader
        and all(
            route.path == CI_PATH and route.waiter_name == WAITER for route in (ordinary, queue)
        )
        and _sha(ordinary.caller_digest, 64)
        and _sha(ordinary.reader),
        "protected routes must agree on the exact v2 waiter and caller",
    )
    _require(
        ordinary.status_context == f"boxferry admission v2/pr/{ordinary.reader}/{subject.pr}"
        and queue.status_context == f"boxferry admission v2/queue/{queue.reader}",
        "protected status contexts differ from the exact v2 route and authority",
    )
    if catalog.native_pr_id is not None:
        _require(
            _id(catalog.native_pr_id)
            and subject.repository_id == NATIVE_REPOSITORY_ID
            and subject.ref == NATIVE_LOCKFILE_REF
            and ordinary.registration == NATIVE_CI_ID,
            "native opening policy is outside the protected BoxFerry lockfile route",
        )


def _validate_attempt(facts: VerifiedSubject, catalog: ProtectedCatalog) -> tuple[Job, Job]:
    (attempt,) = facts.attempts
    _require(
        type(attempt) is Attempt
        and type(attempt.subject) is Subject
        and attempt.subject == catalog.subject
        and type(attempt.event) is str
        and attempt.event == "pull_request"
        and type(attempt.route) is Route
        and attempt.route == catalog.ordinary
        and type(attempt.jobs) is tuple
        and 2 <= len(attempt.jobs) <= MAX_JOBS,
        "original attempt is not the canonical ordinary route",
    )
    for job in attempt.jobs:
        _require(
            type(job) is Job
            and _id(job.job_id)
            and _id(job.check_id)
            and type(job.name) is str
            and job.name.isprintable()
            and job.name == job.name.strip()
            and job.name.casefold() not in UNSUPPORTED_JOB_FOLDS
            and type(job.conclusion) is str
            and job.conclusion in {"success", "skipped", "failure"},
            "attempt contains an unsupported or legacy job",
        )
    _require(
        len({job.job_id for job in attempt.jobs}) == len(attempt.jobs)
        and len({job.check_id for job in attempt.jobs}) == len(attempt.jobs)
        and len({job.name.casefold() for job in attempt.jobs}) == len(attempt.jobs),
        "original attempt, jobs or check bindings are ambiguous",
    )
    waiters = [job for job in attempt.jobs if job.name == catalog.ordinary.waiter_name]
    gates = [job for job in attempt.jobs if job.name == GATE]
    _require(
        len(waiters) == len(gates) == 1
        and {job for job in attempt.jobs if job.conclusion == "failure"} == {waiters[0], gates[0]},
        "attempt lacks the exact waiter and Required CI failure pair",
    )
    return waiters[0], gates[0]


def _subject_aliases(subject: Subject) -> set[Alias]:
    return {
        Alias(AliasKind.PR, str(subject.pr)),
        Alias(AliasKind.NODE, subject.node),
        Alias(AliasKind.REF, subject.ref),
        Alias(AliasKind.REF, f"refs/heads/{subject.ref}"),
        Alias(AliasKind.HEAD, subject.head),
        Alias(AliasKind.HEAD, subject.tested),
        Alias(AliasKind.TESTED, subject.head),
        Alias(AliasKind.TESTED, subject.tested),
        Alias(AliasKind.RUN, str(subject.run)),
    }


def _native_scope(
    catalog: ProtectedCatalog, facts: VerifiedSubject, extra_base: str | None
) -> NativeSubjectProof:
    native = facts.native
    subject = facts.subject
    _require(
        extra_base is None and type(native) is NativeSubjectProof and facts.ref_created_at is None,
        "native opening proof is required for the exact ordinary target",
    )
    assert native is not None
    opening = native.opening
    _validate_native_opening(opening)
    _require(
        (
            opening.repository_id,
            opening.pr_id,
            opening.number,
            opening.node,
            opening.head,
            opening.base,
            opening.run,
            opening.tested,
            opening.reader,
            opening.opened_at,
        )
        == (
            subject.repository_id,
            catalog.native_pr_id,
            subject.pr,
            subject.node,
            subject.head,
            subject.base,
            subject.run,
            subject.tested,
            catalog.ordinary.reader,
            facts.opened_at,
        )
        and catalog.routing_since < opening.opened_at,
        "native opening disagrees with the exact subject or protected cutover",
    )
    aliases = _subject_aliases(subject)
    _require(
        type(facts.prior_aliases) is tuple
        and len(facts.prior_aliases) <= 2
        and all(
            type(alias) is Alias and alias.kind is AliasKind.REF for alias in facts.prior_aliases
        )
        and set(facts.prior_aliases) <= aliases
        and len(set(facts.prior_aliases)) == len(facts.prior_aliases),
        "native opening has an unexplained prior subject association",
    )
    for covered, route in ((native.ordinary, catalog.ordinary), (native.queue, catalog.queue)):
        _require(
            type(covered) is LegacyRouteCoverage
            and type(covered.route) is Route
            and covered.route == route
            and type(covered.aliases) is frozenset
            and len(covered.aliases) <= MAX_RESTRICTIONS
            and all(type(alias) is Alias for alias in covered.aliases)
            and aliases <= covered.aliases
            and type(covered.excluded) is frozenset
            and len(covered.excluded) <= MAX_RESTRICTIONS
            and all(_sha(key, 64) for key in covered.excluded),
            "native opening lacks complete ordinary and queue alias coverage",
        )
    return native


def _matching_restrictions(
    facts: VerifiedSubject, extra_base: str | None = None, native: NativeSubjectProof | None = None
) -> tuple[str, ...]:
    aliases = _subject_aliases(facts.subject)
    if native is not None:
        aliases.update(native.ordinary.aliases | native.queue.aliases)
    if extra_base is not None:
        # B is a conservative exclusion check for retained-original scope.
        # It never adds an allowance key or replaces the tested O.
        aliases.add(Alias(AliasKind.HEAD, extra_base))
        aliases.add(Alias(AliasKind.TESTED, extra_base))
    restrictions = facts.restrictions
    _require(
        type(restrictions) is tuple and len(restrictions) <= MAX_RESTRICTIONS,
        "restriction inventory is oversized or ambiguous",
    )
    excluded = []
    seen = set()
    for row in restrictions:
        _require(type(row) is Restriction, "restriction record is noncanonical")
        selector_inventory = (
            facts.writer_inventory if row.kind is RestrictionKind.AUDITED_LEGACY else None
        )
        _require(
            _sha(row.key, 64)
            and row.key not in seen
            and type(row.kind) is RestrictionKind
            and type(row.aliases) is frozenset
            and len(row.aliases) <= len(AliasKind)
            and all(type(alias) is Alias for alias in row.aliases)
            and (row.selector_inventory is None or _sha(row.selector_inventory, 64))
            and row.selector_inventory == selector_inventory,
            "restriction scope is malformed",
        )
        seen.add(row.key)
        if row.aliases and aliases.isdisjoint(row.aliases):
            continue
        _require(
            row.kind is RestrictionKind.AUDITED_LEGACY,
            "an inherited denial, unknown effect or shared cap intersects the subject",
        )
        if native is not None:
            _require(
                row.key in native.ordinary.excluded & native.queue.excluded,
                "audited legacy restriction lacks ordinary or queue exclusion",
            )
        excluded.append(row.key)
    return tuple(sorted(excluded))


def prove_subject_exclusion(
    subject: Subject,
    generation: str,
    catalog_reader: CatalogReader,
    witness: SubjectWitness,
    deadline: float,
) -> SubjectExclusion:
    """Compute one fresh exclusion for the exact ordinary failed-jobs target.

    Call again before dispatch with the same binding and compare the result. The
    independent ledger must check current generation and all applicable guards
    at claim ordering. A stored or caller-constructed result has no authority.
    """
    _require(
        type(subject) is Subject and _sha(generation, 64),
        "requested subject or generation is noncanonical",
    )
    _require(
        type(deadline) in {int, float} and math.isfinite(deadline),
        "invalid subject proof deadline",
    )
    deadline = min(time.monotonic() + MAX_READ_SECONDS, deadline)
    _require(time.monotonic() < deadline, "subject proof deadline expired")
    catalog = catalog_reader.read_current(deadline)
    _require(time.monotonic() < deadline, "subject proof deadline expired")
    if type(catalog) is not ProtectedCatalog:
        raise Refused("canonical protected subject catalog is unavailable")
    _validate_catalog(catalog)
    _require(
        subject == catalog.subject and generation == catalog.generation,
        "subject or generation differs from the protected catalog",
    )
    challenge = secrets.token_hex(32)
    facts = witness.read_complete(catalog, challenge, deadline)
    result = verify_subject_snapshot(catalog, facts, challenge)
    _require(time.monotonic() < deadline, "subject proof deadline expired")
    return result


def verify_subject_snapshot(
    catalog: ProtectedCatalog,
    facts: VerifiedSubject | None,
    challenge: str,
    *,
    extra_base: str | None = None,
) -> SubjectExclusion:
    """Check original birth and restrictions from an independently trusted reader.

    A caller using retained O/P/H must separately prove the live B ancestry,
    current ownership and current protection. The birth snapshot does not assert
    that P is current on that path. This pure check never grants a sender.
    """
    _require(
        type(catalog) is ProtectedCatalog and _sha(challenge, 64),
        "noncanonical subject catalog or challenge",
    )
    _validate_catalog(catalog)
    subject, generation = catalog.subject, catalog.generation
    if type(facts) is not VerifiedSubject:
        raise Refused("canonical independently verified subject facts are unavailable")
    _require(
        type(facts.challenge) is str
        and facts.challenge == challenge
        and _strings(
            (
                facts.catalog_revision,
                facts.generation,
                facts.route_baseline,
                facts.writer_inventory,
                facts.protection,
            )
        )
        and facts.catalog_revision == catalog.revision
        and facts.generation == generation
        and type(facts.subject) is Subject
        and facts.subject == subject
        and _utc(facts.routing_since)
        and facts.routing_since == catalog.routing_since
        and facts.route_baseline == catalog.route_baseline
        and facts.writer_inventory == catalog.writer_inventory
        and type(facts.ordinary) is Route
        and type(facts.queue) is Route
        and facts.ordinary == catalog.ordinary
        and facts.queue == catalog.queue
        and facts.protection == catalog.protection,
        "fresh witness disagrees with protected scope or current generation",
    )
    _require(
        _utc(facts.opened_at)
        and _strings(facts.lifecycle)
        and facts.lifecycle == ("opened",)
        and type(facts.queue_groups) is tuple
        and facts.queue_groups == ()
        and _strings(facts.parent_shas)
        and facts.parent_shas == (subject.base, subject.head)
        and _strings(facts.changed_paths)
        and facts.changed_paths == ("Cargo.lock",)
        and type(facts.attempts) is tuple
        and len(facts.attempts) == 1,
        "subject birth, history or graph is outside the one-attempt lockfile route",
    )
    native = None
    if catalog.native_pr_id is None:
        ref_created_at = facts.ref_created_at
        _require(
            facts.native is None
            and ref_created_at is not None
            and _utc(ref_created_at)
            and catalog.routing_since <= ref_created_at <= facts.opened_at
            and type(facts.prior_aliases) is tuple
            and facts.prior_aliases == (),
            "subject birth, history or graph is outside the one-attempt lockfile route",
        )
    else:
        native = _native_scope(catalog, facts, extra_base)
    waiter, gate = _validate_attempt(facts, catalog)
    excluded = _matching_restrictions(facts, extra_base, native)
    return SubjectExclusion(subject, catalog.revision, generation, waiter, gate, excluded, native)


@dataclass(frozen=True, slots=True)
class NativePolicy:
    """Preapproved cutover and issuer inventory, independent of the next PR's identity."""

    revision: str
    generation: str
    cutover: str
    route_baseline: str
    routing_since: datetime
    writer_inventory: str
    protection: str
    caller_digest: str
    reader: str


class NativeHistoryWitness(Protocol):
    def read_history(
        self,
        api: core.GitHub,
        catalog: ProtectedCatalog,
        opening: NativeOpening,
        challenge: str,
        deadline: float,
    ) -> VerifiedSubject | None:
        """Authenticate current lifecycle, restrictions, cutover and both route coverages.

        Reuse the opening from this visit. Prove route-specific non-overlap only
        for the audited inventory, independently of any alternate sender's
        authority. Preserve all known spend, unknowns and inherited restrictions.
        Meter provider reads using the same client and obey the supplied deadline.
        """


@dataclass(frozen=True, slots=True)
class NativeSubjectEvidence:
    """Evidence for independent precharge admission, without settlement or authority."""

    catalog: ProtectedCatalog
    facts: VerifiedSubject
    exclusion: SubjectExclusion
    commitment: str


def _native_json(value: object) -> object:
    if type(value) is Alias:
        return (value.kind.value, value.value)
    if type(value) is datetime:
        return value.isoformat()
    if type(value) is frozenset:
        return sorted(
            value,
            key=lambda item: json.dumps(item, default=_native_json, separators=(",", ":")),
        )
    raise TypeError("noncanonical native commitment member")


def _native_commitment(
    policy: NativePolicy,
    catalog: ProtectedCatalog,
    facts: VerifiedSubject,
    original: dict[str, Any],
    plan_job: int,
    step: int,
    current: dict[str, Any],
) -> str:
    """Commit canonical evidence, leaving only the per-read challenge out of the digest."""
    # Job and Check IDs are identical for the stock qualified GitHub Actions plan.
    # The source suite and current listener suite prevent a different provider
    # execution from supplying those same logical roles.
    payload = {
        "policy": asdict(policy),
        "catalog": asdict(catalog),
        "subject": asdict(
            replace(
                facts,
                challenge="",
                restrictions=tuple(sorted(facts.restrictions, key=lambda row: row.key)),
                prior_aliases=tuple(
                    sorted(facts.prior_aliases, key=lambda alias: (alias.kind.value, alias.value))
                ),
                attempts=tuple(
                    replace(attempt, jobs=tuple(sorted(attempt.jobs, key=lambda job: job.job_id)))
                    for attempt in facts.attempts
                ),
            )
        ),
        "plan": {
            "job": plan_job,
            "check": plan_job,
            "step": step,
            "suite": original["check_suite_id"],
            "created_at": original["created_at"],
            "updated_at": original["updated_at"],
        },
        "listener": {
            key: current[key]
            for key in ("id", "run_attempt", "check_suite_id", "head_sha", "created_at")
        },
    }
    encoded = json.dumps(
        payload, default=_native_json, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()
    return hashlib.sha256(b"boxferry:native-subject:v1\0" + encoded).hexdigest()


def acquire_native_subject(
    api: core.GitHub,
    policy: NativePolicy,
    context: recovery.ServiceContext,
    current: dict[str, Any],
    candidate: core.Candidate,
    original_run: int,
    qualified_original: tuple[dict[str, Any], list[dict[str, Any]]],
    history: NativeHistoryWitness,
    challenge: str,
    deadline: float,
) -> NativeSubjectEvidence:
    """Read native evidence in the protected, authenticated scheduled listener.

    Accept the same-visit paid result of admission_job.prove_failed_attempt
    with require_native_caller=True. It authenticated the exact attempt, plan job, Check and
    reviewed graph. Do not fetch those inventories again or accept stored
    caller-supplied rows. The caller also owns stock age/receipt verification.
    """
    from . import admission_job, fresh_binding, recovery
    from . import eligibility as core

    _require(
        type(policy) is NativePolicy
        and _sha(policy.revision)
        and _sha(policy.route_baseline)
        and _utc(policy.routing_since)
        and _sha(policy.reader)
        and all(
            _sha(value, 64)
            for value in (
                policy.generation,
                policy.cutover,
                policy.writer_inventory,
                policy.protection,
                policy.caller_digest,
            )
        )
        and policy.caller_digest == admission_job.NATIVE_CALLER_SHA256
        and _sha(challenge, 64)
        and type(deadline) in {int, float}
        and math.isfinite(deadline),
        "native acquisition lacks a canonical protected bounded policy",
    )
    _require(
        type(context) is recovery.ServiceContext
        and type(candidate) is core.Candidate
        and candidate.scope == "pull_request"
        and (candidate.actor_login, candidate.actor_type) == ("renovate[bot]", "Bot")
        and type(current) is dict
        and _id(original_run)
        and type(qualified_original) is tuple
        and len(qualified_original) == 2,
        "native acquisition requires the protected ordinary original and listener",
    )
    admission_job.check_receipt_publisher_origin(api, current)
    _require(
        current["event"] == "schedule"
        and type(context.run_id) is int
        and type(context.attempt) is int
        and (current["id"], current["run_attempt"]) == (context.run_id, context.attempt)
        and context.attempt == 1
        and _utc(context.created_at)
        and fresh_binding.provider_second(current.get("created_at")) == context.created_at
        and current.get("status") == "in_progress"
        and "conclusion" in current
        and current["conclusion"] is None
        and current["head_sha"] == candidate.base
        and core.service_revision(current) == policy.reader
        and context.can_effect is False,
        "native acquisition requires the current authenticated observation-only schedule",
    )

    original, jobs = qualified_original
    _require(
        type(original) is dict and type(jobs) is list and all(type(job) is dict for job in jobs),
        "native acquisition requires the stock qualified original attempt",
    )
    admission_job.check_run_binding(
        api, original, candidate, original_run, NATIVE_REPOSITORY_ID, NATIVE_CI_ID, policy.reader
    )
    actor = original.get("actor")
    created = fresh_binding.provider_second(original.get("created_at"))
    updated = fresh_binding.provider_second(original.get("updated_at"))
    _require(
        type(actor) is dict
        and _id(actor.get("id"))
        and actor["id"] == NATIVE_RENOVATE_ID
        and (actor.get("login"), actor.get("type")) == ("renovate[bot]", "Bot")
        and original.get("head_branch") == NATIVE_LOCKFILE_REF
        and _id(original.get("check_suite_id"))
        and policy.routing_since < created <= updated < context.created_at,
        "native original actor, topic or provider chronology differs",
    )
    plans = [job for job in jobs if job.get("name") == admission_job.NATIVE_PLAN_JOB]
    _require(len(plans) == 1, "native original lacks one qualified Validation plan job")
    plan = plans[0]
    plan_id = plan.get("id")
    _require(
        _id(plan_id)
        and plan.get("run_id") == original_run
        and plan.get("run_attempt") == 1
        and plan.get("check_run_url")
        == f"https://api.github.com/repos/{REPOSITORY}/check-runs/{plan_id}"
        and plan.get("status") == "completed"
        and plan.get("conclusion") == "success",
        "native plan does not bind the exact qualified attempt and Check",
    )
    assert type(plan_id) is int
    step = fresh_binding.successful_step(plan, NATIVE_OPENING_STEP)["number"]

    # Leave existing scheduled and receipt-service reserves in place and use
    # stock transport so the signed redirect, if any, is paid as a distinct hop.
    until = min(deadline, time.monotonic() + MAX_READ_SECONDS, api.deadline)
    with api.receipt_budget(deadline=until):
        api.check_scheduled_work(reserve_requests=2)
        pull = api.get(f"pulls/{candidate.number}")
        identity = core.pr_identity(pull, REPOSITORY, candidate.number, expected_target="main")
        base, head, user = pull["base"], pull["head"], pull["user"]
        _require(
            identity == ("main", candidate.head, candidate.source_head, "renovate[bot]", "Bot")
            and _id(pull.get("number"))
            and _id(pull.get("id"))
            and _id(user.get("id"))
            and user["id"] == NATIVE_RENOVATE_ID
            and all(
                type(side.get("repo")) is dict
                and _id(side["repo"].get("id"))
                and side["repo"]["id"] == NATIVE_REPOSITORY_ID
                and side["repo"].get("full_name") == REPOSITORY
                for side in (base, head)
            )
            and base.get("sha") == candidate.base
            and head.get("ref") == NATIVE_LOCKFILE_REF,
            "native original does not match the live Cargo-only PR identity",
        )
        log = api.step_log(plan_id, step)
        api.check_scheduled_work()
        opening = native_opening_from_log(log, policy.reader)

    _require(
        (opening.pr_id, opening.number, opening.node, opening.opened_at)
        == (
            pull["id"],
            pull["number"],
            pull.get("node_id"),
            fresh_binding.provider_second(pull.get("created_at")),
        )
        and policy.routing_since < opening.opened_at <= created
        and (opening.run, opening.head, opening.base, opening.tested, opening.reader)
        == (original_run, candidate.source_head, candidate.base, candidate.head, policy.reader),
        "native marker disagrees with the live PR database identity or original chronology",
    )
    subject = Subject(
        REPOSITORY,
        NATIVE_REPOSITORY_ID,
        candidate.number,
        opening.node,
        NATIVE_LOCKFILE_REF,
        candidate.source_head,
        candidate.base,
        candidate.head,
        original_run,
        1,
    )
    ordinary = Route(
        NATIVE_CI_ID,
        CI_PATH,
        policy.caller_digest,
        policy.reader,
        WAITER,
        core.admission_status_name(policy.reader, "pull_request", subject.pr),
    )
    queue = replace(
        ordinary,
        status_context=core.admission_status_name(policy.reader, "merge_group"),
    )
    catalog = ProtectedCatalog(
        subject,
        policy.revision,
        policy.generation,
        policy.route_baseline,
        policy.routing_since,
        policy.writer_inventory,
        LEGACY_BASELINE,
        ordinary,
        queue,
        policy.protection,
        opening.pr_id,
    )
    prior_deadline = api.deadline
    api.deadline = min(prior_deadline, until)
    try:
        api.check_deadline()
        facts = history.read_history(api, catalog, opening, challenge, until)
        api.check_deadline()
        api.check_scheduled_work()
        _require(
            type(facts) is VerifiedSubject
            and type(facts.native) is NativeSubjectProof
            and facts.native.opening == opening,
            "native history does not bind the provider opening from this visit",
        )
        assert facts is not None
        exclusion = verify_subject_snapshot(catalog, facts, challenge)
        _require(
            {
                (
                    job.job_id,
                    job.name,
                    job.conclusion,
                    f"https://api.github.com/repos/{REPOSITORY}/check-runs/{job.check_id}",
                )
                for job in facts.attempts[0].jobs
            }
            == {
                (job.get("id"), job.get("name"), job.get("conclusion"), job.get("check_run_url"))
                for job in jobs
            },
            "native history differs from the already qualified job and Check inventory",
        )
        commitment = _native_commitment(policy, catalog, facts, original, plan_id, step, current)
        api.check_deadline()
    finally:
        api.deadline = prior_deadline
    return NativeSubjectEvidence(catalog, facts, exclusion, commitment)
