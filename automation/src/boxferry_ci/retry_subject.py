"""Structural exclusion for one named BoxFerry ordinary retry before queue entry.

The trusted process supplies two authenticated readers. Candidate payloads, job
inputs, and archived proofs cannot serve as either reader. This module has no
provider, ledger, or receipt authority.
"""

from __future__ import annotations

import math
import re
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol

REPOSITORY = "Strukturpiloten/boxferry"
CI_PATH = ".github/workflows/ci.yml"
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


def _id(value: int) -> bool:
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
class VerifiedSubject:
    challenge: str
    catalog_revision: str
    generation: str
    subject: Subject
    opened_at: datetime
    ref_created_at: datetime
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


def _matching_restrictions(
    facts: VerifiedSubject, extra_base: str | None = None
) -> tuple[str, ...]:
    subject = facts.subject
    aliases = {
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
        and _utc(facts.ref_created_at)
        and catalog.routing_since <= facts.ref_created_at <= facts.opened_at
        and _strings(facts.lifecycle)
        and facts.lifecycle == ("opened",)
        and type(facts.queue_groups) is tuple
        and facts.queue_groups == ()
        and type(facts.prior_aliases) is tuple
        and facts.prior_aliases == ()
        and _strings(facts.parent_shas)
        and facts.parent_shas == (subject.base, subject.head)
        and _strings(facts.changed_paths)
        and facts.changed_paths == ("Cargo.lock",)
        and type(facts.attempts) is tuple
        and len(facts.attempts) == 1,
        "subject birth, history or graph is outside the one-attempt lockfile route",
    )
    waiter, gate = _validate_attempt(facts, catalog)
    excluded = _matching_restrictions(facts, extra_base)
    return SubjectExclusion(subject, catalog.revision, generation, waiter, gate, excluded)
