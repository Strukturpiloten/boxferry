"""Finite request class for the exact cached retained original reproof."""

from __future__ import annotations

import math
import os
import re
import time
from collections import Counter
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Protocol
from urllib.parse import quote

from . import eligibility as core
from . import retry_accounting as ledger

if TYPE_CHECKING:
    from .retry_routes import RequestMeter, RouteProof
    from .retry_subject_selection import ScopedSubjectGrant
    from .scoped_preparation import WriterEvidence

SETUP = ledger.Cost(13, 14)
LIMITS = ledger.Limits(
    ledger.Cost(152, 87.5),
    ledger.Cost(134, 68.5),
    ledger.Cost(131, 65),
    ledger.Cost(5, 8),
    ledger.Cost(2, 4.5),
)
FINAL_REQUESTS = LIMITS.before_reproof.requests - LIMITS.before_confirmation.requests
_DOWNLOAD_PATH = re.compile(
    r"actions/(?:artifacts/[1-9][0-9]*/zip|jobs/[1-9][0-9]*/steps/[1-9][0-9]*/logs)"
)
# The fixed provider calls are checked by role in _price. These are the
# bounded identities from the authenticated original waiter and hint proof.
_ORIGINAL_READS = (
    (re.compile(r"actions/jobs/[1-9][0-9]*"), 5),
    (re.compile(r"check-runs/[1-9][0-9]*"), 5),
    (re.compile(r"actions/jobs/[1-9][0-9]*/steps/[1-9][0-9]*/logs"), 2),
    (re.compile(r"compare/[a-f0-9]{40}\.\.\.main"), 1),
    (re.compile(r"actions/runs/[1-9][0-9]*"), 1),
    (re.compile(r"actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*"), 1),
    (re.compile(r"actions/runs/[1-9][0-9]*/artifacts\?per_page=100"), 1),
    (re.compile(r"actions/artifacts/[1-9][0-9]*"), 1),
    (re.compile(r"actions/artifacts/[1-9][0-9]*/zip"), 2),
)


class ColdProof:
    """Process-local eligibility for a quote, with no enrollment or effect authority."""

    def __init__(self, api: core.GitHub, original: core.Candidate, target: str) -> None:
        self.api = api
        self.original = original
        self.target = target
        self.cache = api._retained_objects
        self.pid = os.getpid()
        self.valid = True
        self.denial: str | None = None
        self.final = False
        self.used = False
        self.recurring = False
        self.recurring_start: int | None = None
        self.requests: Counter[str] = Counter()
        self.projected: Mapping[str, int] = MappingProxyType({})
        self.price_mismatch: tuple[str, int, int] | None = None
        self.plan: Mapping[str, int] = MappingProxyType({})
        self.worst_case: int | None = None
        self.live_requests: Counter[str] = Counter()
        self.redirects: Counter[str] = Counter()
        self.blocked: tuple[str, str, int, int] | None = None
        self.final_start: int | None = None
        self.final_end: int | None = None
        self.absent: set[str] = set()
        self.rulesets: set[int] = set()
        self.cargo: list[str] = []
        self.protected = 0
        self.files: dict[tuple[str, str], str] = {}
        self.snapshot: core._HistoricalSnapshots | None = None
        self.anchor: tuple[RouteProof, ScopedSubjectGrant] | None = None

    def _check(self, condition: bool, reason: str) -> None:
        if not condition:
            self.valid = False
            if self.denial is None:
                self.denial = reason
            if self.final:
                raise core.EligibilityError(f"cold retained reproof {reason}")

    @property
    def prefix(self) -> str:
        return f"/repos/{self.api.repository}/"

    def request(self, method: str, path: str) -> None:
        self._check(
            re.search(r"(?:[?&]page=(?!1(?:&|$))|[?&](?:cursor|after)=)", path) is None,
            "pagination exceeds its exact single-page class",
        )
        if self.final:
            allowed = self.plan.get(path, 0)
            seen = self.live_requests[path]
            if method != "GET" or seen >= allowed:
                self.blocked = method, path, seen, allowed
                self._check(False, "request shape changed")
            self.live_requests[path] += 1
        else:
            self._check(method == "GET", "requires read-only discovery")
            if self.recurring:
                self.requests[path] += 1

    def begin_recurring(self) -> None:
        """Start the shared proof after successful receipt discovery."""
        self._check(not self.recurring and not self.final, "repeated recurring proof boundary")
        self.recurring = True
        self.recurring_start = self.api.requests

    def redirect(self, path: str) -> None:
        if self.final:
            self._check(
                self.plan.get(path) == 1
                and self.live_requests[path] == 1
                and not self.redirects[path]
                and _DOWNLOAD_PATH.fullmatch(path.removeprefix(self.prefix)) is not None,
                "download redirect exceeds its exact slot",
            )
            self.redirects[path] += 1

    def missing(self, path: str) -> None:
        if not self.final and path.startswith(self.prefix + "contents/"):
            self.absent.add(path)

    def result(self, path: str, value: object) -> None:
        if not path.startswith(self.prefix):
            return
        local = path.removeprefix(self.prefix)
        if local == f"compare/{self.original.base}...{self.original.source_head}":
            merge_base = value.get("merge_base_commit") if isinstance(value, dict) else None
            self._check(
                isinstance(value, dict)
                and value.get("status") == "ahead"
                and isinstance(merge_base, dict)
                and merge_base.get("sha") == self.original.base
                and self._cargo_only(value.get("files")),
                "source ancestry changed class",
            )
        elif local == f"compare/{self.original.base}...{self.original.head}?per_page=100":
            files = value.get("files") if isinstance(value, dict) else None
            self._check(self._cargo_only(files), "dependency comparison changed class")
        elif local.startswith("rules/branches/"):
            identifiers = (
                {
                    row.get("ruleset_id")
                    for row in value
                    if isinstance(row, dict) and type(row.get("ruleset_id")) is int
                }
                if isinstance(value, list)
                else set()
            )
            self._check(
                isinstance(value, list)
                and 0 < len(value) < 100
                and len(identifiers) == 1
                and all(
                    isinstance(row, dict)
                    and type(row.get("ruleset_id")) is int
                    and row["ruleset_id"] in identifiers
                    for row in value
                )
                and (not self.rulesets or identifiers == self.rulesets),
                "effective ruleset changed class",
            )
            if not self.final:
                self.rulesets.update(identifiers)
        elif "/statuses?" in local:
            self._check(isinstance(value, list) and len(value) < 100, "status page is incomplete")
        elif self.final and local.startswith("contents/"):
            self._check(False, "optional lock presence changed")

    @staticmethod
    def _cargo_only(files: object) -> bool:
        return (
            isinstance(files, list)
            and len(files) == 1
            and isinstance(files[0], dict)
            and files[0].get("filename") == "Cargo.lock"
            and "previous_filename" not in files[0]
        )

    def registry(self, url: str) -> None:
        if self.final:
            self._check(self.cargo == [url], "registry identity or count changed")
            self.cargo.clear()
        else:
            self._check(
                not self.cargo and url.startswith("https://crates.io/api/v1/crates/"),
                "requires one Cargo publication read",
            )
            self.cargo.append(url)

    @contextmanager
    def port(self) -> Generator[None]:
        before, limit = self.api.requests, self.api.request_limit
        if self.final:
            self.api.request_limit = min(limit, before + 1)
        try:
            yield
            self.protected += 1
            self._check(self.api.requests - before == 1, "protected read changed cost")
        finally:
            self.api.request_limit = limit

    def _price(self, evidence: WriterEvidence, proof: RouteProof) -> Counter[str] | None:
        """Project the common verified work onto the final proof's known read sites."""
        from .admission_job import LISTENER_ID

        origin, target = self.original, self.target
        o, p, h = origin.head, origin.base, origin.source_head
        a = proof.scope.implementation
        prefix = self.prefix
        s, r = evidence.commitment.preparation, evidence.commitment.historical
        s_scope, r_scope = s.observation.publisher, r.observation.publisher
        tree_reads = Counter(
            {
                **{f"git/trees/{rev}?recursive=1": 1 for rev in (o, p, h, target)},
                f"git/trees/{a}?recursive=1": 2,
            }
        )
        if len(tree_reads) != 5:
            return self._unpriced("distinct tree identities", 5, len(tree_reads))
        # The evaluator gets independent P/O inventories even after the closed
        # graph proof. The canonical reader gets one inventory in each closure.
        tree_reads.update(f"git/trees/{rev}?recursive=1" for rev in (p, o))
        recurring: Counter[str] = Counter()
        preparation_zip = f"actions/artifacts/{s.archive_id}/zip"
        for path, count in self.requests.items():
            local = path.removeprefix(prefix)
            if path == prefix[:-1]:
                recurring[""] = count
            elif not path.startswith(prefix):
                return self._unpriced(path, 0, count)
            elif local.startswith("git/trees/"):
                if count > tree_reads[local]:
                    return self._unpriced(local, tree_reads[local], count)
            elif local.startswith("contents/") and path not in self.absent:
                # The inventory and proved working set bound this hit. A
                # positive body request in the final window is out of class.
                continue
            elif local != preparation_zip:
                recurring[local] = count
        preparation_downloads = self.requests[prefix + preparation_zip]
        if preparation_downloads != 1:
            return self._unpriced(preparation_zip, 1, preparation_downloads)

        def publisher(scope: ledger.RunScope, archive: int) -> list[str]:
            run = f"actions/runs/{scope.run}"
            return [
                run,
                f"{run}/attempts/{scope.attempt}",
                f"{run}/artifacts?per_page=100",
                f"actions/artifacts/{archive}",
                f"compare/{scope.caller_sha}...main",
                f"actions/workflows/{LISTENER_ID}",
            ]

        # Initial discovery supplies R bytes and identity. Final reproof
        # independently reacquires these six metadata results for that exact R.
        recurring.update(publisher(r_scope, r.archive_id))
        recurring.update(tree_reads)
        original = f"actions/runs/{proof.binding.original_run}"
        attempt = f"{original}/attempts/{proof.binding.original_attempt}"
        writer = f"actions/runs/{evidence.writer.run}"
        (ruleset,) = self.rulesets
        fixed = Counter(
            {
                "": 1,
                "branches/main": 1,
                f"actions/workflows/{proof.binding.original_workflow_id}": 1,
                f"pulls/{origin.number}": 20,
                "git/ref/heads/main": 16,
                "rules/branches/main?per_page=100&page=1": 6,
                f"rulesets/{ruleset}?includes_parents=true": 3,
                f"git/commits/{o}": 1,
                f"commits/{h}": 1,
                f"compare/{p}...{target}": 1,
                f"compare/{target}...{o}": 1,
                f"compare/{p}...{h}": 1,
                f"compare/{p}...{o}?per_page=100": 1,
                original: 3,
                attempt: 2,
                f"{attempt}/jobs?per_page=100": 3,
                f"{original}/artifacts?per_page=100": 1,
                writer: 1,
                f"{writer}/attempts/{evidence.writer.attempt}": 1,
                f"commits/{o}/statuses?per_page=100": 1,
            }
        )
        fixed.update(
            [f"compare/{evidence.writer.caller_sha}...main", f"actions/workflows/{LISTENER_ID}"]
        )
        fixed.update(publisher(s_scope, s.archive_id))
        fixed.update(publisher(r_scope, r.archive_id))
        # matching_wait authenticates the original waiting archive's exact
        # publisher through exact_receipt_publisher, including registration.
        fixed[f"actions/workflows/{LISTENER_ID}"] += 1
        fixed.update(tree_reads)
        fixed.update(path.removeprefix(prefix) for path in self.absent)
        projected = Counter(
            {prefix + local if local else prefix[:-1]: count for local, count in recurring.items()}
        )
        self.projected = MappingProxyType(dict(projected))
        if missing := fixed - recurring:
            path = next(iter(missing))
            return self._unpriced(path, fixed[path], recurring[path])
        unclassified = recurring - fixed
        for pattern, expected in _ORIGINAL_READS:
            by_role = [path for path in unclassified if pattern.fullmatch(path)]
            actual = sum(unclassified.pop(path) for path in by_role)
            if actual != expected:
                return self._unpriced(pattern.pattern, expected, actual)
        if unclassified:
            path = min(unclassified)
            return self._unpriced(path, fixed[path], recurring[path])
        return projected

    def _unpriced(self, path: str, expected: int, actual: int) -> None:
        self.price_mismatch = (path, expected, actual)

    def bind(
        self,
        snapshots: core._HistoricalSnapshots,
        proof: RouteProof,
        grant: ScopedSubjectGrant,
        evidence: WriterEvidence,
    ) -> bool:
        failure = self._readiness_failure(snapshots, grant.writer.scope.implementation)
        if failure is not None:
            self.denial = self.denial or failure
            return False
        priced = self._price(evidence, proof)
        if priced is None:
            self.denial = "uncategorized recurring proof shape"
            return False
        redirects = sum(
            count
            for path, count in priced.items()
            if _DOWNLOAD_PATH.fullmatch(path.removeprefix(self.prefix))
        )
        # One redirect each for the two native step logs and two ZIPs.
        # Two W history reads, one S confirmation, two grant reads and one registry read.
        self.worst_case = priced.total() + redirects + 5 + 1
        # Present, identical optional blobs cost no final Contents reads. Only
        # the two proved absences per missing lock have a slot in the plan.
        expected = FINAL_REQUESTS - (2 * len(core._OPTIONAL_LOCK_PATHS) - len(self.absent))
        if redirects != 4 or self.worst_case != expected:
            if redirects != 4:
                self._unpriced("permitted download redirects", 4, redirects)
            else:
                self._unpriced("final request total", expected, self.worst_case)
            self.denial = "recurring proof cannot fit the cold price"
            return False
        self.plan = MappingProxyType(dict(priced))
        self.snapshot = snapshots
        self.anchor = (proof, grant)
        return True

    def matches(self, proof: RouteProof, grant: ScopedSubjectGrant) -> bool:
        return (
            self.anchor is not None
            and bool(self.plan)
            and self.worst_case is not None
            and 0 < self.worst_case <= FINAL_REQUESTS
            and self.anchor[0] is proof
            and self.anchor[1] is grant
            and self.snapshot is not None
            and self.ready(self.snapshot, grant.writer.scope.implementation)
        )

    def ready(self, snapshots: core._HistoricalSnapshots, implementation: str) -> bool:
        return self._readiness_failure(snapshots, implementation) is None

    def _readiness_failure(
        self, snapshots: core._HistoricalSnapshots, implementation: str
    ) -> str | None:
        from .recovery import READER_CLOSURE

        cache = self.cache
        repo = self.api.repository
        refs = {self.original.base, self.original.head, self.original.source_head, self.target}
        reader = self.api._retained_reader_digests
        content = self.api._retained_content
        if not self.valid or self.used or not self.recurring or self.pid != os.getpid():
            return "requires the original unconsumed recurring proof"
        if cache is None or self.api._retained_objects is not cache:
            return "requires the same visit cache"
        if len(refs) != 4 or any(
            (repo, head) not in cache.trees or (repo, head) in cache.recheck for head in refs
        ):
            return "requires four verified graph inventories"
        if not reader or {(key[0], key[1], key[2]) for key in reader} != {
            (repo, implementation, path) for path in READER_CLOSURE
        }:
            return "requires the exact canonical reader inventory"
        if content is None:
            return "requires retained tracked content"
        if len(self.rulesets) != 1:
            return "requires one ruleset"
        if len(self.cargo) != 1:
            return "requires one Cargo registry identity"
        if self.protected != 3:
            return "requires three initial protected reads"
        comparison = (
            f"{self.prefix}compare/{self.original.base}...{self.original.head}?per_page=100"
        )
        if self.requests[comparison] != 1:
            return "requires one exact dependency comparison"
        if not self.requests[
            f"{self.prefix}compare/{self.original.base}...{self.original.source_head}"
        ]:
            return "requires the source ancestry comparison"
        if not snapshots.cold_cargo_ready():
            return "requires the exact materialized Cargo working set"
        try:
            optional = snapshots.optional_locks(include_source=True)
        except core.EligibilityError:
            return "optional lock inventory changed"
        missing = {
            f"{self.prefix}contents/{quote(path, safe='/')}?ref={head}"
            for path, identity in optional.items()
            if identity is None
            for head in (self.original.base, self.original.head)
        }
        if self.absent != missing:
            return "optional lock probes differ"
        required = dict(self.files)
        for head in (self.original.base, self.original.head):
            for path in ("Cargo.toml", "Cargo.lock"):
                entry = cache.entries.get((repo, head, path))
                if entry is None:
                    return f"requires verified working-set file {head}:{path}"
                required[(head, path)] = entry[1]
        for (head, path), blob in required.items():
            entry = cache.entries.get((repo, head, path))
            pinned = content.get((repo, head, path))
            if (
                entry is None
                or entry[0] not in {"100644", "100755"}
                or entry[1] != blob
                or (
                    (repo, path, *entry) not in cache.bodies
                    and (pinned is None or pinned[:2] != entry)
                )
            ):
                return f"requires verified working-set file {head}:{path}"
        return None

    @contextmanager
    def tracking(self) -> Generator[None]:
        previous = self.api._retained_quote
        self.api._retained_quote = self
        try:
            yield
        finally:
            self.api._retained_quote = previous

    @contextmanager
    def reproof(self) -> Generator[None]:
        cache = self.cache
        if (
            self.used
            or not self.valid
            or self.pid != os.getpid()
            or cache is None
            or self.api._retained_objects is not cache
            or self.anchor is None
            or not self.matches(*self.anchor)
        ):
            raise core.EligibilityError("cold retained reproof lost its live working set")
        self.used = self.final = True
        self.protected = 0
        api = self.api
        previous = api.request_limit
        start = self.final_start = api.requests
        assert self.worst_case is not None
        api.request_limit = min(previous, start + self.worst_case)
        try:
            with self.tracking():
                yield
            self._check(
                dict(self.live_requests) == self.plan
                and self.protected == 5
                and not self.cargo
                and api.requests - start == self.live_requests.total() + self.redirects.total() + 6,
                "did not complete the exact class",
            )
        finally:
            self.final_end = api.requests
            api.request_limit = previous


class _Visit(Protocol):
    @property
    def grant(self) -> ScopedSubjectGrant: ...

    @property
    def proof(self) -> RouteProof: ...

    @property
    def meter(self) -> RequestMeter: ...

    @property
    def issue_deadline(self) -> float: ...


@dataclass(frozen=True)
class _Enrollment:
    visit: _Visit
    profile: ColdProof
    grant: ScopedSubjectGrant
    proof: RouteProof
    meter: RequestMeter
    issue_deadline: float


_ENROLLMENT: ContextVar[_Enrollment | None] = ContextVar("retained_cold_enrollment", default=None)


@contextmanager
def _enrollment(
    visit: _Visit,
    profile: ColdProof,
    grant: ScopedSubjectGrant,
    proof: RouteProof,
    meter: RequestMeter,
    issue_deadline: float,
) -> Generator[None]:
    if _ENROLLMENT.get() is not None or not profile.matches(proof, grant):
        raise core.EligibilityError("cold retained enrollment lost its proved visit")
    token = _ENROLLMENT.set(_Enrollment(visit, profile, grant, proof, meter, issue_deadline))
    try:
        yield
    finally:
        _ENROLLMENT.reset(token)


def approve_cold_retained(visit: object, /) -> bool:
    """Independent installer callback for the route's exact active enrollment comparison."""
    current = _ENROLLMENT.get()
    if current is None or visit is not current.visit:
        return False
    bound = current.visit
    return (
        bound.grant is current.grant
        and bound.proof is current.proof
        and bound.meter is current.meter
        and type(bound.issue_deadline) is float
        and bound.issue_deadline == current.issue_deadline == current.grant.deadline
        and math.isfinite(bound.issue_deadline)
        and time.monotonic() < bound.issue_deadline
        and current.profile.matches(current.proof, current.grant)
    )
