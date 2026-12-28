"""Metadata-only dependency policy, trusted persistence and exact-base receipts.

Only the fixed default-branch service has a write token. It reads inert metadata;
untrusted run/attempt hints locate historical objects but never supply authority
or establish the original tested SHA. Effects are limited to dependency statuses,
a bounded unchanged-workflow retry or the fixed Renovate rebase-label handoff.
Required CI is never synthesized and candidate commands are never executed.

Trusted completed runs establish persisted observations, reports and reservations.
Missing age evidence starts a conservative hold; ambiguous effect history suspends
the retry budget. The immutable candidate reader requires its exact SHA and base.
Queue composition supports one entry; wider or incomplete proof fails explicitly.
"""

from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import importlib
import io
import json
import lzma
import math
import os
import re
import sys
import tempfile
import time
import zipfile
import zlib
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from contextvars import ContextVar, Token
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from email.message import Message
from enum import IntFlag, auto
from functools import lru_cache, partial
from hmac import compare_digest
from http.client import HTTPException
from pathlib import Path
from threading import Lock, get_ident
from typing import IO, TYPE_CHECKING, Any, Literal, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .contracts import BoundedJSONDecoder
from .eligibility_state import (
    ADMISSION_RECEIPT_CONTEXT,
    BOXFERRY_REPOSITORY,
    MAX_OBSERVATION_GAPS,
    NATIVE_OBSERVATION_DEFERRED,
    NATIVE_OBSERVATION_INTERRUPTED,
    NATIVE_OBSERVATION_ROOT,
    NATIVE_RETAINED_PREPARATION_LOCATOR,
    SCOPED_RETAINED_OBSERVATION,
    SHA,
    WORKFLOW_PATH,
    EligibilityError,
    MetadataCoverage,
    ScheduledScan,
    admission_report_context,
    admission_status_name,
    decode_native_retained_locator,
    decode_scoped_observation,
    ordinary_status_name,
    revision,
    scheduled_cursor,
    utc,
    validate_state,
)
from .private_api_delta import LOCK_PATCH_PATH, PRODUCER_REPOSITORY
from .runner import append_job_summary

if TYPE_CHECKING:
    from .dependency_snapshots import HistoricalSnapshotCache
    from .fresh_binding import Binding
    from .operational import SnapshotCache
    from .recovery import NativeSourceProof, ServiceContext
    from .retained_quote import ColdProof
    from .retry_accounting import Binding as RetryBinding
    from .scoped_retry import ScopedRetry

ADMISSION_READER_CONTRACT = 2
STATUS_CONTEXT = "Dependency eligibility"
SHARED_WORKFLOW_PATH = (
    "Strukturpiloten/boxferry/.github/workflows/shared-dependency-eligibility.yml"
)
ARTIFACT_NAME = "dependency-eligibility-state-v1"
STATE_FILE = "eligibility-state.json"
ALLOWED_EVENTS = {"schedule", "workflow_run"}
REPOSITORIES = {
    f"Strukturpiloten/{name}"
    for name in (
        "boxferry",
        "compose-lens",
        "podman-lens",
        "quadlet-lens",
        "docker-lens",
        "kubernetes-lens",
        "boxferry-website",
    )
}
LOCK_PATHS = (
    "Cargo.lock",
    "package-lock.json",
    "automation/devcontainer/package-lock.json",
    "uv.lock",
    "automation/uv.lock",
)
_OPTIONAL_LOCK_PATHS = frozenset(LOCK_PATHS) - {"Cargo.lock"}
_OPTIONAL_LOCK_TREE_PATHS = _OPTIONAL_LOCK_PATHS | {
    str(parent)
    for path in _OPTIONAL_LOCK_PATHS
    for parent in Path(path).parents
    if parent != Path(".")
}
MAX_API_SOCKET_SECONDS = 20
RECEIPT_SERVICE_REQUESTS = 32
RECEIPT_SERVICE_SECONDS = 40
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_STATE_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
MAX_SCHEDULED_PRS = 20
_RETAINED_ADMISSION_DIAGNOSTIC = "retained proof deferred: no admission issued"
_QUEUE_ENTRIES_QUERY = (
    "query($owner:String!,$name:String!,$branch:String!){repository(owner:$owner,name:$name){"
    "mergeQueue(branch:$branch){entries(first:100){totalCount nodes{baseCommit{oid} "
    "headCommit{oid} pullRequest{number headRefOid}}}}}}"
)
_NATIVE_TIMELINE_QUERY = """query NativeRetryHistory($number:Int!) {
  repository(owner:"Strukturpiloten",name:"boxferry") {
    nameWithOwner databaseId
    ref(qualifiedName:"refs/heads/main") { target { oid } }
    pullRequest(number:$number) {
      id number state createdAt headRefName headRefOid baseRefName baseRefOid
      isCrossRepository mergeQueueEntry { id }
      commits(first:2) {
        totalCount pageInfo { hasNextPage }
        nodes { commit { oid parents(first:2) { totalCount nodes { oid } } } }
      }
      timelineItems(first:100) {
        totalCount pageInfo { hasNextPage hasPreviousPage }
        nodes { __typename ... on PullRequestCommit { commit { oid } } }
      }
    }
  }
}"""
_SCHEDULED_OPEN_PR_QUERY = (
    "query($owner:String!,$name:String!,$first:Int!,$after:String){"
    "repository(owner:$owner,name:$name){nameWithOwner "
    "pullRequests(first:$first,after:$after,states:[OPEN],"
    "orderBy:{field:CREATED_AT,direction:ASC}){"
    "totalCount edges{cursor node{number state headRefOid headRefName repository{nameWithOwner}}} "
    "pageInfo{hasNextPage endCursor}}}}"
)


class QueueTargetMoved(EligibilityError):
    """A proven pre-evaluation target movement, never a candidate/eligibility result."""

    def __init__(self, before: str, after: str, binding: Candidate) -> None:
        super().__init__(
            "queue target branch moved before candidate evaluation; next event rechecks"
        )
        self.before = revision(before)
        self.after = revision(after)
        self.binding = binding
        if self.before == self.after or binding.scope != "merge_group":
            raise EligibilityError("queue movement has no distinct authenticated target binding")


# These are log-only fields, never candidate reports, persisted state or authority.
_RESOLUTION_ENUMS = {
    "event_action": frozenset({"requested", "completed"}),
    "source_event": frozenset({"pull_request", "merge_group"}),
    "outcome": frozenset({"deferred"}),
    "queue_readiness": frozenset(
        {"entry", "lookup-exhausted", "window-expired", "final-revalidation"}
    ),
    "stage": frozenset(
        {
            "callback-event",
            "source-run",
            "pull-request",
            "queue-protection",
            "queue-snapshot",
            "queue-current",
            "queue-fallback",
        }
    ),
    "guard": frozenset(
        {
            "initial-resolution-error",
            "source-run-id-invalid",
            "source-run-rejected",
            "source-pr-cardinality",
            "source-head-stale",
            "queue-exact-cardinality",
            "queue-current-selection-bound",
            "queue-current-binding",
            "queue-current-cardinality",
            "queue-readiness-window-expired",
            "queue-fallback-binding",
            "queue-fallback-cardinality",
        }
    ),
}
_RESOLUTION_IDS = frozenset(
    {
        "source_run_id",
        "observed_run_id",
        "source_run_attempt",
        "source_pr_number",
    }
)
_RESOLUTION_SHAS = frozenset(
    {
        "tested_sha",
        "resolution_base_sha",
        "queue_source_sha",
        "pr_source_sha",
        "queue_head_sha",
        "pr_merge_sha",
    }
)
_RESOLUTION_COUNTS = frozenset(
    {
        "queue_count",
        "built_count",
        "exact_count",
        "selected_count",
        "matching_count",
        "source_pr_count",
    }
)
_RESOLUTION_FLAGS = frozenset(
    {
        "source_run_id_matches",
        "source_head_matches",
        "queue_head_matches_tested",
        "queue_head_matches_source",
        "queue_head_matches_merge",
    }
)
_RESOLUTION_FIELDS = (
    frozenset(_RESOLUTION_ENUMS)
    | _RESOLUTION_IDS
    | _RESOLUTION_SHAS
    | _RESOLUTION_COUNTS
    | _RESOLUTION_FLAGS
)
_MAX_RESOLUTION_RECORDS = 4
_MAX_RESOLUTION_BYTES = 4096


def _resolution_value(name: str, value: object) -> str | int | bool | None:
    if name in _RESOLUTION_ENUMS:
        return value if type(value) is str and value in _RESOLUTION_ENUMS[name] else None
    if name in _RESOLUTION_IDS:
        return value if type(value) is int and 1 <= value < 2**63 else None
    if name in _RESOLUTION_SHAS:
        return value if type(value) is str and SHA.fullmatch(value) else None
    if name in _RESOLUTION_COUNTS:
        return value if type(value) is int and 0 <= value <= 100 else None
    if name in _RESOLUTION_FLAGS:
        return value if type(value) is bool else None
    return None


def _resolution_sha_equal(left: object, right: object) -> bool | None:
    first, second = _resolution_value("tested_sha", left), _resolution_value("tested_sha", right)
    return first == second if first is not None and second is not None else None


@dataclass
class _ResolutionDiagnostics:
    values: dict[str, object] = field(default_factory=dict)
    emitted: int = 0
    failure_emitted: bool = False

    def observe(self, **values: object) -> None:
        for name, value in values.items():
            if name in _RESOLUTION_FIELDS:
                self.values[name] = _resolution_value(name, value)

    def render(self) -> str:
        payload = {
            name: _resolution_value(name, self.values.get(name)) for name in _RESOLUTION_FIELDS
        }
        return "Dependency eligibility resolution: " + json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        )

    def emit(self) -> None:
        if self.emitted >= _MAX_RESOLUTION_RECORDS:
            return
        self.emitted += 1
        try:
            rendered = self.render()
            if len(rendered.encode("utf-8")) <= _MAX_RESOLUTION_BYTES:
                print(rendered, file=sys.stderr)
        except Exception:
            # Diagnostics cannot replace a causal failure or change eligibility.
            pass


_CALLBACK_COST_PHASES = (
    "post_identity_total",
    "history_restore",
    "history_reconcile",
    "source_selection",
    "evaluation",
    "status_confirmation",
    "retained_processing",
)
type _CallbackPhase = Callable[[str], AbstractContextManager[None]]


@dataclass
class _RequestedCallbackCost:
    api: GitHub
    ancestry_requests: int = 0
    valid: bool = True
    phases: dict[str, dict[str, int]] = field(default_factory=dict)
    restore_positive_pairs: set[tuple[str, str]] | None = None
    restore_ancestry_elapsed: float = 0.0
    restore_repeated_count: int = 0
    restore_repeated_elapsed: float = 0.0

    def record_restore_positive(self, pair: tuple[str, str], elapsed: float) -> None:
        pairs = self.restore_positive_pairs
        if pairs is None:
            return
        if pair in pairs:
            self.restore_repeated_count += 1
            self.restore_repeated_elapsed += elapsed
        elif len(pairs) < 30:  # Initial restoration reads one page of at most 30 writers.
            pairs.add(pair)

    def sample(self) -> tuple[float, int, int]:
        clock, requests = time.monotonic(), self.api.requests
        if not math.isfinite(clock) or type(requests) is not int or not 0 <= requests <= 500:
            raise ValueError("invalid callback measurement")
        return clock, requests, self.ancestry_requests

    @contextmanager
    def phase(self, name: str) -> Generator[None]:
        start = None
        if self.valid:
            try:
                start = self.sample()
                if name == "history_restore":
                    self.restore_positive_pairs = set()
            except Exception:
                self.valid = False
        try:
            yield
        finally:
            if name == "history_restore":
                self.restore_positive_pairs = None
            if self.valid and start is not None:
                try:
                    end = self.sample()
                    elapsed, requests, ancestry = (
                        end[0] - start[0],
                        end[1] - start[1],
                        end[2] - start[2],
                    )
                    if elapsed < 0 or not 0 <= ancestry <= requests:
                        raise ValueError("nonmonotonic callback measurement")
                    row = self.phases.setdefault(
                        name, {"elapsed_ms": 0, "requests": 0, "shared_ancestry_requests": 0}
                    )
                    row["elapsed_ms"] = min(999_999, row["elapsed_ms"] + int(elapsed * 1000))
                    row["requests"] += requests
                    row["shared_ancestry_requests"] += ancestry
                    if name == "history_restore":
                        row.update(
                            shared_ancestry_elapsed_ms=min(
                                999_999, int(self.restore_ancestry_elapsed * 1000)
                            ),
                            repeated_shared_ancestry_successes=self.restore_repeated_count,
                            repeated_shared_ancestry_elapsed_ms=min(
                                999_999, int(self.restore_repeated_elapsed * 1000)
                            ),
                        )
                except Exception:
                    self.valid = False

    def emit(self) -> None:
        if self.valid:
            record = {phase: self.phases.get(phase) for phase in _CALLBACK_COST_PHASES}
            print("Dependency eligibility callback cost: " + json.dumps(record), file=sys.stderr)


_ACTIVE_CALLBACK_COST: ContextVar[_RequestedCallbackCost | None] = ContextVar(
    "eligibility_callback_cost", default=None
)


_UNMEASURED_CALLBACK_PHASE = nullcontext()


def _unmeasured_callback_phase(_name: str) -> AbstractContextManager[None]:
    return _UNMEASURED_CALLBACK_PHASE


@contextmanager
def _requested_callback_cost(
    api: GitHub, event_name: str, event: object
) -> Generator[_CallbackPhase]:
    if (
        event_name != "workflow_run"
        or type(event) is not dict
        or event.get("action") != "requested"
    ):
        yield _unmeasured_callback_phase
        return
    try:
        cost = _RequestedCallbackCost(api)
        token = _ACTIVE_CALLBACK_COST.set(cost)
    except Exception:
        yield _unmeasured_callback_phase
        return
    try:
        with cost.phase("post_identity_total"):
            yield cost.phase
    finally:
        _ACTIVE_CALLBACK_COST.reset(token)
        try:
            cost.emit()
        except Exception:
            # Telemetry cannot replace the producer's decision or causal exception.
            pass


_ACTIVE_RESOLUTION: ContextVar[_ResolutionDiagnostics | None] = ContextVar(
    "eligibility_resolution_diagnostics", default=None
)


def _resolution_observe(stage: str | None = None, *, emit: bool = False, **facts: object) -> None:
    trace = _ACTIVE_RESOLUTION.get()
    if trace is not None:
        try:
            if stage is not None:
                facts["stage"] = stage
            trace.observe(**facts)
            if emit:
                trace.emit()
        except Exception:
            pass


def _resolution_guard(guard: str, **facts: object) -> None:
    trace = _ACTIVE_RESOLUTION.get()
    if trace is not None:
        try:
            trace.observe(guard=guard, **facts)
            trace.failure_emitted = True
            trace.emit()
        except Exception:
            pass


def _resolution_source(source: object) -> None:
    metadata = source if type(source) is dict else {}
    trace = _ACTIVE_RESOLUTION.get()
    expected = None if trace is None else trace.values.get("source_run_id")
    observed = _resolution_value("observed_run_id", metadata.get("id"))
    _resolution_observe(
        "source-run",
        emit=True,
        observed_run_id=observed,
        source_run_attempt=metadata.get("run_attempt"),
        source_event=metadata.get("event"),
        tested_sha=metadata.get("head_sha"),
        source_run_id_matches=expected == observed
        if expected is not None and observed is not None
        else None,
    )


def _resolution_binding_facts(
    node: dict[str, Any], source: str, merge: str | None, tested: str
) -> dict[str, object]:
    pull = node.get("pullRequest")
    commit = node.get("headCommit")
    queued_source = pull.get("headRefOid") if type(pull) is dict else None
    queued_head = commit.get("oid") if type(commit) is dict else None
    return {
        "queue_source_sha": queued_source,
        "pr_source_sha": source,
        "queue_head_sha": queued_head,
        "pr_merge_sha": merge,
        "source_head_matches": _resolution_sha_equal(queued_source, source),
        "queue_head_matches_tested": _resolution_sha_equal(queued_head, tested),
        "queue_head_matches_source": _resolution_sha_equal(queued_head, source),
        "queue_head_matches_merge": _resolution_sha_equal(queued_head, merge),
    }


def _resolution_binding_guard(
    guard: str, number: int, node: dict[str, Any], source: str, merge: str | None, tested: str
) -> None:
    try:
        _resolution_guard(
            guard, source_pr_number=number, **_resolution_binding_facts(node, source, merge, tested)
        )
    except Exception:
        pass


def _resolution_pending_binding(
    nodes: list[dict[str, Any]], pending: CandidateComputationPending, tested: str
) -> None:
    trace = _ACTIVE_RESOLUTION.get()
    if trace is None:
        return
    try:
        matching = [node for node in nodes if node["pullRequest"].get("number") == pending.number]
        node = matching[0] if len(matching) == 1 else {}
        trace.observe(
            source_pr_number=pending.number,
            **_resolution_binding_facts(node, pending.source_head, pending.merge_head, tested),
        )
    except Exception:
        pass


@contextmanager
def _resolution_context(event: object) -> Generator[None]:
    trace = _ResolutionDiagnostics()
    token = _ACTIVE_RESOLUTION.set(trace)
    try:
        metadata = event if type(event) is dict else {}
        source = metadata.get("workflow_run")
        trace.observe(
            stage="callback-event",
            event_action=metadata.get("action"),
            source_run_id=source.get("id") if type(source) is dict else None,
        )
        trace.emit()
        yield
    except Exception:
        if not trace.failure_emitted:
            _resolution_guard("initial-resolution-error")
        raise
    finally:
        _ACTIVE_RESOLUTION.reset(token)


class CandidateComputationPending(EligibilityError):
    """A valid open PR has an explicitly null, asynchronously computed mergeability."""

    def __init__(
        self,
        number: int,
        identity: tuple[str, str, str, str],
        merge_head: str | None,
        *,
        queue_title: str | None = None,
        readiness_window_expired: bool = False,
    ) -> None:
        reason = "GitHub is computing this open PR's merge candidate"
        if readiness_window_expired:
            reason += "; the optional queue readiness window expired"
        super().__init__(reason)
        self.queue_title = queue_title
        self.number = number
        self.identity = identity
        self.source_head = identity[1]
        self.merge_head = merge_head


class ClosedPullRequest(EligibilityError):
    """Valid owned closed metadata still refuses every candidate authorization."""

    def __init__(
        self, number: int, identity: tuple[str, str, str, str], merge_head: str | None
    ) -> None:
        super().__init__("PR is already closed or merged; no eligibility action")
        self.number = number
        self.identity = identity
        self.source_head = identity[1]
        self.merge_head = merge_head


class MissingResource(EligibilityError):
    """An optional authoritative file or artifact does not exist."""


class ServiceUnavailable(EligibilityError):
    """GitHub transiently declined a metadata read."""


class UnboundAccountingArchive(EligibilityError):
    """The observer archive cannot authenticate its own provider execution."""


class ProofDeadline(EligibilityError):
    """Evidence arrived outside the client's proof window."""


class ClippedSocketTimeout(EligibilityError):
    """The socket timed out at an active deadline that clipped its timeout."""


PROOF_TIMEOUTS = (ProofDeadline, ClippedSocketTimeout)


class ScheduledBudgetDeferred(Exception):
    """A scheduling limit, with any validated observations from this work."""

    def __init__(
        self, state: dict[str, Any] | None = None, *, diagnostic: str | None = None
    ) -> None:
        super().__init__("scheduled eligibility budget exhausted")
        self.state = state
        self.diagnostic = diagnostic


@dataclass
class ScheduledWork:
    request_limit: int
    deadline: float
    deferred: bool = False
    # Only the exact candidate object from a paid, stable PR read may select
    # native startup. This observation is not part of a candidate proof digest.
    ordinary_source_ref: tuple[Candidate, str] | None = None


class NoRedirect(HTTPRedirectHandler):
    """Keep API credentials away from signed artifact-download redirects."""

    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> None:
        return None


@dataclass
class _OrdinaryAncestry:
    """The two exact P→O and H→O facts from a successful ordinary bracket."""

    original: Candidate
    verified: bool = False


@dataclass
class _OrdinaryBlobBatches:
    """Metered immutable reads permitted by one protected ordinary appointment."""

    api: GitHub
    bridge: object
    repository_id: int
    writer: tuple[int, int, int, str, str]
    original: Candidate
    original_attempt: tuple[int, int]
    deadline: float
    require_binding: Callable[[], None]
    require_owner: Callable[[], None]
    reader: object
    token: Token[_OrdinaryBlobBatches | None] | None = None
    request: dict[str, Any] | None = None
    attempted: int = 0
    failed: bool = False
    started: bool = False
    startup_taken: bool = False
    consumer: _OrdinaryObjects | None = None
    expected: dict[tuple[str, str, str], tuple[str, str]] = field(default_factory=dict)
    bodies: dict[tuple[str, str, str], bytes] = field(default_factory=dict)
    body_bytes: int = 0
    writer_catalogs: dict[str, str] = field(default_factory=dict)
    writer_contracts: dict[str, str] = field(default_factory=dict)
    receipt_bases: dict[tuple[str, str], bool] = field(default_factory=dict)

    def clear_bodies(self) -> None:
        self.bodies.clear()
        self.body_bytes = 0

    def invalidate(self) -> None:
        self.failed = True
        self.clear_bodies()
        self.writer_catalogs.clear()
        self.writer_contracts.clear()
        self.receipt_bases.clear()

    def require_scope(self, api: GitHub) -> None:
        valid = False
        try:
            token = self.token
            if (
                self.failed
                or token is None
                or api is not self.api
                or _ORDINARY_BLOB_VISIT.get() is not self
            ):
                raise EligibilityError("immutable blobs are outside their appointed visit")
            try:
                _ORDINARY_BLOB_VISIT.reset(token)
            except ValueError as error:
                raise EligibilityError("immutable blob visit cannot be copied") from error
            self.token = _ORDINARY_BLOB_VISIT.set(self)
            if time.monotonic() >= self.deadline:
                raise ProofDeadline("ordinary immutable blob visit expired")
            self.require_binding()
            valid = True
        finally:
            if not valid:
                self.invalidate()

    def require_current(self, api: GitHub) -> None:
        self.require_scope(api)
        try:
            self.require_owner()
        except BaseException:
            self.invalidate()
            raise
        self.require_scope(api)

    def require_consumer(self, api: GitHub) -> None:
        self.require_current(api)
        self._check_consumer(api)

    def require_consumer_scope(self, api: GitHub) -> None:
        self.require_scope(api)
        self._check_consumer(api)

    def _check_consumer(self, api: GitHub) -> None:
        if (
            self.consumer is None
            or self.consumer is not api._ordinary_objects
            or api._writer_contracts is not self.writer_contracts
            or api._writer_catalogs is not self.writer_catalogs
            or api._admission_receipt_bases is not self.receipt_bases
        ):
            self.invalidate()
            raise EligibilityError("immutable blobs lack their protected consumer")

    def check_use_deadlines(self, api: GitHub) -> None:
        try:
            api.check_scheduled_work()
            api.check_deadline()
        except (ScheduledBudgetDeferred, ProofDeadline):
            self.invalidate()
            raise


_ORDINARY_BLOB_VISIT: ContextVar[_OrdinaryBlobBatches | None] = ContextVar(
    "ordinary_blob_visit", default=None
)


@contextmanager
def _ordinary_blob_visit(batches: _OrdinaryBlobBatches) -> Generator[None]:
    active = _ORDINARY_BLOB_VISIT.get()
    if active is not None or batches.started or batches.token is not None:
        if active is not None:
            active.invalidate()
        batches.invalidate()
        raise EligibilityError("immutable blob visit cannot be reused or nested")
    batches.token = _ORDINARY_BLOB_VISIT.set(batches)
    try:
        batches.require_current(batches.api)
        yield
    finally:
        batches.invalidate()
        token, batches.token = batches.token, None
        assert token is not None
        _ORDINARY_BLOB_VISIT.reset(token)


def _start_ordinary_blob_batches(
    api: GitHub,
    repository: dict[str, Any],
    current: dict[str, Any],
    implementation: str,
    branch: str,
    *,
    scoped: bool,
) -> _OrdinaryBlobBatches | None:
    batches = _ORDINARY_BLOB_VISIT.get()
    if batches is None:
        return None
    run_repo = current.get("repository")
    head_repo = current.get("head_repository")
    if (
        batches.failed
        or batches.api is not api
        or batches.started
        or not scoped
        or api.repository != PRODUCER_REPOSITORY
        or branch != "main"
        or current.get("event") != "schedule"
        or repository.get("full_name") != api.repository
        or type(repository.get("id")) is not int
        or repository["id"] != batches.repository_id
        or not isinstance(run_repo, dict)
        or run_repo.get("full_name") != api.repository
        or type(run_repo.get("id")) is not int
        or run_repo["id"] != batches.repository_id
        or not isinstance(head_repo, dict)
        or head_repo.get("full_name") != api.repository
        or type(head_repo.get("id")) is not int
        or head_repo["id"] != batches.repository_id
        or type(current.get("id")) is not int
        or type(current.get("workflow_id")) is not int
        or current.get("run_attempt") != 1
        or current.get("status") != "in_progress"
        or "conclusion" not in current
        or current["conclusion"] is not None
        or (
            current["id"],
            current["run_attempt"],
            current["workflow_id"],
            current["head_sha"],
            implementation,
        )
        != batches.writer
    ):
        batches.invalidate()
        raise EligibilityError("immutable blobs lack the exact live ordinary service identity")
    batches.started = True
    return batches


def _take_startup_blob_batches(api: GitHub) -> _OrdinaryBlobBatches | None:
    batches = _ORDINARY_BLOB_VISIT.get()
    if batches is not None:
        batches.require_current(api)
        if not batches.started or batches.startup_taken or batches.failed:
            raise EligibilityError("immutable blobs lack an unused startup closure")
        batches.startup_taken = True
    return batches


@dataclass
class _OrdinaryObjects:
    """Bounded positive Git objects scoped to one selected producer visit."""

    trees: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    entries: dict[tuple[str, str, str], tuple[str, str]] = field(default_factory=dict)
    bodies: dict[tuple[str, str, str], bytes] = field(default_factory=dict)
    effect_floors: dict[tuple[str, str], datetime] = field(default_factory=dict)
    body_bytes: int = 0
    materialize_base_for: Candidate | None = None
    selected_original: Candidate | None = None
    verified_scoped_reader: str | None = None
    ancestry: _OrdinaryAncestry | None = None
    blob_batches: _OrdinaryBlobBatches | None = None
    recheck_tree: str | None = None

    @property
    def batch_bodies(self) -> dict[tuple[str, str, str], bytes]:
        assert self.blob_batches is not None
        return self.blob_batches.bodies


@contextmanager
def _ordinary_blob_consumer(api: GitHub, objects: _OrdinaryObjects | None) -> Generator[None]:
    if objects is None:
        yield
        return
    batches = objects.blob_batches
    assert batches is not None
    batches.require_current(api)
    if batches.consumer is not None:
        batches.invalidate()
        raise EligibilityError("immutable blob consumers cannot be nested")
    previous = api._ordinary_objects
    memos = api._writer_contracts, api._writer_catalogs, api._admission_receipt_bases
    api._writer_contracts = batches.writer_contracts
    api._writer_catalogs = batches.writer_catalogs
    api._admission_receipt_bases = batches.receipt_bases
    api._ordinary_objects = batches.consumer = objects
    try:
        yield
    finally:
        batches.consumer = None
        api._ordinary_objects = previous
        api._writer_contracts, api._writer_catalogs, api._admission_receipt_bases = memos


def _require_blob_memo_scope(api: GitHub) -> None:
    objects = api._ordinary_objects
    if objects is not None and objects.blob_batches is not None:
        objects.blob_batches.require_consumer(api)
        objects.blob_batches.check_use_deadlines(api)


@contextmanager
def _ordinary_immutable_scope(
    api: GitHub, enabled: bool, *, blob_batches: _OrdinaryBlobBatches | None = None
) -> Generator[None]:
    if blob_batches is not None:
        try:
            with _ordinary_blob_consumer(api, _OrdinaryObjects(blob_batches=blob_batches)):
                yield
        finally:
            blob_batches.clear_bodies()
            blob_batches.expected.clear()
        return
    previous = api._ordinary_objects
    api._ordinary_objects = _OrdinaryObjects() if enabled else None
    try:
        yield
    finally:
        api._ordinary_objects = previous


@contextmanager
def _ordinary_ancestry_scope(api: GitHub, number: int) -> Generator[None]:
    objects = api._ordinary_objects
    original = None if objects is None else objects.selected_original
    if (
        objects is None
        or api.repository != PRODUCER_REPOSITORY
        or original is None
        or original.number != number
    ):
        yield
        return
    objects.ancestry = _OrdinaryAncestry(original)
    try:
        yield
    finally:
        objects.ancestry = None


@dataclass
class _RetainedObjects:
    """Bounded positive Git objects for one selected retained visit."""

    trees: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    recheck: set[tuple[str, str]] = field(default_factory=set)
    entries: dict[tuple[str, str, str], tuple[str, str]] = field(default_factory=dict)
    bodies: dict[tuple[str, str, str, str], bytes] = field(default_factory=dict)
    effect_floors: dict[tuple[str, str], datetime] = field(default_factory=dict)
    body_bytes: int = 0
    # Only the appointed P/O/H keys are installed by historical_snapshots.
    optional_rows: dict[tuple[str, str], dict[str, tuple[str, str] | None] | None] = field(
        default_factory=dict
    )
    optional_recheck: set[tuple[str, str]] = field(default_factory=set)

    def observe_optional_rows(
        self, key: tuple[str, str], entry: Callable[[str], tuple[str, str] | None]
    ) -> None:
        if key in self.optional_rows:
            rows = {path: entry(path) for path in _OPTIONAL_LOCK_TREE_PATHS}
            prior = self.optional_rows[key]
            if prior is not None and prior != rows:
                raise EligibilityError("retained optional lock graph changed at the same revision")
            self.optional_rows[key] = rows
            self.optional_recheck.discard(key)


@contextmanager
def _retained_immutable_scope(api: GitHub, enabled: bool) -> Generator[None]:
    previous = api._retained_objects
    api._retained_objects = _RetainedObjects() if enabled else None
    try:
        yield
    finally:
        api._retained_objects = previous


def _refresh_retained_immutable_inventory(api: GitHub) -> None:
    """Require new pinned inventories for the final proof while retaining verified bytes."""
    cache = api._retained_objects
    if cache is not None:
        cache.recheck = set(cache.trees)
        cache.entries.clear()
        cache.optional_recheck = set(cache.optional_rows)


def immutable_tree(
    api: GitHub, head: str, *, canonical: bool = False, fresh: bool = False
) -> dict[str, Any]:
    """Retain a complete exact tree while leaving interpretation to each consumer."""
    if api._retained_objects is not None:
        return _retained_immutable_tree(api, head)
    cache = api._ordinary_objects
    repository = PRODUCER_REPOSITORY if canonical else api.repository
    route = f"git/trees/{head}?recursive=1"
    if cache is not None:
        revision(head)
        api.check_scheduled_work()
        api.check_deadline()
        cached = cache.trees.get((repository, head))
        if cached is not None and not fresh and cache.recheck_tree != head:
            result = deepcopy(cached)
            api.check_scheduled_work()
            api.check_deadline()
            return result
    tree = api.request("GET", f"/repos/{repository}/{route}") if canonical else api.get(route)
    if not isinstance(tree, dict):
        raise EligibilityError("immutable tree response is not an object")
    if cache is None:
        return tree
    rows = tree.get("tree")
    if tree.get("truncated") is not False or not isinstance(rows, list) or len(rows) > 20_000:
        raise EligibilityError("immutable tree is incomplete or exceeds its bound")
    entries: dict[str, tuple[str, str]] = {}
    normalized = []
    kinds = {
        "100644": "blob",
        "100755": "blob",
        "120000": "blob",
        "040000": "tree",
        "160000": "commit",
    }
    for row in rows:
        path = row.get("path") if isinstance(row, dict) else None
        if (
            not isinstance(path, str)
            or not 1 <= len(path) <= 4096
            or any(part in {"", ".", ".."} for part in path.split("/"))
            or "\0" in path
            or path in entries
        ):
            raise EligibilityError("immutable tree path is malformed or repeated")
        mode, kind = row.get("mode"), row.get("type")
        if not isinstance(mode, str) or mode not in kinds or kind != kinds[mode]:
            raise EligibilityError("immutable tree mode and object kind disagree")
        blob = revision(row.get("sha"))
        entries[path] = mode, blob
        normalized.append({"path": path, "mode": mode, "type": kind, "sha": blob})
    result = {"truncated": False, "tree": normalized}
    api.check_scheduled_work()
    api.check_deadline()
    prior = cache.trees.get((repository, head))
    if cache.recheck_tree == head or prior is not None:
        if prior is None or entries != {
            row["path"]: (row["mode"], row["sha"]) for row in prior["tree"]
        }:
            if cache.blob_batches is not None:
                cache.blob_batches.invalidate()
            raise EligibilityError("tested immutable Git tree changed during ordinary proof")
        cache.recheck_tree = None
        return result
    if len(cache.trees) < 8 and len(cache.entries) + len(entries) <= 30_000:
        cache.trees[(repository, head)] = deepcopy(result)
        cache.entries.update(
            ((repository, head, path), identity) for path, identity in entries.items()
        )
    return result


def _prefetch_ordinary_blobs(api: GitHub, slots: set[tuple[str, str]]) -> None:
    """Hydrate a bounded positive working set from exact, validated Git tree entries."""
    cache = api._ordinary_objects
    batches = None if cache is None else cache.blob_batches
    if batches is None or not slots:
        return
    from .retry_routes import scoped_proof_window

    assert cache is not None
    try:
        with scoped_proof_window(api, batches.deadline):
            _acquire_ordinary_blobs(api, cache, batches, slots)
    except BaseException:
        batches.invalidate()
        raise


def _acquire_ordinary_blobs(
    api: GitHub,
    cache: _OrdinaryObjects,
    batches: _OrdinaryBlobBatches,
    slots: set[tuple[str, str]],
) -> None:
    if batches.failed or batches.request is not None or batches.attempted >= 5:
        raise EligibilityError("ordinary immutable blob acquisition is unavailable")
    completed = False
    try:
        if (
            api.repository != PRODUCER_REPOSITORY
            or api._ordinary_stock is not None
            or api._ordinary_final is not None
            or api._retained_objects is not None
            or len(slots) > 64
        ):
            raise EligibilityError("ordinary immutable blob acquisition is outside its bounds")
        pending: dict[tuple[str, str, str], tuple[str, str]] = {}
        for head, path in sorted(slots):
            key = api.repository, revision(head), path
            entry = cache.entries.get(key)
            if entry is None or entry[0] not in {"100644", "100755"}:
                raise EligibilityError(
                    "ordinary immutable blob lacks a positive regular tree entry"
                )
            if key in batches.expected:
                if batches.expected[key] != entry or key not in batches.bodies:
                    raise EligibilityError("ordinary immutable blob working set changed")
            elif key not in cache.bodies:
                pending[key] = entry
        if not pending:
            completed = True
            return
        if len(cache.bodies) + len(batches.bodies) + len(pending) > 128:
            raise EligibilityError("ordinary immutable blob count exceeds the visit cache")
        request, aliases = _immutable_blob_query(pending)
        batches.require_consumer(api)
        api.check_scheduled_work()
        api.check_deadline()
        batches.request = request
        batches.attempted += 1
        response = api.request("POST", "/graphql", request)
        bodies = _verified_blob_reply(
            api.repository,
            batches.repository_id,
            pending,
            aliases,
            response,
            existing_bytes=cache.body_bytes + batches.body_bytes,
        )
        total = cache.body_bytes + batches.body_bytes + sum(map(len, bodies.values()))
        batches.require_consumer(api)
        api.check_scheduled_work()
        api.check_deadline()
        if (
            batches.failed
            or api._ordinary_objects is not cache
            or any(cache.entries.get(key) != entry for key, entry in pending.items())
            or cache.bodies.keys() & bodies.keys()
            or total != cache.body_bytes + batches.body_bytes + sum(map(len, bodies.values()))
        ):
            raise EligibilityError("ordinary immutable blob visit changed during acquisition")
        batches.bodies.update(bodies)
        batches.expected.update(pending)
        batches.body_bytes = total - cache.body_bytes
        completed = True
    finally:
        if not completed:
            batches.invalidate()
        batches.request = None


def _immutable_blob_query(
    pending: dict[tuple[str, str, str], tuple[str, str]],
) -> tuple[dict[str, Any], dict[str, tuple[str, str, str]]]:
    owner, name = PRODUCER_REPOSITORY.split("/")
    variables = {"owner": owner, "name": name}
    arguments = ["$owner:String!", "$name:String!"]
    selections = []
    aliases = {}
    for index, (key, entry) in enumerate(pending.items()):
        variable, alias = f"oid{index}", f"blob{index}"
        arguments.append(f"${variable}:GitObjectID!")
        variables[variable] = entry[1]
        selections.append(
            f"{alias}:object(oid:${variable})"
            "{__typename ... on Blob{oid byteSize isBinary isTruncated text "
            "repository{nameWithOwner fullDatabaseId}}}"
        )
        aliases[alias] = key
    request = {
        "query": (
            f"query ImmutableBlobs({','.join(arguments)})"
            "{repository(owner:$owner,name:$name,followRenames:false)"
            "{nameWithOwner fullDatabaseId " + " ".join(selections) + "}}"
        ),
        "variables": variables,
    }
    return request, aliases


def _verified_blob_reply(
    repository: str,
    repository_id: int,
    pending: dict[tuple[str, str, str], tuple[str, str]],
    aliases: dict[str, tuple[str, str, str]],
    response: object,
    *,
    existing_bytes: int = 0,
    lane: str = "ordinary",
) -> dict[tuple[str, str, str], bytes]:
    identity = {"nameWithOwner": repository, "fullDatabaseId": str(repository_id)}
    payload = (
        response.get("data") if isinstance(response, dict) and set(response) == {"data"} else None
    )
    repo = (
        payload.get("repository")
        if isinstance(payload, dict) and set(payload) == {"repository"}
        else None
    )
    if (
        not isinstance(repo, dict)
        or repo.keys() != identity.keys() | aliases.keys()
        or any(repo[field] != expected for field, expected in identity.items())
    ):
        raise EligibilityError(f"{lane} immutable blob reply has incomplete repository evidence")
    bodies = {}
    total = existing_bytes
    for alias, key in aliases.items():
        blob = repo[alias]
        if (
            not isinstance(blob, dict)
            or set(blob)
            != {
                "__typename",
                "oid",
                "byteSize",
                "isBinary",
                "isTruncated",
                "text",
                "repository",
            }
            or blob["__typename"] != "Blob"
            or blob["oid"] != pending[key][1]
            or type(blob["byteSize"]) is not int
            or not 0 <= blob["byteSize"] <= MAX_FILE_BYTES
            or blob["isBinary"] is not False
            or blob["isTruncated"] is not False
            or blob["repository"] != identity
            or not isinstance(blob["text"], str)
        ):
            raise EligibilityError(f"{lane} immutable blob reply has invalid object evidence")
        try:
            content = blob["text"].encode("utf-8", errors="strict")
        except UnicodeError as error:
            raise EligibilityError(f"{lane} immutable blob is not exact UTF-8") from error
        if len(content) != blob["byteSize"] or _git_blob_id(content) != pending[key][1]:
            raise EligibilityError(f"{lane} immutable blob disagrees with tracked bytes")
        total += len(content)
        if total > 8 * MAX_FILE_BYTES:
            raise EligibilityError(f"{lane} immutable blobs exceed the visit cache size")
        bodies[key] = content
    return bodies


@dataclass
class _NativeBlobRead:
    payload: dict[str, Any]
    query: str
    variables: dict[str, str]
    wire: bytes
    opened: bool = False


@dataclass
class _NativeRetainedReads:
    api: GitHub
    work: ScheduledWork
    objects: _RetainedObjects
    credential: bytes
    implementation: str
    number: int
    deadline: float
    expires: datetime
    context_token: Token[_NativeRetainedReads | None] | None = None
    reader_tree: dict[str, Any] | None = None
    candidate: Candidate | None = None
    acquired: set[str] = field(default_factory=set)
    pending: _NativeBlobRead | None = None
    failed: bool = False

    def require_current(self, api: GitHub) -> None:
        token = self.context_token
        if (
            self.failed
            or token is None
            or _NATIVE_RETAINED_READS.get() is not self
            or _NATIVE_EFFECT_REQUEST.get() is not None
            or self.api is not api
            or api.repository != PRODUCER_REPOSITORY
            or api._scheduled_work is not self.work
            or api._retained_objects is not self.objects
            or not compare_digest(self.credential, hashlib.sha256(api.token.encode()).digest())
        ):
            raise EligibilityError("native immutable lookup lost its protected client or scope")
        try:
            _NATIVE_RETAINED_READS.reset(token)
        except ValueError as error:
            raise EligibilityError("native immutable lookup cannot use a copied visit") from error
        self.context_token = _NATIVE_RETAINED_READS.set(self)
        if time.monotonic() >= self.deadline or datetime.now(UTC) >= self.expires:
            raise ProofDeadline("native immutable lookup expired")
        api.check_scheduled_work()
        api.check_deadline()


_NATIVE_RETAINED_READS: ContextVar[_NativeRetainedReads | None] = ContextVar(
    "native_retained_reads", default=None
)


def _authorize_native_blob_request(
    api: GitHub, method: str, path: str, data: dict[str, Any] | None
) -> bool:
    """Consume only the guard's one outstanding, internally assembled read."""
    frame = _NATIVE_RETAINED_READS.get()
    if method != "POST" or path != "/graphql" or frame is None or frame.pending is None:
        return False
    request = frame.pending
    try:
        frame.require_current(api)
        if (
            request.opened
            or data is not request.payload
            or set(data) != {"query", "variables"}
            or data["query"] != request.query
            or data["variables"] != request.variables
        ):
            raise EligibilityError("native immutable lookup request changed or was already opened")
        request.opened = True
        return True
    except BaseException:
        frame.failed = True
        raise


def _native_retained_candidate(api: GitHub, candidate: Candidate) -> None:
    frame = _NATIVE_RETAINED_READS.get()
    if frame is None:
        return
    frame.require_current(api)
    if candidate.number != frame.number or (
        frame.candidate is not None and frame.candidate != candidate
    ):
        raise EligibilityError("native immutable lookup candidate changed")
    frame.candidate = candidate


def _native_retained_blob_batch(
    api: GitHub,
    kind: str,
    head: str,
    entries: dict[str, tuple[str, str]],
) -> dict[str, bytes]:
    """Buy only the first positive reader or protected P workflow bodies."""
    from .fresh_binding import IDENTITIES

    frame = _NATIVE_RETAINED_READS.get()
    if frame is None:
        raise EligibilityError("native immutable lookup has no appointed scope")
    frame.require_current(api)
    if (
        kind not in {"reader", "workflows"}
        or frame.pending is not None
        or kind in frame.acquired
        or not 1 <= len(entries) <= 64
    ):
        raise EligibilityError("native immutable lookup exceeds its two bounded reads")
    pending = {}
    for path, (mode, blob) in sorted(entries.items()):
        if mode not in {"100644", "100755"}:
            raise EligibilityError("retained immutable blob lacks a positive regular tree entry")
        pending[(api.repository, revision(head), path)] = mode, revision(blob)
    request, aliases = _immutable_blob_query(pending)
    frame.acquired.add(kind)
    frame.pending = _NativeBlobRead(
        request, request["query"], dict(request["variables"]), json.dumps(request).encode()
    )
    try:
        response = api.request("POST", "/graphql", request)
        bodies = _verified_blob_reply(
            api.repository,
            IDENTITIES[PRODUCER_REPOSITORY][0],
            pending,
            aliases,
            response,
            lane="retained",
        )
        frame.require_current(api)
        return {key[2]: body for key, body in bodies.items()}
    except BaseException:
        frame.failed = True
        raise
    finally:
        frame.pending = None


@dataclass
class _NativeImmutableRequest:
    api: GitHub
    work: ScheduledWork
    wire: bytes
    payload: dict[str, Any]
    credential: bytes
    owner: tuple[int, int]
    deadline: float
    opened: bool = False

    def check(self, api: GitHub) -> None:
        if (
            _NATIVE_IMMUTABLE_REQUEST.get() is not self
            or api is not self.api
            or api.repository != PRODUCER_REPOSITORY
            or api._scheduled_work is not self.work
            or self.owner != (os.getpid(), get_ident())
            or not compare_digest(self.credential, hashlib.sha256(api.token.encode()).digest())
            or _NATIVE_EFFECT_REQUEST.get() is not None
            or _RETAINED_RETRY_WINDOW.get() is not None
        ):
            raise EligibilityError("native immutable read escaped its protected client or visit")
        if time.monotonic() >= self.deadline:
            raise ProofDeadline("native immutable read expired")
        api.check_scheduled_work()
        api.check_deadline()


_NATIVE_IMMUTABLE_REQUEST: ContextVar[_NativeImmutableRequest | None] = ContextVar(
    "native_immutable_request", default=None
)


def _read_native_immutable_blobs(
    api: GitHub, head: str, entries: dict[str, tuple[str, str]], *, deadline: float
) -> dict[str, bytes]:
    """Fetch exact regular blobs selected by a trusted, complete tree reader."""
    from .fresh_binding import IDENTITIES
    from .retry_routes import scoped_proof_window
    from .retry_selection import ProducerPolicy, source_policy

    work = api._scheduled_work
    if (
        work is None
        or source_policy(api.repository) is not ProducerPolicy.NATIVE_PREFIX
        or api.repository != PRODUCER_REPOSITORY
        or _NATIVE_IMMUTABLE_REQUEST.get() is not None
        or api._ordinary_stock is not None
        or api._ordinary_final is not None
        or not 1 <= len(entries) <= 64
    ):
        raise EligibilityError("native immutable read requires bounded scheduled work")
    head = revision(head)
    pending = {}
    for path, (mode, oid) in sorted(entries.items()):
        if mode not in {"100644", "100755"}:
            raise EligibilityError("native immutable read lacks a positive regular tree entry")
        pending[(api.repository, head, path)] = mode, revision(oid)
    request, aliases = _immutable_blob_query(pending)
    with scoped_proof_window(api, deadline):
        frame = _NativeImmutableRequest(
            api,
            work,
            json.dumps(request).encode(),
            request,
            hashlib.sha256(api.token.encode()).digest(),
            (os.getpid(), get_ident()),
            api.deadline,
        )
        token = _NATIVE_IMMUTABLE_REQUEST.set(frame)
        try:
            frame.check(api)
            response = api.request("POST", "/graphql", request)
            if not frame.opened:
                raise EligibilityError("native immutable read missed its stock transport")
            bodies = _verified_blob_reply(
                api.repository,
                IDENTITIES[PRODUCER_REPOSITORY][0],
                pending,
                aliases,
                response,
                lane="native",
            )
            frame.check(api)
            return {key[2]: body for key, body in bodies.items()}
        finally:
            _NATIVE_IMMUTABLE_REQUEST.reset(token)


def _git_blob_id(content: bytes) -> str:
    material = f"blob {len(content)}\0".encode() + content
    return hashlib.sha1(material, usedforsecurity=False).hexdigest()


def _retained_immutable_tree(api: GitHub, head: str) -> dict[str, Any]:
    """Retain a complete exact tree while leaving interpretation to each consumer."""
    cache = api._retained_objects
    repository = api.repository
    route = f"git/trees/{head}?recursive=1"
    tree_key = repository, head
    cached = None
    if cache is not None:
        revision(head)
        api.check_scheduled_work()
        api.check_deadline()
        cached = cache.trees.get(tree_key)
        if cached is not None and tree_key not in cache.recheck:
            cache.observe_optional_rows(
                tree_key, lambda path: cache.entries.get((repository, head, path))
            )
            result = deepcopy(cached)
            api.check_scheduled_work()
            api.check_deadline()
            return result
    tree = api.get(route)
    if not isinstance(tree, dict):
        raise EligibilityError("immutable tree response is not an object")
    if cache is None:
        return tree
    rows = tree.get("tree")
    if tree.get("truncated") is not False or not isinstance(rows, list) or len(rows) > 20_000:
        raise EligibilityError("immutable tree is incomplete or exceeds its bound")
    entries: dict[str, tuple[str, str]] = {}
    normalized = []
    kinds = {
        "100644": "blob",
        "100755": "blob",
        "120000": "blob",
        "040000": "tree",
        "160000": "commit",
    }
    for row in rows:
        path = row.get("path") if isinstance(row, dict) else None
        if (
            not isinstance(path, str)
            or not 1 <= len(path) <= 4096
            or any(part in {"", ".", ".."} for part in path.split("/"))
            or "\0" in path
            or path in entries
        ):
            raise EligibilityError("immutable tree path is malformed or repeated")
        mode, kind = row.get("mode"), row.get("type")
        if not isinstance(mode, str) or mode not in kinds or kind != kinds[mode]:
            raise EligibilityError("immutable tree mode and object kind disagree")
        blob = revision(row.get("sha"))
        entries[path] = mode, blob
        normalized.append({"path": path, "mode": mode, "type": kind, "sha": blob})
    normalized.sort(key=lambda row: row["path"])
    result: dict[str, Any] = {"truncated": False, "tree": normalized}
    tree_id = tree.get("sha")
    if isinstance(tree_id, str) and re.fullmatch(r"[a-f0-9]{40}", tree_id):
        result["sha"] = tree_id
    if cached is not None and result != cached:
        raise EligibilityError("retained immutable tree changed at the same revision")
    api.check_scheduled_work()
    api.check_deadline()
    cache.observe_optional_rows(tree_key, entries.get)
    if (cached is not None or len(cache.trees) < 8) and len(cache.entries) + len(entries) <= 30_000:
        cache.trees[tree_key] = deepcopy(result)
        cache.recheck.discard(tree_key)
        cache.entries.update(
            ((repository, head, path), identity) for path, identity in entries.items()
        )
    return result


class _RetryPostUse:
    """Consume one local attempt without holding the lock across external work."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._used = False
        self._retained_commit: Callable[[_RetryPostWindow, str], float] | None = None
        self._retained_attempted = False

    def bind_retained_commit(self, commit: Callable[[_RetryPostWindow, str], float], /) -> None:
        with self._lock:
            if not self._used or self._retained_commit is not None:
                raise EligibilityError("scoped failed-jobs send binding is unavailable")
            self._retained_commit = commit

    def commit_retained(self, window: _RetryPostWindow, request: Request, /) -> float | None:
        commit = self._retained_commit
        if commit is None:
            return None
        with self._lock:
            if self._retained_attempted:
                raise EligibilityError("retained failed-jobs send was already attempted")
            self._retained_attempted = True
        return commit(window, request.get_header("Authorization", ""))

    def take(self) -> None:
        with self._lock:
            if self._used:
                raise EligibilityError("scoped failed-jobs POST was already attempted")
            self._used = True

    def close(self) -> None:
        with self._lock:
            self._used = True


@dataclass(frozen=True)
class _RetryPostWindow:
    client: GitHub
    path: str
    expires_at: datetime
    deadline: float
    authorize: Callable[[], None]
    request_use: _RetryPostUse = field(default_factory=_RetryPostUse)


_RETRY_PREPARATION_LOCK = Lock()
_RETRY_PREPARATION_PATH = (
    f"/repos/{PRODUCER_REPOSITORY}/actions/workflows/dependency-retry-prepare.yml/dispatches"
)


@dataclass(slots=True)
class _NativeEffectRequest:
    api: GitHub
    path: str
    payload: dict[str, Any]
    credential: bytes
    deadline: float
    owner: tuple[int, int]
    available: bool = True

    def permits(
        self, api: GitHub, path: str, data: dict[str, Any] | None, *, consume: bool
    ) -> bool:
        if (
            not self.available
            or api is not self.api
            or path != self.path
            or data != self.payload
            or self.owner != (os.getpid(), get_ident())
            or self.credential != hashlib.sha256(api.token.encode()).digest()
            or time.monotonic() >= self.deadline
        ):
            return False
        if consume:
            self.available = False
        return True


_NATIVE_EFFECT_REQUEST: ContextVar[_NativeEffectRequest | None] = ContextVar(
    "native_effect_request", default=None
)


def _retry_preparation_input(intent: bytes) -> dict[str, Any]:
    if type(intent) is not bytes or not 1 <= len(intent) <= 4096:
        raise EligibilityError("retry preparation requires a bounded input")
    try:
        proposal = intent.decode("utf-8")
    except UnicodeDecodeError:
        raise EligibilityError("retry preparation input must be UTF-8") from None
    return {"ref": "main", "inputs": {"proposal": proposal}}


@contextmanager
def _native_effect_request(
    api: GitHub, deadline: float, *, intent: bytes | None = None, original_run: int | None = None
) -> Generator[None]:
    """Authorize only the fixed preparation or exact original retry request."""
    if _NATIVE_EFFECT_REQUEST.get() is not None or api.repository != PRODUCER_REPOSITORY:
        raise EligibilityError("native effect request cannot change client or be nested")
    if intent is not None and original_run is None:
        path, data = _RETRY_PREPARATION_PATH, _retry_preparation_input(intent)
    elif intent is None and type(original_run) is int and 0 < original_run < 10**20:
        path, data = f"/repos/{api.repository}/actions/runs/{original_run}/rerun-failed-jobs", {}
    else:
        raise EligibilityError("native effect requires one exact protected operation")
    request = _NativeEffectRequest(
        api,
        path,
        data,
        hashlib.sha256(api.token.encode()).digest(),
        deadline,
        (os.getpid(), get_ident()),
    )
    token = _NATIVE_EFFECT_REQUEST.set(request)
    try:
        yield
    finally:
        request.available = False
        _NATIVE_EFFECT_REQUEST.reset(token)


@dataclass(slots=True)
class _NativeTimelineRead:
    api: GitHub
    work: ScheduledWork
    number: int
    deadline: float
    owner: tuple[int, int]
    active: bool = True


_NATIVE_TIMELINE_READ: ContextVar[_NativeTimelineRead | None] = ContextVar(
    "native_timeline_read", default=None
)


@contextmanager
def _native_timeline_scope(api: GitHub, number: int, deadline: float) -> Generator[None]:
    work = api._scheduled_work
    if (
        work is None
        or work.deferred
        or _NATIVE_TIMELINE_READ.get() is not None
        or api.repository != PRODUCER_REPOSITORY
        or type(number) is not int
        or not 0 < number < 2**31
        or time.monotonic() >= deadline
    ):
        raise EligibilityError("native timeline requires its protected scheduled visit")
    bound = _NativeTimelineRead(api, work, number, deadline, (os.getpid(), get_ident()))
    token = _NATIVE_TIMELINE_READ.set(bound)
    try:
        yield
    finally:
        bound.active = False
        _NATIVE_TIMELINE_READ.reset(token)


_RETAINED_RETRY_WINDOW: ContextVar[_RetryPostWindow | None] = ContextVar(
    "retained_retry_window", default=None
)
_RECONCILED_RETAINED_RECEIVER: ContextVar[tuple[GitHub, ServiceContext] | None] = ContextVar(
    "reconciled_retained_receiver", default=None
)


_ACTIVE_ORDINARY_FINAL: ContextVar[_OrdinaryFinalMeter | None] = ContextVar(
    "active_ordinary_final", default=None
)


class _OrdinaryStock(Protocol):
    api: GitHub
    approved: bool
    digests: dict[tuple[str, str, str, str, str], bytes] | None

    def refuse_transport(self) -> None: ...
    def require_send_window(self, window: _RetryPostWindow) -> None: ...
    def commit_send(self, window: _RetryPostWindow) -> float: ...
    def require_current(self) -> None: ...
    def require_reader(self) -> None: ...
    def seal_reader(self, digests: dict[tuple[str, str, str, str, str], bytes]) -> None: ...


_STOCK_TRANSPORT_LOCK = Lock()
_STOCK_TRANSPORT_VISIT: _OrdinaryStock | None = None
_STOCK_TRANSPORT_IN_FLIGHT = 0


@contextmanager
def _exclusive_stock_transport(visit: _OrdinaryStock) -> Generator[None]:
    global _STOCK_TRANSPORT_VISIT
    with _STOCK_TRANSPORT_LOCK:
        if _STOCK_TRANSPORT_VISIT is not None or _STOCK_TRANSPORT_IN_FLIGHT:
            raise EligibilityError("bounded ordinary requires an idle dedicated stock transport")
        _STOCK_TRANSPORT_VISIT = visit
    try:
        yield
    finally:
        with _STOCK_TRANSPORT_LOCK:
            _STOCK_TRANSPORT_VISIT = None


def _check_stock_transport(api: GitHub, visit: _OrdinaryStock | None) -> None:
    if visit is not None:
        if not visit.approved:
            visit.refuse_transport()
            raise EligibilityError("dedicated stock transport lacks completed owner approval")
        if api is not visit.api:
            visit.refuse_transport()
            raise EligibilityError("foreign client cannot use dedicated stock transport")
        try:
            visit.require_current()
        except (EligibilityError, ValueError):
            visit.refuse_transport()
            raise


@contextmanager
def _stock_transport(api: GitHub, *, registry: bool = False) -> Generator[None]:
    global _STOCK_TRANSPORT_IN_FLIGHT
    with _STOCK_TRANSPORT_LOCK:
        visit = _STOCK_TRANSPORT_VISIT
        _STOCK_TRANSPORT_IN_FLIGHT += 1
    try:
        if registry and visit is not None:
            visit.refuse_transport()
            raise EligibilityError(
                "dedicated ordinary stock transport cannot acquire registry data"
            )
        _check_stock_transport(api, visit)
        yield
        _check_stock_transport(api, visit)
    finally:
        with _STOCK_TRANSPORT_LOCK:
            _STOCK_TRANSPORT_IN_FLIGHT -= 1


def _live_ordinary_final(api: GitHub) -> _OrdinaryFinalMeter | None:
    window = api._ordinary_final or _ACTIVE_ORDINARY_FINAL.get()
    if (
        window is not None
        and window.api._ordinary_final is window
        and _STOCK_TRANSPORT_VISIT is window.visit
    ):
        return window
    return None


class _OrdinaryFinalMeter:
    """One stock proof shares its real client's counter, including canonical reads."""

    def __init__(self, visit: _OrdinaryStock, requests: int) -> None:
        self.visit = visit
        self.api = visit.api
        self.paid = self.api.requests
        self.deadline = self.api.deadline
        self.ceiling = min(self.api.request_limit, self.paid + requests)
        self.failed = False
        self.io = False
        self.in_port = False
        self.local = False
        self.in_transport = False

    def require(self, condition: bool, message: str) -> None:
        if not condition or self.failed:
            self.visit.refuse_transport()
            self.failed = True
            raise EligibilityError(message)

    def check(self, api: GitHub) -> None:
        self.require(
            api is self.api
            and _ACTIVE_ORDINARY_FINAL.get() is self
            and api._ordinary_final is self
            and api.requests == self.paid
            and api.deadline <= self.deadline,
            "bounded ordinary proof changed client, owner or paid counter",
        )
        try:
            self.visit.require_reader()
        except BaseException:
            self.failed = True
            raise

    @contextmanager
    def read(self, api: GitHub) -> Generator[None]:
        self.check(api)
        self.require(not self.io and not self.in_port, "bounded ordinary provider read reentered")
        self.io = True
        try:
            yield
        finally:
            self.io = False
            if not self.failed:
                self.check(api)

    @contextmanager
    def external(self) -> Generator[None]:
        self.check(self.api)
        self.require(not self.io and not self.in_port, "bounded ordinary protected read reentered")
        self.in_port = True
        try:
            yield
        finally:
            self.in_port = False
            if not self.failed:
                self.check(self.api)

    @contextmanager
    def protected_charge(self) -> Generator[None]:
        self.check(self.api)
        self.require(self.in_port and not self.local, "bounded ordinary meter escaped its port")
        self.local = True
        try:
            yield
        finally:
            self.local = False

    @contextmanager
    def transport(self) -> Generator[None]:
        self.require(self.io and not self.in_transport, "bounded ordinary transport reentered")
        self.in_transport = True
        try:
            yield
        finally:
            self.in_transport = False
            if not self.failed:
                self.check(self.api)

    def charge(self, api: GitHub) -> None:
        self.check(api)
        self.require(
            not self.in_transport
            and self.io != self.local
            and self.paid < min(self.ceiling, api.request_limit),
            "bounded ordinary final request limit or meter use refused",
        )
        self.paid += 1

    @contextmanager
    def activate(self) -> Generator[None]:
        api = self.api
        self.require(
            api._ordinary_final is None and _live_ordinary_final(api) is None,
            "bounded ordinary meter cannot be nested",
        )
        previous = api.request_limit
        token = _ACTIVE_ORDINARY_FINAL.set(self)
        api._ordinary_final = self
        api.request_limit = self.ceiling
        try:
            self.check(api)
            yield
            self.check(api)
        finally:
            api.request_limit = previous
            api._ordinary_final = None
            _ACTIVE_ORDINARY_FINAL.reset(token)
            if api.requests != self.paid:
                # Preserve the accounted counter even when a callback corrupted it.
                api.requests = max(api.requests, self.paid)
                raise EligibilityError("bounded ordinary paid counter changed")


class GitHub:
    """Small fixed-origin, finite REST/GraphQL client; no candidate URLs or remotes."""

    def __init__(self, repository: str, token: str) -> None:
        if repository not in REPOSITORIES:
            raise EligibilityError("repository is outside the shared automation allowlist")
        self.repository = repository
        self.token = token
        self.requests = 0
        self.request_limit = 500
        self.deadline = time.monotonic() + 480
        self._socket_timeout_limit = MAX_API_SOCKET_SECONDS
        self._queue_reply_deadline: float | None = None
        self._receipt_service_budget: tuple[int, float] | None = None
        self._fresh_closure: str | None = None
        self._writer_contracts: dict[str, str] = {}
        self._writer_catalogs: dict[str, str] = {}
        self._ordinary_receipt_bases: dict[str, bool] = {}
        self._admission_receipt_bases: dict[tuple[str, str], bool] = {}
        self._candidate_archive: tuple[tuple[object, ...], dict[str, Any]] | None = None
        self._ordinary_objects: _OrdinaryObjects | None = None
        self._ordinary_final: _OrdinaryFinalMeter | None = None
        self._ordinary_stock: _OrdinaryStock | None = None
        self._retained_objects: _RetainedObjects | None = None
        self._retained_quote: ColdProof | None = None
        self._native_retained_reads_used = False
        self._scoped_reader_revision: str | None = None
        self._retained_content: dict[tuple[str, str, str], tuple[str, str, bytes]] | None = None
        self._retained_graph_proof: dict[tuple[str, str, str, str], str] | None = None
        self._retained_reader_digests: dict[tuple[str, str, str, str, str], bytes] | None = None
        self._scheduled_work: ScheduledWork | None = None
        self._retry_preparation_attempted = False

    def _charge_request(self) -> None:
        _check_stock_transport(self, _STOCK_TRANSPORT_VISIT)
        self.check_deadline()
        window = _live_ordinary_final(self)
        if window is not None:
            window.charge(self)
        elif self.requests >= self.request_limit:
            raise EligibilityError("GitHub metadata request/time budget exhausted")
        self.requests += 1

    def check_deadline(self) -> None:
        if time.monotonic() >= self.deadline:
            raise ProofDeadline("GitHub metadata request/time budget exhausted")

    def _timeout(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ProofDeadline("GitHub metadata request/time budget exhausted")
        return min(self._socket_timeout_limit, remaining)

    def _retry_post_timeout(self, window: _RetryPostWindow) -> float:
        timeout = min(
            self._timeout(),
            window.deadline - time.monotonic(),
            (window.expires_at - datetime.now(UTC)).total_seconds(),
        )
        if timeout <= 0:
            raise EligibilityError("scoped retry authorization expired before transport open")
        return timeout

    def _transport_error(self, error: Exception, timeout: float, message: str) -> EligibilityError:
        cause = error.reason if isinstance(error, URLError) else error
        if (
            isinstance(cause, TimeoutError)
            and timeout < MAX_API_SOCKET_SECONDS
            and time.monotonic() >= self.deadline
        ):
            return ClippedSocketTimeout(message)
        return EligibilityError(message)

    @contextmanager
    def proof_window(self, deadline: float) -> Generator[None]:
        previous = self.deadline
        self.deadline = min(previous, deadline)
        try:
            self.check_deadline()
            yield
            self.check_deadline()
        finally:
            self.deadline = previous

    @contextmanager
    def accounting_proof_window(self, deadline: float) -> Generator[None]:
        """Clip the live proof while retaining the outer service receipt reserve."""
        previous = self._receipt_service_budget
        if previous is None:
            self._receipt_service_budget = self.request_limit, self.deadline
        try:
            with self.proof_window(deadline):
                yield
        finally:
            self._receipt_service_budget = previous

    @contextmanager
    def classify_queue_reply(self, outer_deadline: float) -> Generator[None]:
        """Permit refusal checks on buffered replies to optional queue reads."""
        previous = self._queue_reply_deadline
        self._queue_reply_deadline = outer_deadline
        try:
            yield
        finally:
            self._queue_reply_deadline = previous

    def _check_reply_deadline(self) -> None:
        outer = self._queue_reply_deadline
        if outer is None or self.requests >= self.request_limit or time.monotonic() >= outer:
            self.check_deadline()

    @contextmanager
    def observation_budget(self) -> Generator[None]:
        """Leave capacity below the queue-first evaluation guard."""
        previous = self.request_limit, self.deadline
        self.request_limit = min(180, self.request_limit - 32)
        self.deadline = min(time.monotonic() + 120, self.deadline - 180)
        try:
            yield
        finally:
            self.request_limit, self.deadline = previous

    @contextmanager
    def receipt_budget(self, *, deadline: float | None = None) -> Generator[None]:
        """Keep receipt discovery inside its active deadline and reserve service work."""
        previous = self.request_limit, self.deadline
        service_requests, service_deadline = self._receipt_service_budget or previous
        self.request_limit = min(
            self.request_limit, self.requests + 12, service_requests - RECEIPT_SERVICE_REQUESTS
        )
        cut = min(self.deadline, time.monotonic() + 10, service_deadline - RECEIPT_SERVICE_SECONDS)
        self.deadline = cut if deadline is None else min(cut, deadline)
        try:
            self.check_deadline()
            yield
            self.check_deadline()
        finally:
            self.request_limit, self.deadline = previous

    @contextmanager
    def scheduled_budget(
        self, *, requests: int, seconds: int, ceiling: int, reserve_seconds: int
    ) -> Generator[None]:
        previous = self.request_limit, self.deadline, self._socket_timeout_limit
        self.request_limit = min(self.request_limit, self.requests + requests, ceiling)
        self.deadline = min(time.monotonic() + seconds, self.deadline - reserve_seconds)
        # Subtracting monotonic timestamps can round above the slice's duration.
        self._socket_timeout_limit = min(self._socket_timeout_limit, seconds)
        try:
            yield
        finally:
            self.request_limit, self.deadline, self._socket_timeout_limit = previous

    @contextmanager
    def scheduled_work(self) -> Generator[None]:
        """Track deferral without reducing the outer proof and receipt budgets."""
        previous = self._scheduled_work
        self._scheduled_work = ScheduledWork(self.request_limit, self.deadline)
        try:
            yield
        finally:
            self._scheduled_work = previous

    def defer_scheduled_work(self) -> None:
        if self._scheduled_work is not None:
            self._scheduled_work.deferred = True

    def check_scheduled_work(
        self,
        *,
        reserve_requests: int = 0,
        reserve_seconds: int = 0,
        state: dict[str, Any] | None = None,
    ) -> None:
        work = self._scheduled_work
        if work is not None and (
            work.deferred
            or self.requests >= work.request_limit - reserve_requests
            or time.monotonic() >= work.deadline - reserve_seconds
        ):
            raise ScheduledBudgetDeferred(state)

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        """Request one bounded GitHub JSON response, without automatic retries."""
        window = _live_ordinary_final(self)
        if window is None:
            return self._request(method, path, data)
        with window.read(self):
            window.require(
                method == "GET", "bounded ordinary final proof requires read-only requests"
            )
            return self._request(method, path, data)

    def _request(
        self,
        method: str,
        path: str,
        data: dict[str, Any] | None,
        *,
        preparation_dispatch: bool = False,
    ) -> object:
        if preparation_dispatch and (method != "POST" or path != _RETRY_PREPARATION_PATH):
            raise EligibilityError("retry preparation requires the fixed workflow dispatch route")
        immutable = _NATIVE_IMMUTABLE_REQUEST.get()
        if immutable is not None:
            immutable.check(self)
            if (
                method != "POST"
                or path != "/graphql"
                or immutable.opened
                or data is not immutable.payload
                or json.dumps(data).encode() != immutable.wire
            ):
                raise EligibilityError("native immutable read changed or was already opened")
            immutable.opened = True
        else:
            self._native_outbound_guard(method, path, data, consume=True)
        native = _NATIVE_RETAINED_READS.get()
        if native is None or native.pending is None or native.pending.payload is not data:
            native = None
        elif not native.pending.opened or method != "POST" or path != "/graphql":
            raise EligibilityError("native immutable lookup was not admitted by transport")
        objects = self._ordinary_objects
        batches = None if objects is None else objects.blob_batches
        strict_blob_reply = (
            method == "POST"
            and path == "/graphql"
            and data is not None
            and batches is not None
            and batches.request is data
        )
        profile = self._retained_quote
        if profile is not None:
            profile.request(method, path)
        retry = _RETAINED_RETRY_WINDOW.get()
        if retry is not None and retry.client is self and retry.path == path and method == "POST":
            retry.request_use.take()
        else:
            retry = None
        visit = self._ordinary_stock
        if visit is not None and method != "GET" and retry is None:
            visit.refuse_transport()
            raise EligibilityError("dedicated stock transport lacks an authorized POST")
        if visit is not None and retry is not None:
            visit.require_send_window(retry)
        self._charge_request()
        if not path.startswith("/") or path.startswith("//"):
            raise EligibilityError("GitHub API path must be relative to its fixed origin")
        request = Request(
            "https://api.github.com" + path,
            data=None if data is None else json.dumps(data).encode(),
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2026-03-10" if preparation_dispatch else "2022-11-28",
                "User-Agent": "boxferry-eligibility-v1",
                "Content-Type": "application/json",
            },
        )
        retry_observation = (
            _native_retry_observation(self) if preparation_dispatch or retry is not None else None
        )
        timeout = MAX_API_SOCKET_SECONDS
        try:
            window = self._ordinary_final
            with (
                _stock_transport(self),
                window.transport() if window is not None else nullcontext(),
            ):
                opener = build_opener(NoRedirect)
                timeout = self._timeout()
                open_request = opener.open
                if retry is not None:
                    self._retry_post_timeout(retry)
                    retry.authorize()
                    retained_timeout = retry.request_use.commit_retained(retry, request)
                    if retained_timeout is not None:
                        timeout = retained_timeout
                    else:
                        timeout = (
                            self._retry_post_timeout(retry)
                            if visit is None
                            else visit.commit_send(retry)
                        )
                if native is not None:
                    native.require_current(self)
                    if (
                        native.pending is None
                        or request.data != native.pending.wire
                        or not compare_digest(
                            request.get_header("Authorization", ""), f"Bearer {self.token}"
                        )
                    ):
                        raise EligibilityError(
                            "native immutable lookup wire bytes or bearer changed"
                        )
                if immutable is not None:
                    immutable.check(self)
                    if (
                        not immutable.opened
                        or request.data != immutable.wire
                        or not compare_digest(
                            request.get_header("Authorization", ""), f"Bearer {self.token}"
                        )
                    ):
                        raise EligibilityError("native immutable read changed before outbound")
                if retry_observation is not None:
                    if preparation_dispatch:
                        retry_observation.preparation_opened = True
                    elif retry is not None:
                        retry_observation.request_opened = True
                with open_request(request, timeout=timeout) as response:
                    if retry_observation is not None and retry is not None:
                        status = getattr(response, "status", None)
                        if type(status) is int:
                            retry_observation.request_reply = (
                                "accepted" if 200 <= status < 300 else "unconfirmed"
                            )
                    if preparation_dispatch and response.status != 200:
                        raise EligibilityError(
                            "retry preparation dispatch has no exact run response"
                        )
                    maximum = 4096 if preparation_dispatch else MAX_JSON_BYTES
                    raw = response.read(maximum + 1)
        except HTTPError as error:
            if (
                retry_observation is not None
                and retry is not None
                and retry_observation.request_opened
            ):
                retry_observation.request_reply = "unconfirmed"
            if error.code == 404:
                if profile is not None:
                    profile.missing(path)
                raise MissingResource("GitHub metadata resource is absent") from None
            # Only the exact read-only discovery query can recover on a later
            # schedule. This client still sends each POST at most once.
            if error.code == 503 and (
                method == "GET"
                or (
                    method == "POST"
                    and path == "/graphql"
                    and data is not None
                    and data.get("query") == _SCHEDULED_OPEN_PR_QUERY
                )
            ):
                raise ServiceUnavailable("GitHub metadata request failed with HTTP 503") from None
            raise EligibilityError(
                f"GitHub metadata request failed with HTTP {error.code}"
            ) from None
        except (OSError, HTTPException) as error:
            message = f"GitHub metadata transport failed: {type(error).__name__}"
            raise self._transport_error(error, timeout, message) from None
        self._check_reply_deadline()
        if len(raw) > maximum:
            raise EligibilityError("GitHub metadata response exceeds its size budget")
        if not raw:
            return None
        try:
            if (
                strict_blob_reply
                or preparation_dispatch
                or native is not None
                or immutable is not None
            ):
                from .recovery import unique_object

                result = json.loads(
                    raw.decode("utf-8"), cls=BoundedJSONDecoder, object_pairs_hook=unique_object
                )
            else:
                result = json.loads(raw, cls=BoundedJSONDecoder)
        except (ValueError, RecursionError):
            if self._queue_reply_deadline is not None:
                self._check_reply_deadline()
            raise EligibilityError("GitHub metadata response is not valid JSON") from None
        self._check_reply_deadline()
        if profile is not None:
            profile.result(path, result)
        return result

    def _native_outbound_guard(
        self, method: str, path: str, data: dict[str, Any] | None, *, consume: bool
    ) -> None:
        if self.repository != PRODUCER_REPOSITORY or method == "GET":
            return
        from .retry_selection import ProducerPolicy, source_policy

        if source_policy(self.repository) is not ProducerPolicy.NATIVE_PREFIX:
            return
        if method == "POST" and (
            re.fullmatch(rf"/repos/{PRODUCER_REPOSITORY}/statuses/[0-9a-f]{{40}}", path)
            or (
                path == "/graphql"
                and data is not None
                and data.get("query") in (_SCHEDULED_OPEN_PR_QUERY, _QUEUE_ENTRIES_QUERY)
            )
        ):
            return
        timeline = _NATIVE_TIMELINE_READ.get()
        if (
            method == "POST"
            and path == "/graphql"
            and timeline is not None
            and timeline.active
            and timeline.api is self
            and timeline.work is self._scheduled_work
            and timeline.owner == (os.getpid(), get_ident())
            and time.monotonic() < timeline.deadline
            and type(data) is dict
            and data.keys() == {"query", "variables"}
            and data["query"] == _NATIVE_TIMELINE_QUERY
            and type(variables := data["variables"]) is dict
            and variables.keys() == {"number"}
            and type(number := variables["number"]) is int
            and number == timeline.number
        ):
            self.check_scheduled_work()
            return
        if (
            consume
            and method == "POST"
            and path == "/graphql"
            and _authorize_native_blob_request(self, method, path, data)
        ):
            return
        effect = _NATIVE_EFFECT_REQUEST.get()
        retry = _RETAINED_RETRY_WINDOW.get()
        if (
            method == "POST"
            and effect is not None
            and (
                path == _RETRY_PREPARATION_PATH
                or (retry is not None and retry.client is self and retry.path == path)
            )
            and effect.permits(self, path, data, consume=consume)
        ):
            return
        raise EligibilityError("native listener has no protected outbound effect authorization")

    def get(self, suffix: str) -> dict[str, Any]:
        value = self.request("GET", f"/repos/{self.repository}" + (f"/{suffix}" if suffix else ""))
        if not isinstance(value, dict):
            raise EligibilityError("GitHub metadata response must be an object")
        return value

    def items(self, suffix: str) -> list[dict[str, Any]]:
        value = self.request("GET", f"/repos/{self.repository}" + (f"/{suffix}" if suffix else ""))
        if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
            raise EligibilityError("GitHub metadata response must be an object list")
        return value

    def post(self, suffix: str, data: dict[str, Any]) -> object:
        return self.request("POST", f"/repos/{self.repository}/{suffix}", data)

    def _dispatch_retry_preparation(
        self,
        proposal: bytes,
        *,
        caller: str,
        implementation: str,
        deadline: float,
        reserve_requests: int,
        source_proof: NativeSourceProof | None = None,
    ) -> int:
        """Start the fixed preparation workflow once for an already qualified visit.

        The caller owns protected appointment, original proof and the full remaining
        quote. A returned run ID is provenance input, never a permit to retry.
        """
        from .recovery import RETRY_PREFIX_SOURCE_REQUESTS, retry_prefix_reader_closure

        data = _retry_preparation_input(proposal)
        self._native_outbound_guard("POST", _RETRY_PREPARATION_PATH, data, consume=False)
        work = self._scheduled_work
        if (
            self.repository != PRODUCER_REPOSITORY
            or work is None
            or self._ordinary_stock is not None
            or _live_ordinary_final(self) is not None
            or _RETAINED_RETRY_WINDOW.get() is not None
            or self._queue_reply_deadline is not None
            or self._receipt_service_budget is not None
            or self._retained_quote is not None
            or type(proposal) is not bytes
            or not 1 <= len(proposal) <= 4096
            or type(reserve_requests) is not int
            or reserve_requests < 1
            or type(deadline) is not float
            or not math.isfinite(deadline)
        ):
            raise EligibilityError("retry preparation requires a bounded producer visit")
        with _RETRY_PREPARATION_LOCK:
            if self._retry_preparation_attempted:
                raise EligibilityError("retry preparation was already attempted by this visit")
            self._retry_preparation_attempted = True
        own_requests = (RETRY_PREFIX_SOURCE_REQUESTS if source_proof is None else 1) + 1
        ceiling = min(self.request_limit, work.request_limit - RECEIPT_SERVICE_REQUESTS)
        if work.deferred or self.requests + own_requests + reserve_requests > ceiling:
            raise ScheduledBudgetDeferred()
        with self.proof_window(min(deadline, work.deadline - RECEIPT_SERVICE_SECONDS)):
            if source_proof is None:
                retry_prefix_reader_closure(self, implementation, caller)
            else:
                retry_prefix_reader_closure(self, implementation, caller, source_proof=source_proof)
            result = self._request(
                "POST",
                _RETRY_PREPARATION_PATH,
                data,
                preparation_dispatch=True,
            )
            if not isinstance(result, dict) or set(result) != {
                "workflow_run_id",
                "run_url",
                "html_url",
            }:
                raise EligibilityError("retry preparation dispatch has an ambiguous run response")
            run = result["workflow_run_id"]
            if type(run) is not int or not 1 <= run < 10**20:
                raise EligibilityError("retry preparation dispatch lacks a numeric run identity")
            suffix = f"/{PRODUCER_REPOSITORY}/actions/runs/{run}"
            if (
                result["run_url"] != "https://api.github.com/repos" + suffix
                or result["html_url"] != "https://github.com" + suffix
            ):
                raise EligibilityError("retry preparation dispatch names a different run")
            return run

    def scoped_retry_post(
        self, original_run: int, authorize: Callable[[], None], /
    ) -> Callable[[datetime], object]:
        """Bind one failed-jobs POST to a local authorization and this client."""
        if not callable(authorize):
            raise EligibilityError("scoped failed-jobs POST requires local authorization")
        use = _RetryPostUse()

        def post(expires_at: datetime) -> object:
            use.take()
            if expires_at.tzinfo is not UTC:
                raise EligibilityError("scoped failed-jobs POST requires a UTC expiry")
            return self._post_failed_jobs(original_run, expires_at, authorize)

        return post

    def _post_failed_jobs(
        self, original_run: int, expires_at: datetime, authorize: Callable[[], None]
    ) -> object:
        if _RETAINED_RETRY_WINDOW.get() is not None:
            raise EligibilityError("nested scoped failed-jobs POST is unavailable")
        endpoint = f"actions/runs/{original_run}/rerun-failed-jobs"
        deadline = min(
            self.deadline, time.monotonic() + (expires_at - datetime.now(UTC)).total_seconds()
        )
        authorized = False

        def authorize_locally() -> None:
            nonlocal authorized
            if authorize() is not None:
                raise EligibilityError("scoped failed-jobs POST received an invalid local decision")
            authorized = True

        window = _RetryPostWindow(
            self,
            f"/repos/{self.repository}/{endpoint}",
            expires_at,
            deadline,
            authorize_locally,
        )
        token = _RETAINED_RETRY_WINDOW.set(window)
        try:
            result = self.post(endpoint, {})
            if not authorized:
                raise EligibilityError("scoped failed-jobs POST did not reach local authorization")
            return result
        finally:
            try:
                window.request_use.close()
            finally:
                _RETAINED_RETRY_WINDOW.reset(token)

    def artifact(self, artifact_id: int) -> bytes:
        """Follow a trusted API's HTTPS signed URL without forwarding any token."""
        return self._download(
            f"actions/artifacts/{artifact_id}/zip", MAX_STATE_BYTES + 65536, "trusted artifact"
        )

    def step_log(self, job_id: int, step: int) -> bytes:
        """Acquire one bounded fixed provider step, using the same request ledger."""
        return self._download(
            f"actions/jobs/{job_id}/steps/{step}/logs", 128 * 1024, "trusted step log"
        )

    def _download(self, endpoint: str, maximum: int, resource: str) -> bytes:
        window = _live_ordinary_final(self)
        if window is None:
            return self._read_download(endpoint, maximum, resource)
        with window.read(self):
            return self._read_download(endpoint, maximum, resource)

    def _read_download(self, endpoint: str, maximum: int, resource: str) -> bytes:
        def read(request: Request) -> bytes:
            timeout = MAX_API_SOCKET_SECONDS
            try:
                window = self._ordinary_final
                with (
                    _stock_transport(self),
                    window.transport() if window is not None else nullcontext(),
                ):
                    opener = build_opener(NoRedirect)
                    timeout = self._timeout()
                    with opener.open(request, timeout=timeout) as response:
                        return response.read(maximum + 1)
            except HTTPError:
                raise
            except (OSError, HTTPException) as error:
                raise self._transport_error(
                    error, timeout, f"{resource} download transport failed"
                ) from None

        if self._retained_quote is not None:
            self._retained_quote.request("GET", f"/repos/{self.repository}/{endpoint}")
        self._charge_request()
        request = Request(
            f"https://api.github.com/repos/{self.repository}/{endpoint}",
            headers={
                "Authorization": f"Bearer {self.token}",
                "User-Agent": "boxferry-eligibility-v1",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            raw = read(request)
        except HTTPError as error:
            if error.code == 503 and endpoint.startswith("actions/artifacts/"):
                raise ServiceUnavailable("trusted artifact download failed with HTTP 503") from None
            if error.code not in {301, 302, 303, 307, 308}:
                raise EligibilityError(
                    f"{resource} download failed with HTTP {error.code}"
                ) from None
            location = error.headers.get("Location", "")
            try:
                parsed = urlparse(location)
            except ValueError:
                raise EligibilityError(f"{resource} redirect is not a safe HTTPS URL") from None
            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username
                or parsed.password
            ):
                raise EligibilityError(f"{resource} redirect is not a safe HTTPS URL") from None
            if self._retained_quote is not None:
                self._retained_quote.redirect(f"/repos/{self.repository}/{endpoint}")
            self._charge_request()
            try:
                # Deliberately a fresh request: no Authorization header crosses origins.
                raw = read(Request(location))
            except HTTPError as download_error:
                if download_error.code == 503 and endpoint.startswith("actions/artifacts/"):
                    raise ServiceUnavailable(
                        "trusted artifact download failed with HTTP 503"
                    ) from None
                raise EligibilityError(f"{resource} download transport failed") from None
        self.check_deadline()
        if len(raw) > maximum:
            label = "archive" if resource == "trusted artifact" else "data"
            raise EligibilityError(f"{resource} {label} exceeds its size budget")
        return raw


def workflow_file(repository: str) -> str:
    return (
        ".github/workflows/check.yml"
        if repository.endswith("/docker-lens")
        else ".github/workflows/ci.yml"
    )


def service_revision(run: dict[str, Any]) -> str | None:
    """Derive the exact canonical shared source from GitHub-owned run metadata."""
    references = run.get("referenced_workflows")
    if not isinstance(references, list):
        return None
    prefix = f"{SHARED_WORKFLOW_PATH}@"
    sources: set[str] = set()
    for item in references:
        if not isinstance(item, dict):
            return None
        path = item.get("path")
        if not isinstance(path, str) or not path.startswith(prefix):
            continue
        source = path.removeprefix(prefix)
        if not SHA.fullmatch(source) or item.get("sha") != source:
            return None
        sources.add(source)
    return next(iter(sources)) if len(sources) == 1 else None


@dataclass
class _InitialAncestryProofs:
    api: GitHub
    pairs: set[tuple[str, str]] = field(default_factory=set)
    token: Token[_InitialAncestryProofs | None] | None = None


_INITIAL_ANCESTRY: ContextVar[_InitialAncestryProofs | None] = ContextVar(
    "initial_eligibility_ancestry", default=None
)


@contextmanager
def _initial_ancestry_proofs(api: GitHub) -> Generator[None]:
    proofs = _InitialAncestryProofs(api)
    proofs.token = _INITIAL_ANCESTRY.set(proofs)
    try:
        yield
    finally:
        token = proofs.token
        proofs.token = None
        proofs.pairs.clear()
        assert token is not None
        _INITIAL_ANCESTRY.reset(token)


def _owned_initial_ancestry_proofs(api: GitHub) -> _InitialAncestryProofs | None:
    proofs = _INITIAL_ANCESTRY.get()
    if proofs is None or proofs.api is not api:
        return None
    token = proofs.token
    if token is None:
        return None
    try:
        _INITIAL_ANCESTRY.reset(token)
    except (ValueError, RuntimeError):
        # A copy cannot reset the owner's token, even while the owner rotates it.
        return None
    proofs.token = _INITIAL_ANCESTRY.set(proofs)
    return proofs


def source_ancestor(api: GitHub, source: str, implementation: str) -> bool:
    """Prove historical shared source ancestry in BoxFerry, never the consumer."""
    if not SHA.fullmatch(source) or not SHA.fullmatch(implementation):
        return False
    if source == implementation:
        return True
    proofs = _owned_initial_ancestry_proofs(api)
    pair = source, implementation
    if proofs is not None and pair in proofs.pairs:
        api.check_deadline()
        return True
    cost = _ACTIVE_CALLBACK_COST.get()
    before = None
    started = None
    timely_elapsed = None
    if cost is not None and cost.api is api and cost.valid:
        try:
            before = api.requests
            if type(before) is not int:
                raise ValueError("invalid ancestry counter")
            if cost.restore_positive_pairs is not None:
                started = time.monotonic()
        except Exception:
            cost.valid = False
    try:
        comparison = api.request(
            "GET", f"/repos/Strukturpiloten/boxferry/compare/{source}...{implementation}"
        )
    finally:
        if before is not None and cost is not None and cost.valid:
            try:
                finished = time.monotonic() if started is not None else None
                after = api.requests
                if type(after) is not int or after - before not in (0, 1):
                    raise ValueError("invalid ancestry charge")
                cost.ancestry_requests += after - before
                if started is not None and finished is not None and after != before:
                    elapsed = finished - started
                    if not math.isfinite(elapsed) or elapsed < 0:
                        raise ValueError("invalid ancestry duration")
                    cost.restore_ancestry_elapsed += elapsed
                    if finished < api.deadline:
                        timely_elapsed = elapsed
            except Exception:
                cost.valid = False
    if not isinstance(comparison, dict):
        return False
    merge_base = comparison.get("merge_base_commit")
    status = comparison.get("status")
    is_ancestor = (
        status == "ahead" and isinstance(merge_base, dict) and merge_base.get("sha") == source
    )
    if is_ancestor and proofs is not None and proofs.token is not None:
        api.check_deadline()
        # The initial observation page considers at most 30 distinct runs.
        if len(proofs.pairs) < 30:
            proofs.pairs.add(pair)
    if is_ancestor and timely_elapsed is not None and cost is not None:
        try:
            cost.record_restore_positive((source, implementation), timely_elapsed)
        except Exception:
            cost.valid = False
    return is_ancestor


def trusted_run(
    api: GitHub,
    run: dict[str, Any],
    implementation: str,
    default_branch: str,
    *,
    allow_ancestor_observations: bool = False,
    require_success: bool = True,
    verified_heads: set[str] | None = None,
) -> bool:
    """Validate the default-branch consumer and exact canonical shared source."""
    event = run.get("event")
    repository = run.get("repository")
    if (
        not isinstance(repository, dict)
        or repository.get("full_name") != api.repository
        or not isinstance(event, str)
        or event not in ALLOWED_EVENTS
        or run.get("path") != WORKFLOW_PATH
        or run.get("head_branch") != default_branch
        or (
            require_success
            and (run.get("conclusion"), run.get("status")) != ("success", "completed")
        )
    ):
        return False
    source = service_revision(run)
    if source is None or (
        source != implementation
        and (not allow_ancestor_observations or not source_ancestor(api, source, implementation))
    ):
        return False
    head = run.get("head_sha")
    if not isinstance(head, str) or not SHA.fullmatch(head):
        return False
    if verified_heads is not None and head in verified_heads:
        return True
    comparison = api.get(f"compare/{head}...{quote(default_branch, safe='')}")
    # Historical main commits remain trusted after normal main advancement.
    status = comparison.get("status")
    if not isinstance(status, str) or status not in {"ahead", "identical"}:
        return False
    if verified_heads is not None:
        verified_heads.add(head)
    return True


class _StateArchiveJSONDecoder(BoundedJSONDecoder):
    # Leave room for the archive reader's call stack on Python 3.13.
    max_depth = 960


def decode_artifact(raw: bytes) -> dict[str, Any]:
    """Read exactly one bounded JSON file without extracting archive paths."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = archive.infolist()
            if len(members) != 1 or members[0].filename != STATE_FILE:
                raise EligibilityError("trusted artifact has unexpected archive members")
            member = members[0]
            if member.file_size > MAX_STATE_BYTES or member.flag_bits & 1:
                raise EligibilityError("trusted artifact is oversized or encrypted")
            if member.compress_type not in (
                zipfile.ZIP_STORED,
                zipfile.ZIP_DEFLATED,
                zipfile.ZIP_BZIP2,
                zipfile.ZIP_LZMA,
            ):
                raise EligibilityError(
                    "trusted artifact uses unsupported compression or ZIP features"
                )
            content = archive.read(member)
    except NotImplementedError as error:
        raise EligibilityError(
            "trusted artifact uses unsupported compression or ZIP features"
        ) from error
    except (OSError, zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError) as error:
        raise EligibilityError("trusted artifact cannot be decoded") from error
    try:
        value = json.loads(content, cls=_StateArchiveJSONDecoder)
    except RecursionError as error:
        raise EligibilityError("trusted artifact JSON exceeds supported nesting depth") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EligibilityError("trusted artifact JSON cannot be decoded") from error
    if not isinstance(value, dict):
        raise EligibilityError("trusted artifact JSON is not an object")
    return value


class _PublisherMismatch(IntFlag):
    SEEN = auto()
    CREATED_AT = auto()
    UPDATED_AT = auto()


@dataclass
class ReceiptObservation:
    """Display-only observation from an existing, bounded receipt lookup."""

    outcome: str = "unknown"
    _publisher_mismatch: _PublisherMismatch | None = None
    _timed_out: bool = False

    def _record_publisher_mismatch(self, latest: dict[str, Any], exact: dict[str, Any]) -> None:
        mismatch = self._publisher_mismatch
        if mismatch is None or (exact.get("status"), exact.get("conclusion")) != (
            "completed",
            "success",
        ):
            return
        mismatch |= _PublisherMismatch.SEEN
        for name, label in (
            ("created_at", _PublisherMismatch.CREATED_AT),
            ("updated_at", _PublisherMismatch.UPDATED_AT),
        ):
            first, second = latest.get(name), exact.get(name)
            if (
                type(first) is str
                and type(second) is str
                and max(len(first), len(second)) <= 64
                and first != second
            ):
                mismatch |= label
        self._publisher_mismatch = mismatch


def complete_artifact_inventory(listing: dict[str, Any]) -> list[dict[str, Any]]:
    entries = listing.get("artifacts")
    if (
        not isinstance(entries, list)
        or type(listing.get("total_count")) is not int
        or listing["total_count"] != len(entries)
        or len(entries) > 100
    ):
        raise EligibilityError("receipt artifact listing is incomplete")
    identifiers: set[int] = set()
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("name"), str)
            or not entry["name"]
            or type(entry.get("id")) is not int
            or entry["id"] < 1
            or entry["id"] in identifiers
        ):
            raise EligibilityError("receipt artifact listing has ambiguous identities")
        identifiers.add(entry["id"])
    return entries


def state_artifact_entry(
    artifacts: dict[str, Any],
    *,
    require_explicit_live_artifact: bool,
    observation: ReceiptObservation | None = None,
) -> dict[str, Any]:
    entries = (
        complete_artifact_inventory(artifacts)
        if require_explicit_live_artifact
        else artifacts.get("artifacts", [])
    )
    matches = [item for item in entries if item.get("name") == ARTIFACT_NAME]
    if len(matches) != 1 or matches[0].get("expired"):
        if observation is not None and len(matches) == 1 and matches[0].get("expired") is True:
            observation.outcome = "expired"
        raise EligibilityError("trusted service run has no unique live state artifact")
    if require_explicit_live_artifact and matches[0].get("expired") is not False:
        raise EligibilityError(
            "merged queue receipt artifact lacks explicit current expiry evidence"
        )
    item = matches[0]
    if (
        type(item.get("id")) is not int
        or item["id"] < 1
        or type(item.get("size_in_bytes")) is not int
        or not 0 <= item["size_in_bytes"] <= MAX_STATE_BYTES
    ):
        raise EligibilityError("trusted state artifact metadata exceeds its bounds")
    return item


def run_artifact(
    api: GitHub,
    run_id: int,
    *,
    require_explicit_live_artifact: bool = False,
    expected_digest: str | None = None,
    require_digest: bool = False,
    verify_reported_digest: bool = False,
    accounting_owner_run: dict[str, Any] | None = None,
    inventory: dict[str, Any] | None = None,
    observation: ReceiptObservation | None = None,
    observe_verified_metadata: Callable[[dict[str, Any]], None] | None = None,
    _observe_authenticated_bytes: Callable[[bytes], None] | None = None,
) -> dict[str, Any]:
    artifacts = (
        inventory
        if inventory is not None
        else api.get(f"actions/runs/{run_id}/artifacts?per_page=100")
    )
    item = state_artifact_entry(
        artifacts,
        require_explicit_live_artifact=require_explicit_live_artifact,
        observation=observation,
    )
    if observe_verified_metadata is not None and item["size_in_bytes"] <= 0:
        raise EligibilityError("authenticated archive metadata requires a positive size")
    raw = api.artifact(item["id"])
    digest = None
    if (
        require_digest
        or observe_verified_metadata is not None
        or _observe_authenticated_bytes is not None
        or expected_digest is not None
        or (verify_reported_digest and "digest" in item)
    ):
        digest = hashlib.sha256(raw).hexdigest()
        if item.get("digest") != f"sha256:{digest}" or (
            expected_digest is not None and digest != expected_digest
        ):
            raise EligibilityError(
                "checkpoint artifact bytes do not match its authenticated digest"
            )
    if observe_verified_metadata is not None:
        observe_verified_metadata(item)
    state = decode_artifact(raw)
    frontier = state.get("recovery_frontier")
    if (
        accounting_owner_run is not None
        and isinstance(frontier, dict)
        and "accounting_observer" in frontier
    ):
        if not require_explicit_live_artifact:
            complete_artifact_inventory(artifacts)
        digest = digest or hashlib.sha256(raw).hexdigest()
        if (
            item.get("expired") is not False
            or item.get("digest") != f"sha256:{digest}"
            or not observation_archive_owner(accounting_owner_run, item)
        ):
            raise UnboundAccountingArchive(
                "enrolled observation lacks its exact authenticated archive owner"
            )
    api.check_deadline()
    if _observe_authenticated_bytes is not None:
        _observe_authenticated_bytes(raw)
    return state


@dataclass
class ObservationHistory:
    # None means a complete bounded read. An empty list means the gap has no
    # exact run ID, such as a prior-success listing that could not be read.
    gaps: list[int] | None = None
    unidentified_gap: bool = False
    unavailable: str | None = None
    verified: set[int] = field(default_factory=set)
    retained_gaps: set[int] = field(default_factory=set)
    writers: dict[int, dict[str, Any]] = field(default_factory=dict)
    carried_gaps: set[int] = field(default_factory=set)
    completed: dict[int, dict[str, Any]] = field(default_factory=dict)
    deferred_successes: set[int] = field(default_factory=set)
    unbound_accounting: set[int] = field(default_factory=set)
    prior_expected: bool = False
    overflow: bool = False
    metadata_since: datetime | None = None
    metadata_through: datetime | None = None
    metadata_coverage: MetadataCoverage | None = None

    native_observation_root: str | None = None
    native_observation_verified_root: str | None = None
    native_observation_interrupted: str | None = None
    native_retained_locator: dict[str, Any] | None = None
    native_retained_retired: set[int] = field(default_factory=set)
    native_retained_conflict: bool = False

    def observe_native_retained(self, state: dict[str, Any]) -> None:
        """Keep a single inert S locator from a verified exact publisher archive."""
        if self.native_retained_conflict:
            return
        try:
            carried = decode_native_retained_locator(state)
        except EligibilityError:
            self.native_retained_locator = None
            self.native_retained_conflict = True
            return
        if SCOPED_RETAINED_OBSERVATION in state:
            observation = decode_scoped_observation(state)
            binding = observation["binding"]
            if observation["stage"] == "preparation":
                publisher = observation["publisher"]
                carried = {
                    "implementation": publisher["implementation"],
                    "run": publisher["run"],
                    "attempt": publisher["attempt"],
                    "pr": binding["birth"]["pr"],
                    "original": binding["birth"]["run"],
                    "target": binding["target"],
                }
            elif type(preparation := state.get("native_retained_preparation_run")) is int:
                self.native_retained_retired.add(preparation)
                if (
                    self.native_retained_locator is not None
                    and self.native_retained_locator["run"] == preparation
                ):
                    self.native_retained_locator = None
                if carried is not None and carried["run"] == preparation:
                    carried = None
        if carried is None or carried["run"] in self.native_retained_retired:
            return
        previous = self.native_retained_locator
        if previous is None or carried["run"] > previous["run"]:
            self.native_retained_locator = dict(carried)
        elif carried["run"] == previous["run"] and carried != previous:
            self.native_retained_locator = None
            self.native_retained_conflict = True

    def retain_metadata_interval(self, since: datetime, through: datetime) -> None:
        self.metadata_since = (
            since if self.metadata_since is None else min(since, self.metadata_since)
        )
        self.metadata_through = (
            through if self.metadata_through is None else max(through, self.metadata_through)
        )

    def remember_metadata_coverage(self, proof: MetadataCoverage) -> None:
        prior = self.metadata_coverage
        if prior is not None and proof.since <= prior.through and prior.since <= proof.through:
            proof = MetadataCoverage(
                min(prior.since, proof.since), max(prior.through, proof.through)
            )
        if prior is None or proof.through >= prior.through:
            self.metadata_coverage = proof

    def read_metadata_frontier(self, frontier: dict[str, Any]) -> None:
        if "observation_metadata_since" in frontier:
            since = utc(frontier["observation_metadata_since"])
            observed = utc(frontier["service_created_at"])
            through = utc(
                frontier.get("observation_metadata_through", frontier["service_created_at"])
            )
            proof = self.metadata_coverage
            # Only a later authenticated observation can supersede an older
            # obligation. Equal creation timestamps can belong to distinct actors.
            if proof is None or proof.through <= observed or not proof.covers(since, through):
                self.retain_metadata_interval(since, through)
        proof = MetadataCoverage.from_frontier(frontier)
        if proof is not None:
            self.remember_metadata_coverage(proof)

    def cover_metadata_interval(self, proof: MetadataCoverage, through: datetime) -> None:
        """Clear the obligation only with evidence from this completed read."""
        self.remember_metadata_coverage(proof)
        if (
            self.metadata_since is not None
            and self.metadata_through is not None
            and proof.covers(self.metadata_since, max(through, self.metadata_through))
        ):
            self.metadata_since = self.metadata_through = None

    def record_gaps(
        self, identifiers: set[int], *, incomplete: bool, priority: set[int] | None = None
    ) -> None:
        self.overflow |= len(identifiers) > MAX_OBSERVATION_GAPS
        self.gaps = None
        if incomplete or self.overflow:
            preferred = sorted(identifiers & priority) if priority else []
            others = sorted(identifiers - priority) if priority else sorted(identifiers)
            self.gaps = sorted((preferred + others)[:MAX_OBSERVATION_GAPS])

    def write_metadata_coverage(self, frontier: dict[str, Any]) -> None:
        proof = self.metadata_coverage
        if proof is not None and proof.through <= utc(frontier["service_created_at"]):
            frontier["observation_metadata_coverage"] = {
                "since": proof.since.isoformat(),
                "through": proof.through.isoformat(),
            }

    def write_gaps(self, frontier: dict[str, Any]) -> None:
        self.write_metadata_coverage(frontier)
        if self.gaps is not None or self.metadata_since is not None:
            frontier["observation_gaps"] = self.gaps or []
        if self.metadata_since is not None:
            through = utc(frontier["service_created_at"])
            frontier["observation_metadata_since"] = min(self.metadata_since, through).isoformat()
            if self.metadata_through is not None and self.metadata_through > through:
                frontier["observation_metadata_through"] = self.metadata_through.isoformat()
        if self.overflow:
            frontier["observation_gap_overflow"] = True


def observation_archive_owner(run: dict[str, Any], artifact: dict[str, Any]) -> bool:
    """Bind the unique validated archive's provider owner to the exact run."""
    repository = run.get("repository")
    head_repository = run.get("head_repository")
    repository_id = repository.get("id") if isinstance(repository, dict) else None
    if (
        type(repository_id) is not int
        or repository_id < 1
        or not isinstance(head_repository, dict)
        or type(head_repository.get("id")) is not int
        or head_repository["id"] != repository_id
    ):
        return False
    owner = artifact.get("workflow_run")
    return (
        isinstance(owner, dict)
        and all(
            type(owner.get(key)) is int for key in ("id", "repository_id", "head_repository_id")
        )
        and owner["id"] == run["id"]
        and owner["repository_id"] == owner["head_repository_id"] == repository_id
        and owner.get("head_branch") == run["head_branch"]
        and owner.get("head_sha") == run["head_sha"]
    )


def previous_run_state(
    api: GitHub,
    run_id: int,
    implementation: str,
    default_branch: str,
    now: datetime,
    *,
    history: ObservationHistory | None,
    run: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    require_exact_history = history is not None
    if run is None:
        run = api.get(f"actions/runs/{run_id}")
    source = service_revision(run)
    if (
        type(run.get("id")) is not int
        or run["id"] != run_id
        or source is None
        or not trusted_run(
            api, run, implementation, default_branch, allow_ancestor_observations=True
        )
    ):
        if require_exact_history:
            raise EligibilityError("prior observation has no exact trusted run identity")
        return None
    inventory = (
        api.get(f"actions/runs/{run_id}/artifacts?per_page=100") if require_exact_history else None
    )
    state = validate_state(
        run_artifact(
            api,
            run_id,
            require_explicit_live_artifact=require_exact_history,
            verify_reported_digest=require_exact_history,
            accounting_owner_run=run,
            inventory=inventory,
        ),
        repository=api.repository,
        run_id=run_id,
        implementation=source,
        now=now,
    )
    api.check_deadline()
    if (
        require_exact_history or "accounting_observer" in (state.get("recovery_frontier") or {})
    ) and run.get("created_at") is not None:
        state["run_created_at"] = utc(run["created_at"]).isoformat()
    exact_attempt = (
        type(run.get("run_attempt")) is int and run["run_attempt"] == state.get("run_attempt") == 1
    )
    if history is not None and exact_attempt and "run_created_at" in state:
        history.writers[run_id] = run
    frontier = state.get("recovery_frontier") or {}
    if "accounting_observer" in frontier and (
        not exact_attempt
        or "run_created_at" not in state
        or frontier.get("service_created_at") != state["run_created_at"]
    ):
        raise UnboundAccountingArchive(
            "enrolled observation does not bind its exact attempt and creation"
        )
    if (
        history is not None
        and exact_attempt
        and "run_created_at" in state
        and frontier.get("service_created_at") == state["run_created_at"]
        and run_id not in frontier.get("observation_gaps", [])
        and not (
            "accounting_observer" in frontier
            and {"run_id": run_id, "run_attempt": 1} in frontier.get("pending", [])
        )
        and inventory is not None
        and observation_archive_owner(
            run, state_artifact_entry(inventory, require_explicit_live_artifact=True)
        )
    ):
        history.completed[run_id] = run
        marker = state.get(
            NATIVE_OBSERVATION_ROOT,
            state.get(NATIVE_OBSERVATION_INTERRUPTED, state.get(NATIVE_OBSERVATION_DEFERRED)),
        )
        if marker is not None and history.native_observation_interrupted is None:
            history.native_observation_interrupted = marker
        if source == implementation and api.repository == PRODUCER_REPOSITORY:
            from .retry_selection import ProducerPolicy, source_policy

            if source_policy(api.repository) is ProducerPolicy.NATIVE_PREFIX:
                history.observe_native_retained(state)
    if require_exact_history and (
        not exact_attempt or frontier.get("service_created_at") != state.get("run_created_at")
    ):
        frontier.pop("observation_metadata_coverage", None)
    if source == implementation and (exact_attempt or not require_exact_history):
        return state
    # Import verified facts across pins, never the older reader's reports or
    # authority. Legacy ambiguous attempts only supply age observations.
    carried_frontier = {
        key: item
        for key, item in frontier.items()
        if exact_attempt
        and key
        in (
            "fence",
            "legacy_fence",
            "cutover",
            "pending",
            "predecessor_run_id",
            "cutover_terminal",
            "cutover_refused",
            "accounting_observer",
            "pending_overflow",
            "observation_gaps",
            "observation_gap_overflow",
            "observation_metadata_since",
            "observation_metadata_through",
            "observation_metadata_coverage",
            "service_created_at",
        )
    }
    if require_exact_history and not exact_attempt:
        carried_frontier["observation_gaps"] = [run_id]
        if "observation_metadata_since" in frontier:
            for key in (
                "observation_metadata_since",
                "observation_metadata_through",
                "service_created_at",
            ):
                if key in frontier:
                    carried_frontier[key] = frontier[key]
        if frontier.get("observation_gap_overflow") is True:
            carried_frontier["observation_gap_overflow"] = True
    return {
        "run_id": run_id,
        "implementation_revision": source,
        "dependency_state": {
            "schema_version": 1,
            "first_seen": dict(state["dependency_state"]["first_seen"]),
        },
        "reports": {},
        "reruns": state["reruns"] if exact_attempt else {},
        "ordinary_subjects": state.get("ordinary_subjects", {}) if exact_attempt else {},
        "recoveries": {
            key: entry
            for key, entry in state.get("recoveries", {}).items()
            if exact_attempt and entry["phase"] != "prepared"
        },
        "recovery_frontier": carried_frontier,
        "scan_cursor": 0,
        "observations_migrated": True,
        "run_created_at": state.get("run_created_at"),
    }


def previous_state(
    api: GitHub,
    implementation: str,
    default_branch: str,
    now: datetime,
    *,
    history: ObservationHistory | None = None,
) -> dict[str, Any] | None:
    """Restore trusted snapshots and reconcile incomplete observer visits within one page."""
    from .recovery import RecoveryRefused, merge_observation_evidence

    uncertain = False
    page_ids: set[int] = set()
    try:
        listing = api.get(
            "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
        )
        runs = listing.get("workflow_runs")
        if not isinstance(runs, list):
            raise EligibilityError("prior observation list is malformed")
        if history is not None:
            count = listing.get("total_count")
            identities = [row.get("id") for row in runs[:30] if isinstance(row, dict)]
            page_ids = {
                identifier
                for identifier in identities
                if type(identifier) is int and identifier > 0
            }
            uncertain = (
                type(count) is not int
                or count < 0
                or len(runs) != min(count, 30)
                or (not runs and history.prior_expected)
                or len(identities) != len(runs)
                or len(page_ids) != len(identities)
            )
    except EligibilityError as error:
        if history is None:
            if isinstance(error, MissingResource):
                return None
            raise
        history.gaps = []
        history.unidentified_gap = True
        if isinstance(error, ServiceUnavailable):
            history.unavailable = str(error)
        return None

    selected = None
    unread: set[int] = set()
    carried: set[int] = set()
    visited: set[int] = set()
    baseline = False
    for summary in runs[:30]:
        run_id = summary.get("id") if isinstance(summary, dict) else None
        if type(run_id) is not int or run_id < 1 or run_id in visited:
            uncertain = True
            continue
        visited.add(run_id)
        try:
            state = previous_run_state(
                api,
                run_id,
                implementation,
                default_branch,
                now,
                history=history,
            )
        except EligibilityError as error:
            if history is not None:
                unread.add(run_id)
                if isinstance(error, UnboundAccountingArchive):
                    history.unbound_accounting.add(run_id)
                if isinstance(error, ServiceUnavailable):
                    history.unavailable = str(error)
            continue
        if state is None:
            continue
        if history is None:
            return state
        frontier = state.get("recovery_frontier") or {}
        history.overflow |= frontier.get("observation_gap_overflow") is True
        history.read_metadata_frontier(frontier)
        if selected is None:
            selected = state
        else:
            try:
                selected = merge_observation_evidence(selected, state)
                history.overflow |= (selected.get("recovery_frontier") or {}).get(
                    "pending_overflow"
                ) is not None
            except RecoveryRefused:
                history.completed.pop(run_id, None)
                unread.add(run_id)
                continue
        gap = frontier.get("observation_gaps")
        if gap is None or run_id not in gap:
            history.verified.add(run_id)
        if gap is None:
            baseline = True
        else:
            carried.update(gap)
        # A complete observation carries earlier facts. Keep looking within
        # this page only for an outstanding ID or the edge of an older interval.
        if baseline and not (carried - history.verified) & (page_ids - visited):
            boundary = history.metadata_since
            if boundary is None or any(
                run.get("run_number") == 1 or utc(run["created_at"]) <= boundary
                for run in history.writers.values()
            ):
                break
    if history is not None:
        history.carried_gaps = carried
        history.deferred_successes = page_ids - visited
        history.retained_gaps = carried - history.verified
        gaps = unread | history.retained_gaps
        history.unidentified_gap = uncertain or bool(runs and not baseline)
        history.record_gaps(gaps, incomplete=history.unidentified_gap or bool(gaps))
    return selected


@dataclass(frozen=True)
class Candidate:
    """An exact revision, its source PR and authoritative comparison baseline."""

    base: str
    head: str
    number: int
    source_head: str
    actor_login: str
    actor_type: str
    scope: str
    title: str = ""
    queue_target: str = ""


def target_revision(api: GitHub, branch: str) -> str:
    """Read one exact target branch ref; PR.base.sha can lag its live merge base."""
    if not branch or branch.startswith("/") or any(char in branch for char in "\r\n\0"):
        raise EligibilityError("PR target branch identity is malformed")
    value = api.get(f"git/ref/heads/{quote(branch, safe='')}")
    target = value.get("object")
    if (
        value.get("ref") != f"refs/heads/{branch}"
        or not isinstance(target, dict)
        or target.get("type") != "commit"
    ):
        raise EligibilityError("target ref does not identify the expected branch commit")
    return revision(target.get("sha"))


def require_ancestor(api: GitHub, base: str, candidate: str) -> None:
    """Prove exact ancestry through GitHub, without assumptions about parent order."""
    comparison = api.get(f"compare/{base}...{candidate}")
    merge_base = comparison.get("merge_base_commit")
    if (
        comparison.get("status") not in {"ahead", "identical"}
        or not isinstance(merge_base, dict)
        or merge_base.get("sha") != base
    ):
        raise EligibilityError(
            "live target/source is not an ancestor of the synthetic candidate; "
            "retry after recalculation"
        )


def pr_identity(
    pr: dict[str, Any],
    repository: str,
    number: int,
    *,
    expected_target: str | None = None,
) -> tuple[str, str, str, str, str]:
    """Validate PR identities before distinguishing asynchronous mergeability."""
    base, head = pr.get("base"), pr.get("head")
    if (
        pr.get("number") != number
        or not isinstance(pr.get("state"), str)
        or pr["state"] not in {"open", "closed"}
        or not isinstance(base, dict)
        or not isinstance(head, dict)
        or not isinstance(base.get("repo"), dict)
        or base["repo"].get("full_name") != repository
    ):
        raise EligibilityError("PR is closed, foreign or malformed")
    branch = base.get("ref")
    if (
        not isinstance(branch, str)
        or not branch
        or branch.startswith("/")
        or any(char in branch for char in "\r\n\0")
    ):
        raise EligibilityError("PR has no authoritative target branch ref")
    if expected_target is not None and branch != expected_target:
        raise EligibilityError("queued PR targets a different branch from the reviewed queue")
    source = revision(head.get("sha"))
    actor = pr.get("user")
    if (
        not isinstance(actor, dict)
        or not isinstance(actor.get("login"), str)
        or not actor["login"]
        or not isinstance(actor.get("type"), str)
        or actor["type"] not in {"User", "Bot"}
    ):
        raise EligibilityError("PR author metadata is malformed")
    merge = revision(pr["merge_commit_sha"]) if pr.get("merge_commit_sha") is not None else None
    if pr["state"] == "closed":
        if "mergeable" not in pr or (
            pr["mergeable"] is not None and type(pr["mergeable"]) is not bool
        ):
            raise EligibilityError("closed PR mergeability metadata is malformed")
        raise ClosedPullRequest(number, (branch, source, actor["login"], actor["type"]), merge)
    if "mergeable" in pr and pr["mergeable"] is None:
        raise CandidateComputationPending(
            number, (branch, source, actor["login"], actor["type"]), merge
        )
    if pr.get("mergeable") is not True or merge is None:
        raise EligibilityError(
            "PR is conflicted or its mergeability/candidate metadata is malformed"
        )
    return branch, merge, source, actor["login"], actor["type"]


def pr_candidate(api: GitHub, number: int, *, expected_target: str | None = None) -> Candidate:
    """Bind the live synthetic merge to current target/source refs before and after."""
    initial = api.get(f"pulls/{number}")
    identity = pr_identity(initial, api.repository, number, expected_target=expected_target)
    source_ref = initial["head"].get("ref")
    branch, merge, source, actor_login, actor_type = identity
    base = target_revision(api, branch)
    candidate = Candidate(base, merge, number, source, actor_login, actor_type, "pull_request")
    objects = api._ordinary_objects
    ancestry = None if objects is None else objects.ancestry
    if ancestry is not None and (
        api.repository != PRODUCER_REPOSITORY or branch != "main" or ancestry.original != candidate
    ):
        ancestry = None
    if ancestry is not None and ancestry.verified:
        api.check_scheduled_work()
        api.check_deadline()
        if api.requests >= api.request_limit:
            raise EligibilityError("GitHub metadata request/time budget exhausted")
    else:
        require_ancestor(api, base, merge)
        require_ancestor(api, source, merge)
    try:
        latest = api.get(f"pulls/{number}")
        observed = pr_identity(latest, api.repository, number, expected_target=expected_target)
    except (CandidateComputationPending, ClosedPullRequest) as pending:
        if pending.identity != (
            branch,
            source,
            actor_login,
            actor_type,
        ) or pending.merge_head not in {None, merge}:
            raise EligibilityError("PR source or target changed during verification") from pending
        if target_revision(api, branch) != base:
            raise EligibilityError("PR target branch moved during verification") from pending
        raise
    if observed != identity:
        raise EligibilityError(
            "PR source or synthetic candidate changed during verification; next event rechecks"
        )
    if target_revision(api, branch) != base:
        raise EligibilityError("PR target branch moved during verification; next event rechecks")
    if ancestry is not None:
        ancestry.verified = True
    work = api._scheduled_work
    if (
        work is not None
        and api.repository == PRODUCER_REPOSITORY
        and isinstance(source_ref, str)
        and source_ref == latest["head"].get("ref")
    ):
        work.ordinary_source_ref = candidate, source_ref
    return candidate


def require_single_entry_queue(api: GitHub, default_branch: str) -> list[dict[str, Any]]:
    """Read effective active rules using the documented Metadata:read endpoint."""
    rules = api.items(f"rules/branches/{quote(default_branch, safe='')}?per_page=100&page=1")
    # A full first page may omit another applicable rule. Do not authorize from
    # a prefix; this bounded reader deliberately rejects that pagination boundary.
    if len(rules) >= 100:
        raise EligibilityError("effective branch rules may be truncated or exceed their bound")
    if not all(isinstance(rule, dict) and isinstance(rule.get("type"), str) for rule in rules):
        raise EligibilityError("effective branch rule metadata is malformed")
    queues = [rule for rule in rules if rule["type"] == "merge_queue"]
    if len(queues) != 1:
        raise EligibilityError("effective branch rules require exactly one active merge queue")
    parameters = queues[0].get("parameters")
    if not isinstance(parameters, dict) or any(
        type(parameters.get(key)) is not int or parameters[key] != 1
        for key in ("max_entries_to_build", "max_entries_to_merge")
    ):
        raise EligibilityError("dependency eligibility requires reviewed one-entry queue limits")
    return rules


def queue_graphql_errors(response: object) -> str:
    """Project bounded closed error identifiers, never API messages or native text."""
    if not isinstance(response, dict):
        return "graphql=INVALID_RESPONSE"
    errors = response.get("errors")
    if not isinstance(errors, list) or not errors:
        return "graphql=INVALID_ERRORS"
    known_types = {
        "FORBIDDEN",
        "UNAUTHORIZED",
        "UNAUTHENTICATED",
        "NOT_FOUND",
        "RATE_LIMITED",
        "UNPROCESSABLE",
        "GRAPHQL_VALIDATION_FAILED",
        "INTERNAL",
    }
    known_codes = known_types | {
        "undefinedField",
        "argumentNotAccepted",
        "selectionMismatch",
        "missingRequiredArguments",
        "variableMismatch",
    }
    fields = {
        ("repository",): "REPOSITORY",
        ("repository", "mergeQueue"): "QUEUE",
        ("repository", "mergeQueue", "entries"): "ENTRIES",
        ("repository", "mergeQueue", "entries", "totalCount"): "ENTRY_COUNT",
        ("repository", "mergeQueue", "entries", "nodes"): "ENTRY",
        ("repository", "mergeQueue", "entries", "nodes", "baseCommit"): "ENTRY_BASE",
        ("repository", "mergeQueue", "entries", "nodes", "baseCommit", "oid"): "ENTRY_BASE",
        ("repository", "mergeQueue", "entries", "nodes", "headCommit"): "ENTRY_HEAD",
        ("repository", "mergeQueue", "entries", "nodes", "headCommit", "oid"): "ENTRY_HEAD",
        ("repository", "mergeQueue", "entries", "nodes", "pullRequest"): "SOURCE_PR",
        ("repository", "mergeQueue", "entries", "nodes", "pullRequest", "number"): "SOURCE_PR",
        ("repository", "mergeQueue", "entries", "nodes", "pullRequest", "headRefOid"): "SOURCE_PR",
    }
    summaries: list[str] = []
    for error in errors[:8]:
        kind, code, field = "UNKNOWN", "UNKNOWN", "UNKNOWN"
        if isinstance(error, dict):
            value = error.get("type")
            if isinstance(value, str) and value in known_types:
                kind = value
            extensions = error.get("extensions")
            value = extensions.get("code") if isinstance(extensions, dict) else None
            if isinstance(value, str) and value in known_codes:
                code = value
            path = error.get("path")
            if (
                isinstance(path, list)
                and 1 <= len(path) <= 8
                and all(
                    isinstance(part, str) or (type(part) is int and 0 <= part < 100)
                    for part in path
                )
            ):
                field = fields.get(tuple(part for part in path if isinstance(part, str)), "UNKNOWN")
        summaries.append(f"type={kind},code={code},field={field}")
    if len(errors) > 8:
        summaries.append("additional_errors=OMITTED")
    return "; ".join(summaries)


def _queue_entries(api: GitHub, default_branch: str) -> list[dict[str, Any]]:
    """Read the complete bounded authoritative queue snapshot."""
    owner, name = api.repository.split("/")
    data = api.request(
        "POST",
        "/graphql",
        {
            "query": _QUEUE_ENTRIES_QUERY,
            "variables": {"owner": owner, "name": name, "branch": default_branch},
        },
    )
    if not isinstance(data, dict) or "errors" in data:
        raise EligibilityError(
            "authoritative merge queue metadata is unavailable: " + queue_graphql_errors(data)
        )
    payload = data.get("data")
    repository = payload.get("repository") if isinstance(payload, dict) else None
    queue = repository.get("mergeQueue") if isinstance(repository, dict) else None
    if not isinstance(queue, dict):
        raise EligibilityError("authoritative merge queue metadata is absent")
    entries = queue.get("entries", {})
    if not isinstance(entries, dict):
        raise EligibilityError("merge queue entry metadata is malformed")
    nodes = entries.get("nodes")
    total = entries.get("totalCount")
    if (
        type(total) is not int
        or not 0 <= total <= 100
        or not isinstance(nodes, list)
        or len(nodes) != total
        or not all(isinstance(node, dict) for node in nodes)
    ):
        raise EligibilityError("merge queue entry metadata is truncated or exceeds its bound")
    return nodes


def _queue_pr_identity(
    api: GitHub, number: int, branch: str, *, allow_conflicted: bool = False
) -> tuple[str, str, str, str]:
    """Bind source identity without relying on the synthetic PR merge tree."""
    pr = api.get(f"pulls/{number}")
    base, head, actor, title = pr.get("base"), pr.get("head"), pr.get("user"), pr.get("title")
    if (
        type(pr.get("number")) is not int
        or pr["number"] != number
        or not isinstance(pr.get("state"), str)
        or pr["state"] not in {"open", "closed"}
        or not isinstance(base, dict)
        or base.get("ref") != branch
        or not isinstance(base.get("repo"), dict)
        or base["repo"].get("full_name") != api.repository
        or not isinstance(head, dict)
        or not isinstance(head.get("repo"), dict)
        or head["repo"].get("full_name") != api.repository
        or not isinstance(actor, dict)
        or not isinstance(actor.get("login"), str)
        or not actor["login"]
        or not isinstance(actor.get("type"), str)
        or actor["type"] not in {"User", "Bot"}
        or not isinstance(title, str)
        or not 1 <= len(title) <= 512
        or any(char in title for char in "\r\n\0")
    ):
        raise EligibilityError("current queue source PR identity/title is foreign or malformed")
    source = revision(head.get("sha"))
    merge = revision(pr["merge_commit_sha"]) if pr.get("merge_commit_sha") is not None else None
    pending_identity = (branch, source, actor["login"], actor["type"])
    if pr["state"] == "closed":
        raise ClosedPullRequest(number, pending_identity, merge)
    if "mergeable" in pr and pr["mergeable"] is None:
        raise CandidateComputationPending(number, pending_identity, merge, queue_title=title)
    if pr.get("mergeable") is not True and not (allow_conflicted and pr.get("mergeable") is False):
        raise EligibilityError("current queue PR mergeability is conflicted or malformed")
    return source, actor["login"], actor["type"], title


def _wait_for_queue_pr(
    api: GitHub,
    branch: str,
    base: str,
    nodes: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    pending: CandidateComputationPending,
) -> tuple[str, str, str, str]:
    """Reread only the bound PR's explicit provider-computing state."""
    expected = (*pending.identity[1:], pending.queue_title)
    last_pending = pending
    # Leave the existing metadata reserve for tree proof and its closed reads.
    outer_deadline = api.deadline
    readiness_deadline = min(time.monotonic() + 5, outer_deadline - 30)
    try:
        with api.proof_window(readiness_deadline), api.classify_queue_reply(outer_deadline):
            for _ in range(2):
                api.check_deadline()
                time.sleep(max(0, min(1, api.deadline - time.monotonic())))
                api.check_deadline()
                ready = None
                try:
                    ready = _queue_pr_identity(api, pending.number, branch)
                except CandidateComputationPending as observed:
                    identity = (*observed.identity[1:], observed.queue_title)
                    last_pending = observed
                else:
                    identity = ready
                # Validate each buffered reply before the cutoff check. A late
                # neutral reply can neither advance the proof nor start a read.
                if identity != expected:
                    raise EligibilityError("pending queue PR source/author/title changed")
                api.check_deadline()
                if target_revision(api, branch) != base:
                    raise EligibilityError("pending queue target changed")
                api.check_deadline()
                if require_single_entry_queue(api, branch) != rules:
                    raise EligibilityError("pending queue protection changed")
                api.check_deadline()
                if _queue_entries(api, branch) != nodes:
                    raise EligibilityError("pending queue composition changed")
                api.check_deadline()
                if ready is not None:
                    # The synthetic PR SHA is not used by the exact queue proof.
                    return ready
    except (ProofDeadline, ClippedSocketTimeout) as error:
        # The context restored the outer deadline. Only this optional expiry
        # can preserve the initial, positively bound, explicit null.
        if (
            not readiness_deadline <= time.monotonic() < outer_deadline
            or api.requests >= api.request_limit
        ):
            raise
        _resolution_observe(queue_readiness="window-expired")
        _resolution_guard("queue-readiness-window-expired", source_pr_number=pending.number)
        raise CandidateComputationPending(
            pending.number,
            pending.identity,
            pending.merge_head,
            queue_title=pending.queue_title,
            readiness_window_expired=True,
        ) from error
    _resolution_observe(queue_readiness="lookup-exhausted")
    raise last_pending


def _current_queue_candidate(
    api: GitHub,
    head: str,
    default_branch: str,
    base: str,
    nodes: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    selected: list[dict[str, Any]],
    *,
    wait_for_pending: bool,
) -> Candidate:
    from .queue_tree import (
        MAX_SECONDS,
        MAX_SOURCES,
        QueueTreeError,
        matching_queue_sources,
        verify_queue_tree,
    )

    _resolution_observe("queue-current", selected_count=len(selected))
    if not 1 <= len(selected) <= MAX_SOURCES:
        _resolution_guard("queue-current-selection-bound")
        raise EligibilityError("current queue source selection exceeds its object/request budget")
    identities: list[tuple[int, tuple[str, str, str, str]]] = []
    for node in selected:
        number = node["pullRequest"].get("number")
        if type(number) is not int or number < 1:
            raise EligibilityError("queue entry has no authoritative source PR")
        try:
            identity = _queue_pr_identity(
                api, number, default_branch, allow_conflicted=len(selected) > 1
            )
        except (CandidateComputationPending, ClosedPullRequest) as pending:
            if (
                node["pullRequest"].get("headRefOid") != pending.source_head
                or node["headCommit"].get("oid") not in {head, pending.source_head}
                or target_revision(api, default_branch) != base
            ):
                _resolution_binding_guard(
                    "queue-current-binding",
                    number,
                    node,
                    pending.source_head,
                    pending.merge_head,
                    head,
                )
                raise EligibilityError(
                    "unready queue PR does not match its exact source binding"
                ) from pending
            if (
                not isinstance(pending, CandidateComputationPending)
                or not wait_for_pending
                or len(selected) != 1
                or head in {base, pending.source_head}
                or node["headCommit"]["oid"] != head
                or sum(
                    isinstance(entry.get("pullRequest"), dict)
                    and entry["pullRequest"].get("number") == number
                    for entry in nodes
                )
                != 1
            ):
                if isinstance(pending, CandidateComputationPending):
                    _resolution_observe(queue_readiness="entry")
                raise
            identity = _wait_for_queue_pr(api, default_branch, base, nodes, rules, pending)
        source = identity[0]
        if node["pullRequest"].get("headRefOid") != source or node["headCommit"].get("oid") not in {
            head,
            source,
        }:
            raise EligibilityError("current queue source head differs from the live PR")
        identities.append((number, identity))
    # All H-marker possibilities share one fetch, scratch and wall-clock budget;
    # waiting entries must not multiply per-entry transfer/deadline allowances.
    if time.monotonic() >= api.deadline - 30:
        api.defer_scheduled_work()
        raise EligibilityError("queue tree proof lacks remaining metadata time budget")
    tree_deadline = min(api.deadline - 30, time.monotonic() + MAX_SECONDS)
    try:
        if len(identities) == 1:
            verify_queue_tree(
                api.repository, base, identities[0][1][0], head, deadline=api.deadline - 30
            )
            matches = {identities[0][1][0]}
        else:
            matches = matching_queue_sources(
                api.repository,
                base,
                tuple(identity[0] for _number, identity in identities),
                head,
                deadline=api.deadline - 30,
            )
    except QueueTreeError as error:
        if time.monotonic() >= tree_deadline:
            api.defer_scheduled_work()
        raise EligibilityError(str(error)) from error
    matched = [(number, identity) for number, identity in identities if identity[0] in matches]
    if len(matched) != 1:
        _resolution_guard("queue-current-cardinality", matching_count=len(matched))
        raise EligibilityError(
            "queue candidate has no unique source; multi-entry groups unsupported"
        )
    _resolution_observe(queue_readiness="final-revalidation", matching_count=len(matched))
    for number, identity in identities:
        if (
            _queue_pr_identity(
                api, number, default_branch, allow_conflicted=identity[0] not in matches
            )
            != identity
        ):
            raise EligibilityError(
                "current queue PR source/author/title changed during verification"
            )
    first_target = target_revision(api, default_branch)
    if require_single_entry_queue(api, default_branch) != rules:
        raise EligibilityError("queue protection changed during verification")
    if _queue_entries(api, default_branch) != nodes:
        raise EligibilityError("queue composition changed during verification")
    if time.monotonic() >= api.deadline:
        raise EligibilityError("queue proof expired during verification; next event rechecks")
    final_target = target_revision(api, default_branch)
    if time.monotonic() >= api.deadline:
        raise EligibilityError("queue proof expired during verification; next event rechecks")
    number, (source, actor_login, actor_type, title) = matched[0]
    binding = Candidate(
        base, head, number, source, actor_login, actor_type, "merge_group", title, default_branch
    )
    if first_target != base or final_target != base:
        # A target observation never bypasses the other closed-read checks.
        # Recheck them after movement too: combined source/protection/composition
        # changes and exhausted proof stay infrastructure failures.
        for identity_number, identity in identities:
            if (
                _queue_pr_identity(
                    api,
                    identity_number,
                    default_branch,
                    allow_conflicted=identity[0] not in matches,
                )
                != identity
            ):
                raise EligibilityError(
                    "current queue source changed while verifying target movement"
                )
        if require_single_entry_queue(api, default_branch) != rules:
            raise EligibilityError("queue protection changed during verification")
        if _queue_entries(api, default_branch) != nodes:
            raise EligibilityError("queue composition changed during verification")
        if time.monotonic() >= api.deadline:
            raise EligibilityError("queue proof expired during verification; next event rechecks")
        raise QueueTargetMoved(
            base, final_target if final_target != base else first_target, binding
        )
    return binding


class QueueGroupAbsent(EligibilityError):
    """An empty queue at the exact tested target; not itself a no-effect proof."""

    def __init__(self, rules: list[dict[str, Any]]) -> None:
        super().__init__("tested queue group is absent at the exact target")
        self.rules = rules


def merged_queue_completion(
    api: GitHub,
    source: dict[str, Any],
    implementation: str,
    branch: str,
    now: datetime,
    absent: QueueGroupAbsent,
    *,
    listener: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Close only a successfully tested, receipted, exactly merged single-parent group.

    This authenticates a prospective read-only closure, never repairs old history.
    The ordinary exact-source receipt reader supplies policy provenance; the closed
    immutable caller and GitHub's run/PR identities independently bind its lifecycle.
    """
    from . import admission_job, fresh_binding
    from .admission import AdmissionError, parse_manifest
    from .recovery import RecoveryRefused, reader_reference, reader_shape

    head = revision(source.get("head_sha"))
    if (
        not candidate_run(api, source, head)
        or source.get("event") != "merge_group"
        or source.get("status") != "completed"
        or source.get("conclusion") != "success"
        or type(source.get("id")) is not int
        or source["id"] < 1
        or type(source.get("run_attempt")) is not int
        or source["run_attempt"] < 1
        or not utc(source.get("created_at")) <= utc(source.get("updated_at")) <= now
    ):
        raise EligibilityError("absent queue lacks an exact successful completed CI run")
    try:
        reader_reference(source, implementation)
    except RecoveryRefused as error:
        raise EligibilityError("merged queue lacks the exact immutable reader reference") from error
    commit = api.get(f"git/commits/{head}")
    parents = commit.get("parents")
    if commit.get("sha") != head or not isinstance(parents, list) or len(parents) != 1:
        raise EligibilityError("merged queue closure requires exactly one tested parent")
    if not isinstance(parents[0], dict):
        raise EligibilityError("merged queue parent metadata is malformed")
    base = revision(parents[0].get("sha"))
    admission_context = (
        admission_status_name(implementation, "merge_group")
        if admission_job.enrolled_receipt_base(api, base, implementation)
        else None
    )
    admission_source = None
    pr = None
    if admission_context is not None:
        if branch != "main" or source.get("pull_requests") != []:
            raise EligibilityError("merged admission queue has an ambiguous run association")
        number = admission_queue_number(source.get("head_branch"), base)
        pr = api.get(f"pulls/{number}")
        pr_head = pr.get("head")
        identity = _queue_pr_identity_for_merged(
            api,
            pr,
            number,
            branch,
            head,
            revision(pr_head.get("sha") if isinstance(pr_head, dict) else None),
            source,
            datetime.now(UTC),
        )
        admission_source = (number, identity)
    receipt = candidate_receipt(
        api,
        head,
        implementation,
        branch,
        now,
        expected_base_sha=base,
        require_explicit_live_artifact=True,
        allow_retained=False,
        require_queue_scope=admission_context is not None,
        admission_context=admission_context,
        admission_source=admission_source,
    )
    if (
        receipt is None
        or receipt.get("status") != "pass"
        or receipt.get("scope") != "merge_group"
        or receipt.get("protected_queue_required")
        or "evidence_kind" in receipt
        or type(receipt.get("pull_request")) is not int
        or receipt["pull_request"] < 1
    ):
        raise EligibilityError("merged queue lacks a passing exact-source queue receipt")
    number = receipt["pull_request"]
    if pr is None:
        pr = api.get(f"pulls/{number}")
        # The PR can merge while this callback is reading its evidence.
        identity = _queue_pr_identity_for_merged(
            api,
            pr,
            number,
            branch,
            head,
            receipt.get("source_head_sha"),
            source,
            datetime.now(UTC),
        )
    manifest = file_bytes(api, ".github/automation.json", base)
    if manifest is None or file_bytes(api, ".github/automation.json", head) != manifest:
        raise EligibilityError("merged queue admission authority changed")
    try:
        authority, policy_path = parse_manifest(manifest)
    except AdmissionError as error:
        raise EligibilityError("merged queue admission manifest is malformed") from error
    policy = file_bytes(api, policy_path, base)
    caller = file_bytes(api, workflow_file(api.repository), base)
    if (
        authority != implementation
        or policy is None
        or file_bytes(api, policy_path, head) != policy
        or caller is None
    ):
        raise EligibilityError("merged queue caller or policy lacks unchanged exact authority")
    tested_caller = file_bytes(api, workflow_file(api.repository), head)
    if tested_caller != caller:
        if listener is None or tested_caller is None:
            raise EligibilityError("merged queue caller or policy lacks unchanged exact authority")
        from .caller_transition import prove

        try:
            prove(
                api,
                source,
                listener,
                commit,
                pr,
                receipt,
                implementation,
                branch,
                now,
                absent.rules,
                {".github/automation.json": manifest, policy_path: policy},
                (caller, tested_caller),
            )
        except (AdmissionError, RecoveryRefused) as error:
            raise EligibilityError(str(error)) from error
    if admission_context is None and (
        api.repository != admission_job.REPOSITORY
        or not admission_job.reviewed_caller(caller, implementation)
    ):
        try:
            reader_shape(caller, implementation)
        except RecoveryRefused as error:
            raise EligibilityError(
                "merged queue caller lacks the supported queue contract"
            ) from error
    if fresh_binding.PLAN_PATH.encode() in caller:
        fresh_binding.references(source, implementation)
    # All reads precede the candidate loop. Revalidate every mutable binding and
    # the proof deadline; empty queue/target equality alone never closes a callback.
    if (
        api.get(f"actions/runs/{source['id']}") != source
        or api.get(f"pulls/{number}") != pr
        or require_single_entry_queue(api, branch) != absent.rules
        or _queue_entries(api, branch)
        or target_revision(api, branch) != head
        or time.monotonic() >= api.deadline
    ):
        raise EligibilityError("merged queue lifecycle changed or proof expired")
    return {
        "pull_request": number,
        "source_run_id": source["id"],
        "source_head_sha": identity,
        "reason": f"Successful exact queue candidate {head} already merged into the target",
        "next_action": "No candidate evaluation, eligibility status or retry is needed.",
    }


def _queue_pr_identity_for_merged(
    api: GitHub,
    pr: dict[str, Any],
    number: int,
    branch: str,
    head: str,
    source_head: object,
    source: dict[str, Any],
    pr_observed_at: datetime,
) -> str:
    """Require the receipt's same-repository PR to have merged this exact commit."""
    try:
        pr_identity(pr, api.repository, number, expected_target=branch)
    except ClosedPullRequest as closed:
        if (
            pr.get("merged") is True
            and closed.merge_head == head
            and closed.source_head == source_head
            and (pr.get("head", {}).get("repo") or {}).get("full_name") == api.repository
            and isinstance(pr.get("title"), str)
            and 1 <= len(pr["title"]) <= 512
            and not any(char in pr["title"] for char in "\r\n\0")
            and utc(source.get("created_at")) <= utc(pr.get("merged_at")) <= pr_observed_at
        ):
            return closed.source_head
    raise EligibilityError("absent queue is not bound to a verified exact merged source PR")


def queue_candidate(
    api: GitHub, head: str, default_branch: str, *, wait_for_pending: bool = False
) -> Candidate:
    """Bind a tested queue; only an initial live proof may wait on an exact entry."""
    revision(head)
    _resolution_observe("queue-protection", tested_sha=head)
    rules = require_single_entry_queue(api, default_branch)
    _resolution_observe("queue-snapshot")
    nodes = _queue_entries(api, default_branch)
    _resolution_observe("queue-snapshot", queue_count=len(nodes))
    base = target_revision(api, default_branch)
    _resolution_observe("queue-snapshot", resolution_base_sha=base)
    require_ancestor(api, base, head)
    if not nodes and base == head:
        raise QueueGroupAbsent(rules)
    built = [
        node
        for node in nodes
        if isinstance(node.get("baseCommit"), dict)
        and node["baseCommit"].get("oid") == base
        and isinstance(node.get("headCommit"), dict)
        and isinstance(node["headCommit"].get("oid"), str)
        and SHA.fullmatch(node["headCommit"]["oid"])
    ]
    exact = [node for node in built if node["headCommit"]["oid"] == head]
    _resolution_observe("queue-snapshot", built_count=len(built), exact_count=len(exact))
    if len(exact) > 1:
        _resolution_guard("queue-exact-cardinality")
        raise EligibilityError(
            "queue candidate has multiple entries; multi-entry groups unsupported"
        )
    current = exact or [
        node
        for node in built
        if isinstance(node.get("pullRequest"), dict)
        and node["headCommit"]["oid"] == node["pullRequest"].get("headRefOid")
    ]
    if current:
        if any(not isinstance(node.get("pullRequest"), dict) for node in current):
            raise EligibilityError("queue entry has no authoritative source PR")
        try:
            return _current_queue_candidate(
                api,
                head,
                default_branch,
                base,
                nodes,
                rules,
                current,
                wait_for_pending=wait_for_pending,
            )
        except CandidateComputationPending as pending:
            _resolution_pending_binding(current, pending, head)
            raise
    _resolution_observe("queue-fallback", selected_count=0)
    matching: list[Candidate] = []
    candidate_tree: str | None = None
    for node in nodes:
        if (node.get("baseCommit") or {}).get("oid") != base:
            continue
        node_head = (node.get("headCommit") or {}).get("oid")
        if not isinstance(node_head, str) or not SHA.fullmatch(node_head):
            continue  # Waiting entries have no built candidate to authorize.
        number = node.get("pullRequest", {}).get("number")
        if type(number) is not int or number < 1:
            raise EligibilityError("queue entry has no authoritative source PR")
        try:
            pr = pr_candidate(api, number, expected_target=default_branch)
        except (CandidateComputationPending, ClosedPullRequest) as pending:
            if node.get("pullRequest", {}).get(
                "headRefOid"
            ) != pending.source_head or node_head not in {
                head,
                pending.source_head,
                pending.merge_head,
            }:
                _resolution_binding_guard(
                    "queue-fallback-binding",
                    number,
                    node,
                    pending.source_head,
                    pending.merge_head,
                    head,
                )
                raise EligibilityError(
                    "unready queue PR does not match the exact source binding"
                ) from pending
            if target_revision(api, default_branch) != base:
                raise EligibilityError("queue target branch moved during verification") from pending
            if isinstance(pending, CandidateComputationPending):
                _resolution_pending_binding([node], pending, head)
            raise
        if node.get("pullRequest", {}).get("headRefOid") != pr.source_head:
            continue
        if base != pr.base or node_head not in {head, pr.head, pr.source_head}:
            continue
        if candidate_tree is None:
            candidate_tree = revision(api.get(f"git/commits/{head}").get("tree", {}).get("sha"))
        pr_tree = (
            candidate_tree
            if pr.head == head
            else revision(api.get(f"git/commits/{pr.head}").get("tree", {}).get("sha"))
        )
        if candidate_tree != pr_tree:
            continue
        matching.append(
            Candidate(
                base,
                head,
                number,
                pr.source_head,
                pr.actor_login,
                pr.actor_type,
                "merge_group",
            )
        )
    if len(matching) != 1:
        _resolution_guard("queue-fallback-cardinality", matching_count=len(matching))
        raise EligibilityError(
            "queue candidate has no unique exact source PR; multi-entry groups are unsupported"
        )
    if target_revision(api, default_branch) != base:
        raise EligibilityError("queue target branch moved during verification; next event rechecks")
    return matching[0]


def scheduled_queue_heads(api: GitHub, branch: str) -> list[str]:
    """Use live queue metadata only to select which CI rows need full proof."""
    file_name = workflow_file(api.repository).split("/")[-1]
    runs = api.get(f"actions/workflows/{file_name}/runs?event=merge_group&per_page=20")
    rows = runs.get("workflow_runs")
    if not isinstance(rows, list):
        raise EligibilityError("scheduled merge-group run listing is malformed")
    heads = list(
        dict.fromkeys(
            head
            for run in rows[:20]
            if isinstance(run, dict)
            and isinstance(head := run.get("head_sha"), str)
            and SHA.fullmatch(head)
            and candidate_run(api, run, head)
        )
    )
    if not heads:
        return []
    nodes = _queue_entries(api, branch)
    if not nodes:
        return []
    exact = {
        marker["oid"]
        for node in nodes
        if isinstance(marker := node.get("headCommit"), dict)
        and isinstance(marker.get("oid"), str)
        and SHA.fullmatch(marker["oid"])
        and isinstance(pull := node.get("pullRequest"), dict)
        and isinstance(pull.get("headRefOid"), str)
        and SHA.fullmatch(pull["headRefOid"])
        and marker["oid"] != pull["headRefOid"]
    }
    # Source-only queue markers and older synthetic trees may not identify
    # the tested SHA. Keep the bounded search when the hint cannot disambiguate.
    preferred = [head for head in heads if head in exact]
    if preferred and len(exact) == len(nodes):
        return preferred
    return preferred + [head for head in heads if head not in exact]


class ScheduledCursorRefused(EligibilityError):
    """The provider explicitly rejected the ordinary scan cursor."""


class ScheduledPageIncomplete(EligibilityError):
    """The requested repository's listing was incomplete or contradictory."""


def scheduled_pr_page(
    api: GitHub, after: str | None, last_number: int
) -> tuple[list[tuple[str, dict[str, Any]]], bool]:
    """Read one complete page of discovery hints from the fixed repository.

    The rotation assumes a finite open set ordered by creation with increasing
    PR numbers, valid provider continuations and recurring visits with capacity.
    """
    owner, name = api.repository.split("/")
    response = api.request(
        "POST",
        "/graphql",
        {
            "query": _SCHEDULED_OPEN_PR_QUERY,
            "variables": {
                "owner": owner,
                "name": name,
                "first": MAX_SCHEDULED_PRS,
                "after": after,
            },
        },
    )
    data = response.get("data") if isinstance(response, dict) else None
    repo = data.get("repository") if isinstance(data, dict) else None
    if isinstance(response, dict) and "errors" in response:
        errors = response["errors"]
        if (
            after is not None
            and (data is None or (isinstance(data, dict) and "repository" in data and repo is None))
            and isinstance(errors, list)
            and errors
            and all(
                isinstance(error, dict)
                and error.get("type") == "INVALID_CURSOR_ARGUMENTS"
                and error.get("path")
                in (
                    ["repository", "pullRequests", "edges"],
                    ["repository", "pullRequests", "pageInfo"],
                )
                for error in errors
            )
        ):
            raise ScheduledCursorRefused("provider refused the open PR continuation")
        denied = ("FORBIDDEN", "UNAUTHORIZED", "UNAUTHENTICATED")
        if isinstance(errors, list) and any(
            isinstance(error, dict)
            and (
                error.get("type") in denied
                or (
                    isinstance(extensions := error.get("extensions"), dict)
                    and extensions.get("code") in denied
                )
            )
            for error in errors
        ):
            raise EligibilityError("provider refused access to the open PR connection")
        if isinstance(repo, dict) and repo.get("nameWithOwner") == api.repository:
            raise ScheduledPageIncomplete("provider returned a partial open PR page")
        raise EligibilityError("provider did not return a complete open PR page")
    if not isinstance(repo, dict) or repo.get("nameWithOwner") != api.repository:
        raise EligibilityError("open PR page repository identity is absent or contradictory")
    page = repo.get("pullRequests")
    edges = page.get("edges") if isinstance(page, dict) else None
    info = page.get("pageInfo") if isinstance(page, dict) else None
    total = page.get("totalCount") if isinstance(page, dict) else None
    if (
        not isinstance(edges, list)
        or len(edges) > MAX_SCHEDULED_PRS
        or type(total) is not int
        or total < len(edges)
        or not isinstance(info, dict)
        or type(info.get("hasNextPage")) is not bool
        or "endCursor" not in info
        or (info["hasNextPage"] and (len(edges) != MAX_SCHEDULED_PRS or total == len(edges)))
        or (after is None and info["hasNextPage"] != (total > len(edges)))
    ):
        raise ScheduledPageIncomplete("open PR page is incomplete or exceeds its bound")
    result: list[tuple[str, dict[str, Any]]] = []
    seen = {after}
    for edge in edges:
        cursor = scheduled_cursor(edge.get("cursor")) if isinstance(edge, dict) else None
        node = edge.get("node") if isinstance(edge, dict) else None
        number = node.get("number") if isinstance(node, dict) else None
        source = node.get("headRefOid") if isinstance(node, dict) else None
        repository = node.get("repository") if isinstance(node, dict) else None
        if (
            cursor is None
            or cursor in seen
            or not isinstance(node, dict)
            or type(number) is not int
            or not last_number < number < 2**31
            or node.get("state") != "OPEN"
            or not isinstance(source, str)
            or SHA.fullmatch(source) is None
            or not isinstance(repository, dict)
            or repository.get("nameWithOwner") != api.repository
        ):
            raise ScheduledPageIncomplete(
                "open PR page contains contradictory PR metadata or ordering"
            )
        head = {"sha": source}
        ref_name = node.get("headRefName")
        # Only a clearly valid branch spelling can exclude an optional probe.
        if (
            isinstance(ref_name, str)
            and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._/-]{0,1023}", ref_name)
            and ref_name != "HEAD"
            and ".." not in ref_name
            and not ref_name.endswith(".")
            and all(
                part and not part.startswith(".") and not part.endswith(".lock")
                for part in ref_name.split("/")
            )
        ):
            head["ref"] = ref_name
        result.append((cursor, {"number": number, "head": head}))
        seen.add(cursor)
        last_number = number
    if info["endCursor"] != (result[-1][0] if result else None):
        raise ScheduledPageIncomplete("open PR page has an inconsistent end cursor")
    return result, info["hasNextPage"]


def changed_paths(api: GitHub, candidate: Candidate) -> list[str]:
    from .dependency_snapshots import AcquisitionError
    from .dependency_snapshots import changed_paths as acquire_paths

    try:
        return list(acquire_paths(candidate.base, candidate.head, api.get))
    except AcquisitionError as error:
        raise EligibilityError(str(error)) from error


def file_bytes(api: GitHub, path: str, head: str) -> bytes | None:
    ordinary = api._ordinary_objects
    retained = api._retained_objects
    key = (api.repository, head, path)
    cache = retained if retained is not None else ordinary
    identity = cache.entries.get(key) if cache is not None else None
    retained_key = (api.repository, path, *identity) if identity is not None else None
    batches = None if ordinary is None or retained is not None else ordinary.blob_batches
    expected = None if batches is None else batches.expected.get(key)
    cached = (
        retained.bodies.get(retained_key)
        if retained is not None and retained_key is not None
        else ordinary.bodies.get(key)
        if ordinary is not None
        else None
    )
    if expected is not None:
        assert batches is not None
        batches.require_consumer(api)
        cached = batches.bodies.get(key)
        body_changed = cached is not None and (
            type(cached) is not bytes
            or len(cached) > MAX_FILE_BYTES
            or _git_blob_id(cached) != expected[1]
        )
        if body_changed or (identity is not None and identity != expected):
            batches.invalidate()
            raise EligibilityError("ordinary immutable blob working set changed")
        if cached is None or identity is None:
            stock, final = api._ordinary_stock, _live_ordinary_final(api)
            if stock is None or stock.digests is None or final is None:
                batches.invalidate()
                raise EligibilityError("ordinary immutable blob missing before final proof")
            # Only stock final reproof can pay for a cache miss after the reader seal.
            final.check(api)
            cached = None
    if cached is not None:
        if expected is not None:
            assert batches is not None
            batches.check_use_deadlines(api)
        else:
            api.check_scheduled_work()
            api.check_deadline()
        return cached
    try:
        value = api.get(f"contents/{quote(path, safe='/')}?ref={head}")
    except MissingResource as error:
        if identity is not None or expected is not None:
            raise EligibilityError("immutable tracked content is missing") from error
        return None
    if (
        not isinstance(value, dict)
        or value.get("type") != "file"
        or value.get("size", MAX_FILE_BYTES + 1) > MAX_FILE_BYTES
    ):
        raise EligibilityError("candidate metadata file is not a bounded regular file")
    if value.get("encoding") != "base64":
        raise EligibilityError("candidate metadata file has no complete bounded inline content")
    try:
        data = base64.b64decode("".join(value.get("content", "").split()), validate=True)
    except (ValueError, TypeError) as error:
        raise EligibilityError("candidate metadata file content is malformed") from error
    if len(data) != value.get("size"):
        raise EligibilityError("candidate metadata file size does not match its content")
    if (
        identity is not None
        or expected is not None
        or (api.repository == PRODUCER_REPOSITORY and path == LOCK_PATCH_PATH)
    ):
        blob = _git_blob_id(data)
    else:
        blob = None
    if expected is not None:
        assert batches is not None
        batches.require_consumer(api)
        if blob != expected[1]:
            batches.invalidate()
            raise EligibilityError("ordinary final Contents read disagrees with the verified blob")
    if api.repository == PRODUCER_REPOSITORY and path == LOCK_PATCH_PATH:
        if value.get("sha") != blob:
            raise EligibilityError("private tool lock patch response disagrees with its blob bytes")
    tree_key = api.repository, head
    if (
        cache is not None
        and tree_key in cache.trees
        and (retained is None or tree_key not in retained.recheck)
        and identity is None
    ):
        raise EligibilityError("immutable content is absent from the complete tree")
    if cache is not None and identity is not None:
        if identity[0] not in {"100644", "100755"} or identity[1] != blob:
            raise EligibilityError("immutable content disagrees with its tracked mode or blob")
        if expected is None:
            api.check_scheduled_work()
            api.check_deadline()
        batch_count, batch_size = (
            (0, 0) if batches is None else (len(batches.bodies), batches.body_bytes)
        )
        if (
            expected is None
            and len(cache.bodies) + batch_count < 128
            and cache.body_bytes + batch_size + len(data) <= 8 * MAX_FILE_BYTES
        ):
            if retained is not None:
                assert retained_key is not None
                retained.bodies[retained_key] = data
            elif ordinary is not None:
                ordinary.bodies[key] = data
            cache.body_bytes += len(data)
    if expected is not None:
        assert batches is not None
        batches.check_use_deadlines(api)
    return data


def snapshot(
    api: GitHub,
    head: str,
    destination: Path,
    paths: list[str],
    cache: SnapshotCache | None = None,
    *,
    read_tree: Callable[[], dict[str, Any]] | None = None,
    native_workflows: bool = False,
    native_startup_workflows: bool = False,
) -> None:
    from .dependency_snapshots import AcquisitionError, materialize
    from .operational import SnapshotCache

    revision(head)
    tree_path = f"git/trees/{head}?recursive=1"
    batch_workflows = native_workflows
    workflow_bodies: dict[str, bytes] = {}

    def read_json(path: str) -> dict[str, Any]:
        tree = read_tree() if read_tree is not None and path == tree_path else api.get(path)
        if batch_workflows and path == tree_path:
            workflow_bodies.update(_prefetch_retained_workflows(api, head, tree, paths))
        if native_startup_workflows and path == tree_path:
            from .dependency_snapshots import snapshot_inventory, snapshot_selection
            from .operational import WORKFLOW

            blobs, extra = snapshot_inventory(tree, api.repository)
            _, selected = snapshot_selection(paths, LOCK_PATHS, blobs, extra)
            workflows = {path for path in selected & blobs.keys() if WORKFLOW.fullmatch(path)}
            entries = {
                row["path"]: (row["mode"], blobs[row["path"]])
                for row in tree["tree"]
                if row["path"] in workflows
            }
            if 1 <= len(entries) <= 64:
                workflow_bodies.update(
                    _read_native_immutable_blobs(api, head, entries, deadline=api.deadline)
                )
        return tree

    def read_file(path: str, revision: str) -> bytes | None:
        if revision == head and path in workflow_bodies:
            api.check_scheduled_work()
            api.check_deadline()
            return workflow_bodies[path]
        return file_bytes(api, path, revision)

    try:
        materialize(
            head,
            destination,
            paths,
            read_json=api.get
            if read_tree is None and not batch_workflows and not native_startup_workflows
            else read_json,
            read_regular_file=read_file,
            cache=cache if cache is not None else SnapshotCache(),
            lock_paths=LOCK_PATHS,
            max_bytes=MAX_SNAPSHOT_BYTES,
            repository=api.repository,
        )
    except AcquisitionError as error:
        raise EligibilityError(str(error)) from error


def _prefetch_retained_workflows(
    api: GitHub, head: str, tree: dict[str, Any], paths: list[str]
) -> dict[str, bytes]:
    from .dependency_snapshots import snapshot_inventory, snapshot_selection
    from .operational import WORKFLOW

    cache = api._retained_objects
    assert cache is not None
    if (api.repository, head) not in cache.trees:
        return {}  # The unbatched path still owns full-price evaluation outside the graph cache.
    blobs, extra = snapshot_inventory(tree, api.repository)
    _, selected = snapshot_selection(paths, LOCK_PATHS, blobs, extra)
    modes = {row["path"]: row["mode"] for row in tree["tree"] if row["path"] in blobs}
    pending = {}
    for path in sorted(selected & blobs.keys()):
        if WORKFLOW.fullmatch(path) is None:
            continue
        entry = modes[path], blobs[path]
        if entry != cache.entries.get((api.repository, head, path)):
            raise EligibilityError("retained workflow batch disagrees with the verified graph")
        if (api.repository, path, *entry) not in cache.bodies:
            pending[path] = entry
    if not 1 <= len(pending) <= 64:
        return {}
    return _native_retained_blob_batch(api, "workflows", head, pending)


def _snapshot_base(
    api: GitHub,
    candidate: Candidate,
    destination: Path,
    paths: list[str],
    cache: SnapshotCache,
    *,
    historical: bool,
    native_startup_workflows: bool = False,
) -> None:
    objects = api._ordinary_objects
    if (
        not historical
        and api.repository == PRODUCER_REPOSITORY
        and objects is not None
        and objects.materialize_base_for == candidate
    ):
        objects.materialize_base_for = None
        if (api.repository, candidate.base) in objects.trees:
            snapshot(
                api,
                candidate.base,
                destination,
                paths,
                cache,
                read_tree=lambda: immutable_tree(api, candidate.base),
            )
            return
    native = _NATIVE_RETAINED_READS.get()
    if historical and native is not None and native.candidate == candidate:
        snapshot(api, candidate.base, destination, paths, cache, native_workflows=True)
    elif native_startup_workflows:
        snapshot(api, candidate.base, destination, paths, cache, native_startup_workflows=True)
    else:
        snapshot(api, candidate.base, destination, paths, cache)


def _prefetch_ordinary_snapshots(
    api: GitHub, candidate: Candidate, paths: list[str]
) -> dict[str, Any] | None:
    from .dependency_snapshots import snapshot_inventory, snapshot_selection

    objects = api._ordinary_objects
    if (
        objects is None
        or objects.blob_batches is None
        or objects.blob_batches.failed
        or objects.selected_original != candidate
        or objects.materialize_base_for != candidate
        or (base := objects.trees.get((api.repository, candidate.base))) is None
    ):
        return None
    tested = immutable_tree(api, candidate.head, fresh=True)
    if (api.repository, candidate.head) not in objects.trees:
        raise EligibilityError("tested immutable tree exceeds the visit inventory cache")
    slots = set()
    operational_cache = set()
    for head, tree in ((candidate.base, base), (candidate.head, tested)):
        blobs, extra = snapshot_inventory(tree, api.repository)
        operational, selected = snapshot_selection(paths, LOCK_PATHS, blobs, extra)
        for path in sorted(selected):
            entry = objects.entries.get((api.repository, head, path))
            if entry is None and path in operational:
                # Materialization still owns absence and contradiction checks.
                continue
            known_blob = blobs.get(path)
            if entry is not None and (known_blob is None or known_blob not in operational_cache):
                slots.add((head, path))
            if known_blob is not None:
                operational_cache.add(known_blob)
    _prefetch_ordinary_blobs(api, slots)
    # Keep the independent tested inventory read in the later stock proof.
    objects.recheck_tree = candidate.head
    return tested


def registry_fetch(api: GitHub, url: str, headers: dict[str, str] | None = None) -> bytes:
    """Share a run-wide network/deadline budget with bounded registry acquisition."""
    with _stock_transport(api, registry=True):
        window = _live_ordinary_final(api)
        if window is not None:
            window.require(False, "bounded ordinary final proof cannot acquire registry data")
        if api.requests >= min(450, api.request_limit) or time.monotonic() >= api.deadline - 30:
            api.defer_scheduled_work()
            raise URLError("trusted eligibility metadata budget exhausted; next schedule retries")
        if api._retained_quote is not None:
            api._retained_quote.registry(url)
        api.requests += 1
        from .dependencies import fetch_metadata

        return fetch_metadata(url, headers)


class _HistoricalSnapshots:
    """Bind the optional blob cache to one exact live BoxFerry evaluation pair."""

    def __init__(self, api: GitHub, candidate: Candidate) -> None:
        from .dependency_snapshots import HistoricalSnapshotCache

        self.__api = api
        self.__candidate = candidate
        self.__pid = os.getpid()
        self.__cache = HistoricalSnapshotCache()
        self.__paths: tuple[str, ...] | None = None
        self.__remaining = 2
        self.__busy = False

    def close(self) -> None:
        self.__remaining = 0
        self.__cache.clear()
        self.__paths = None

    @contextmanager
    def use(
        self, api: GitHub, candidate: Candidate, historical: bool
    ) -> Generator[HistoricalSnapshotCache]:
        try:
            if (
                self.__api is not api
                or api.repository != PRODUCER_REPOSITORY
                or candidate != self.__candidate
                or historical is not True
                or os.getpid() != self.__pid
                or self.__remaining == 0
                or self.__busy
            ):
                raise EligibilityError("historical snapshot reuse is outside its evaluation visit")
            self.__busy = True
            self.__remaining -= 1
            profile = api._retained_quote
            self.__cache.require_cached = profile is not None and profile.final
            yield self.__cache
        except BaseException:
            self.close()
            raise
        finally:
            self.__busy = False
            self.__cache.require_cached = False
            if self.__remaining == 0:
                self.close()

    def optional_locks(self, *, include_source: bool = False) -> dict[str, tuple[str, str] | None]:
        """Reconcile the independent evaluator inventories with the retained graph."""
        inventories = self.__cache._inventories
        p, o = self.__candidate.base, self.__candidate.head
        before = {path: inventories[p].get(path) for path in _OPTIONAL_LOCK_PATHS}
        if any(inventories[o].get(path) != identity for path, identity in before.items()):
            raise EligibilityError("historical optional lock changed across the Cargo-only pair")
        graph = self.__api._retained_objects
        if graph is not None:
            repo = self.__api.repository
            profile = self.__api._retained_quote
            final_cold = profile is not None and profile.final
            heads = (p, o, self.__candidate.source_head) if include_source or final_cold else (p, o)
            if final_cold:
                assert profile is not None
                if any(
                    (repo, head) not in graph.trees or (repo, head) in graph.recheck
                    for head in (*heads, profile.target)
                ):
                    raise EligibilityError("cold retained reproof lost a fresh retained inventory")
            for head in heads:
                key = repo, head
                rows = graph.optional_rows.get(key)
                if (
                    rows is None
                    or key in graph.optional_recheck
                    or any(rows[path] != identity for path, identity in before.items())
                ):
                    raise EligibilityError(
                        "historical optional lock disagrees with the retained graph"
                    )
                for path, identity in before.items():
                    if identity is not None and any(
                        (rows[str(parent)] or ("", ""))[0] != "040000"
                        for parent in Path(path).parents
                        if parent != Path(".")
                    ):
                        raise EligibilityError(
                            "historical optional lock has an unsafe graph parent"
                        )
        return before

    def cold_cargo_ready(self) -> bool:
        from .operational import OperationalError

        inventories = self.__cache._inventories
        if (
            self.__remaining != 1
            or self.__busy
            or self.__paths != ("Cargo.lock",)
            or set(inventories) != {self.__candidate.base, self.__candidate.head}
        ):
            return False
        try:
            return all(
                self.__cache.get(blob) is not None
                for rows in inventories.values()
                for _, blob in rows.values()
            )
        except OperationalError:
            return False

    def verify_paths(self, paths: list[str]) -> None:
        current = tuple(paths)
        if self.__paths is not None and current != self.__paths:
            raise EligibilityError("historical dependency comparison changed")
        self.__paths = current


@contextmanager
def historical_snapshots(api: GitHub, candidate: Candidate) -> Generator[_HistoricalSnapshots]:
    """Share only verified snapshot bytes inside one live retained evaluation visit."""
    if (
        api.repository != PRODUCER_REPOSITORY
        or type(candidate) is not Candidate
        or candidate.scope != "pull_request"
    ):
        raise EligibilityError("historical snapshot reuse requires an exact BoxFerry PR")
    session = _HistoricalSnapshots(api, candidate)
    graph = api._retained_objects
    if graph is not None:
        previous_rows, previous_recheck = graph.optional_rows, graph.optional_recheck
        graph.optional_rows = {
            (api.repository, head): None
            for head in (candidate.base, candidate.head, candidate.source_head)
        }
        graph.optional_recheck = set(graph.optional_rows)
    try:
        yield session
    finally:
        if graph is not None:
            graph.optional_rows, graph.optional_recheck = previous_rows, previous_recheck
        session.close()


def evaluate(
    api: GitHub,
    candidate: Candidate,
    state: dict[str, Any],
    now: datetime,
    *,
    historical: bool = False,
    snapshots: _HistoricalSnapshots | None = None,
    native_workflows: bool = False,
) -> dict[str, Any]:
    """Materialize inert dependency evidence only, then run the trusted age policy."""
    if snapshots is None:
        return _evaluate(
            api, candidate, state, now, historical=historical, native_workflows=native_workflows
        )
    if type(snapshots) is not _HistoricalSnapshots:
        raise EligibilityError("historical snapshot reuse requires a scoped visit")
    with snapshots.use(api, candidate, historical) as cache:
        return _evaluate(
            api, candidate, state, now, historical=True, cache=cache, snapshots=snapshots
        )


def _evaluate(
    api: GitHub,
    candidate: Candidate,
    state: dict[str, Any],
    now: datetime,
    *,
    historical: bool,
    cache: SnapshotCache | None = None,
    snapshots: _HistoricalSnapshots | None = None,
    native_workflows: bool = False,
) -> dict[str, Any]:
    from .dependencies import DependencyContext, check_dependencies

    paths = changed_paths(api, candidate)
    if snapshots is not None:
        snapshots.verify_paths(paths)
    context = DependencyContext.from_mapping(
        {
            "actor_login": candidate.actor_login,
            "actor_type": candidate.actor_type,
            "repository": api.repository,
            "base_revision": candidate.base,
            "head_revision": candidate.head,
            "changed_paths": paths,
        }
    )
    with tempfile.TemporaryDirectory(prefix="boxferry-dependency-metadata-") as temporary:
        root = Path(temporary)
        base, head = root / "base", root / "head"
        base.mkdir()
        head.mkdir()
        from .dependency_snapshots import (
            AcquisitionError,
            TreeEntries,
            fedora_pin_tree,
            isolated_fedora_pin_change,
            validate_pair,
        )
        from .operational import (
            PODMAN_LENS_REPOSITORY,
            PODMAN_NATIVE_PINS,
            OperationalError,
            SnapshotCache,
        )

        if cache is None:
            cache = SnapshotCache()
        try:
            tested = None if historical else _prefetch_ordinary_snapshots(api, candidate, paths)
            _snapshot_base(
                api,
                candidate,
                base,
                paths,
                cache,
                historical=historical,
                native_startup_workflows=native_workflows,
            )
            if tested is None:
                snapshot(api, candidate.head, head, paths, cache)
            else:
                snapshot(api, candidate.head, head, paths, cache, read_tree=lambda: tested)
            if snapshots is not None and paths == ["Cargo.lock"]:
                snapshots.optional_locks()
            validate_pair(base, head, paths, repository=api.repository)
        except (AcquisitionError, OperationalError) as error:
            raise EligibilityError(str(error)) from error
        if (
            not historical
            and candidate.scope in ("pull_request", "merge_group")
            and api.repository == PODMAN_LENS_REPOSITORY
            and paths == [PODMAN_NATIVE_PINS]
        ):
            verified: list[TreeEntries] = []
            for revision_sha, snapshot_root in ((candidate.base, base), (candidate.head, head)):
                try:
                    tree = fedora_pin_tree(revision_sha, api.get)
                except (AcquisitionError, EligibilityError, OSError):
                    # Check the other side even if this optional proof is unavailable.
                    continue
                entry = tree.get(PODMAN_NATIVE_PINS)
                path = snapshot_root / PODMAN_NATIVE_PINS
                try:
                    data = path.read_bytes() if path.exists() else None
                except OSError as error:
                    raise EligibilityError("exact Fedora pin snapshot is unavailable") from error
                if (entry is None and data is not None) or (
                    entry is not None
                    and (
                        entry[0] not in ("100644", "100755")
                        or data is None
                        or cache.get(entry[1]) != data
                    )
                ):
                    raise EligibilityError(
                        "exact Fedora pin snapshot disagrees with verified Git tree"
                    )
                verified.append(tree)
            if len(verified) == 2 and isolated_fedora_pin_change(*verified):
                context = replace(context, isolated_fedora_pin=True)
        result = check_dependencies(
            base,
            head,
            now=now,
            state=state,
            context=context,
            fetch=lambda url: registry_fetch(api, url),
            fetch_request=lambda url, headers: registry_fetch(api, url, dict(headers)),
        )
    # The policy evaluator may represent transport refusals as failure rows.
    # Keep its validated observations and suppress the incomplete report.
    api.check_scheduled_work(state=result["state"])
    result.update(
        candidate_sha=candidate.head,
        base_sha=candidate.base,
        source_head_sha=candidate.source_head,
        pull_request=candidate.number,
        scope=candidate.scope,
    )
    return result


def still_current(
    api: GitHub, candidate: Candidate, default_branch: str, *, defer_on_deadline: bool = False
) -> bool:
    try:
        current = (
            queue_candidate(api, candidate.head, default_branch)
            if candidate.scope == "merge_group"
            else pr_candidate(api, candidate.number)
        )
        return current == candidate
    except EligibilityError as error:
        if defer_on_deadline and isinstance(error, PROOF_TIMEOUTS):
            raise
        return False


def candidate_run(api: GitHub, run: dict[str, Any], candidate_sha: str) -> bool:
    """Only normal CI/Check, in this repository, at this exact tested revision."""
    expected_name = "Check" if api.repository.endswith("/docker-lens") else "CI"
    repository, head_repository = run.get("repository"), run.get("head_repository")
    return (
        isinstance(repository, dict)
        and repository.get("full_name") == api.repository
        and isinstance(head_repository, dict)
        and head_repository.get("full_name") == api.repository
        and run.get("event") in ("pull_request", "merge_group")
        and run.get("name") == expected_name
        and run.get("path") == workflow_file(api.repository)
        and run.get("head_sha") == candidate_sha
    )


@dataclass
class PinFrame:
    """A narrowly recognized mapping context; arbitrary YAML is never rewritten."""

    indent: int
    kind: str
    uses: str = ""
    repository: bool = False
    owner: PinFrame | None = None
    keys: set[str] = field(default_factory=set)


def quoted_line(value: str) -> bool:
    """Reject multiline quoted YAML instead of mistaking its text for mapping keys."""
    stripped = value.lstrip()
    if not stripped.startswith(("'", '"')):
        return True
    quote_character = stripped[0]
    position = 1
    while position < len(stripped):
        char = stripped[position]
        if quote_character == '"' and char == "\\":
            position += 2
            continue
        if char == quote_character:
            if quote_character == "'" and stripped[position : position + 2] == "''":
                position += 2
                continue
            tail = stripped[position + 1 :].strip()
            return not tail or tail.startswith("#")
        position += 1
    return False


def expected_ci_upgrade(trusted: bytes, before: str, after: str) -> bytes | None:
    """Replace only owned literal pins in recognized CI mappings, preserving bytes."""
    try:
        source = trusted.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "\0" in source or not SHA.fullmatch(before) or not SHA.fullmatch(after) or before == after:
        return None
    mapping = re.compile(
        r"(?P<indent> *)(?P<sequence>- )?(?P<key>[A-Za-z_][A-Za-z0-9_-]*):"
        r"(?P<value>[^\r\n]*)(?P<ending>\r?\n)?\Z"
    )
    scalar = re.compile(
        r"[ \t]*(?P<quote>['\"]?)(?P<token>[^'\"\s#]+)(?P=quote)"
        r"[ \t]*(?:\#[^\r\n]*)?\Z"
    )
    shared = re.compile(
        r"Strukturpiloten/boxferry/\.github/workflows/shared-[a-z0-9-]+\.yml@" + before + r"\Z"
    )
    local_action = re.compile(r"\./_automation/\.github/actions/shared-source\Z")
    local_step_actions = {
        "./_automation/.github/actions/shared-node",
        "./_automation/.github/actions/shared-crate-publish",
    }
    checkout = re.compile(r"actions/checkout@[0-9a-f]{40}\Z")
    annotation = re.compile(
        r"(?P<indent> *)# renovate: datasource=github-digest "
        r"depName=Strukturpiloten/boxferry currentValue=automation-v1[ \t]*(?:\r?\n)?\Z"
    )
    block = re.compile(r"(?:[!&][^\s]+[ \t]+)*[|>][1-9+-]*[ \t]*(?:\#.*)?\Z")
    frames: list[PinFrame] = []
    root_keys: set[str] = set()
    output: list[str] = []
    lines = source.splitlines(keepends=True)
    block_indent: int | None = None
    replacements = 0
    for index, line in enumerate(lines):
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if not stripped.strip() or stripped.startswith("#"):
            output.append(line)
            continue
        if block_indent is not None and indent > block_indent:
            output.append(line)
            continue
        block_indent = None
        if stripped.startswith("\t"):
            return None
        while frames and frames[-1].indent >= indent:
            frames.pop()
        match = mapping.fullmatch(line)
        if match is None:
            output.append(line)
            continue
        parent = frames[-1] if frames else None
        key_indent = indent
        if match["sequence"]:
            if parent is None or parent.kind != "steps" or indent != parent.indent + 2:
                output.append(line)
                continue
            parent = PinFrame(indent, "step")
            frames.append(parent)
            key_indent += 2
        key, value = match["key"], match["value"]
        keys = (
            root_keys
            if parent is None and key_indent == 0
            else parent.keys
            if parent is not None and key_indent == parent.indent + 2
            else None
        )
        if keys is not None:
            if key in keys:
                return None  # Duplicate mappings make pin ownership ambiguous.
            keys.add(key)
        if not quoted_line(value):
            return None
        if block.fullmatch(value.strip()):
            block_indent = indent
            output.append(line)
            continue
        literal = scalar.fullmatch(value)
        token = None if literal is None else literal["token"]
        direct_owner = (
            parent is not None
            and parent.kind in {"job", "step"}
            and key_indent == parent.indent + 2
        )
        replace = False
        if key == "uses" and direct_owner and token is not None:
            assert parent is not None
            parent.uses = token
            replace = shared.fullmatch(token) is not None
        elif token == before and parent is not None and key_indent == parent.indent + 2:
            if parent.kind == "env" and key == "AUTOMATION_SHA":
                replace = True
            elif parent.kind == "with" and parent.owner is not None:
                owner = parent.owner
                if key in {"automation_sha", "automation-sha"}:
                    replace = bool(
                        shared.fullmatch(owner.uses)
                        or local_action.fullmatch(owner.uses)
                        or (
                            key == "automation-sha"
                            and owner.kind == "step"
                            and owner.uses in local_step_actions
                        )
                    )
                elif key == "ref" and parent.repository and checkout.fullmatch(owner.uses):
                    marker = annotation.fullmatch(lines[index - 1]) if index else None
                    replace = marker is not None and len(marker["indent"]) == indent
        if (
            parent is not None
            and parent.kind == "with"
            and parent.owner is not None
            and parent.owner.kind == "step"
            and checkout.fullmatch(parent.owner.uses)
            and key_indent == parent.indent + 2
            and key == "repository"
        ):
            parent.repository = token == "Strukturpiloten/boxferry"
        if replace:
            assert literal is not None and token is not None
            updated = token.removesuffix(before) + after
            start = match.start("value") + literal.start("token")
            end = match.start("value") + literal.end("token")
            line = line[:start] + updated + line[end:]
            replacements += 1
        if not value.strip() or value.lstrip().startswith("#"):
            kind = "other"
            owner = None
            if key == "jobs" and parent is None and key_indent == 0:
                kind = "jobs"
            elif parent is not None and parent.kind == "jobs" and key_indent == parent.indent + 2:
                kind = "job"
            elif key == "steps" and direct_owner and parent is not None and parent.kind == "job":
                kind = "steps"
            elif key == "env" and (direct_owner or (parent is None and key_indent == 0)):
                kind = "env"
            elif key == "with" and direct_owner:
                kind, owner = "with", parent
            frames.append(PinFrame(key_indent, kind, owner=owner))
        output.append(line)
    return "".join(output).encode("utf-8") if replacements else None


def shared_default_tip(api: GitHub) -> tuple[str, str]:
    """Read canonical BoxFerry publication ancestry from fixed-origin API facts."""
    repository = api.request("GET", "/repos/Strukturpiloten/boxferry")
    branch = repository.get("default_branch") if isinstance(repository, dict) else None
    if not isinstance(branch, str) or not branch or any(char in branch for char in "\r\n\0"):
        raise EligibilityError("canonical shared repository has no valid default branch")
    path = f"/repos/Strukturpiloten/boxferry/git/ref/heads/{quote(branch, safe='')}"
    value = api.request("GET", path)
    target = value.get("object") if isinstance(value, dict) else None
    if (
        not isinstance(value, dict)
        or value.get("ref") != f"refs/heads/{branch}"
        or not isinstance(target, dict)
        or target.get("type") != "commit"
    ):
        raise EligibilityError("canonical shared default ref is not a commit")
    return branch, revision(target.get("sha"))


def retry_ci_upgrade(
    api: GitHub,
    candidate: Candidate,
    trusted: bytes,
    proposed: bytes,
    implementation: str,
) -> bool:
    """Permit only a published Renovate self-upgrade, with unchanged policy bytes."""
    from .admission import AdmissionError, parse_manifest

    if candidate.actor_login != "renovate[bot]" or candidate.actor_type != "Bot":
        return False
    try:
        before_manifest = file_bytes(api, ".github/automation.json", candidate.base)
        after_manifest = file_bytes(api, ".github/automation.json", candidate.head)
        if before_manifest is None or after_manifest is None:
            return False
        before, policy = parse_manifest(before_manifest)
        after, after_policy = parse_manifest(after_manifest)
        if before != implementation or before == after or policy != after_policy:
            return False
        baseline = file_bytes(api, workflow_file(api.repository), candidate.base)
        if baseline != trusted:
            return False
        policy_before = file_bytes(api, policy, candidate.base)
        policy_after = file_bytes(api, policy, candidate.head)
        if policy_before is None or policy_after != policy_before:
            return False
        branch, tip = shared_default_tip(api)
        if not source_ancestor(api, before, after) or not source_ancestor(api, after, tip):
            return False
        expected = expected_ci_upgrade(trusted, before, after)
        if expected is None or proposed != expected:
            return False
        # Do not authorize code which was removed from the published branch while
        # the proof was being assembled. Consumer identities are checked at POST.
        return shared_default_tip(api) == (branch, tip)
    except (AdmissionError, EligibilityError):
        return False


def hosted_runner_only_change(trusted: bytes, proposed: bytes, path: str) -> bool:
    """Recognize only corresponding owned runner tokens; every other byte must match."""
    from .operational import WORKFLOW, OperationalError, _runners

    if (
        trusted == proposed
        or max(len(trusted), len(proposed)) > MAX_FILE_BYTES
        or WORKFLOW.fullmatch(path) is None
        or b"\0" in trusted
        or b"\0" in proposed
    ):
        return False
    try:
        before, after = trusted.decode("utf-8"), proposed.decode("utf-8")
        old, new = _runners(before, path), _runners(after, path)
    except (UnicodeDecodeError, OperationalError):
        return False
    old_lines, new_lines = before.splitlines(keepends=True), after.splitlines(keepends=True)
    if not old or len(old) != len(new) or len(old_lines) != len(new_lines):
        return False
    if (
        any(pin.kind != "runner" or pin.source != "github-hosted" for pin in (*old, *new))
        or len({pin.line for pin in old}) != len(old)
        or len({pin.line for pin in new}) != len(new)
    ):
        return False
    # Moving existing plain matrix entries is not a literal version upgrade.
    if [pin.name for pin in old] != [pin.name for pin in new] and sorted(
        pin.name for pin in old
    ) == sorted(pin.name for pin in new):
        return False
    literal = re.compile(
        r" *(?:(?:- +)?runs-on:[ \t]*|- +)"
        r"(?P<runner>(?:ubuntu|macos|windows)-[0-9]+(?:\.[0-9]+)?(?:-[a-z0-9]+)*)"
        r"[ \t]*(?:\#[^\r\n]*)?(?:\r?\n)?\Z"
    )
    expected = list(old_lines)
    changed = False
    for previous, current in zip(old, new, strict=True):
        if (
            previous.line != current.line
            or previous.name.split("-", 1)[0] != current.name.split("-", 1)[0]
        ):
            return False
        left, right = old_lines[previous.line - 1], new_lines[current.line - 1]
        left_match, right_match = literal.fullmatch(left), literal.fullmatch(right)
        if (
            left_match is None
            or right_match is None
            or left_match["runner"] != previous.name
            or right_match["runner"] != current.name
        ):
            return False
        start, end = left_match.span("runner")
        expected[previous.line - 1] = left[:start] + current.name + left[end:]
        changed |= previous.name != current.name
    return changed and "".join(expected).encode("utf-8") == proposed


def retry_hosted_runner_upgrade(
    api: GitHub,
    candidate: Candidate,
    trusted: bytes,
    proposed: bytes,
    implementation: str,
) -> bool:
    """Admit Renovate's runner-only CI change under the unchanged interface-1 policy."""
    from .admission import AdmissionError, parse_manifest

    if candidate.actor_login != "renovate[bot]" or candidate.actor_type != "Bot":
        return False
    try:
        before = file_bytes(api, ".github/automation.json", candidate.base)
        after = file_bytes(api, ".github/automation.json", candidate.head)
        if before is None or after != before:
            return False
        selected, policy = parse_manifest(before)
        if selected != revision(implementation):
            return False
        path = workflow_file(api.repository)
        if file_bytes(api, path, candidate.base) != trusted:
            return False
        policy_before = file_bytes(api, policy, candidate.base)
        if policy_before is None or file_bytes(api, policy, candidate.head) != policy_before:
            return False
        return hosted_runner_only_change(trusted, proposed, path)
    except (AdmissionError, EligibilityError):
        return False


def rerun_ready(
    api: GitHub,
    candidate: Candidate,
    ledger: dict[str, int],
    default_branch: str,
    *,
    implementation: str | None = None,
    service_created_at: datetime | None = None,
    recovery_reservations: dict[str, Any] | None = None,
    effect_context: ServiceContext | None = None,
    ordinary_subjects: dict[str, int] | None = None,
    current_receipt: VerifiedCandidateReceipt | None = None,
) -> None:
    """After age eligibility changes, rerun once; never repair or expand a workflow."""
    from .recovery import ordinary_subject, spent_reservation
    from .retry_selection import allows_generic_retry

    mode = None if effect_context is None else effect_context.retry_accounting
    if not allows_generic_retry(api.repository, mode):
        return
    if mode is not None and candidate.scope != "pull_request":
        return
    subject = ordinary_subject(candidate.number, candidate.source_head)
    if candidate.head in ledger or subject in (ordinary_subjects or {}):
        return
    file_name = workflow_file(api.repository).split("/")[-1]
    run_head = candidate.head if candidate.scope == "merge_group" else candidate.source_head
    listing = api.get(f"actions/workflows/{file_name}/runs?head_sha={run_head}&per_page=20")
    runs = listing.get("workflow_runs", [])
    if not isinstance(runs, list):
        return
    for run in runs[:20]:
        if (
            not isinstance(run, dict)
            or not candidate_run(api, run, run_head)
            or run.get("event") != candidate.scope
        ):
            continue
        if candidate.scope == "pull_request":
            prs = run.get("pull_requests")
            if (
                not isinstance(prs, list)
                or len(prs) != 1
                or not isinstance(prs[0], dict)
                or prs[0].get("number") != candidate.number
                or not isinstance(prs[0].get("head"), dict)
                or prs[0]["head"].get("sha") != candidate.source_head
                or not isinstance(prs[0].get("base"), dict)
                or prs[0]["base"].get("sha") != candidate.base
            ):
                continue
        if service_created_at is not None and utc(run.get("created_at")) > service_created_at:
            return
        if (
            type(run.get("run_attempt")) is not int
            or run["run_attempt"] != 1
            or run.get("status") != "completed"
            or run.get("conclusion") != "failure"
        ):
            return
        # A candidate cannot use the trusted service to launch a modified workflow.
        trusted = file_bytes(api, workflow_file(api.repository), default_branch)
        proposed = file_bytes(api, workflow_file(api.repository), candidate.head)
        if trusted is None or proposed is None:
            return
        if proposed != trusted and (
            implementation is None
            or not (
                retry_ci_upgrade(api, candidate, trusted, proposed, implementation)
                or retry_hosted_runner_upgrade(api, candidate, trusted, proposed, implementation)
            )
        ):
            return
        run_id = run.get("id")
        if type(run_id) is not int or run_id < 1:
            raise EligibilityError("candidate CI run has an invalid identifier")
        if run_id in ledger.values() or spent_reservation(
            recovery_reservations or {}, run_id, candidate
        ):
            return
        jobs = api.get(f"actions/runs/{run_id}/attempts/1/jobs?per_page=100")
        all_jobs = jobs.get("jobs", [])
        if (
            not isinstance(all_jobs, list)
            or type(jobs.get("total_count")) is not int
            or jobs["total_count"] != len(all_jobs)
            or len(all_jobs) >= 100
            or not all(isinstance(job, dict) for job in all_jobs)
        ):
            return
        age_names = {
            "Lockfile release age",
            "Dependency eligibility",
            "lockfile-release-age",
            "Dependency eligibility / Dependency eligibility",
        }
        failed_age = False
        for job in all_jobs:
            name = str(job.get("name", ""))
            conclusion = job.get("conclusion")
            if job.get("status") != "completed" or conclusion not in (
                "success",
                "skipped",
                "failure",
            ):
                return
            if conclusion == "failure":
                if name in age_names:
                    failed_age = True
                elif name != "Required CI":
                    return
        if not failed_age:
            return
        if candidate.scope == "pull_request":
            if implementation is None:
                return
            if not prove_ordinary_retry(api, run, candidate, all_jobs, implementation):
                return
        actor = None
        if effect_context is not None:
            from .recovery import require_effect

            actor = require_effect(api, effect_context, revision(implementation), default_branch)
        if candidate.scope == "pull_request":
            try:
                current_candidate = pr_candidate(
                    api, candidate.number, expected_target=default_branch
                )
            except EligibilityError:
                return
            if current_candidate != candidate:
                return
        elif not still_current(api, candidate, default_branch):
            return
        protection = None
        if candidate.scope == "pull_request":
            from .recovery import active_queue_protection

            protection = active_queue_protection(api, default_branch)
            if effect_context is not None and current_receipt is None:
                return
        with api.receipt_budget() if current_receipt is not None else nullcontext():
            if current_receipt is not None and not live_candidate_receipts(api, current_receipt):
                return
            current = api.get(f"actions/runs/{run_id}")
        if not candidate_run(api, current, run_head) or any(
            current.get(key) != run.get(key)
            for key in (
                "id",
                "event",
                "run_attempt",
                "created_at",
                "status",
                "conclusion",
                "workflow_id",
                "check_suite_id",
                "pull_requests",
                "repository",
                "head_repository",
                "referenced_workflows",
            )
        ):
            return
        api.check_deadline()

        # Reserve the normal path's original run before a possibly ambiguous POST.
        def record_spend(original_id: int = run_id) -> None:
            ledger[candidate.head] = original_id
            if candidate.scope == "pull_request" and ordinary_subjects is not None:
                ordinary_subjects[subject] = original_id

        if mode is not None:
            from . import retry_routes

            if (
                effect_context is None
                or implementation is None
                or actor is None
                or current_receipt is None
                or protection is None
            ):
                raise EligibilityError("accounting retry lacks live service or receipt proof")
            retry_routes.ordinary(
                api,
                mode,
                effect_context,
                actor,
                implementation,
                default_branch,
                candidate,
                current,
                jobs,
                trusted,
                proposed,
                current_receipt,
                protection,
                record_spend,
            )
        else:
            record_spend()
            api.post(f"actions/runs/{run_id}/rerun-failed-jobs", {})
        return


def exact_original_attempt(api: GitHub, run: dict[str, Any]) -> dict[str, Any]:
    if type(run.get("run_attempt")) is not int or run["run_attempt"] != 1:
        raise EligibilityError("exact original CI attempt changed during retry proof")
    exact = api.get(f"actions/runs/{run['id']}/attempts/1")
    for key in (
        "id",
        "run_attempt",
        "workflow_id",
        "check_suite_id",
        "event",
        "path",
        "head_sha",
        "status",
        "conclusion",
        "pull_requests",
        "referenced_workflows",
        "repository",
        "head_repository",
        "created_at",
    ):
        if exact.get(key) != run.get(key):
            raise EligibilityError("exact original CI attempt changed during retry proof")
    return exact


def prove_ordinary_retry(
    api: GitHub,
    run: dict[str, Any],
    candidate: Candidate,
    jobs: list[dict[str, Any]],
    implementation: str,
) -> bool:
    from . import fresh_binding, recovery

    exact = exact_original_attempt(api, run)
    workflow = api.get(f"actions/workflows/{workflow_file(api.repository).rsplit('/', 1)[1]}")
    if (
        type(exact.get("workflow_id")) is not int
        or workflow.get("id") != exact["workflow_id"]
        or workflow.get("path") != exact.get("path")
    ):
        raise EligibilityError("ordinary retry requires the registered CI entry point")
    recovery.reader_reference(exact, implementation)
    try:
        artifact = recovery.hint_artifact(api, exact)
        if artifact is not None:
            hint = recovery.candidate_hint(api, exact, candidate, artifact=artifact)
            if (hint["candidate_sha"], hint["base_sha"]) != (candidate.head, candidate.base):
                return False
    except (EligibilityError, recovery.RecoveryRefused):
        return False
    if fresh_binding.opted_run(exact):
        locator = fresh_binding.hint(api, exact)
        if locator is None or locator["binding_mode"] != "event":
            return False
        fresh_binding.ordinary_attempt_selection(api, exact, candidate.number, locator)
    else:
        fresh_binding.legacy_event_emission(api, exact, candidate, jobs)
    from . import retry_evidence

    retry_evidence.prove_age_failure(api, exact, candidate, jobs, implementation)
    return True


def report_status_context(report: dict[str, Any]) -> str:
    context = admission_report_context(report)
    if context is not None:
        return context
    return report.get("ordinary_receipt_context", STATUS_CONTEXT)


def report_status(api: GitHub, report: dict[str, Any], run_id: int) -> object:
    status = report.get("status")
    if not isinstance(status, str):
        raise EligibilityError("dependency policy returned no status")
    state = {"pass": "success", "waiting": "pending", "failure": "failure"}.get(status)
    if state is None:
        raise EligibilityError("dependency policy returned an unknown status")
    detail = {
        "pass": "Dependency policy satisfied; compatibility checks remain required",
        "waiting": (
            "Age eligibility waiting; automatic recheck after "
            f"{report.get('retry_at') or 'next schedule'}"
        ),
        "failure": "Dependency eligibility failed; inspect the trusted service evidence",
    }[status]
    context = report_status_context(report)
    if "fresh_binding" in report:
        from .fresh_binding import status_context

        context = status_context(report["fresh_binding"])
    return api.post(
        f"statuses/{revision(report.get('candidate_sha'))}",
        {
            "state": state,
            "context": context,
            "description": detail[:140],
            "target_url": f"https://github.com/{api.repository}/actions/runs/{run_id}",
        },
    )


def _fedora_receipt_proof(report: dict[str, Any]) -> tuple[tuple[object, ...], ...]:
    """Distinguish a verified tag and an actual waiver from ordinary age evidence."""
    from .operational import PODMAN_NATIVE_PINS

    results = report.get("results")
    if not isinstance(results, list):
        return ()
    return tuple(
        (
            row.get("artifact_key"),
            row.get("integrity"),
            row.get("tag_evidence"),
            row.get("age_policy"),
        )
        for row in results
        if isinstance(row, dict)
        and row.get("path") == PODMAN_NATIVE_PINS
        and ("tag_evidence" in row or "age_policy" in row)
    )


def ordinary_receipt_context(
    api: GitHub,
    base: str,
    authority: str,
    number: int,
) -> str | None:
    """Keep adopted ordinary receipts isolated from legacy shared-context writers."""
    from .retry_cutover import PATH

    api.check_deadline()
    bases = api._ordinary_receipt_bases
    if base not in bases:
        raw = file_bytes(api, PATH, revision(base))
        value = None
        if raw is not None and len(raw) <= 16_384:
            try:
                from .recovery import unique_object

                value = json.loads(raw, object_pairs_hook=unique_object)
            except (ValueError, RecursionError):
                raise EligibilityError("protected ordinary receipt scope is malformed") from None
        bases[base] = (
            isinstance(value, dict)
            and type(value.get("schema")) is int
            and value["schema"] == 2
            and value.get("repository") == api.repository
            and value.get("mode") in ("continuing", "first-enablement")
        )
    api.check_deadline()
    if bases[base]:
        return ordinary_status_name(authority, number)
    return None


def service(
    api: GitHub,
    *,
    event_name: str,
    event: dict[str, Any],
    implementation: str,
    run_id: int,
    output: Path,
    now: datetime | None = None,
    run_attempt: int | None = None,
    diagnostics: OperatorObservations | None = None,
    scoped_retry: ScopedRetry | None = None,
) -> dict[str, Any]:
    """One serialized trusted service run; policy failure still persists evidence."""
    active = _ORDINARY_BLOB_VISIT.get()
    if active is not None:
        active.require_scope(api)
        if active.started:
            active.invalidate()
            raise EligibilityError("immutable blob service cannot be entered twice")
    api._candidate_archive = None
    now = now or datetime.now(UTC)
    revision(implementation)
    if event_name not in ALLOWED_EVENTS or run_id < 1:
        raise EligibilityError("dependency service requires a supported trusted event/run")
    repository = api.get("")
    default_branch = repository.get("default_branch")
    if not isinstance(default_branch, str) or not default_branch:
        raise EligibilityError("repository has no authoritative default branch")
    # GitHub establishes the executing workflow's identity; candidate event data
    # cannot substitute a different current run or an implementation revision.
    current_run = api.get(f"actions/runs/{run_id}")
    if (
        current_run.get("id") != run_id
        or current_run.get("event") != event_name
        or current_run.get("path") != WORKFLOW_PATH
        or current_run.get("head_branch") != default_branch
        or current_run.get("repository", {}).get("full_name") != api.repository
        or service_revision(current_run) != implementation
    ):
        raise EligibilityError("current service run is not the trusted default-branch caller")
    service_attempt = current_run.get("run_attempt")
    if (
        type(service_attempt) is not int
        or service_attempt < 1
        or (run_attempt is not None and run_attempt != service_attempt)
    ):
        raise EligibilityError("current service run has no exact positive attempt identity")
    head = revision(current_run.get("head_sha"))
    if api.get(f"compare/{head}...{quote(default_branch, safe='')}").get("status") not in {
        "ahead",
        "identical",
    }:
        raise EligibilityError("current service policy is outside trusted default-branch history")
    blobs = _start_ordinary_blob_batches(
        api,
        repository,
        current_run,
        implementation,
        default_branch,
        scoped=scoped_retry is not None,
    )
    ordinary = retained = False
    if scoped_retry is not None:
        from .recovery import scoped_reader_closure
        from .retry_selection import ProducerPolicy, source_policy

        if source_policy(api.repository) is not ProducerPolicy.SINGLE_ORIGINAL:
            raise EligibilityError("scoped selection requires the protected source policy")
        scoped_reader_closure(api, implementation)
        from .scoped_retry import ScopedRetry

        if type(scoped_retry) is not ScopedRetry:
            raise EligibilityError("scoped selection requires the exact protected adapter")
        ordinary = event_name == "schedule" and scoped_retry.retained is None
        retained = event_name == "schedule" and scoped_retry.has_retained_observation
        if blobs is not None and (
            not ordinary
            or not blobs.startup_taken
            or scoped_retry.selection._bridge is not blobs.bridge
            or scoped_retry.birth.repository != api.repository
            or scoped_retry.birth.repository_id != blobs.repository_id
            or (scoped_retry.birth.run, scoped_retry.birth.attempt) != blobs.original_attempt
        ):
            raise EligibilityError("immutable blobs differ from the verified scoped adapter")
    previous_reader = api._scoped_reader_revision
    api._scoped_reader_revision = implementation if retained else None
    protected = _OrdinaryObjects(blob_batches=blobs) if blobs is not None else None
    try:
        with (
            _ordinary_immutable_scope(api, ordinary),
            _retained_immutable_scope(api, retained),
            _requested_callback_cost(api, event_name, event) as phase,
        ):
            objects = protected if protected is not None else api._ordinary_objects
            if ordinary and objects is not None and scoped_retry is not None:
                birth = scoped_retry.birth
                if birth.repository == api.repository == PRODUCER_REPOSITORY:
                    objects.verified_scoped_reader = implementation
                    objects.selected_original = objects.materialize_base_for = Candidate(
                        birth.base,
                        birth.tested,
                        birth.pr,
                        birth.head,
                        "renovate[bot]",
                        "Bot",
                        "pull_request",
                    )
                    if blobs is not None and objects.selected_original != blobs.original:
                        blobs.invalidate()
                        raise EligibilityError(
                            "immutable blobs differ from the verified original graph"
                        )
            return _service_after_identity(
                api,
                event_name=event_name,
                event=event,
                implementation=implementation,
                run_id=run_id,
                output=output,
                now=now,
                diagnostics=diagnostics,
                scoped_retry=scoped_retry,
                current_run=current_run,
                service_attempt=service_attempt,
                default_branch=default_branch,
                phase=phase,
                protected=protected,
            )
    finally:
        api._scoped_reader_revision = previous_reader
        if retained and scoped_retry is not None:
            scoped_retry.selection._release_retained_receiver(api)


def _native_epoch_source(
    api: GitHub, current: dict[str, Any], context: ServiceContext, implementation: str
) -> str | None:
    """Locate a positive activation on this immutable schedule caller only."""
    from .retry_routes import scoped_proof_window
    from .retry_selection import ProducerPolicy, source_policy

    run = current.get("id")
    attempt = current.get("run_attempt")
    repository = current.get("repository")
    head_repository = current.get("head_repository")
    if (
        source_policy(api.repository) is not ProducerPolicy.NATIVE_PREFIX
        or api._scheduled_work is None
        or type(run) is not int
        or run < 1
        or type(attempt) is not int
        or (run, attempt) != (context.run_id, context.attempt)
        or attempt != 1
        or current.get("event") != "schedule"
        or current.get("head_branch") != "main"
        or current.get("path") != WORKFLOW_PATH
        or current.get("status") != "in_progress"
        or "conclusion" not in current
        or current["conclusion"] is not None
        or service_revision(current) != implementation
        or not isinstance(repository, dict)
        or not isinstance(head_repository, dict)
        or repository.get("full_name") != api.repository
        or head_repository.get("full_name") != api.repository
        or type(repository.get("id")) is not int
        or type(head_repository.get("id")) is not int
        or repository["id"] != head_repository["id"]
        or repository["id"] < 1
        or context.can_prepare
        or context.can_effect
    ):
        return None
    caller = revision(current.get("head_sha"))
    with scoped_proof_window(api, api.deadline):
        data = file_bytes(api, "automation/data/retry-prefix-epoch.json", caller)
        if not data or len(data) > 4096:
            return None
        try:
            from .recovery import unique_object

            epoch = json.loads(data, object_pairs_hook=unique_object)
        except (ValueError, RecursionError):
            return None
        if (
            not isinstance(epoch, dict)
            or epoch.get("schema") != "boxferry.retry-prefix-epoch.v1"
            or type(epoch.get("repository_id")) is not int
            or epoch["repository_id"] != repository["id"]
            or epoch.get("implementation") != implementation
        ):
            return None
        return caller


def _observe_preactivation_bypasses(
    api: GitHub, current: dict[str, Any], implementation: str
) -> None:
    """Use only spare budget after publication and keep the result out of policy state."""
    from .admission_job import check_receipt_publisher_origin
    from .recovery import preactivation_bypass_visibility

    requests, seconds = 8, 10  # Four source reads and four protection reads.
    ceiling = api.request_limit - RECEIPT_SERVICE_REQUESTS
    if (
        current.get("event") != "schedule"
        or type(current.get("run_attempt")) is not int
        or current["run_attempt"] != 1
        or current.get("status") != "in_progress"
        or "conclusion" not in current
        or current["conclusion"] is not None
        or current.get("referenced_workflows")
        != [{"path": f"{SHARED_WORKFLOW_PATH}@{implementation}", "sha": implementation}]
        or api.requests + requests > ceiling
        or time.monotonic() + seconds > api.deadline - RECEIPT_SERVICE_SECONDS
    ):
        return
    try:
        check_receipt_publisher_origin(api, current)
        with api.scheduled_budget(
            requests=requests,
            seconds=seconds,
            ceiling=ceiling,
            reserve_seconds=RECEIPT_SERVICE_SECONDS,
        ):
            result = preactivation_bypass_visibility(api, current["head_sha"], implementation)
        if result is not None:
            result.update(
                run=current["id"],
                attempt=1,
                workflow=current["workflow_id"],
                caller=current["head_sha"],
                reader=implementation,
            )
            print(
                "Dependency eligibility preactivation bypass visibility: "
                + json.dumps(result, sort_keys=True),
                file=sys.stderr,
            )
    except (ValueError, TypeError, OSError):
        # This optional observation must not change service status or its archive.
        return


def _require_native_unspent(
    candidate: Candidate,
    original_run: int,
    previous: dict[str, Any] | None,
    ledger: dict[str, int],
    subjects: dict[str, int],
    recoveries: dict[str, Any],
    *,
    mirrored: bool,
) -> None:
    from .recovery import ordinary_subject, spent_ordinary, spent_reservation

    if mirrored:
        # Only the current C's exact mirror can be omitted from this comparison.
        # The immutable predecessor and all other live entries remain intact.
        ledger = dict(ledger)
        subjects = dict(subjects)
        if ledger.get(candidate.head) == original_run:
            ledger.pop(candidate.head)
        subject = ordinary_subject(candidate.number, candidate.source_head)
        if subjects.get(subject) == original_run:
            subjects.pop(subject)
    current = {"reruns": ledger, "ordinary_subjects": subjects}
    if (
        spent_ordinary(previous, original_run, candidate)
        or spent_ordinary(current, original_run, candidate)
        or spent_reservation(recoveries, original_run, candidate, label=True)
    ):
        from .recovery import RecoveryRefused

        raise RecoveryRefused("native original is already covered by an inherited allowance")


def _service_after_identity(
    api: GitHub,
    *,
    event_name: str,
    event: dict[str, Any],
    implementation: str,
    run_id: int,
    output: Path,
    now: datetime,
    diagnostics: OperatorObservations | None,
    scoped_retry: ScopedRetry | None,
    current_run: dict[str, Any],
    service_attempt: int,
    default_branch: str,
    phase: _CallbackPhase,
    protected: _OrdinaryObjects | None = None,
) -> dict[str, Any]:
    from .recovery import (
        AccountingAdmissionIncomplete,
        RecoveryProofDeferred,
        RecoveryRefused,
        RecoveryRefusedAfterObservation,
        assert_observation_carry,
        native_observation_context,
        native_observation_proof,
        probe_retained,
        recover,
        recover_retained,
        retained_pr,
        service_context,
    )
    from .retry_selection import ProducerPolicy, observer_frontier, source_policy

    run_number = current_run.get("run_number")
    history = ObservationHistory(prior_expected=type(run_number) is int and run_number > 1)
    native_restore_error = None
    native_deferred_root = None
    previous = None
    with phase("history_restore"), api.observation_budget(), _initial_ancestry_proofs(api):
        try:
            effect_context = native_observation_context(
                api, current_run, implementation, default_branch, now, history
            )
        except (EligibilityError, RecoveryRefused) as error:
            native_restore_error = str(error)
            native_deferred_root = history.native_observation_verified_root
            history = ObservationHistory(prior_expected=history.prior_expected)
            effect_context = None
        if effect_context is None:
            previous = previous_state(api, implementation, default_branch, now, history=history)
    if effect_context is None:
        with phase("history_reconcile"), _ordinary_blob_consumer(api, protected):
            effect_context = service_context(
                api,
                current_run,
                previous,
                implementation,
                default_branch,
                now,
                observations=history,
            )
    if history.unavailable is not None or history.overflow or history.metadata_since is not None:
        # The protected selector can recover exact facts while this execution
        # stays observation-only if its generic history proof remains incomplete.
        effect_context.can_prepare = effect_context.can_effect = False
        frontier = effect_context.frontier
        frontier["authority"] = False
        frontier["observation_only"] = True
        if history.unavailable is not None or history.overflow:
            frontier["fence"] = frontier.get("fence") or (
                "prior observation gap identities exceeded their bound"
                if history.overflow
                else history.unavailable
            )
        if history.overflow or history.metadata_since is not None:
            history.record_gaps(
                set(history.gaps or []) | set(frontier.get("observation_gaps", [])), incomplete=True
            )
            history.write_gaps(frontier)
    policy = source_policy(api.repository)
    scoped_source = policy is ProducerPolicy.SINGLE_ORIGINAL
    native_source = policy is ProducerPolicy.NATIVE_PREFIX
    if scoped_retry is not None and (
        not scoped_source
        or effect_context.claim_observer is None
        or effect_context.can_effect
        or effect_context.can_prepare
        or effect_context.retry_accounting is not None
    ):
        raise EligibilityError("scoped selection requires an observation-only service actor")
    previous = effect_context.previous
    dependency_state = (
        {"schema_version": 1, "first_seen": {}}
        if previous is None
        else previous["dependency_state"]
    )
    if history.native_observation_root is not None:
        dependency_state = deepcopy(dependency_state)
    ledger = {} if previous is None else previous["reruns"]
    ordinary_subjects = {} if previous is None else previous.get("ordinary_subjects", {})
    if scoped_source or native_source:
        # Keep independently settled predecessor facts stable when the current
        # invocation records its own new charge.
        ledger = dict(ledger)
        ordinary_subjects = dict(ordinary_subjects)
    recoveries = {} if previous is None else deepcopy(previous.get("recoveries", {}))
    scan = ScheduledScan.restore(previous or {})
    candidates: list[Candidate] = []
    fresh_candidates: list[Binding] = []
    retained: list[tuple[int, int | None]] = []
    errors: list[str] = []
    if native_restore_error is not None:
        errors.append(f"Native observation restore deferred: {native_restore_error}")
    if (
        event_name == "schedule"
        and scoped_retry is not None
        and scoped_retry.has_retained_observation
    ):
        receiver_token = _RECONCILED_RETAINED_RECEIVER.set((api, effect_context))
        try:
            scoped_retry.selection._bind_retained_receiver(
                api, effect_context, current_run, implementation, default_branch
            )
        except RecoveryRefused as error:
            errors.append(f"Retained successor receiver deferred: {error}")
        finally:
            _RECONCILED_RETAINED_RECEIVER.reset(receiver_token)
    if "observation_gaps" in effect_context.frontier:
        errors.append("Prior dependency observations remain incomplete within the history window")
    if effect_context.frontier.get("fence"):
        errors.append(f"Recovery suspended: {effect_context.frontier['fence']}")
    if effect_context.frontier.get("pending"):
        errors.append("Recovery deferred: another service attempt has no completed closure yet")
    deferred: list[dict[str, Any]] = []
    no_action: list[dict[str, Any]] = []
    if event_name == "workflow_run":
        with phase("source_selection"), _resolution_context(event):
            source_id = event.get("workflow_run", {}).get("id")
            if type(source_id) is not int or source_id < 1:
                _resolution_guard("source-run-id-invalid")
                raise EligibilityError("workflow_run event has no valid source identifier")
            _resolution_observe("source-run")
            source = api.get(f"actions/runs/{source_id}")
            _resolution_source(source)
            head = revision(source.get("head_sha"))
            if not candidate_run(api, source, head):
                _resolution_guard("source-run-rejected")
                raise EligibilityError(
                    "workflow_run source is outside the read-only candidate CI allowlist"
                )
            if diagnostics is not None:
                diagnostics.record_run(source_id, source)
            try:
                if source.get("event") == "merge_group":
                    _resolution_observe("queue-protection", tested_sha=head)
                    candidates.append(
                        queue_candidate(
                            api,
                            head,
                            default_branch,
                            wait_for_pending=event.get("action") == "requested",
                        )
                    )
                else:
                    prs = source.get("pull_requests", [])
                    _resolution_observe(
                        "pull-request", source_pr_count=len(prs) if type(prs) is list else None
                    )
                    if (
                        not isinstance(prs, list)
                        or len(prs) != 1
                        or not isinstance(prs[0], dict)
                        or type(prs[0].get("number")) is not int
                        or prs[0]["number"] < 1
                    ):
                        _resolution_guard("source-pr-cardinality")
                        raise EligibilityError("candidate CI run has no unique authoritative PR")
                    from . import fresh_binding

                    number = prs[0]["number"]
                    fresh_selected, fresh = False, None
                    locator = None
                    deferred_reason = "Fresh PR locator arrival window elapsed."
                    try:
                        if event.get("action") == "requested" or fresh_binding.opted_run(source):
                            source = fresh_binding.callback_source(api, source, default_branch)
                    except (EligibilityError, RecoveryRefused) as error:
                        fresh_selected = None
                        deferred_reason = f"Fresh PR binding refused: {error}"
                    if fresh_selected is not None and fresh_binding.opted_run(source):
                        if type(source.get("id")) is not int or source["id"] != source_id:
                            raise EligibilityError("fresh PR callback differs from its source run")
                        try:
                            locator = fresh_binding.hint(
                                api,
                                source,
                                timeout=120 if event.get("action") == "requested" else 0,
                            )
                            if locator is None:
                                fresh_selected = None
                            else:
                                fresh_selected, fresh = fresh_binding.locate_run(
                                    api,
                                    source,
                                    implementation,
                                    number,
                                    now=now,
                                    locator=locator,
                                )
                        except (EligibilityError, RecoveryRefused) as error:
                            fresh_selected = None
                            deferred_reason = f"Fresh PR binding refused: {error}"
                    if fresh is not None:
                        fresh_candidates.append(fresh)
                    elif fresh_selected is not False:
                        deferred.append(
                            {
                                "pull_request": number,
                                "source_run_id": source_id,
                                "source_head_sha": head,
                                "reason": deferred_reason,
                                "next_action": (
                                    "The completed callback or existing schedule can recheck; "
                                    "no candidate, status or recovery effect was produced."
                                ),
                            }
                        )
                    else:
                        if (
                            scoped_retry is not None
                            and number == scoped_retry.birth.pr
                            and source_id == scoped_retry.birth.run
                            and target_revision(api, default_branch) != scoped_retry.birth.base
                        ):
                            original = retained_pr(api, number, default_branch)
                        else:
                            original = probe_retained(api, number, default_branch, run=source)
                        candidate = (
                            original.historical
                            if original is not None
                            else pr_candidate(api, number)
                        )
                        if locator is not None and (
                            candidate.head,
                            candidate.base,
                            candidate.source_head,
                        ) != (
                            locator["candidate_sha"],
                            locator["event_base_sha"],
                            locator["source_head_sha"],
                        ):
                            deferred.append(
                                {
                                    "pull_request": number,
                                    "source_run_id": source_id,
                                    "source_head_sha": head,
                                    "reason": "Live PR graph differs from original selection",
                                    "next_action": (
                                        "A later exact event or schedule can recheck the PR."
                                    ),
                                }
                            )
                        elif original is not None:
                            if head not in {
                                original.historical.source_head,
                                original.historical.head,
                            }:
                                raise EligibilityError(
                                    "source callback differs from retained original"
                                )
                            retained.append((number, source_id))
                        else:
                            if head not in {candidate.source_head, candidate.head}:
                                _resolution_guard(
                                    "source-head-stale", pr_source_sha=candidate.source_head
                                )
                                raise EligibilityError(
                                    "candidate CI run is stale relative to the live PR"
                                )
                            candidates.append(candidate)
            except QueueGroupAbsent as absent:
                if event.get("action") != "completed" or source.get("id") != source_id:
                    raise EligibilityError(
                        "absent queue closure requires this exact completed callback"
                    ) from absent
                no_action.append(
                    merged_queue_completion(
                        api,
                        source,
                        implementation,
                        default_branch,
                        now,
                        absent,
                        listener=current_run
                        if (
                            not effect_context.can_effect
                            and not effect_context.can_prepare
                            and effect_context.frontier.get("authority") is False
                            and effect_context.frontier.get("observation_only") is True
                            and not effect_context.frontier.get("cutover")
                            and event.get("workflow_run", {}).get("run_attempt")
                            == source.get("run_attempt")
                            and event.get("workflow_run", {}).get("head_sha") == head
                        )
                        else None,
                    )
                )
            except QueueTargetMoved as moved:
                binding = moved.binding
                if (
                    source.get("event") != "merge_group"
                    or type(source.get("id")) is not int
                    or source.get("id") != source_id
                    or type(source.get("run_attempt")) is not int
                    or source["run_attempt"] < 1
                    or event.get("action") not in {"requested", "completed"}
                    or binding.scope != "merge_group"
                    or binding.head != head
                    or binding.queue_target != default_branch
                    or binding.base != moved.before
                ):
                    raise EligibilityError(
                        "queue movement lacks this exact trusted source callback"
                    ) from moved
                deferred.append(
                    {
                        "pull_request": binding.number,
                        "source_run_id": source_id,
                        "source_head_sha": binding.source_head,
                        "reason": str(moved),
                        "next_action": (
                            "The completed CI callback or existing hourly schedule will re-resolve "
                            "the live queue; no candidate was evaluated "
                            "and no action was requested."
                        ),
                        "queue_movement": {
                            "kind": "queue-target-moved",
                            "stage": "queue-current",
                            "target_branch": default_branch,
                            "before_sha": moved.before,
                            "after_sha": moved.after,
                            "tested_sha": head,
                            "source_run_attempt": source["run_attempt"],
                        },
                    }
                )
            except CandidateComputationPending as pending:
                if source.get("event") != "merge_group" and head not in {
                    pending.source_head,
                    pending.merge_head,
                }:
                    raise EligibilityError(
                        "candidate CI run is stale relative to the pending PR"
                    ) from pending
                if source.get("event") == "merge_group":
                    _resolution_observe(emit=True, outcome="deferred")
                deferred.append(
                    {
                        "pull_request": pending.number,
                        "source_run_id": source_id,
                        "source_head_sha": head,
                        "reason": str(pending),
                        "next_action": (
                            "The completed CI callback or existing hourly schedule "
                            "will recheck live metadata."
                        ),
                    }
                )
            except ClosedPullRequest as closed:
                if (
                    event.get("action") != "completed"
                    or source.get("status") != "completed"
                    or closed.identity[0] != default_branch
                    or head not in {closed.source_head, closed.merge_head}
                ):
                    raise EligibilityError(
                        "closed PR is not bound to this exact completed callback"
                    ) from closed
                no_action.append(
                    {
                        "pull_request": closed.number,
                        "source_run_id": source_id,
                        "source_head_sha": head,
                        "reason": str(closed),
                        "next_action": (
                            "No evaluation, eligibility status or rerun is needed "
                            "for this closed PR."
                        ),
                    }
                )
    reports: dict[str, Any] = {}
    enrolled_output = "accounting_observer" in effect_context.frontier
    pending_statuses: dict[
        str, tuple[dict[str, Any], Callable[[], bool], ScheduledWork | None]
    ] = {}
    report_bytes = 0

    def report_has_space(head: str, report: dict[str, Any]) -> bool:
        nonlocal report_bytes
        if not enrolled_output:
            return True
        from .retry_cutover import RECEIVER_DETAIL_DEFERRED, receiver_report_bytes

        size = receiver_report_bytes(head, report)
        if report_bytes + size > MAX_STATE_BYTES or len(reports) >= 100:
            if RECEIVER_DETAIL_DEFERRED not in errors:
                errors.append(RECEIVER_DETAIL_DEFERRED)
            return False
        report_bytes += size
        return True

    def stage_status(head: str, report: dict[str, Any], publish: Callable[[], bool]) -> None:
        pending_statuses[head] = report, publish, api._scheduled_work

    def evaluate_fresh(binding: Binding) -> None:
        nonlocal dependency_state
        candidate = binding.candidate
        try:
            # Always evaluate the located X itself. Equal-tree N is only an admission guard.
            with phase("evaluation"):
                report = evaluate(api, candidate, dependency_state, now)
            dependency_state = report.pop("state")
            api.check_scheduled_work()
            from . import fresh_binding

            with phase("evaluation"):
                current = fresh_binding.resolve(
                    api,
                    candidate_sha=candidate.head,
                    implementation=implementation,
                    number=candidate.number,
                    run_id=binding.descriptor["source_run_id"],
                    run_attempt=1,
                    event_base=binding.descriptor["event_base_sha"],
                    now=now,
                )
            api.check_scheduled_work()
            if not fresh_binding.same_descriptor(current.descriptor, binding.descriptor, now):
                raise EligibilityError("fresh PR binding changed during exact-object evaluation")
            report["fresh_binding"] = current.descriptor
            if not report_has_space(candidate.head, report):
                return
            if enrolled_output:
                proved_at = time.monotonic()

                def publish_fresh() -> bool:
                    recheck_at = now + timedelta(seconds=max(0.0, time.monotonic() - proved_at))
                    latest = fresh_binding.resolve(
                        api,
                        candidate_sha=candidate.head,
                        implementation=implementation,
                        number=candidate.number,
                        run_id=current.descriptor["source_run_id"],
                        run_attempt=1,
                        event_base=current.descriptor["event_base_sha"],
                        now=recheck_at,
                    )
                    if not fresh_binding.same_descriptor(
                        current.descriptor, latest.descriptor, recheck_at
                    ):
                        return False
                    api.check_scheduled_work()
                    report_status(api, report, run_id)
                    return True

                stage_status(candidate.head, report, publish_fresh)
            else:
                with phase("status_confirmation"):
                    report_status(api, report, run_id)
            reports[candidate.head] = report
            # This source-binding capability authorizes no retry/recovery effect.
        except (EligibilityError, RecoveryRefused) as error:
            api.check_scheduled_work()
            errors.append(f"PR {candidate.number}: fresh binding refused: {error}")

    def defer_candidate_proof(message: str, *, scheduled_diagnostic: str | None = None) -> None:
        api.defer_scheduled_work()
        try:
            api.check_scheduled_work(state=dependency_state)
        except ScheduledBudgetDeferred as error:
            if scheduled_diagnostic is None:
                raise
            raise ScheduledBudgetDeferred(error.state, diagnostic=scheduled_diagnostic) from error
        errors.append(message)

    def record_scoped_spend() -> None:
        assert scoped_retry is not None
        from .recovery import ordinary_subject

        birth = scoped_retry.birth
        ledger[birth.tested] = birth.run
        ordinary_subjects[ordinary_subject(birth.pr, birth.head)] = birth.run

    def scoped_available(candidate: Candidate) -> bool:
        assert scoped_retry is not None
        from .recovery import ordinary_subject, spent_reservation

        birth = scoped_retry.birth
        return (
            candidate.scope == "pull_request"
            and candidate.number == birth.pr
            and birth.tested not in ledger
            and birth.run not in ledger.values()
            and ordinary_subject(birth.pr, birth.head) not in ordinary_subjects
            and not spent_reservation(recoveries, birth.run, candidate)
        )

    native_epoch: str | None = None
    native_epoch_loaded = False
    native_epoch_failed = False
    native_topic = "renovate/cargo-lock-file-maintenance"
    native_publication = None
    native_publication_work: ScheduledWork | None = None
    retained_next = False
    retained_enrolled: bool | None = None

    def native_caller() -> str | None:
        nonlocal native_epoch, native_epoch_loaded, native_epoch_failed
        if native_restore_error is not None or history.native_observation_interrupted is not None:
            return None
        if not native_epoch_loaded:
            native_epoch_loaded = True
            try:
                native_epoch = _native_epoch_source(
                    api, current_run, effect_context, implementation
                )
            except EligibilityError as error:
                native_epoch_failed = True
                # The optional route uses its own reserve. An ordinary report may
                # continue only if the enclosing visit still has its stock budget.
                api.check_scheduled_work()
                api.check_deadline()
                errors.append(f"Native retry activation lookup unavailable: {error}")
        return native_epoch

    def native_retained_enrolled() -> bool:
        nonlocal retained_enrolled
        if retained_enrolled is not None:
            return retained_enrolled
        retained_enrolled = False
        from .recovery import signed_caller_inventory
        from .retry_accounting import Refused
        from .retry_routes import scoped_proof_window

        try:
            caller = revision(current_run.get("head_sha"))
            observation = native_observation_proof(api, effect_context, caller, implementation)
            if observation is not None:
                retained_enrolled = observation.retained_policy_present
            elif native_caller() is not None:
                # Rootless visits still need a signed tree. Share that immutable
                # inventory with the initial epoch loader in this invocation.
                with scoped_proof_window(api, api.deadline):
                    inventory = signed_caller_inventory(api, caller)
                    effect_context.native_caller_inventory = inventory
                    retained_enrolled = inventory.retained_policy_present
        except (EligibilityError, RecoveryRefused, Refused) as error:
            api.check_scheduled_work()
            api.check_deadline()
            errors.append(f"Native retained enrollment lookup unavailable: {error}")
        return retained_enrolled

    def record_native_spend(binding: RetryBinding) -> None:
        from .recovery import ordinary_subject

        graph = binding.original
        ledger[graph.tested] = binding.original_run
        ordinary_subjects[ordinary_subject(graph.pr, graph.source)] = binding.original_run

    def evaluate_native_ordinary(
        candidate: Candidate, receipt: VerifiedCandidateReceipt, caller: str
    ) -> None:
        from .recovery import native_listener

        live = api.get(f"pulls/{candidate.number}")
        head = live.get("head")
        if (
            not isinstance(head, dict)
            or head.get("ref") != native_topic
            or head.get("sha") != candidate.source_head
        ):
            return
        mirror = None

        def require_unspent(binding: RetryBinding) -> None:
            _require_native_unspent(
                candidate,
                binding.original_run,
                effect_context.previous,
                ledger,
                ordinary_subjects,
                recoveries,
                mirrored=mirror == binding,
            )

        def record(binding: RetryBinding) -> None:
            nonlocal mirror
            require_unspent(binding)
            record_native_spend(binding)
            mirror = binding

        with _observe_native_retry(api, diagnostics, candidate.number):
            module, sources = native_listener(api, implementation, caller, retained=False)
            sources.close()  # Ordinary qualification pays its own policy and route evidence.
            module.ordinary_visit(
                api,
                effect_context,
                candidate,
                receipt,
                caller,
                implementation,
                record,
                require_unspent,
            )

    def evaluate_candidate(candidate: Candidate) -> bool:
        nonlocal dependency_state
        from .admission_job import PINNED_WORKFLOWS, POLICY, enrolled_receipt_base
        from .recovery import MANIFEST_PATH

        work = api._scheduled_work
        observation = None if work is None else work.ordinary_source_ref
        native_source_ref = (
            observation[1] if observation is not None and observation[0] is candidate else None
        )
        try:
            before = None
            admission_context = None
            with phase("status_confirmation"):
                objects = api._ordinary_objects
                if (
                    objects is not None
                    and objects.blob_batches is not None
                    and not objects.blob_batches.failed
                    and objects.selected_original == candidate
                    and all(
                        objects.entries.get((api.repository, candidate.base, path), ("", ""))[0]
                        == "100644"
                        for path in (*PINNED_WORKFLOWS, MANIFEST_PATH, POLICY)
                    )
                ):
                    _prefetch_ordinary_blobs(
                        api,
                        {
                            (candidate.base, path)
                            for path in (*PINNED_WORKFLOWS, MANIFEST_PATH, POLICY)
                        },
                    )
                if enrolled_receipt_base(api, candidate.base, implementation):
                    admission_context = admission_status_name(
                        implementation,
                        candidate.scope,
                        candidate.number if candidate.scope == "pull_request" else None,
                    )
                if candidate.scope == "pull_request" or admission_context is not None:
                    before = observe_receipt_status_page(api, candidate.head)
            with phase("evaluation"):
                native_workflows = (
                    native_source
                    and event_name == "schedule"
                    and candidate.scope == "pull_request"
                    and candidate.actor_login == "renovate[bot]"
                    and candidate.actor_type == "Bot"
                    and native_source_ref == native_topic
                    and candidate.base == current_run.get("head_sha")
                    and native_caller() is not None
                )
                if native_workflows:
                    report = evaluate(api, candidate, dependency_state, now, native_workflows=True)
                else:
                    report = evaluate(api, candidate, dependency_state, now)
            dependency_state = report.pop("state")
            api.check_scheduled_work()
            with phase("evaluation"):
                current = still_current(api, candidate, default_branch)
            api.check_scheduled_work()
            if not current:
                if diagnostics is not None:
                    diagnostics.changed[candidate.number] = candidate.source_head
                errors.append(
                    f"PR {candidate.number}: candidate changed during evaluation; "
                    "next event rechecks"
                )
                return True
            previous_report = None if previous is None else previous["reports"].get(candidate.head)
            bindings = {
                "candidate_sha": candidate.head,
                "base_sha": candidate.base,
                "source_head_sha": candidate.source_head,
                "pull_request": candidate.number,
                "scope": candidate.scope,
            }
            ready_receipt = (
                isinstance(previous_report, dict)
                and previous_report.get("status") == "pass"
                and "fresh_binding" not in previous_report
                and all(previous_report.get(key) == value for key, value in bindings.items())
                and report["status"] == "pass"
                and _fedora_receipt_proof(previous_report) == _fedora_receipt_proof(report)
            )
            # A restarted waiter must see a completed artifact BEFORE it starts.
            # Reuse the proven prior run instead of racing this run's upload.
            receipt_run_id = (
                previous["run_id"] if ready_receipt and previous is not None else run_id
            )
            publish = True
            receipt_context = None
            current_receipt = None
            if admission_context is not None:
                report[ADMISSION_RECEIPT_CONTEXT] = admission_context
            elif candidate.scope == "pull_request":
                with phase("status_confirmation"):
                    receipt_context = ordinary_receipt_context(
                        api,
                        candidate.base,
                        implementation,
                        candidate.number,
                    )
                if receipt_context is not None:
                    report["ordinary_receipt_context"] = receipt_context
            if not report_has_space(candidate.head, report):
                return False
            if (candidate.scope == "pull_request" or admission_context is not None) and report[
                "status"
            ] == "pass":
                # Global reports cover only the selected scan slice. Resolve the
                # candidate's completed receipt before replacing its status URL;
                # it supplies readiness only, never observations or effect authority.
                api.check_scheduled_work(reserve_requests=32, reserve_seconds=40)
                observation = None if diagnostics is None else ReceiptObservation()
                receipt = None
                try:
                    if isinstance(before, PROOF_TIMEOUTS):
                        raise before
                    if before is None:
                        raise EligibilityError(
                            "candidate has no status observation before evaluation"
                        )
                    with phase("status_confirmation"), api.receipt_budget():
                        receipt = verified_candidate_receipt(
                            api,
                            candidate.head,
                            implementation,
                            default_branch,
                            now,
                            expected_base_sha=candidate.base,
                            require_explicit_live_artifact=True,
                            require_exact_attempt=True,
                            allow_incomplete_pass_fallback=True,
                            strict_discovery=True,
                            predecessor_run_id=receipt_run_id
                            if ready_receipt and admission_context is None
                            else None,
                            ordinary_context=receipt_context,
                            admission_context=admission_context,
                            admission_source=(candidate.number, candidate.source_head)
                            if admission_context is not None
                            else None,
                            allow_retained=admission_context is None,
                            require_queue_scope=candidate.scope == "merge_group",
                            publication_run_id=run_id,
                            expected_status_page=before,
                            observation=observation,
                        )
                    if receipt is not None and (
                        receipt.report.get("status") != "pass"
                        or any(receipt.report.get(key) != value for key, value in bindings.items())
                        or _fedora_receipt_proof(receipt.report) != _fedora_receipt_proof(report)
                    ):
                        receipt = None
                    api.check_scheduled_work(reserve_requests=32, reserve_seconds=40)
                    if enrolled_output:

                        def stage_pass(snapshot: tuple[StatusIdentity, ...]) -> None:
                            def publish_pass() -> bool:
                                if not still_current(api, candidate, default_branch):
                                    return False
                                api.check_scheduled_work(reserve_requests=32, reserve_seconds=40)
                                accepted, _ = confirm_or_publish_candidate_pass(
                                    api, report, run_id, snapshot, None
                                )
                                return accepted

                            stage_status(candidate.head, report, publish_pass)

                        with phase("status_confirmation"):
                            publish, current_receipt = confirm_or_publish_candidate_pass(
                                api, report, run_id, before, receipt, stage=stage_pass
                            )
                    else:
                        with phase("status_confirmation"):
                            publish, current_receipt = confirm_or_publish_candidate_pass(
                                api, report, run_id, before, receipt
                            )
                except PROOF_TIMEOUTS as error:
                    reports.pop(candidate.head, None)
                    defer_candidate_proof(f"PR {candidate.number}: receipt proof deferred: {error}")
                    return False
                except EligibilityError:
                    api.check_scheduled_work(reserve_requests=32, reserve_seconds=40)
                    publish = False
                ready_receipt = current_receipt is not None and (
                    candidate.scope == "pull_request" or ready_receipt
                )
                if diagnostics is not None and observation is not None:
                    diagnostics.receipts[candidate.head] = (
                        "exact"
                        if current_receipt is not None
                        else "untrusted"
                        if receipt is not None or observation.outcome == "exact"
                        else observation.outcome
                    )
            else:

                def publish_status() -> bool:
                    if enrolled_output and not still_current(api, candidate, default_branch):
                        return False
                    if admission_context is not None:
                        require_unchanged_admission_status(
                            api, candidate.head, admission_context, before
                        )
                    if enrolled_output:
                        api.check_scheduled_work()
                    report_status(api, report, receipt_run_id)
                    return True

                if enrolled_output:
                    stage_status(candidate.head, report, publish_status)
                else:
                    try:
                        api.check_scheduled_work()
                        with phase("status_confirmation"):
                            publish_status()
                    except EligibilityError:
                        api.check_scheduled_work()
                        reports[candidate.head] = report
                        raise
            if publish:
                reports[candidate.head] = report
            else:
                reports.pop(candidate.head, None)
            if native_source:
                if (
                    event_name == "schedule"
                    and candidate.scope == "pull_request"
                    and candidate.actor_login == "renovate[bot]"
                    and candidate.actor_type == "Bot"
                    and native_source_ref == native_topic
                    and ready_receipt
                    and current_receipt is not None
                    and candidate.base == current_run.get("head_sha")
                    and not api._retry_preparation_attempted
                    and (caller := native_caller()) is not None
                ):
                    evaluate_native_ordinary(candidate, current_receipt, caller)
                return True
            if scoped_source:
                if (
                    scoped_retry is not None
                    and ready_receipt
                    and current_receipt is not None
                    and scoped_available(candidate)
                ):
                    with scoped_retry.stock_ordinary_visit(
                        api,
                        effect_context,
                        candidate,
                        current_receipt,
                        implementation,
                        default_branch,
                    ):
                        scoped_retry.dispatch(
                            api,
                            effect_context,
                            candidate,
                            current_receipt,
                            implementation,
                            default_branch,
                            record_scoped_spend,
                        )
                return True
            if ready_receipt and effect_context.can_effect and candidate.head not in ledger:
                try:
                    rerun_ready(
                        api,
                        candidate,
                        ledger,
                        default_branch,
                        implementation=implementation,
                        service_created_at=effect_context.created_at,
                        recovery_reservations=recoveries,
                        effect_context=effect_context,
                        ordinary_subjects=ordinary_subjects,
                        current_receipt=current_receipt,
                    )
                except PROOF_TIMEOUTS as error:
                    # An ordinary rerun records its charge before invoking the provider.
                    if candidate.scope != "pull_request" or candidate.head in ledger:
                        raise
                    defer_candidate_proof(
                        f"PR {candidate.number}: final retry proof deferred: {error}"
                    )
                    return False
            try:
                if candidate.head in ledger:
                    return True
                dependency_state = recover(
                    api,
                    candidate,
                    report,
                    dependency_state,
                    previous,
                    recoveries,
                    reports,
                    implementation=implementation,
                    service_run=run_id,
                    branch=default_branch,
                    now=now,
                    context=effect_context,
                    diagnostics=diagnostics,
                    current_receipt=current_receipt,
                )
            except RecoveryProofDeferred as error:
                dependency_state = error.dependency_state
                defer_candidate_proof(f"PR {candidate.number}: older-base proof deferred: {error}")
            except RecoveryRefused as error:
                if isinstance(error, RecoveryRefusedAfterObservation):
                    dependency_state = error.dependency_state
                if diagnostics is not None:
                    diagnostics.refuse_recovery(candidate.number, error)
                errors.append(f"PR {candidate.number}: older-base recovery refused: {error}")
        except (EligibilityError, RecoveryRefused) as error:
            api.check_scheduled_work()
            errors.append(f"PR {candidate.number}: {error}")
            return False
        return True

    def evaluate_retained(number: int, original_run_id: int | None) -> bool:
        nonlocal dependency_state, native_publication, native_publication_work, retained_next
        try:
            if native_source:
                if (
                    event_name != "schedule"
                    or api._retry_preparation_attempted
                    or native_publication is not None
                    or not native_retained_enrolled()
                    or (caller := native_caller()) is None
                ):
                    return True
                if reports or pending_statuses:
                    retained_next = True
                    return False
                from .recovery import native_listener

                locator = history.native_retained_locator
                preparation = (
                    locator["run"]
                    if (
                        locator is not None
                        and locator["pr"] == number
                        and locator["target"] == caller
                        and (original_run_id is None or original_run_id == locator["original"])
                    )
                    else None
                )
                with _observe_native_retry(api, diagnostics, number):
                    module, sources = native_listener(api, implementation, caller, retained=True)
                    dependency_state, native_publication = module.retained_visit(
                        api,
                        effect_context,
                        number,
                        implementation,
                        now,
                        dependency_state,
                        record_native_spend,
                        caller=caller,
                        preparation_run=preparation,
                        source_proof=sources,
                    )
                if native_publication is not None:
                    native_publication_work = api._scheduled_work
                return True
            if scoped_source:
                if scoped_retry is not None and number == scoped_retry.birth.pr:
                    dependency_state = scoped_retry.dispatch_retained(
                        api,
                        effect_context,
                        implementation,
                        now,
                        dependency_state,
                        record_scoped_spend,
                    )
                return True
            with phase("retained_processing"):
                dependency_state = recover_retained(
                    api,
                    number,
                    dependency_state,
                    previous,
                    recoveries,
                    reports,
                    implementation=implementation,
                    service_run=run_id,
                    branch=default_branch,
                    now=now,
                    context=effect_context,
                    original_run_id=original_run_id,
                )
        except RecoveryProofDeferred as error:
            dependency_state = error.dependency_state
            defer_candidate_proof(
                f"PR {number}: retained-original proof deferred: {error}",
                scheduled_diagnostic=(
                    f"PR {number}: {_RETAINED_ADMISSION_DIAGNOSTIC}"
                    if type(error.__cause__) is AccountingAdmissionIncomplete
                    else None
                ),
            )
            return False
        except (EligibilityError, RecoveryRefused) as error:
            if isinstance(error, RecoveryRefusedAfterObservation):
                dependency_state = error.dependency_state
            api.check_scheduled_work()
            if diagnostics is not None:
                diagnostics.refuse_recovery(number, error)
            errors.append(f"PR {number}: retained-original recovery refused: {error}")
            return False
        return True

    def evaluate_scheduled_pr(pr: dict[str, Any]) -> None:
        from . import fresh_binding

        number = pr["number"]
        optimized = (
            protected
            if protected is not None
            and protected.blob_batches is not None
            and not protected.blob_batches.failed
            and protected.blob_batches.original.number == number
            else None
        )
        with ExitStack() as proof:
            try:
                if (
                    scoped_retry is not None
                    and number == scoped_retry.birth.pr
                    and target_revision(api, default_branch) != scoped_retry.birth.base
                ):
                    evaluate_retained(number, scoped_retry.birth.run)
                    return
                fresh = fresh_binding.scheduled(api, pr, implementation, now=now)
                if fresh is not None:
                    evaluate_fresh(fresh)
                    return
                # The discovery ref can exclude unrelated PRs. Retained proof
                # still authenticates the real, current REST and GraphQL views.
                if (
                    not native_source
                    or (
                        pr["head"].get("ref") in (None, native_topic) and native_retained_enrolled()
                    )
                ) and probe_retained(api, number, default_branch, source_head=pr["head"]["sha"]):
                    evaluate_retained(number, None)
                    return
                proof.enter_context(_ordinary_blob_consumer(api, optimized))
                proof.enter_context(_ordinary_ancestry_scope(api, number))
                candidate = pr_candidate(api, number)
            except (EligibilityError, RecoveryRefused):
                api.check_scheduled_work()
                errors.append(
                    f"PR {number}: merge candidate unavailable; scheduled rotation rechecks"
                )
                return
            if optimized is not None and candidate != optimized.selected_original:
                proof.close()
            try:
                evaluate_candidate(candidate)
            finally:
                if (
                    optimized is not None
                    and optimized.blob_batches is not None
                    and optimized.blob_batches.failed
                    and candidate == optimized.selected_original
                ):
                    reports.pop(candidate.head, None)
                    pending_statuses.pop(candidate.head, None)

    def can_start_candidate() -> bool:
        return api.requests < min(250, api.request_limit) and time.monotonic() < api.deadline - 150

    def finish_scheduled_attempt(label: str, action: Callable[[], object]) -> bool:
        nonlocal dependency_state
        try:
            action()
        except ScheduledBudgetDeferred as error:
            if error.state is not None:
                dependency_state = error.state
            errors.append(
                error.diagnostic or f"{label}: scheduled proof deferred at the visit budget"
            )
            return False
        return True

    def evaluate_scheduled_queue() -> bool:
        with api.scheduled_work():
            try:
                queue_heads = scheduled_queue_heads(api, default_branch)
            except EligibilityError as error:
                errors.append(f"Scheduled queue discovery deferred: {error}")
                return not can_start_candidate()
            for queue_head in queue_heads:
                try:
                    candidate = queue_candidate(api, queue_head, default_branch)
                except EligibilityError:
                    try:
                        api.check_scheduled_work()
                    except ScheduledBudgetDeferred:
                        errors.append("Scheduled queue proof deferred at the visit budget")
                        break
                    continue  # Old groups are routinely removed; never waive them.
                finish_scheduled_attempt(
                    f"Queue PR {candidate.number}", partial(evaluate_candidate, candidate)
                )
                break  # Reviewed max-build1 means only one live group.
        return bool(queue_heads)

    def scan_ordinary_prs(*, queue_attempted: bool) -> None:
        if not can_start_candidate():
            scan.ordinary_next = queue_attempted
            errors.append("Remaining candidates deferred to preserve evaluation/state budget")
            return
        position = scan.position
        try:
            with api.scheduled_budget(requests=1, seconds=20, ceiling=250, reserve_seconds=150):
                page, has_next = scheduled_pr_page(api, *position)
        except ScheduledCursorRefused as error:
            scan.refused(invalid_cursor=True)
            errors.append(f"Scheduled open PR cursor rejected: {error}")
            return
        except (ProofDeadline, ClippedSocketTimeout) as error:
            scan.ordinary_next = queue_attempted
            errors.append(f"Scheduled open PR discovery exhausted its read window: {error}")
            return
        except (ScheduledPageIncomplete, ServiceUnavailable) as error:
            scan.refused()
            errors.append(f"Scheduled open PR discovery deferred: {error}")
            return
        except EligibilityError as error:
            errors.append(f"Scheduled open PR discovery deferred: {error}")
            return
        floor = scan.number if scan.after is not None else 0
        # A first PR without competing queue work has the normal outer capacity.
        # Give an incomplete shared attempt one such opportunity before rotating.
        full_turn = not queue_attempted
        advanced = False
        for cursor, pr in page:
            number = pr["number"]
            if number <= floor:
                position = cursor, number  # Overlap rows establish traversal only.
                continue
            if not can_start_candidate():
                scan.ordinary_next = queue_attempted and not advanced
                errors.append("Remaining candidates deferred to preserve evaluation/state budget")
                return
            with api.scheduled_work():
                completed = finish_scheduled_attempt(
                    f"PR {number}", partial(evaluate_scheduled_pr, pr)
                )
            if native_publication is not None or retained_next:
                # A retained S/R payload cannot absorb an earlier status or
                # publish later ordinary reports. Resume from the saved turn.
                scan.ordinary_next = retained_next or queue_attempted
                return
            if not completed and not full_turn:
                scan.ordinary_next = queue_attempted
                return
            scan.advance(cursor, number, position)
            position = cursor, number
            full_turn = False
            advanced = True
            if not completed:
                # An exhausted full turn advances only scheduling progress.
                if cursor == page[-1][0] and not has_next:
                    scan.wrap()
                return
        if not has_next or scan.refusals == 2:
            # An overlap made entirely of older rows after churn is unusable.
            scan.wrap()

    if event_name == "schedule":
        ordinary_only = scan.ordinary_next
        scan.ordinary_next = False  # A failed ordinary visit cannot monopolize queue visits.
        queue_attempted = not ordinary_only and can_start_candidate() and evaluate_scheduled_queue()
        locator = history.native_retained_locator if native_source else None
        if (
            locator is not None
            and not reports
            and not pending_statuses
            and locator["target"] == current_run.get("head_sha")
            and can_start_candidate()
        ):

            def visit_retained_locator() -> None:
                if native_retained_enrolled():
                    evaluate_retained(locator["pr"], locator["original"])

            with api.scheduled_work():
                finish_scheduled_attempt(f"PR {locator['pr']}", visit_retained_locator)
        if native_publication is None:
            scan_ordinary_prs(queue_attempted=queue_attempted)
    else:
        for binding in fresh_candidates:
            evaluate_fresh(binding)
        for candidate in candidates:
            if not can_start_candidate():
                errors.append("Remaining candidates deferred to preserve evaluation/state budget")
                break
            if not evaluate_candidate(candidate) and (
                api.requests >= 450 or time.monotonic() >= api.deadline - 30
            ):
                break
        for number, original_run_id in retained:
            if not evaluate_retained(number, original_run_id) and (
                api.requests >= 450 or time.monotonic() >= api.deadline - 30
            ):
                break
    if diagnostics is not None:
        diagnostics.effects = "enabled" if effect_context.can_effect else "fenced"
    payload: dict[str, Any] = {
        "schema": 1,
        "repository": api.repository,
        "workflow_path": WORKFLOW_PATH,
        "run_id": run_id,
        "run_attempt": service_attempt,
        "implementation_revision": implementation,
        "observed_at": now.isoformat(),
        "dependency_state": dependency_state,
        "reruns": ledger,
        "ordinary_subjects": ordinary_subjects,
        "recoveries": recoveries,
        "recovery_frontier": observer_frontier(effect_context),
        **scan.checkpoint(),
        "reports": reports,
        "state_source": (
            "incomplete-observation"
            if "observation_gaps" in effect_context.frontier
            else "new-observation"
            if previous is None
            else (
                f"trusted-age-observations:{previous['run_id']}@{previous['implementation_revision']}"
                if previous.get("observations_migrated")
                else f"trusted-run:{previous['run_id']}"
            )
        ),
        "infrastructure_errors": errors,
        "deferred_candidates": deferred,
        "no_action_candidates": no_action,
    }
    if native_source and history.native_retained_locator is not None:
        payload[NATIVE_RETAINED_PREPARATION_LOCATOR] = history.native_retained_locator
    if native_publication is not None:
        payload = native_publication.apply(payload)
    if history.native_observation_root is not None:
        assert previous is not None
        try:
            assert_observation_carry(previous, payload)
        except RecoveryRefused as error:
            errors.append(f"Native observation continuation deferred: {error}")
            payload[NATIVE_OBSERVATION_INTERRUPTED] = history.native_observation_root
        else:
            payload[NATIVE_OBSERVATION_ROOT] = history.native_observation_root
    elif (
        native_source
        and native_deferred_root is not None
        and not effect_context.can_prepare
        and not effect_context.can_effect
    ):
        payload[NATIVE_OBSERVATION_DEFERRED] = native_deferred_root
    elif native_source and history.native_observation_interrupted is not None:
        payload[NATIVE_OBSERVATION_INTERRUPTED] = history.native_observation_interrupted
    if enrolled_output:
        from .retry_cutover import fit_enrolled_output

        payload, serialized = fit_enrolled_output(payload, previous)
    else:
        serialized = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    validate_state(
        payload, repository=api.repository, run_id=run_id, implementation=implementation, now=now
    )
    if len(serialized) > MAX_STATE_BYTES:
        raise EligibilityError("trusted service output exceeds its persisted-state budget")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(serialized)
    if native_publication is not None:
        previous_work = api._scheduled_work
        if native_publication_work is None:
            raise EligibilityError("native retained publication lacks its original work meter")
        api._scheduled_work = native_publication_work
        try:
            api.check_scheduled_work()
            native_publication.publish()
        finally:
            api._scheduled_work = previous_work
    if pending_statuses:
        # A current-run status can only name a whole report in the saved file.
        # The provider still requires a successful run and verified upload.
        retained_reports = payload["reports"]
        failed = set()
        for head, (report, publish_status, scheduled) in pending_statuses.items():
            if retained_reports.get(head) is not report:
                continue
            prior_work = api._scheduled_work
            api._scheduled_work = scheduled
            try:
                api.check_deadline()
                api.check_scheduled_work()
                with phase("status_confirmation"):
                    if not publish_status():
                        failed.add(head)
            except (EligibilityError, RecoveryRefused, ScheduledBudgetDeferred):
                failed.add(head)
            finally:
                api._scheduled_work = prior_work
        if failed:
            for head in failed:
                del retained_reports[head]
            output.write_bytes(
                (json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
            )
    if (
        native_source
        and native_epoch is None
        and not native_epoch_failed
        and native_restore_error is None
        and history.native_observation_verified_root is None
        and history.native_observation_interrupted is None
        and not effect_context.can_prepare
        and not effect_context.can_effect
        and effect_context.frontier.get("observation_only") is True
        and effect_context.frontier.get("authority") is False
    ):
        _observe_preactivation_bypasses(api, current_run, implementation)

    return payload


def reader_contract(content: bytes) -> int:
    """Inspect an immutable reader's own static capability, never an artifact flag."""
    if len(content) > MAX_FILE_BYTES:
        raise EligibilityError("admission reader capability source exceeds its byte bound")
    if type(content) is bytes:
        return _cached_reader_contract(content)
    return _parse_reader_contract(content)


def _parse_reader_contract(content: bytes) -> int:
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError) as error:
        raise EligibilityError("admission reader capability source is malformed") from error
    declarations: list[ast.Assign | ast.AnnAssign] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if any(
            isinstance(target, ast.Name) and target.id == "ADMISSION_READER_CONTRACT"
            for target in targets
        ):
            declarations.append(node)
    if not declarations:
        return 1
    if (
        len(declarations) != 1
        or declarations[0] not in tree.body
        or not isinstance(declarations[0].value, ast.Constant)
        or type(declarations[0].value.value) is not int
        or declarations[0].value.value != 2
    ):
        raise EligibilityError("admission reader declares an unknown or malformed capability")
    return 2


# Cache only successful parses of exact, size-bounded source bytes.
_cached_reader_contract = lru_cache(maxsize=2)(_parse_reader_contract)


@dataclass(frozen=True)
class VerifiedCandidateReceipt:
    """An authenticated report and the completed service run serving it."""

    report: dict[str, Any]
    run_id: int
    run_attempt: int | None = None
    observed_at: datetime | None = None
    artifact_id: int | None = None
    status_page: tuple[StatusIdentity, ...] | None = None
    publisher_identity: tuple[object, ...] | None = None
    artifact_identity: tuple[object, ...] | None = None
    enrolled_metadata: tuple[object, ...] | None = None


@dataclass(frozen=True)
class StatusIdentity:
    identifier: int
    context: str
    state: str
    target: str | None
    creator: str
    created_at: datetime


def canonical_status_context(value: object) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or not value.isprintable():
        raise EligibilityError("candidate status context is ambiguous")
    return value.casefold()


def require_admission_status_spelling(page: tuple[StatusIdentity, ...], context: str) -> None:
    if any(row.context.casefold() == context and row.context != context for row in page):
        raise EligibilityError("BoxFerry admission status context has a case collision")


def receipt_status_page(
    statuses: list[dict[str, Any]],
) -> tuple[StatusIdentity, ...]:
    """Record the ordered provider identities that a positive write must preserve."""
    result: list[StatusIdentity] = []
    identifiers: set[int] = set()
    if len(statuses) > 100:
        raise EligibilityError("candidate status inventory exceeds its bound")
    for row in statuses:
        if not isinstance(row, dict):
            raise EligibilityError("candidate status inventory is malformed")
        identifier, state, target = row.get("id"), row.get("state"), row.get("target_url")
        context = row.get("context")
        if not isinstance(context, str):
            raise EligibilityError("candidate status context is ambiguous")
        canonical_status_context(context)
        creator = row.get("creator")
        login = creator.get("login") if isinstance(creator, dict) else None
        if (
            type(identifier) is not int
            or identifier < 1
            or identifier in identifiers
            or state not in ("success", "pending", "failure", "error")
            or (target is not None and not isinstance(target, str))
            or not isinstance(login, str)
            or not login
        ):
            raise EligibilityError("candidate status identity is malformed or duplicated")
        created_at = utc(row.get("created_at"))
        if result and result[-1].created_at < created_at:
            raise EligibilityError("candidate status chronology disagrees with provider ordering")
        result.append(StatusIdentity(identifier, context, state, target, login, created_at))
        identifiers.add(identifier)
    return tuple(result)


type ReceiptStatusSnapshot = (
    tuple[StatusIdentity, ...] | ProofDeadline | ClippedSocketTimeout | None
)


def observe_receipt_status_page(api: GitHub, head: str) -> ReceiptStatusSnapshot:
    """Hold a typed timeout until evaluation decides whether a pass needs the page."""
    try:
        with api.receipt_budget():
            return receipt_status_page(api.items(f"commits/{head}/statuses?per_page=100"))
    except PROOF_TIMEOUTS as error:
        return error
    except EligibilityError:
        return None


def confirm_or_publish_candidate_pass(
    api: GitHub,
    report: dict[str, Any],
    service_run: int,
    before: tuple[StatusIdentity, ...],
    receipt: VerifiedCandidateReceipt | None,
    *,
    stage: Callable[[tuple[StatusIdentity, ...]], None] | None = None,
) -> tuple[bool, VerifiedCandidateReceipt | None]:
    """Keep a visible completed pass or publish independent evaluated evidence."""
    head = revision(report.get("candidate_sha"))
    context = report_status_context(report)
    scope = canonical_status_context(context)
    if ADMISSION_RECEIPT_CONTEXT in report:
        require_admission_status_spelling(before, context)
    path = f"commits/{head}/statuses?per_page=100"
    first = next((row for row in before if row.context.casefold() == scope), None)
    with api.receipt_budget():
        if receipt_status_page(api.items(path)) != before:
            return False, None
        if (
            receipt is not None
            and first is not None
            and status_names_pass(api, first, context, receipt.run_id)
            and receipt.status_page == before
        ):
            return True, replace(receipt, status_page=before)
        if stage is not None:
            stage(before)
            return True, None
        # A new status always points to the new report. Reposting an earlier
        # completed URL could let a waiter read it across an unobservable race.
        created = report_status(api, report, service_run)
        if not isinstance(created, dict):
            return False, None
        (identity,) = receipt_status_page([created])
        after = receipt_status_page(api.items(path))
        if (
            not after
            or after[0] != identity
            or not status_names_pass(api, identity, context, service_run)
            or after[1:] != before[:99]
            or any(row.identifier == identity.identifier for row in before)
        ):
            return False, None
        return True, None


def require_unchanged_admission_status(
    api: GitHub, head: str, context: str, before: ReceiptStatusSnapshot
) -> None:
    if isinstance(before, PROOF_TIMEOUTS):
        raise before
    if before is None:
        raise EligibilityError("admission status has no prior observation")
    require_admission_status_spelling(before, context)
    with api.receipt_budget():
        statuses = api.items(f"commits/{head}/statuses?per_page=100")
        if receipt_status_page(statuses) != before:
            raise EligibilityError("admission status inventory changed")


def receipt_publisher_identity(run: dict[str, Any]) -> tuple[object, ...]:
    repository = run.get("repository")
    return (
        run.get("id"),
        run.get("run_attempt"),
        run.get("workflow_id"),
        run.get("path"),
        run.get("head_sha"),
        run.get("head_branch"),
        run.get("event"),
        run.get("created_at"),
        run.get("updated_at"),
        service_revision(run),
        repository.get("full_name") if isinstance(repository, dict) else None,
        repository.get("id") if isinstance(repository, dict) else None,
    )


def status_names_pass(api: GitHub, status: StatusIdentity, context: str, run_id: int) -> bool:
    return (
        status.context == context
        and status.state == "success"
        and status.target == f"https://github.com/{api.repository}/actions/runs/{run_id}"
        and status.creator == "github-actions[bot]"
    )


def live_candidate_receipts(api: GitHub, *receipts: VerifiedCandidateReceipt) -> bool:
    """Recheck metadata for all roles before reading any role's status page."""
    from . import admission_job

    try:
        metadata = {}
        for receipt in receipts:
            if receipt.status_page is None or receipt.artifact_identity is None:
                return False
            enrolled = admission_report_context(receipt.report) is not None
            key = (receipt.run_id, enrolled)
            if key not in metadata:
                run = api.get(f"actions/runs/{receipt.run_id}")
                if (
                    type(run.get("id")) is not int
                    or type(run.get("run_attempt")) is not int
                    or (run.get("status"), run.get("conclusion")) != ("completed", "success")
                ):
                    return False
                entry = state_artifact_entry(
                    api.get(f"actions/runs/{receipt.run_id}/artifacts?per_page=100"),
                    require_explicit_live_artifact=True,
                )
                enrolled_metadata = None
                if enrolled:
                    publisher = admission_job.exact_receipt_publisher(api, run)
                    archive = admission_job.exact_receipt_archive(
                        api, run, entry, datetime.now(UTC)
                    )
                    if receipt.observed_at is None:
                        return False
                    admission_job.check_receipt_observation(archive, receipt.observed_at)
                    enrolled_metadata = (publisher, archive)
                metadata[key] = (
                    receipt_publisher_identity(run),
                    (entry["id"], entry["size_in_bytes"], entry.get("digest")),
                    enrolled_metadata,
                )
            if metadata[key] != (
                receipt.publisher_identity,
                receipt.artifact_identity,
                receipt.enrolled_metadata,
            ):
                return False
        for receipt in receipts:
            head = revision(receipt.report.get("candidate_sha"))
            context = report_status_context(receipt.report)
            scope = canonical_status_context(context)
            page = receipt_status_page(api.items(f"commits/{head}/statuses?per_page=100"))
            first = next((row for row in page if row.context.casefold() == scope), None)
            if (
                page != receipt.status_page
                or first is None
                or not status_names_pass(api, first, context, receipt.run_id)
            ):
                return False
        return bool(receipts)
    except PROOF_TIMEOUTS:
        raise
    except EligibilityError:
        return False


def candidate_status_link(repository: str, status: dict[str, Any]) -> tuple[int, str]:
    target = status.get("target_url")
    match = (
        re.fullmatch(
            rf"https://github\.com/{re.escape(repository)}/actions/runs/([1-9][0-9]{{0,19}})",
            target,
        )
        if isinstance(target, str)
        else None
    )
    creator = status.get("creator")
    if not match or not isinstance(creator, dict) or creator.get("login") != "github-actions[bot]":
        raise EligibilityError("candidate status has no exact trusted receipt link")
    state = status.get("state")
    if state not in ("success", "pending", "failure"):
        raise EligibilityError("candidate status state is unsupported")
    return int(match[1]), state


def check_status_publisher_chronology(identity: StatusIdentity, run: dict[str, Any]) -> None:
    opened = utc(run.get("created_at"))
    if opened > identity.created_at:
        raise EligibilityError("candidate status predates its claimed publisher")
    if run.get("status") == "completed" and utc(run.get("updated_at")) < opened:
        raise EligibilityError("candidate publisher completion predates its creation")


def verified_candidate_receipt(
    api: GitHub,
    head: str,
    implementation: str,
    default_branch: str,
    now: datetime,
    *,
    expected_base_sha: str,
    require_explicit_live_artifact: bool = False,
    require_exact_attempt: bool = False,
    expected_binding: dict[str, Any] | None = None,
    allow_incomplete_pass_fallback: bool = False,
    allow_retained: bool = True,
    require_queue_scope: bool = False,
    strict_discovery: bool = False,
    predecessor_run_id: int | None = None,
    ordinary_context: str | None = None,
    admission_context: str | None = None,
    admission_source: tuple[int, str] | None = None,
    publication_run_id: int | None = None,
    expected_status_page: tuple[StatusIdentity, ...] | None = None,
    observation: ReceiptObservation | None = None,
    verify_archive: Callable[[dict[str, Any], dict[str, Any], datetime], None] | None = None,
    _observe_exact_receipt: Callable[[VerifiedCandidateReceipt, dict[str, Any], bytes], None]
    | None = None,
    _queue_read: _HostedQueueRead | None = None,
    _revalidate_admission_delivery: bool = False,
) -> VerifiedCandidateReceipt | None:
    """Accept an exact SHA/base/implementation report from a completed trusted run."""
    from . import admission_job

    revision(expected_base_sha)
    if _queue_read is not None:
        _queue_read.require_owner(api, head, expected_base_sha, implementation)
        if (
            not require_queue_scope
            or allow_retained
            or default_branch != "main"
            or admission_context != _queue_read.binding.context
            or admission_source != _queue_read.binding.source
            or expected_binding is not None
            or ordinary_context is not None
            or predecessor_run_id is not None
            or publication_run_id is not None
            or expected_status_page is not None
            or verify_archive is not None
            or _observe_exact_receipt is not None
        ):
            raise EligibilityError("BoxFerry queue receipt read has conflicting inputs")
        if not _queue_read.poll_ready:
            raise EligibilityError("BoxFerry queue receipt read is outside its one-use poll")
        _queue_read.poll_ready = False
    if _observe_exact_receipt is not None and (
        admission_context is None or not strict_discovery or require_queue_scope
    ):
        raise EligibilityError(
            "exact retained archive acquisition requires strict enrolled PR proof"
        )
    if admission_context is not None:
        if (
            not isinstance(admission_source, tuple)
            or len(admission_source) != 2
            or type(admission_source[0]) is not int
            or not 0 < admission_source[0] < 2**31
        ):
            raise EligibilityError("BoxFerry admission receipt requires an exact PR and source")
        number, source = admission_source
        revision(source)
        expected_context = admission_status_name(
            implementation,
            "merge_group" if require_queue_scope else "pull_request",
            None if require_queue_scope else number,
        )
        if (
            api.repository != BOXFERRY_REPOSITORY
            or ordinary_context is not None
            or expected_binding is not None
            or predecessor_run_id is not None
            or admission_context != expected_context
        ):
            raise EligibilityError("BoxFerry admission receipt has a conflicting context or role")
        if not admission_job.enrolled_receipt_base(api, expected_base_sha, implementation):
            raise EligibilityError("BoxFerry admission receipt base is not enrolled")
        require_exact_attempt = require_explicit_live_artifact = True
        allow_retained = allow_retained and not require_queue_scope
    context = admission_context or ordinary_context or STATUS_CONTEXT
    if expected_binding is not None:
        from .fresh_binding import status_context, validate_descriptor

        validate_descriptor(expected_binding, now=now)
        context = status_context(expected_binding)
    scope = canonical_status_context(context)
    if publication_run_id is not None and expected_status_page is None:
        raise EligibilityError("candidate publication has no prior status observation")
    status_route = f"commits/{head}/statuses?per_page=100"
    statuses = api.items(status_route)
    # A queue receipt or a fresh descriptor cannot consume historical evidence.
    page_received_at = (
        datetime.now(UTC)
        if allow_retained and expected_binding is None and expected_status_page is None
        else None
    )
    if observation is not None and len(statuses) < 100:
        observation.outcome = "missing"
    cutoff = now.replace(microsecond=0)
    status_page = (
        receipt_status_page(statuses)
        if expected_status_page is not None or admission_context is not None
        else None
    )
    if expected_status_page is not None and status_page != expected_status_page:
        raise EligibilityError("candidate status inventory changed during evaluation")
    if admission_context is not None:
        assert status_page is not None
        require_admission_status_spelling(status_page, admission_context)
    if expected_status_page is not None and publication_run_id is not None:
        for row, identity in zip(statuses, expected_status_page, strict=True):
            if identity.context.casefold() != scope:
                continue
            linked_run, state = candidate_status_link(api.repository, row)
            if (
                linked_run == publication_run_id
                or identity.created_at > cutoff
                or (state != "success" and identity.created_at == cutoff)
            ):
                raise EligibilityError("candidate status lacks older scoped chronology")
    unavailable: dict[int, dict[str, Any]] = {}
    verified_heads: set[str] | None = set() if admission_context is not None else None
    registration_verified = False
    terminal_prefix = False
    qualified_prefix = True
    unchecked_publishers: list[tuple[int, dict[str, Any]]] = []

    def check_publisher(index: int, identity: StatusIdentity | None, run: dict[str, Any]) -> None:
        if identity is not None and admission_context is not None:
            admission_job.check_receipt_status_time(run, identity.created_at)
            if identity.created_at > now:
                raise EligibilityError(
                    "BoxFerry admission status was created after the observation"
                )
        if identity is None:
            unchecked_publishers.append((index, run))
        else:
            check_status_publisher_chronology(identity, run)

    stale_archive_status = None
    sources: list[tuple[object, int | None]] = [(status, None) for status in statuses[:100]]
    if predecessor_run_id is not None and len(statuses) < 100:
        sources.append((None, predecessor_run_id))
    newest_scoped = True
    for index, (status, predecessor) in enumerate(sources):
        identity = None
        if predecessor is not None:
            run_id, status_state = predecessor, "success"
        else:
            if not isinstance(status, dict):
                if observation is not None:
                    observation.outcome = "untrusted"
                if strict_discovery:
                    raise EligibilityError("candidate status inventory is malformed")
                return None
            status_context_value = status.get("context")
            if expected_binding is not None:
                if status_context_value != context:
                    continue
            elif canonical_status_context(status_context_value) != scope:
                continue
            try:
                run_id, status_state = candidate_status_link(api.repository, status)
            except EligibilityError:
                if observation is not None:
                    observation.outcome = "untrusted"
                if strict_discovery:
                    raise
                return None
            if status_page is not None:
                identity = status_page[index]
        queue_pass = (
            _queue_read is not None
            and newest_scoped
            and identity is not None
            and len(statuses) < 100
            and status_state == "success"
        )
        newest_scoped = False
        if publication_run_id == run_id:
            raise EligibilityError("candidate status identifies the executing service")
        if run_id in unavailable and status_state == "success":
            if predecessor is None:
                check_publisher(index, identity, unavailable[run_id])
            continue
        if (
            strict_discovery
            and publication_run_id is not None
            and stale_archive_status is not None
            and admission_context is None
            and expected_status_page is not None
            and api.request_limit - api.requests < 3
        ):
            # A complete publisher needs its run, protected ancestry and archive
            # inventory. Stop before a new lookup only if the visible remainder
            # contains no hold, failure or unknown status link in this context.
            for remaining in expected_status_page[index:]:
                if remaining.context.casefold() == scope:
                    if remaining.created_at > stale_archive_status or remaining.state != "success":
                        raise EligibilityError("candidate receipt investigation is incomplete")
            api.check_deadline()
            return None
        if observation is not None and observation.outcome not in {"expired", "publishing"}:
            observation.outcome = "untrusted"
        run = api.get(f"actions/runs/{run_id}")
        if type(run.get("id")) is not int or run["id"] != run_id:
            if publication_run_id is not None:
                raise EligibilityError("candidate status publisher identity is ambiguous")
            return None
        trusted = trusted_run(
            api,
            run,
            implementation,
            default_branch,
            require_success=False,
            verified_heads=verified_heads,
        )
        if not trusted:
            if admission_context is not None:
                raise EligibilityError(
                    "BoxFerry admission status publisher is not the exact authority"
                )
            if publication_run_id is not None and not trusted_run(
                api,
                run,
                implementation,
                default_branch,
                require_success=False,
                allow_ancestor_observations=True,
            ):
                raise EligibilityError("candidate status publisher is not authenticated")
            if publication_run_id is None:
                return None
        if admission_context is not None:
            admission_job.check_receipt_publisher_origin(api, run)
        if predecessor is None:
            check_publisher(index, identity, run)
        if strict_discovery and status_state != "success":
            if terminal_prefix:
                raise EligibilityError(
                    "BoxFerry admission publication meets a newer hold or failure"
                )
            if publication_run_id is not None and run.get("status") != "completed":
                raise EligibilityError("candidate hold or failure publisher is still active")
            # Publishing a new independent pass is safe here. Reusing an old
            # pass is not, even if the latest hold/failure artifact is gone.
            return None
        if not trusted:
            return None  # An authenticated older pin cannot supply the current receipt.
        if (run.get("status"), run.get("conclusion")) != ("completed", "success"):
            # A pass posted before its service finished has no receipt authority.
            # Keep looking for the previously completed report in this context.
            if (
                allow_incomplete_pass_fallback
                and status_state == "success"
                and (
                    (
                        run.get("status")
                        in ("requested", "pending", "queued", "waiting", "in_progress")
                        and "conclusion" in run
                        and run["conclusion"] is None
                    )
                    or (
                        run.get("status") == "completed"
                        and run.get("conclusion") in ("cancelled", "failure", "timed_out")
                    )
                )
            ):
                if admission_context is not None and publication_run_id is not None:
                    if run.get("status") == "completed":
                        admission_job.exact_receipt_publisher(
                            api,
                            run,
                            terminal_unusable=True,
                            registration_verified=registration_verified,
                        )
                        registration_verified = terminal_prefix = True
                    else:
                        raise EligibilityError(
                            "BoxFerry admission status publisher is still active"
                        )
                if observation is not None and run.get("status") != "completed":
                    observation.outcome = "publishing"
                unavailable[run_id] = run
                continue
            return None
        may_publish_without_reuse = (
            terminal_prefix
            and qualified_prefix
            and expected_status_page is not None
            and len(expected_status_page) < 100
            and not any(
                later.context.casefold() == scope for later in expected_status_page[index + 1 :]
            )
        )
        artifacts = None
        artifact_identity = None
        publisher = receipt_publisher_identity(run)
        enrolled_archive = enrolled_metadata = None
        queue_exact = None
        if admission_context is not None:
            if queue_pass:
                assert identity is not None
                exact_publisher, queue_exact = admission_job._queue_receipt_publisher(
                    api, run, cutoff, identity.created_at
                )
            else:
                exact_publisher = admission_job.exact_receipt_publisher(
                    api,
                    run,
                    registration_verified=registration_verified,
                    observation=observation
                    if not require_queue_scope and not allow_retained
                    else None,
                )
            registration_verified = True
        if queue_exact is not None:
            # Snapshot before reading the archive and keep each endpoint's own timestamp.
            queue_run_snapshot = admission_job._queue_publisher_snapshot(run)
            queue_attempt_snapshot = admission_job._queue_publisher_snapshot(queue_exact)
        else:
            queue_run_snapshot = queue_attempt_snapshot = None
        if strict_discovery or admission_context is not None:
            artifacts = api.get(f"actions/runs/{run_id}/artifacts?per_page=100")
            entries = complete_artifact_inventory(artifacts)
            matching = [item for item in entries if item.get("name") == ARTIFACT_NAME]
            if not matching or (len(matching) == 1 and matching[0].get("expired") is True):
                if observation is not None:
                    observation.outcome = "expired" if matching else "missing"
                unavailable[run_id] = run
                qualified_prefix = False
                if identity is not None and publication_run_id is not None:
                    stale_archive_status = identity.created_at
                if queue_exact is not None or (
                    admission_context is not None and status_state != "success"
                ):
                    # Even without its archive, a scoped hold or failure blocks older passes.
                    return None
                continue
            entry = state_artifact_entry(artifacts, require_explicit_live_artifact=True)
            if admission_context is not None:
                if may_publish_without_reuse and api.requests == api.request_limit:
                    # The exact terminal prefix and final successful publisher are known.
                    # Check its live listing without claiming the unaffordable receipt.
                    admission_job.receipt_archive_listing(run, entry, now)
                    api.check_deadline()
                    return None
                if queue_exact is not None:
                    admission_job.receipt_archive_listing(queue_exact, entry, cutoff)
                enrolled_archive = admission_job.exact_receipt_archive(api, run, entry, now)
                enrolled_metadata = (exact_publisher, enrolled_archive)
            artifact_identity = (entry["id"], entry["size_in_bytes"], entry.get("digest"))
        # A single publisher can carry both graphs. Reread live inventory for
        # each role, and reuse only identical verified archive bytes in this actor.
        cache_key = (publisher, artifact_identity, enrolled_metadata, implementation, now)
        # A decoded payload cannot attest the digest and actual live listing row.
        cacheable = (
            artifact_identity is not None
            and verify_archive is None
            and _observe_exact_receipt is None
            and queue_exact is None
        )
        cached = api._candidate_archive if cacheable else None
        archive_rows: list[dict[str, Any]] = []
        archive_bytes: list[bytes] = []
        load_archive = (
            run_artifact
            if _observe_exact_receipt is None
            else partial(run_artifact, _observe_authenticated_bytes=archive_bytes.append)
        )
        if cached is not None and cached[0] == cache_key:
            payload = cached[1]
        else:
            if may_publish_without_reuse and api.request_limit - api.requests < 2:
                # The scoped prefix and last archive metadata are authenticated.
                # Reserve both ZIP hops as a unit. The writer may publish its own
                # evaluated result only after the existing live page comparison.
                api.check_deadline()
                return None
            payload = validate_state(
                load_archive(
                    api,
                    run_id,
                    require_explicit_live_artifact=require_explicit_live_artifact,
                    require_digest=admission_context is not None,
                    verify_reported_digest=strict_discovery,
                    inventory=artifacts,
                    observation=observation,
                    observe_verified_metadata=archive_rows.append
                    if verify_archive is not None
                    else None,
                ),
                repository=api.repository,
                run_id=run_id,
                implementation=implementation,
                now=now,
            )
            if cacheable:
                api._candidate_archive = (cache_key, payload)
        if "run_attempt" in payload and payload["run_attempt"] != run.get("run_attempt"):
            return None
        if (require_exact_attempt or expected_binding is not None) and (
            type(run.get("run_attempt")) is not int
            or run["run_attempt"] < 1
            or payload.get("run_attempt") != run["run_attempt"]
        ):
            return None
        report = payload["reports"].get(head)
        if (
            not isinstance(report, dict)
            or report.get("candidate_sha") != head
            or report.get("base_sha") != expected_base_sha
        ):
            return None
        if require_queue_scope and (
            report.get("scope") != "merge_group"
            or any(
                marker in report
                for marker in (
                    "evidence_kind",
                    "protected_queue_required",
                    "fresh_binding",
                    "ordinary_receipt_context",
                )
            )
        ):
            return None
        result = report.get("status")
        if not isinstance(result, str):
            return None
        expected = {"pass": "success", "waiting": "pending", "failure": "failure"}.get(result)
        if expected != status_state:
            return None
        if expected_binding is not None:
            from .fresh_binding import same_descriptor

            if not same_descriptor(report.get("fresh_binding"), expected_binding, now):
                return None
        elif "fresh_binding" in report:
            return None
        if admission_report_context(report) != admission_context:
            if admission_context is not None:
                raise EligibilityError("BoxFerry admission status links a different receipt role")
            return None
        if report.get("ordinary_receipt_context") != ordinary_context:
            return None
        if (
            admission_source is not None
            and (report.get("pull_request"), report.get("source_head_sha")) != admission_source
        ):
            raise EligibilityError("BoxFerry admission receipt identifies a different event source")
        if (
            admission_context is not None
            and "evidence_kind" in report
            and (not allow_retained or status_state != "success")
        ):
            return None
        observed = utc(payload["observed_at"])
        if enrolled_archive is not None:
            admission_job.check_receipt_observation(enrolled_archive, observed)
        if status_state == "success" and (
            "evidence_kind" in report or report.get("protected_queue_required") is True
        ):
            # Retained passes require proof for the selected status and every
            # scoped publisher passed over on this same read.
            if not allow_retained or expected_binding is not None or predecessor is not None:
                return None
            if status_page is None:
                assert page_received_at is not None
                status_page = receipt_status_page(statuses)
                for position, publisher_run in unchecked_publishers:
                    visited = status_page[position]
                    if visited.created_at > page_received_at:
                        raise EligibilityError(
                            "retained receipt status was created after page receipt"
                        )
                    check_status_publisher_chronology(visited, publisher_run)
            identity = status_page[index]
        if identity is not None and status_page is not None:
            opened = utc(run.get("created_at"))
            completed = utc(run.get("updated_at"))
            if (
                not opened <= observed <= completed
                or observed > now
                or identity.created_at < opened
                or identity.created_at < observed.replace(microsecond=0)
            ):
                raise EligibilityError("candidate receipt archive has inconsistent chronology")
            if status_state == "success" and any(
                row.context.casefold() == scope
                and row.state != "success"
                and row.created_at >= observed.replace(microsecond=0)
                for row in status_page[index + 1 :]
            ):
                raise EligibilityError("candidate pass does not supersede a competing status")
        if verify_archive is not None:
            if len(archive_rows) != 1:
                raise EligibilityError("candidate receipt lacks exact verified archive metadata")
            verify_archive(run, archive_rows[0], observed)
        if queue_exact is not None:
            assert _queue_read is not None and enrolled_archive is not None
            if observed > utc(queue_exact["updated_at"]):
                raise EligibilityError("BoxFerry queue receipt observation follows completion")
            live_attempt = api.get(f"actions/runs/{run_id}/attempts/{run['run_attempt']}")
            if admission_job._queue_publisher_snapshot(live_attempt) != queue_attempt_snapshot:
                raise EligibilityError("BoxFerry queue publisher attempt changed during receipt")
            live_run = api.get(f"actions/runs/{run_id}")
            if admission_job._queue_publisher_snapshot(live_run) != queue_run_snapshot:
                raise EligibilityError("BoxFerry queue publisher run changed during receipt")
            if receipt_status_page(api.items(status_route)) != status_page:
                raise EligibilityError("BoxFerry queue status inventory changed during receipt")
            queue_report = deepcopy(report)
            _queue_read.require_owner(api, head, expected_base_sha, implementation)
            if datetime.now(UTC) >= enrolled_archive[-1]:
                if observation is not None:
                    observation.outcome = "expired"
                raise EligibilityError("BoxFerry queue receipt expired during verification")
            api.check_deadline()
            if observation is not None:
                observation.outcome = "exact"
            # Deliver the report solely to this wait loop, never to a generic
            # receipt, live reproof, cache or attempt-marker callback.
            raise _QueueWaitPass(_queue_read, queue_report)
        receipt = VerifiedCandidateReceipt(
            deepcopy(report) if artifact_identity is not None else report,
            run_id,
            run.get("run_attempt"),
            observed,
            artifact_identity[0] if artifact_identity is not None else None,
            status_page,
            publisher,
            artifact_identity,
            enrolled_metadata,
        )
        if _revalidate_admission_delivery and admission_context is not None:
            # Exact hosted receipts need one live scoped page check after download.
            # The special queue proof already confirms its full page above. The
            # strict service paths use their own final publication/reproof checks.
            assert status_page is not None and enrolled_archive is not None
            live_page = receipt_status_page(api.items(status_route))
            require_admission_status_spelling(live_page, admission_context)
            if tuple(row for row in live_page if row.context == admission_context) != tuple(
                row for row in status_page if row.context == admission_context
            ):
                raise EligibilityError("BoxFerry admission status inventory changed during receipt")
            if datetime.now(UTC) >= enrolled_archive[-1]:
                if observation is not None:
                    observation.outcome = "expired"
                raise EligibilityError("BoxFerry admission receipt expired during verification")
        api.check_deadline()
        if observation is not None:
            observation.outcome = "exact"
        if _observe_exact_receipt is not None:
            if len(archive_bytes) != 1 or receipt.enrolled_metadata is None:
                raise EligibilityError("exact retained archive bytes are unavailable")
            _observe_exact_receipt(receipt, run, archive_bytes[0])
            api.check_deadline()
        return receipt
    # The reader cannot discover receipts below the first page. If the entire
    # visible page was classified, a new pass can publish its own run URL.
    return None


def candidate_receipt(
    api: GitHub,
    head: str,
    implementation: str,
    default_branch: str,
    now: datetime,
    *,
    expected_base_sha: str,
    require_explicit_live_artifact: bool = False,
    expected_binding: dict[str, Any] | None = None,
    allow_incomplete_pass_fallback: bool = False,
    allow_retained: bool = True,
    require_queue_scope: bool = False,
    observe: Callable[[VerifiedCandidateReceipt], None] | None = None,
    ordinary_context: str | None = None,
    admission_context: str | None = None,
    admission_source: tuple[int, str] | None = None,
    observation: ReceiptObservation | None = None,
    _queue_read: _HostedQueueRead | None = None,
    _revalidate_admission_delivery: bool = False,
) -> dict[str, Any] | None:
    """Preserve the immutable reader's report-only receipt interface."""
    if _queue_read is not None and observe is not None:
        raise EligibilityError("BoxFerry queue receipt read cannot observe an attempt marker")
    receipt = verified_candidate_receipt(
        api,
        head,
        implementation,
        default_branch,
        now,
        expected_base_sha=expected_base_sha,
        require_explicit_live_artifact=require_explicit_live_artifact
        or ordinary_context is not None,
        require_exact_attempt=observe is not None or ordinary_context is not None,
        expected_binding=expected_binding,
        allow_incomplete_pass_fallback=allow_incomplete_pass_fallback,
        allow_retained=allow_retained,
        require_queue_scope=require_queue_scope,
        ordinary_context=ordinary_context,
        admission_context=admission_context,
        admission_source=admission_source,
        observation=observation,
        _queue_read=_queue_read,
        _revalidate_admission_delivery=_revalidate_admission_delivery,
    )
    if receipt is not None and observe is not None:
        api.check_deadline()
        observe(receipt)
        api.check_deadline()
    return None if receipt is None else receipt.report


def wait_for_candidate(
    api: GitHub,
    head: str,
    implementation: str,
    timeout: int = 90,
    *,
    expected_base_sha: str,
    expected_binding: dict[str, Any] | None = None,
    observe: Callable[[VerifiedCandidateReceipt], None] | None = None,
    ordinary_context: str | None = None,
    admission_context: str | None = None,
    admission_source: tuple[int, str] | None = None,
    allow_admission_retained: bool = False,
    require_queue_scope: bool = False,
    deadline: float | None = None,
    observation: ReceiptObservation | None = None,
    _queue_read: _HostedQueueRead | None = None,
) -> dict[str, Any]:
    """Bounded read-only wait; age waiting never becomes a synthetic success."""
    revision(head)
    revision(implementation)
    revision(expected_base_sha)
    if not 0 <= timeout <= 120:
        raise EligibilityError("candidate status wait must be between zero and 120 seconds")
    end = time.monotonic() + timeout
    deadline = end if deadline is None else min(end, deadline)
    if time.monotonic() >= deadline:
        return receipt_timeout(head, expected_base_sha, expected_binding)
    if _queue_read is not None:
        _queue_read.require_owner(api, head, expected_base_sha, implementation)
        if _queue_read.wait_started:
            raise EligibilityError("BoxFerry queue receipt binding already entered its wait")
        _queue_read.wait_started = True
    try:
        with api.proof_window(deadline):
            default_branch = api.get("").get("default_branch")
    except ProofDeadline:
        return receipt_timeout(head, expected_base_sha, expected_binding)
    if not isinstance(default_branch, str) or not default_branch:
        raise EligibilityError("repository has no authoritative default branch")
    while True:
        probe = (
            None
            if observation is None
            else ReceiptObservation(
                _publisher_mismatch=(
                    None if observation._publisher_mismatch is None else _PublisherMismatch(0)
                )
            )
        )
        try:
            with api.receipt_budget(deadline=deadline):
                if _queue_read is not None:
                    _queue_read.poll_ready = True
                try:
                    report = candidate_receipt(
                        api,
                        head,
                        implementation,
                        default_branch,
                        datetime.now(UTC),
                        expected_base_sha=expected_base_sha,
                        require_explicit_live_artifact=expected_binding is not None
                        or observe is not None,
                        expected_binding=expected_binding,
                        allow_incomplete_pass_fallback=True,
                        allow_retained=not require_queue_scope
                        and (admission_context is None or allow_admission_retained),
                        require_queue_scope=require_queue_scope,
                        observe=observe,
                        ordinary_context=ordinary_context,
                        admission_context=admission_context,
                        admission_source=admission_source,
                        observation=probe,
                        _queue_read=_queue_read,
                        _revalidate_admission_delivery=admission_context is not None,
                    )
                except _QueueWaitPass as accepted:
                    if accepted.read is not _queue_read:
                        raise EligibilityError(
                            "BoxFerry queue pass belongs to a different wait"
                        ) from accepted
                    accepted.read.require_owner(api, head, expected_base_sha, implementation)
                    report = accepted.report
                finally:
                    if _queue_read is not None:
                        _queue_read.poll_ready = False
        except EligibilityError:
            report = None
        if report is not None and time.monotonic() < deadline:
            if probe is not None and observation is not None:
                observation.outcome = probe.outcome
            return report
        remaining = deadline - time.monotonic()
        if probe is not None and observation is not None and probe._publisher_mismatch:
            assert observation._publisher_mismatch is not None
            observation._publisher_mismatch |= probe._publisher_mismatch
        if remaining <= 0:
            if observation is not None:
                observation._timed_out = True
            return receipt_timeout(head, expected_base_sha, expected_binding)
        if probe is not None and observation is not None:
            observation.outcome = probe.outcome
        time.sleep(min(10, remaining))


def receipt_timeout(
    head: str, expected_base_sha: str, expected_binding: dict[str, Any] | None
) -> dict[str, Any]:
    return {
        "status": "waiting",
        "candidate_sha": head,
        "base_sha": expected_base_sha,
        "retry_eligible": expected_binding is None,
        **({"binding_capability": "fresh-pr-base-v1"} if expected_binding else {}),
        "reason": (
            "Fresh exact-candidate binding receipt is not ready; "
            "source binding authorizes no automatic rerun"
            if expected_binding is not None
            else "Trusted exact-candidate eligibility receipt is not ready; "
            "service events and scheduled rechecks retry automatically"
        ),
    }


_SUMMARY_RESULT_LIMIT = 5
_SUMMARY_BYTE_LIMIT = 4096


def _summary_field(value: object, pattern: str, limit: int = 96) -> str | None:
    """Permit bounded identifiers, never URLs, formatting or credential-like fields."""
    if not isinstance(value, str) or len(value) > limit:
        return None
    if re.fullmatch(pattern, value) is None or re.search(
        r"(?i)(?:gh[pousr]_|github_pat_|(?:password|secret|token|authorization|bearer)[=:_-])",
        value,
    ):
        return None
    return value


def _summary_retry(value: object) -> str | None:
    if (
        not isinstance(value, str)
        or len(value) > 40
        or re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
            r"(?:\.[0-9]{1,6})?(?:Z|\+00:00)",
            value,
        )
        is None
    ):
        return None
    try:
        return (
            datetime.fromisoformat(value.replace("Z", "+00:00")).isoformat().replace("+00:00", "Z")
        )
    except ValueError:
        return None


def _summary_reason(value: object) -> str:
    # Result reasons may contain raw registry exceptions. Only these semantic
    # messages and bounded status codes are suitable for human-facing output.
    if isinstance(value, str) and len(value) <= 160:
        if value in {
            "72-hour operational observation hold",
            "72-hour publication or artifact observation hold",
            "first-seen state capacity exhausted",
            "shared first-seen state capacity exhausted",
            "metadata exceeds its byte bound",
            "shared metadata byte budget exhausted",
            "shared dependency metadata request budget exhausted",
        } or re.fullmatch(r"registry(?: manifest)? HTTP status [1-5][0-9]{2}", value):
            return value
        acquisition = re.fullmatch(
            r"(metadata acquisition|manifest acquisition|feature graph metadata acquisition)"
            r": [A-Za-z_][A-Za-z0-9_]{0,79}",
            value,
        )
        if acquisition is not None:
            return acquisition.group(1) + " failed"
    return "Details unavailable; inspect the trusted eligibility receipt"


def _dependency_result_lines(results: object, *, include_paths: bool) -> list[str]:
    lines: list[str] = []
    if not isinstance(results, list):
        lines.append("Dependency result details unavailable.")
    elif not results:
        lines.append("No dependency result details were returned.")
    else:
        failed_results = []
        waiting_results = []
        actionable_count = 0
        unavailable = False
        fedora_age_waived = False
        for result in results:
            if not isinstance(result, dict) or result.get("status") not in (
                "pass",
                "waiting",
                "failure",
            ):
                unavailable = True
                continue
            if result["status"] == "pass":
                if result.get("age_policy") == "podman-fedora-45-digest-only":
                    fedora_age_waived = True
                continue
            actionable_count += 1
            bucket = failed_results if result["status"] == "failure" else waiting_results
            if len(bucket) < _SUMMARY_RESULT_LIMIT:
                bucket.append(result)
        actionable = (failed_results + waiting_results)[:_SUMMARY_RESULT_LIMIT]
        for result in actionable:
            name = _summary_field(
                result.get("name"),
                r"(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9][A-Za-z0-9._/-]*",
            )
            version = _summary_field(
                result.get("version"), r"(?:v?[0-9][A-Za-z0-9._+-]*|[a-f0-9]{40})", 64
            )
            identity = f"`{name}`" if name else "dependency (identity unavailable)"
            if version:
                identity += f" version `{version}`"
            details = [f"{identity}: {result['status']}"]
            if result["status"] != "pass":
                details.append(_summary_reason(result.get("reason")))
                retry = _summary_retry(result.get("retry_at"))
                if retry:
                    details.append(f"recheck after `{retry}`")
            path = (
                _summary_field(result.get("path"), r"[A-Za-z0-9._/-]+") if include_paths else None
            )
            if (
                path
                and not path.startswith("/")
                and all(part not in {"", ".", ".."} for part in path.split("/"))
            ):
                details.append(f"file `{path}`")
            lines.append("- " + "; ".join(details) + ".")
        if fedora_age_waived:
            lines.append(
                "The 72-hour observation hold was waived for an isolated PodmanLens "
                "Fedora 45 digest update. The canonical tag and exact index were verified."
            )
        if unavailable:
            lines.append("Dependency result details unavailable.")
        elif not actionable:
            lines.append("No waiting or failed dependency results were returned.")
        omitted = actionable_count - len(actionable)
        if omitted > 0:
            lines.append(f"- {omitted} additional waiting or failed dependency results omitted.")
    return lines


def _wait_summary(payload: dict[str, object]) -> str:
    status = payload.get("status")
    if not isinstance(status, str) or status not in {"pass", "waiting", "failure"}:
        status = "unavailable"
    candidate = _summary_field(payload.get("candidate_sha"), r"[0-9a-f]{40}", 40)
    header = f"Dependency eligibility: {status} for `{candidate or 'unavailable'}`."
    lines = [header]
    if "results" not in payload:
        if status == "waiting":
            lines.extend(
                [
                    "No trusted exact-candidate receipt was returned before the wait timed out.",
                    (
                        "Completion callbacks and schedules can evaluate later; "
                        "this source binding does not authorize an automatic rerun."
                        if payload.get("binding_capability") == "fresh-pr-base-v1"
                        else "Service events or a schedule can recheck eligibility. "
                        "Rerunning CI requires separate authority and an exact eligible run."
                    ),
                ]
            )
        elif "reason" in payload:
            lines.append(_summary_reason(payload["reason"]) + ".")
    else:
        lines.append("Eligibility receipt returned.")
        lines.extend(_dependency_result_lines(payload["results"], include_paths=True))
    rendered = "\n".join(lines) + "\n"
    if len(rendered.encode("utf-8")) > _SUMMARY_BYTE_LIMIT:
        return header + "\nDependency results omitted because the display limit was exceeded.\n"
    return rendered


def summary(payload: dict[str, Any]) -> str:
    """Concise operational evidence, with age holds distinct from failures."""
    if "reports" not in payload:
        return _wait_summary(payload)
    lines = [
        "Dependency eligibility (metadata only)",
        "",
        f"First-seen evidence: {payload['state_source']}.",
        "",
    ]
    for head, report in payload["reports"].items():
        retry = _summary_retry(report.get("retry_at"))
        recheck = f"; earliest metadata recheck after `{retry}`" if retry else ""
        lines.append(f"- PR #{report['pull_request']}, `{head}`: {report['status']}{recheck}.")
        if report["status"] == "waiting":
            last_hold = _latest_age_hold(report)
            if last_hold is not None:
                lines.append(
                    f"  Latest known age threshold: `{last_hold}`. Other eligibility checks apply."
                )
            if "results" in report:
                details = _dependency_result_lines(report["results"], include_paths=False)
                lines.extend(f"  {row}" for row in details)
        if report.get("protected_queue_required") is True:
            lines.append(
                "  Historical hint/base metadata only; the original immutable waiter must "
                "approve its actual tested SHA, then a fresh protected queue must pass."
            )
    for reservation in payload.get("recoveries", {}).values():
        lines.append(
            f"- Older-base {reservation['kind']} for CI run {reservation['original_run_id']}: "
            f"{reservation['phase']}. {reservation.get('reason', '')}"
        )
    for item in payload.get("deferred_candidates", []):
        lines.append(
            f"- Deferred PR #{item['pull_request']}, source `{item['source_head_sha']}`: "
            f"{item['reason']}. {item['next_action']}"
        )
    for item in payload.get("no_action_candidates", []):
        lines.append(
            f"- No action for PR #{item['pull_request']}, source `{item['source_head_sha']}`: "
            f"{item['reason']}. {item['next_action']}"
        )
    lines.extend(f"- Infrastructure: {error}." for error in payload["infrastructure_errors"])
    return "\n".join(lines) + "\n"


_HOLD_REASONS = frozenset(
    {
        "72-hour operational observation hold",
        "72-hour publication or artifact observation hold",
    }
)
_RECEIPT_EVIDENCE = {
    "exact": "a completed exact receipt was verified",
    "missing": "no matching receipt was found in the bounded lookup",
    "expired": "an expired artifact was observed; no usable receipt was verified",
    "publishing": "a publisher was still running; no usable receipt was verified",
    "untrusted": "visible evidence did not establish a trusted exact receipt",
    "unknown": "no completed exact receipt was established by this visit",
}
_PUBLISHER_MISMATCH_SUMMARY = {
    _PublisherMismatch.SEEN: (
        "At least one poll rejected a completed publisher pair because its records disagreed."
    ),
    _PublisherMismatch.SEEN | _PublisherMismatch.CREATED_AT: (
        "At least one poll rejected a completed publisher pair with different `created_at` values."
    ),
    _PublisherMismatch.SEEN | _PublisherMismatch.UPDATED_AT: (
        "At least one poll rejected a completed publisher pair with different `updated_at` values."
    ),
    _PublisherMismatch.SEEN | _PublisherMismatch.CREATED_AT | _PublisherMismatch.UPDATED_AT: (
        "Across the rejected completed publisher pairs, polls observed differences "
        "in `created_at` and `updated_at`."
    ),
}


def _policy_disposition(report: dict[str, Any]) -> str:
    status = report.get("status")
    if status == "pass":
        return "passed on this graph"
    if status == "failure":
        return "failed on this graph"
    if status == "waiting":
        results = report.get("results")
        if isinstance(results, list):
            waiting = [
                item for item in results if isinstance(item, dict) and item.get("status") != "pass"
            ]
            if (
                waiting
                and all(isinstance(item, dict) for item in results)
                and all(
                    item.get("status") == "waiting"
                    and isinstance(reason := item.get("reason"), str)
                    and reason in _HOLD_REASONS
                    for item in waiting
                )
            ):
                return "waiting on verified age holds"
        return "waiting for dependency evidence"
    return "unknown"


def _display_sha(value: object) -> str:
    sha = _summary_field(value, r"[0-9a-f]{40}", 40)
    return f"`{sha}`" if sha else "unknown"


def _display_number(value: object) -> int | None:
    return value if type(value) is int and 0 < value < 10**19 else None


@dataclass(frozen=True)
class CIObservation:
    run_id: int
    attempt: int
    workflow: int
    scope: str
    head: str
    pull_request: int | None
    source: str | None
    associated_base: str | None

    def binding(self, report: dict[str, Any]) -> str | None:
        if self.scope != report.get("scope"):
            return None
        if self.scope == "merge_group":
            return "exact queue object" if self.head == report.get("candidate_sha") else None
        if self.pull_request != report.get("pull_request") or self.source != report.get(
            "source_head_sha"
        ):
            return None
        return "source association only"


@dataclass
class _NativeRetryObservation:
    preparation_opened: bool = False
    preparation_run: int | None = None
    charged: bool = False
    request_opened: bool = False
    request_reply: Literal["accepted", "unconfirmed"] | None = None
    deferral: Literal["history", "subject", "budget"] | None = None

    def summary(self) -> str | None:
        lines = []
        run = _display_number(self.preparation_run)
        if run is not None:
            lines.append(f"Preparation run `{run}` was identified.")
        elif self.preparation_opened:
            lines.append("Preparation dispatch opened without a verified run reply.")
        if self.charged:
            lines.append("The native allowance was charged.")
            if self.request_reply == "accepted":
                lines.append("GitHub accepted the failed-jobs request. The CI outcome is unknown.")
            elif self.request_reply == "unconfirmed":
                lines.append("An HTTP reply did not confirm acceptance of the failed-jobs request.")
            elif self.request_opened:
                lines.append("The failed-jobs request opened without confirmed acceptance.")
            else:
                lines.append("The failed-jobs request did not open.")
        if self.deferral == "history":
            lines.append("Deferred because protected historical coverage was not established.")
        elif self.deferral == "subject":
            lines.append("Deferred because the native subject or history proof was refused.")
        elif self.deferral == "budget":
            lines.append(
                "Deferred for insufficient time or requests for preparation and final proof."
            )
        return " ".join(lines) if lines else None


_NATIVE_RETRY_OBSERVATION: ContextVar[tuple[GitHub, _NativeRetryObservation] | None] = ContextVar(
    "native_retry_observation", default=None
)


def _native_retry_observation(api: GitHub) -> _NativeRetryObservation | None:
    active = _NATIVE_RETRY_OBSERVATION.get()
    return active[1] if active is not None and active[0] is api else None


@contextmanager
def _observe_native_retry(
    api: GitHub, diagnostics: OperatorObservations | None, number: int
) -> Generator[None]:
    if diagnostics is None:
        yield
        return
    observation = _NativeRetryObservation()
    token = _NATIVE_RETRY_OBSERVATION.set((api, observation))
    try:
        yield
    finally:
        _NATIVE_RETRY_OBSERVATION.reset(token)
        previous = diagnostics.native_retries.get(number)
        if observation.summary() is not None and (
            previous is None or not (previous.charged or previous.preparation_opened)
        ):
            diagnostics.native_retries[number] = observation


@dataclass
class OperatorObservations:
    """Transient presentation facts. No diagnostic field is persisted or reread as proof."""

    effects: str = "unknown"
    runs: dict[int | str, CIObservation] = field(default_factory=dict)
    receipts: dict[str, str] = field(default_factory=dict)
    refused: dict[int, str] = field(default_factory=dict)
    changed: dict[int, str] = field(default_factory=dict)
    native_retries: dict[int, _NativeRetryObservation] = field(default_factory=dict)

    def record_run(self, expected: int, run: dict[str, Any]) -> None:
        run_id = _display_number(run.get("id"))
        attempt = _display_number(run.get("run_attempt"))
        workflow = _display_number(run.get("workflow_id"))
        head = _summary_field(run.get("head_sha"), r"[0-9a-f]{40}")
        if (
            run_id is None
            or run_id != expected
            or attempt is None
            or workflow is None
            or head is None
        ):
            return
        if run.get("event") == "merge_group":
            self.runs[head] = CIObservation(
                run_id, attempt, workflow, "merge_group", head, None, None, None
            )
        if run.get("event") == "pull_request":
            prs = run.get("pull_requests")
            if not isinstance(prs, list) or len(prs) != 1 or not isinstance(prs[0], dict):
                return
            item = prs[0]
            number = _display_number(item.get("number"))
            source = item.get("head")
            base = item.get("base")
            source_sha = (
                _summary_field(source.get("sha"), r"[0-9a-f]{40}")
                if isinstance(source, dict)
                else None
            )
            associated_base = (
                _summary_field(base.get("sha"), r"[0-9a-f]{40}") if isinstance(base, dict) else None
            )
            if number is not None and source_sha is not None:
                self.runs.setdefault(
                    number,
                    CIObservation(
                        run_id,
                        attempt,
                        workflow,
                        "pull_request",
                        head,
                        number,
                        source_sha,
                        associated_base,
                    ),
                )

    def refuse_recovery(self, number: int, error: Exception) -> None:
        detail = str(error)
        # Match only known producer messages. Never render provider/manifests as Markdown.
        if detail == "original CI has a failure outside dependency admission":
            reason = "Original CI included a separate failure. Inspect Required CI and its jobs."
        elif detail.endswith(
            ": bypass_actors not returned; bypass proof unavailable "
            "(GitHub requires ruleset write access to expose this field)"
        ):
            reason = "The listener could not verify the applicable ruleset bypass actors."
        else:
            reason = "The existing recovery proof refused this PR. See the listener log."
        self.refused[number] = reason


def _latest_age_hold(report: dict[str, Any]) -> str | None:
    results = report.get("results")
    if not isinstance(results, list):
        return None
    return max(
        (
            timestamp
            for item in results
            if isinstance(item, dict)
            and item.get("status") == "waiting"
            and isinstance(reason := item.get("reason"), str)
            and reason in _HOLD_REASONS
            and (timestamp := _summary_retry(item.get("retry_at"))) is not None
        ),
        key=utc,
        default=None,
    )


def _wait_recheck(report: dict[str, Any]) -> str:
    next_time = _summary_retry(report.get("retry_at"))
    last_hold = _latest_age_hold(report)
    next_recheck = f" Next metadata recheck `{next_time}`." if next_time else ""
    latest_hold = f" Last known age hold `{last_hold}`." if last_hold else ""
    return next_recheck + latest_hold


def wait_operator_summary(report: dict[str, Any], observation: ReceiptObservation) -> str:
    """Human output separate from the exact console transcript used as retry evidence."""
    header = f"### Dependency eligibility for {_display_sha(report.get('candidate_sha'))}\n\n"
    base = f"Base {_display_sha(report.get('base_sha'))}.\n\n"
    if "results" not in report:
        evidence = observation.outcome if observation.outcome != "exact" else "unknown"
        mismatch = observation._publisher_mismatch
        publisher_evidence = (
            _PUBLISHER_MISMATCH_SUMMARY[mismatch] + "\n\n"
            if observation._timed_out and mismatch
            else ""
        )
        return (
            header
            + base
            + f"Receipt evidence: {_RECEIPT_EVIDENCE[evidence]} before the waiter deadline.\n\n"
            + publisher_evidence
            + "Dependency maturity and independent CI outcomes remain unknown to this waiter. "
            + "Callbacks and schedules can re-evaluate metadata. Any CI retry requires separate "
            + "authority and an exact eligible run.\n"
        )
    policy = _policy_disposition(report)
    return (
        header
        + base
        + _wait_summary(report)
        + f"\nDependency policy {policy}.{_wait_recheck(report)}\n\n"
        + "The receipt provides dependency evidence only. Check Required CI on this candidate "
        + "for independent jobs and consult the listener for effect authority.\n"
    )


def service_operator_summary(payload: dict[str, Any], diagnostics: OperatorObservations) -> str:
    lines = ["## Dependency eligibility and CI evidence", ""]
    lines.append(f"Reader implementation {_display_sha(payload.get('implementation_revision'))}.")
    effects = {
        "enabled": "effect checks enabled; each action still needs its own proof",
        "fenced": "no effect authority for this visit; preserve the retry/recovery fence",
        "unknown": "effect authority is unknown",
    }
    disposition = effects[diagnostics.effects]
    if diagnostics.effects == "fenced" and diagnostics.native_retries:
        disposition = "general retry and recovery authority remains fenced"
    lines.append(f"Service recovery: {disposition}.")
    if diagnostics.effects == "fenced":
        lines.extend(_recovery_summary_reasons(payload.get("recovery_frontier", {})))
    lines.append("")
    reported: set[int] = set()
    reports = payload["reports"]
    for x, report in list(reports.items())[:100]:
        number = report["pull_request"]
        reported.add(number)
        lines.append(f"### PR #{number} · evaluated object {_display_sha(x)}")
        lines.append(
            f"Base {_display_sha(report.get('base_sha'))}; "
            f"source {_display_sha(report.get('source_head_sha'))}."
        )
        lines.append(f"- Dependency policy {_policy_disposition(report)}.{_wait_recheck(report)}")
        details = _wait_summary(report).splitlines()
        if len(details) >= 2 and details[1] == "Eligibility receipt returned.":
            lines.extend(row for row in details[2:] if row.startswith("- ") or "waived for" in row)
        evidence = diagnostics.receipts.get(x, "unknown")
        lines.append(f"- Prior readable receipt: {_RECEIPT_EVIDENCE[evidence]}.")
        historical = report.get("protected_queue_required") is True
        fresh = report.get("fresh_binding")
        run = diagnostics.runs.get(x if report.get("scope") == "merge_group" else number)
        binding = run.binding(report) if run is not None else None
        if isinstance(fresh, dict):
            lines.append(
                "- Fresh tested-base proof for original run "
                f"`{_display_number(fresh.get('source_run_id')) or 'unknown'}/1`. "
                f"Verified event base {_display_sha(fresh.get('event_base_sha'))}. "
                "This binding supplies no retry authority."
            )
        elif run is not None and binding is not None:
            lines.append(
                f"- CI run `{run.run_id}/{run.attempt}`, workflow `{run.workflow}`: {binding}. "
                f"Provider-associated base {_display_sha(run.associated_base)}."
            )
            if binding == "source association only":
                lines.append(
                    "- The REST association leaves the original event base, tested object and "
                    "reader unverified. Compare the genuine waiter and Required CI for this "
                    "attempt with the current signed candidate. If the event base or reader "
                    "is stale, use ordinary Renovate reconciliation for fresh current-base CI. "
                    "Check the historical jobs for independent failures."
                )
        else:
            lines.append("- Exact CI run and attempt: unknown to this visit.")
        lines.append(
            "- Independent failed jobs: unknown to this listener. Inspect the genuine Required CI "
            "and its selected jobs for the exact run and attempt."
        )
        if x in payload.get("reruns", {}):
            lines.append("- The retained budget records a spent allowance for this tested object.")
        if (native := diagnostics.native_retries.get(number)) is not None:
            lines.append(f"- Native retry: {native.summary()}")
        if number in diagnostics.refused:
            lines.append(f"- Recovery refused: {diagnostics.refused[number]}")
        if historical:
            next_action = (
                "Compare the original run's tested object, base and reader with the current signed "
                "candidate. Ordinary Renovate reconciliation can supply new CI on the current base."
            )
        elif report.get("status") == "waiting":
            next_action = (
                "Wait for the reported hold or missing metadata, then verify the exact receipt. "
                "Callbacks and schedules re-evaluate dependency metadata."
            )
        elif report.get("status") == "failure":
            next_action = "Resolve the exact dependency policy failure and verify the resulting CI."
        else:
            next_action = "Verify the exact receipt, current Required CI and fresh protected queue."
        lines.extend([f"- Next action: {next_action}", ""])
    if len(reports) > 100:
        lines.extend([f"{len(reports) - 100} additional candidate reports omitted.", ""])
    for kind, text in (
        ("deferred_candidates", "Candidate proof deferred. A callback or schedule can recheck."),
        ("no_action_candidates", "The exact callback closed without needing further evaluation."),
    ):
        for item in payload.get(kind, [])[:100]:
            number = _display_number(item.get("pull_request"))
            if number is not None:
                source = _display_sha(item.get("source_head_sha"))
                lines.append(f"- PR #{number}, source {source}. {text}")
    unresolved = set(diagnostics.changed) | set(diagnostics.refused)
    for number in sorted(unresolved - reported)[:100]:
        reason = diagnostics.refused.get(number, "The candidate changed before evaluation closed.")
        source = _display_sha(diagnostics.changed.get(number))
        lines.append(f"- PR #{number}, source {source}: candidate evidence unavailable. {reason}")
    for number in sorted(diagnostics.native_retries.keys() - reported)[:100]:
        lines.append(f"- PR #{number} native retry: {diagnostics.native_retries[number].summary()}")
    if not reports:
        lines.append("No candidate report this visit. See the listener log for details.")
    return "\n".join(lines) + "\n"


def _recovery_summary_reasons(frontier: dict[str, object]) -> list[str]:
    # These are fixed explanations of facts the visit already retained. Never
    # present an arbitrary provider error or a historical fence as a new decision.
    no_transition = "No protected transition was available for effect authority."
    explanations = {
        "no protected transition": no_transition,
        "no authenticated continuing retry budget; history needs reconciliation": (
            "The listener could not authenticate a continuing retry budget."
        ),
        "prior same-C service may have effected without terminal budget evidence": (
            "A prior same-authority visit lacks terminal effect-budget evidence."
        ),
        "recent service execution lacks completed original writer evidence": (
            "A recent service execution lacks a completed original writer record."
        ),
        "service history crosses a source revision; retry budget needs reconciliation": (
            "History crosses a reader revision and its retry budget needs reconciliation."
        ),
        "current service rerun has unresolved prior attempts; effect budget is suspended": (
            "This service rerun still has unresolved prior attempts."
        ),
        "prior same-C service attempts are ambiguous; effect budget is suspended": (
            "Prior same-authority service attempts remain ambiguous."
        ),
        "service checkpoint history is incomplete; effect budget is suspended": (
            "The service checkpoint inventory is incomplete."
        ),
        "protected writer proof leaves unresolved observation history": (
            "The protected writer proof leaves unresolved observation history."
        ),
        "a prior writer ended without a completed checkpoint": (
            "A prior writer ended without a completed checkpoint."
        ),
        "prior cutover has unresolved effect history": (
            "The prior cutover has unresolved effect history."
        ),
        "previous protected cutover record is unavailable": (
            "The earlier protected cutover record is unavailable."
        ),
        "protected cutover could not be reconciled": "The protected cutover remains unreconciled.",
        "an independently verified newer checkpoint forbids this older execution": (
            "An independently verified newer checkpoint supersedes this execution."
        ),
        "current service predates the immutable C effect floor": (
            "This service predates the installed reader's immutable effect floor."
        ),
    }
    reasons = []
    for key in ("fence", "refusal"):
        value = frontier.get(key)
        if isinstance(value, str) and value in explanations:
            reasons.append(explanations[value])
    if (
        frontier.get("observation_only") is True
        and frontier.get("authority") is False
        and frontier.get("cutover_refused") is False
        and "cutover" not in frontier
        and frontier.get("fence") is None
        and "refusal" not in frontier
    ):
        reasons.append(no_transition)
    if frontier.get("observation_gap_overflow") is True:
        reasons.append("Prior observation gaps exceeded the bounded history inventory.")
    elif "observation_gaps" in frontier:
        reasons.append("Prior dependency observation evidence remains incomplete.")
    if frontier.get("pending"):
        reasons.append("A prior service attempt still needs authenticated completion evidence.")
    if not reasons or any(
        isinstance(value, str) and value not in explanations
        for value in (frontier.get("fence"), frontier.get("refusal"))
    ):
        reasons.append("See the listener log for the remaining authority details.")
    return reasons


def hosted_ordinary_context(api: GitHub, head: str, base: str, implementation: str) -> str | None:
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if os.environ.get("GITHUB_EVENT_NAME") != "pull_request" or not event_path:
        return None
    if (
        os.environ.get("GITHUB_REPOSITORY") != api.repository
        or os.environ.get("GITHUB_SHA") != head
    ):
        raise EligibilityError("ordinary receipt reader does not match the hosted PR candidate")
    with Path(event_path).open("rb") as event:
        raw = event.read(MAX_JSON_BYTES + 1)
    if len(raw) > MAX_JSON_BYTES:
        raise EligibilityError("ordinary receipt PR event exceeds its byte bound")
    payload = json.loads(raw)
    pull = payload.get("pull_request") if isinstance(payload, dict) else None
    number = pull.get("number") if isinstance(pull, dict) else None
    base_ref = pull.get("base") if isinstance(pull, dict) else None
    if (
        type(number) is not int
        or number < 1
        or not isinstance(base_ref, dict)
        or base_ref.get("sha") != base
    ):
        raise EligibilityError("ordinary receipt reader event has another PR or base")
    return ordinary_receipt_context(api, base, implementation, number)


@dataclass(frozen=True)
class HostedAdmissionRead:
    context: str
    source: tuple[int, str]
    allow_retained: bool


@dataclass
class _HostedQueueRead:
    api: GitHub
    graph: tuple[str, str, str]
    binding: HostedAdmissionRead
    wait_started: bool = field(default=False, init=False)
    poll_ready: bool = field(default=False, init=False)
    token: Token[_HostedQueueRead | None] | None = field(default=None, init=False, repr=False)

    def require_owner(self, api: GitHub, head: str, base: str, implementation: str) -> None:
        token = self.token
        if (
            token is None
            or _HOSTED_QUEUE_READ.get() is not self
            or self.api is not api
            or self.graph != (head, base, implementation)
        ):
            raise EligibilityError("BoxFerry queue receipt read has no live hosted binding")
        try:
            _HOSTED_QUEUE_READ.reset(token)
        except (ValueError, RuntimeError) as error:
            raise EligibilityError("BoxFerry queue receipt read has a copied binding") from error
        self.token = _HOSTED_QUEUE_READ.set(self)


_HOSTED_QUEUE_READ: ContextVar[_HostedQueueRead | None] = ContextVar(
    "hosted_boxferry_queue_receipt", default=None
)


@contextmanager
def _hosted_wait_read(
    api: GitHub, head: str, base: str, implementation: str
) -> Generator[tuple[HostedAdmissionRead | None, _HostedQueueRead | None]]:
    if os.environ.get("GITHUB_ACTIONS") != "true":
        yield None, None
        return
    scope = os.environ.get("GITHUB_EVENT_NAME")
    binding = hosted_admission_binding(api, head, base, implementation)
    if scope != "merge_group" or binding is None:
        yield binding, None
        return
    read = _HostedQueueRead(api, (head, base, implementation), binding)
    read.token = _HOSTED_QUEUE_READ.set(read)
    try:
        yield binding, read
    finally:
        token = read.token
        read.token = None
        assert token is not None
        _HOSTED_QUEUE_READ.reset(token)


class _QueueWaitPass(Exception):
    """Report-only completion deliberately confined to the hosted queue waiter."""

    def __init__(self, read: _HostedQueueRead, report: dict[str, Any]) -> None:
        super().__init__("hosted BoxFerry queue receipt verified")
        self.read = read
        self.report = report


def admission_queue_number(marker: object, base: str) -> int:
    match = (
        re.fullmatch(rf"gh-readonly-queue/main/pr-([1-9][0-9]{{0,9}})-{base}", marker)
        if isinstance(marker, str)
        else None
    )
    if match is None or int(match[1]) >= 2**31:
        raise EligibilityError("BoxFerry admission event has no exact queue ref")
    return int(match[1])


def admission_queue_row(
    nodes: list[dict[str, Any]],
    head: str,
    base: str,
    number: int,
) -> tuple[str | None, str] | None:
    relevant: list[tuple[str | None, str]] = []
    for row in nodes:
        if not {"baseCommit", "headCommit", "pullRequest"} <= row.keys():
            raise EligibilityError("BoxFerry admission queue entry is incomplete")
        base_row, head_row, pr = (row["baseCommit"], row["headCommit"], row["pullRequest"])
        if any(value is not None and not isinstance(value, dict) for value in (base_row, head_row)):
            raise EligibilityError("BoxFerry admission queue commit identity is malformed")
        tested_base = revision(base_row.get("oid")) if base_row is not None else None
        tested_head = revision(head_row.get("oid")) if head_row is not None else None
        if (
            not isinstance(pr, dict)
            or type(pr.get("number")) is not int
            or not 0 < pr["number"] < 2**31
        ):
            raise EligibilityError("BoxFerry admission queue source is malformed")
        source_head = revision(pr.get("headRefOid"))
        if tested_head != head and pr["number"] != number:
            continue
        if (
            pr["number"] != number
            or source_head in (base, head)
            or tested_base not in (base, None)
            or (tested_head == head and tested_base != base)
            or tested_head not in (None, source_head, head)
        ):
            raise EligibilityError("BoxFerry admission queue has a contradictory source or graph")
        relevant.append((tested_head, source_head))
    if len(relevant) > 1:
        raise EligibilityError("BoxFerry admission queue has multiple relevant entries")
    return relevant[0] if relevant else None


def wait_for_admission_queue_source(api: GitHub, head: str, base: str, number: int) -> str:
    if head == base:
        raise EligibilityError("BoxFerry admission queue has no distinct tested head")
    rules = require_single_entry_queue(api, "main")
    seen_source = None
    while True:
        row = admission_queue_row(_queue_entries(api, "main"), head, base, number)
        if target_revision(api, "main") != base:
            raise EligibilityError("BoxFerry admission queue target changed")
        if row is not None:
            tested_head, source = row
            if seen_source is not None and seen_source != source:
                raise EligibilityError("BoxFerry admission queue source changed while waiting")
            seen_source = source
            if tested_head == head:
                return source
        api.check_deadline()
        time.sleep(min(10, max(0, api.deadline - time.monotonic())))
        api.check_deadline()
        if require_single_entry_queue(api, "main") != rules:
            raise EligibilityError("BoxFerry admission queue protection changed")


def hosted_admission_binding(
    api: GitHub, head: str, base: str, implementation: str
) -> HostedAdmissionRead | None:
    from .admission_job import enrolled_receipt_base

    scope = os.environ.get("GITHUB_EVENT_NAME")
    if scope not in ("pull_request", "merge_group") or not enrolled_receipt_base(
        api, base, implementation
    ):
        return None
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path or (os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_SHA")) != (
        api.repository,
        revision(head),
    ):
        raise EligibilityError("BoxFerry admission reader does not match the hosted candidate")
    with Path(event_path).open("rb") as event:
        raw = event.read(MAX_JSON_BYTES + 1)
    if len(raw) > MAX_JSON_BYTES:
        raise EligibilityError("BoxFerry admission event exceeds its byte bound")
    payload = json.loads(raw)
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    if not isinstance(payload, dict) or re.fullmatch(r"[1-9][0-9]{0,9}", attempt) is None:
        raise EligibilityError("BoxFerry admission event or attempt is malformed")
    if scope == "merge_group":
        group = payload.get("merge_group")
        if not isinstance(group, dict) or (
            group.get("base_ref"),
            group.get("base_sha"),
            group.get("head_sha"),
        ) != ("refs/heads/main", base, head):
            raise EligibilityError("BoxFerry admission event has another queue graph")
        ref = group.get("head_ref")
        prefix = "refs/heads/"
        if not isinstance(ref, str) or not ref.startswith(prefix):
            raise EligibilityError("BoxFerry admission event has no exact queue ref")
        number = admission_queue_number(ref.removeprefix(prefix), base)
        source = wait_for_admission_queue_source(api, head, base, number)
        return HostedAdmissionRead(
            admission_status_name(implementation, scope), (number, source), False
        )
    pr = payload.get("pull_request")
    ref = pr.get("base") if isinstance(pr, dict) else None
    if (
        not isinstance(pr, dict)
        or not isinstance(ref, dict)
        or (ref.get("ref"), ref.get("sha")) != ("main", base)
    ):
        raise EligibilityError("BoxFerry admission event has another PR base")
    number = pr.get("number")
    source = pr.get("head")
    context = admission_status_name(implementation, scope, number)
    if type(number) is not int or not isinstance(source, dict):
        raise EligibilityError("BoxFerry admission event lacks its PR source")
    return HostedAdmissionRead(context, (number, revision(source.get("sha"))), attempt != "1")


def main(argv: list[str] | None = None) -> int:
    hosted = os.environ.get("GITHUB_ACTIONS") == "true"
    hosted_event = os.environ.get("GITHUB_EVENT_NAME")
    hosted_queue = hosted and hosted_event == "merge_group"
    hosted_receipt_wait = hosted and hosted_event in {"pull_request", "merge_group"}
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    capability = subcommands.add_parser("reader-contract")
    capability.add_argument("--module-path", required=True, type=Path)
    for command in ("service", "wait"):
        child = subcommands.add_parser(command)
        child.add_argument("--repository", required=True, choices=sorted(REPOSITORIES))
        child.add_argument("--implementation-revision", required=True)
        child.add_argument("--summary", type=Path)
        if command == "service":
            child.add_argument("--event-name", required=True, choices=sorted(ALLOWED_EVENTS))
            child.add_argument("--event-path", type=Path, required=True)
            child.add_argument("--run-id", type=int, required=True)
            child.add_argument("--run-attempt", type=int, required=True)
            child.add_argument("--output", type=Path, required=True)
        else:
            child.add_argument("--candidate-sha", required=True)
            child.add_argument("--expected-base-sha", required=True)
            child.add_argument("--timeout", type=int, default=120 if hosted_receipt_wait else 90)
    options = parser.parse_args(argv)
    try:
        if options.command == "reader-contract":
            path = options.module_path
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                raise EligibilityError(
                    "immutable admission reader module must be a bounded regular file"
                )
            print(reader_contract(path.read_bytes()))
            return 0
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if not token:
            raise EligibilityError("GitHub token is required for authoritative metadata")
        api = GitHub(options.repository, token)
        observed_receipts: list[VerifiedCandidateReceipt] = []
        diagnostics = OperatorObservations()
        observation = ReceiptObservation()
        deadline = api.deadline
        if options.command == "service":
            if options.event_path.stat().st_size > MAX_JSON_BYTES:
                raise EligibilityError("GitHub event payload exceeds its size budget")
            event = json.loads(options.event_path.read_text(encoding="utf-8"))
            payload = service(
                api,
                event_name=options.event_name,
                event=event,
                implementation=options.implementation_revision,
                run_id=options.run_id,
                run_attempt=options.run_attempt,
                output=options.output,
                diagnostics=diagnostics if options.summary else None,
            )
            code = 0  # A policy hold/failure must retain trusted state and its report.
        else:
            if not 0 <= options.timeout <= 120:
                raise EligibilityError("candidate status wait must be between zero and 120 seconds")
            deadline = time.monotonic() + options.timeout
            try:
                with ExitStack() as read_scope:
                    with api.proof_window(deadline):
                        waiter_graph = (
                            api,
                            options.candidate_sha,
                            options.expected_base_sha,
                            options.implementation_revision,
                        )
                        binding, queue_read = (
                            read_scope.enter_context(_hosted_wait_read(*waiter_graph))
                            if hosted_receipt_wait
                            else (None, None)
                        )
                        # Legacy records select only the legacy waiter's receipt context.
                        receipt_context = (
                            hosted_ordinary_context(*waiter_graph) if binding is None else None
                        )
                    if (
                        options.summary is not None
                        and hosted_event == "pull_request"
                        and binding is not None
                        and not binding.allow_retained
                    ):
                        observation._publisher_mismatch = _PublisherMismatch(0)
                    payload = wait_for_candidate(
                        api,
                        options.candidate_sha,
                        options.implementation_revision,
                        options.timeout,
                        expected_base_sha=options.expected_base_sha,
                        observe=observed_receipts.append
                        if os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
                        and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
                        else None,
                        ordinary_context=receipt_context,
                        admission_context=binding.context if binding is not None else None,
                        admission_source=binding.source if binding is not None else None,
                        allow_admission_retained=binding is not None and binding.allow_retained,
                        require_queue_scope=hosted_queue,
                        deadline=deadline,
                        observation=observation if options.summary else None,
                        _queue_read=queue_read,
                    )
            except ProofDeadline:
                payload = receipt_timeout(options.candidate_sha, options.expected_base_sha, None)
            code = 0 if payload.get("status") == "pass" else 1
        rendered = summary(payload)
        if options.command == "wait" and time.monotonic() >= deadline:
            observation._timed_out = True
            payload = receipt_timeout(options.candidate_sha, options.expected_base_sha, None)
            rendered = summary(payload)
            code = 1
        print(rendered, end="")
        if observed_receipts and observed_receipts[0].report is payload:
            from .retry_evidence import hosted_marker

            marker = hosted_marker(
                observed_receipts[0],
                options.repository,
                options.implementation_revision,
                options.candidate_sha,
                options.expected_base_sha,
            )
            if marker is not None and time.monotonic() < deadline:
                print(marker)
        append_job_summary(
            options.summary,
            lambda: (
                service_operator_summary(payload, diagnostics)
                if options.command == "service"
                else wait_operator_summary(payload, observation)
            ),
            options.output if options.command == "service" else None,
        )
        return code
    except (EligibilityError, OSError, json.JSONDecodeError) as error:
        print(f"Dependency eligibility infrastructure failure: {error}")
        if options.command in {"service", "wait"}:
            append_job_summary(
                options.summary,
                lambda: (
                    "\nDependency evidence unavailable. Inspect the listener or waiter log "
                    "for the proof failure. Maturity and CI authority remain unestablished.\n"
                ),
                options.output if options.command == "service" else None,
            )
        return 2


if __name__ == "__main__":
    # Dispatch through the canonical module so local helpers share API/error classes.
    raise SystemExit(importlib.import_module("boxferry_ci.eligibility").main())
