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
import os
import re
import sys
import tempfile
import time
import zipfile
import zlib
from collections.abc import Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from email.message import Message
from http.client import HTTPException
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .eligibility_state import (
    MAX_OBSERVATION_GAPS,
    SHA,
    WORKFLOW_PATH,
    EligibilityError,
    MetadataCoverage,
    ordinary_status_name,
    revision,
    utc,
    validate_state,
)
from .private_api_delta import LOCK_PATCH_PATH, PRODUCER_REPOSITORY

if TYPE_CHECKING:
    from .fresh_binding import Binding
    from .operational import SnapshotCache
    from .recovery import ServiceContext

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
MAX_API_SOCKET_SECONDS = 20
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_STATE_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
MAX_SCHEDULED_PRS = 20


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


_ACTIVE_RESOLUTION: ContextVar[_ResolutionDiagnostics | None] = ContextVar(
    "eligibility_resolution_diagnostics", default=None
)


def _resolution_observe(stage: str, *, emit: bool = False, **facts: object) -> None:
    trace = _ACTIVE_RESOLUTION.get()
    if trace is not None:
        try:
            trace.observe(stage=stage, **facts)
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


def _resolution_binding_guard(
    guard: str, number: int, node: dict[str, Any], source: str, merge: str | None, tested: str
) -> None:
    try:
        pull = node.get("pullRequest")
        commit = node.get("headCommit")
        queued_source = pull.get("headRefOid") if type(pull) is dict else None
        queued_head = commit.get("oid") if type(commit) is dict else None
        _resolution_guard(
            guard,
            source_pr_number=number,
            queue_source_sha=queued_source,
            pr_source_sha=source,
            queue_head_sha=queued_head,
            pr_merge_sha=merge,
            source_head_matches=_resolution_sha_equal(queued_source, source),
            queue_head_matches_tested=_resolution_sha_equal(queued_head, tested),
            queue_head_matches_source=_resolution_sha_equal(queued_head, source),
            queue_head_matches_merge=_resolution_sha_equal(queued_head, merge),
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


class ProofDeadline(EligibilityError):
    """Evidence arrived outside the client's proof window."""


class ClippedSocketTimeout(EligibilityError):
    """The socket timed out at an active deadline that clipped its timeout."""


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
        self._queue_reply_deadline: float | None = None
        self._fresh_closure: str | None = None
        self._writer_contracts: dict[str, str] = {}
        self._writer_catalogs: dict[str, str] = {}
        self._ordinary_receipt_bases: dict[str, bool] = {}

    def _charge_request(self) -> None:
        self.check_deadline()
        if self.requests >= self.request_limit:
            raise EligibilityError("GitHub metadata request/time budget exhausted")
        self.requests += 1

    def check_deadline(self) -> None:
        if time.monotonic() >= self.deadline:
            raise ProofDeadline("GitHub metadata request/time budget exhausted")

    def _timeout(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ProofDeadline("GitHub metadata request/time budget exhausted")
        return min(MAX_API_SOCKET_SECONDS, remaining)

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
        """Keep receipt discovery inside its deadline and leave service work capacity."""
        previous = self.request_limit, self.deadline
        self.request_limit = min(self.requests + 12, self.request_limit - 32)
        cut = min(time.monotonic() + 10, self.deadline - 40)
        self.deadline = cut if deadline is None else min(cut, deadline)
        try:
            self.check_deadline()
            yield
            self.check_deadline()
        finally:
            self.request_limit, self.deadline = previous

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        """Request one bounded GitHub JSON response, without automatic retries."""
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
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "boxferry-eligibility-v1",
                "Content-Type": "application/json",
            },
        )
        timeout = MAX_API_SOCKET_SECONDS
        try:
            opener = build_opener(NoRedirect)
            timeout = self._timeout()
            with opener.open(request, timeout=timeout) as response:
                raw = response.read(MAX_JSON_BYTES + 1)
        except HTTPError as error:
            if error.code == 404:
                raise MissingResource("GitHub metadata resource is absent") from None
            if error.code == 503 and method == "GET":
                raise ServiceUnavailable("GitHub metadata request failed with HTTP 503") from None
            raise EligibilityError(
                f"GitHub metadata request failed with HTTP {error.code}"
            ) from None
        except (OSError, HTTPException) as error:
            cause = error.reason if isinstance(error, URLError) else error
            message = f"GitHub metadata transport failed: {type(error).__name__}"
            if (
                isinstance(cause, TimeoutError)
                and timeout < MAX_API_SOCKET_SECONDS
                and time.monotonic() >= self.deadline
            ):
                raise ClippedSocketTimeout(message) from None
            raise EligibilityError(message) from None
        self._check_reply_deadline()
        if len(raw) > MAX_JSON_BYTES:
            raise EligibilityError("GitHub metadata response exceeds its size budget")
        if not raw:
            return None
        try:
            result = json.loads(raw)
        except (ValueError, RecursionError):
            if self._queue_reply_deadline is not None:
                self._check_reply_deadline()
            raise EligibilityError("GitHub metadata response is not valid JSON") from None
        self._check_reply_deadline()
        return result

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

    def post(self, suffix: str, data: dict[str, Any]) -> None:
        self.request("POST", f"/repos/{self.repository}/{suffix}", data)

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
            with build_opener(NoRedirect).open(request, timeout=self._timeout()) as response:
                raw = response.read(maximum + 1)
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
            self._charge_request()
            try:
                # Deliberately a fresh request: no Authorization header crosses origins.
                with build_opener(NoRedirect).open(
                    Request(location), timeout=self._timeout()
                ) as response:
                    raw = response.read(maximum + 1)
            except HTTPError as download_error:
                if download_error.code == 503 and endpoint.startswith("actions/artifacts/"):
                    raise ServiceUnavailable(
                        "trusted artifact download failed with HTTP 503"
                    ) from None
                raise EligibilityError(f"{resource} download transport failed") from None
            except (OSError, HTTPException):
                raise EligibilityError(f"{resource} download transport failed") from None
        except (OSError, HTTPException):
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


def source_ancestor(api: GitHub, source: str, implementation: str) -> bool:
    """Prove historical shared source ancestry in BoxFerry, never the consumer."""
    if not SHA.fullmatch(source) or not SHA.fullmatch(implementation):
        return False
    if source == implementation:
        return True
    comparison = api.request(
        "GET", f"/repos/Strukturpiloten/boxferry/compare/{source}...{implementation}"
    )
    if not isinstance(comparison, dict):
        return False
    merge_base = comparison.get("merge_base_commit")
    return (
        comparison.get("status") in {"ahead", "identical"}
        and isinstance(merge_base, dict)
        and merge_base.get("sha") == source
    )


def trusted_run(
    api: GitHub,
    run: dict[str, Any],
    implementation: str,
    default_branch: str,
    *,
    allow_ancestor_observations: bool = False,
    require_success: bool = True,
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
    comparison = api.get(f"compare/{head}...{quote(default_branch, safe='')}")
    # Historical main commits remain trusted after normal main advancement.
    status = comparison.get("status")
    return isinstance(status, str) and status in {"ahead", "identical"}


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
            content = archive.read(member)
    except NotImplementedError as error:
        raise EligibilityError(
            "trusted artifact uses unsupported compression or ZIP features"
        ) from error
    except (OSError, zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError) as error:
        raise EligibilityError("trusted artifact cannot be decoded") from error
    try:
        value = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EligibilityError("trusted artifact JSON cannot be decoded") from error
    if not isinstance(value, dict):
        raise EligibilityError("trusted artifact JSON is not an object")
    return value


def run_artifact(
    api: GitHub,
    run_id: int,
    *,
    require_explicit_live_artifact: bool = False,
    expected_digest: str | None = None,
    require_digest: bool = False,
    verify_reported_digest: bool = False,
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    artifacts = (
        inventory
        if inventory is not None
        else api.get(f"actions/runs/{run_id}/artifacts?per_page=100")
    )
    if require_explicit_live_artifact and (
        not isinstance(artifacts.get("artifacts"), list)
        or any(not isinstance(item, dict) for item in artifacts["artifacts"])
        or len(artifacts["artifacts"]) > 100
        or type(artifacts.get("total_count")) is not int
        or artifacts["total_count"] != len(artifacts["artifacts"])
    ):
        raise EligibilityError("merged queue receipt artifact listing is incomplete")
    matches = [item for item in artifacts.get("artifacts", []) if item.get("name") == ARTIFACT_NAME]
    if len(matches) != 1 or matches[0].get("expired"):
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
    raw = api.artifact(item["id"])
    if (
        require_digest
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
    state = decode_artifact(raw)
    api.check_deadline()
    return state


@dataclass
class ObservationHistory:
    # None means a complete bounded read. An empty list means the gap has no
    # exact run ID, such as a prior-success listing that could not be read.
    gaps: list[int] | None = None
    unavailable: str | None = None
    verified: set[int] = field(default_factory=set)
    retained_gaps: set[int] = field(default_factory=set)
    writers: dict[int, dict[str, Any]] = field(default_factory=dict)
    prior_expected: bool = False
    overflow: bool = False
    metadata_since: datetime | None = None
    metadata_through: datetime | None = None
    metadata_coverage: MetadataCoverage | None = None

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

    def record_gaps(self, identifiers: set[int], *, incomplete: bool) -> None:
        self.overflow |= len(identifiers) > MAX_OBSERVATION_GAPS
        self.gaps = (
            sorted(identifiers)[:MAX_OBSERVATION_GAPS] if incomplete or self.overflow else None
        )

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


def previous_run_state(
    api: GitHub,
    run_id: int,
    implementation: str,
    default_branch: str,
    now: datetime,
    *,
    history: ObservationHistory | None,
) -> dict[str, Any] | None:
    require_exact_history = history is not None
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
    state = validate_state(
        run_artifact(
            api,
            run_id,
            require_explicit_live_artifact=require_exact_history,
            verify_reported_digest=require_exact_history,
        ),
        repository=api.repository,
        run_id=run_id,
        implementation=source,
        now=now,
    )
    api.check_deadline()
    if require_exact_history and run.get("created_at") is not None:
        state["run_created_at"] = utc(run["created_at"]).isoformat()
    exact_attempt = (
        type(run.get("run_attempt")) is int and run["run_attempt"] == state.get("run_attempt") == 1
    )
    if history is not None and exact_attempt and "run_created_at" in state:
        history.writers[run_id] = run
    frontier = state.get("recovery_frontier") or {}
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
            except RecoveryRefused:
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
        history.retained_gaps = carried - history.verified
        gaps = unread | history.retained_gaps
        history.record_gaps(gaps, incomplete=bool(uncertain or gaps or (runs and not baseline)))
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
    identity = pr_identity(
        api.get(f"pulls/{number}"), api.repository, number, expected_target=expected_target
    )
    branch, merge, source, actor_login, actor_type = identity
    base = target_revision(api, branch)
    require_ancestor(api, base, merge)
    require_ancestor(api, source, merge)
    try:
        observed = pr_identity(
            api.get(f"pulls/{number}"), api.repository, number, expected_target=expected_target
        )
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
    return Candidate(base, merge, number, source, actor_login, actor_type, "pull_request")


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
    query = (
        "query($owner:String!,$name:String!,$branch:String!){repository(owner:$owner,name:$name){"
        "mergeQueue(branch:$branch){entries(first:100){totalCount nodes{baseCommit{oid} "
        "headCommit{oid} pullRequest{number headRefOid}}}}}}"
    )
    data = api.request(
        "POST",
        "/graphql",
        {"query": query, "variables": {"owner": owner, "name": name, "branch": default_branch}},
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
        _resolution_guard("queue-readiness-window-expired", source_pr_number=pending.number)
        raise CandidateComputationPending(
            pending.number,
            pending.identity,
            pending.merge_head,
            queue_title=pending.queue_title,
            readiness_window_expired=True,
        ) from error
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
    from .queue_tree import MAX_SOURCES, QueueTreeError, matching_queue_sources, verify_queue_tree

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
        raise EligibilityError("queue tree proof lacks remaining metadata time budget")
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
        raise EligibilityError(str(error)) from error
    matched = [(number, identity) for number, identity in identities if identity[0] in matches]
    if len(matched) != 1:
        _resolution_guard("queue-current-cardinality", matching_count=len(matched))
        raise EligibilityError(
            "queue candidate has no unique source; multi-entry groups unsupported"
        )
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
) -> dict[str, Any]:
    """Close only a successfully tested, receipted, exactly merged single-parent group.

    This authenticates a prospective read-only closure, never repairs old history.
    The ordinary exact-source receipt reader supplies policy provenance; the closed
    immutable caller and GitHub's run/PR identities independently bind its lifecycle.
    """
    from . import fresh_binding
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
    receipt = candidate_receipt(
        api,
        head,
        implementation,
        branch,
        now,
        expected_base_sha=base,
        require_explicit_live_artifact=True,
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
    pr = api.get(f"pulls/{number}")
    # The PR can merge while this callback is reading its evidence.
    pr_observed_at = datetime.now(UTC)
    identity = _queue_pr_identity_for_merged(
        api, pr, number, branch, head, receipt, source, pr_observed_at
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
        or file_bytes(api, workflow_file(api.repository), head) != caller
    ):
        raise EligibilityError("merged queue caller or policy lacks unchanged exact authority")
    try:
        reader_shape(caller, implementation)
    except RecoveryRefused as error:
        raise EligibilityError("merged queue caller lacks the supported queue contract") from error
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
    receipt: dict[str, Any],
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
            and closed.source_head == receipt.get("source_head_sha")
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


def changed_paths(api: GitHub, candidate: Candidate) -> list[str]:
    from .dependency_snapshots import AcquisitionError
    from .dependency_snapshots import changed_paths as acquire_paths

    try:
        return list(acquire_paths(candidate.base, candidate.head, api.get))
    except AcquisitionError as error:
        raise EligibilityError(str(error)) from error


def file_bytes(api: GitHub, path: str, head: str) -> bytes | None:
    try:
        value = api.get(f"contents/{quote(path, safe='/')}?ref={head}")
    except MissingResource:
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
    if api.repository == PRODUCER_REPOSITORY and path == LOCK_PATCH_PATH:
        blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False)
        if value.get("sha") != blob.hexdigest():
            raise EligibilityError("private tool lock patch response disagrees with its blob bytes")
    return data


def snapshot(
    api: GitHub,
    head: str,
    destination: Path,
    paths: list[str],
    cache: SnapshotCache | None = None,
) -> None:
    from .dependency_snapshots import AcquisitionError, materialize
    from .operational import SnapshotCache

    revision(head)
    try:
        materialize(
            head,
            destination,
            paths,
            read_json=api.get,
            read_regular_file=lambda path, revision: file_bytes(api, path, revision),
            cache=cache if cache is not None else SnapshotCache(),
            lock_paths=LOCK_PATHS,
            max_bytes=MAX_SNAPSHOT_BYTES,
            repository=api.repository,
        )
    except AcquisitionError as error:
        raise EligibilityError(str(error)) from error


def registry_fetch(api: GitHub, url: str, headers: dict[str, str] | None = None) -> bytes:
    """Share a run-wide network/deadline budget with bounded registry acquisition."""
    if api.requests >= 450 or time.monotonic() >= api.deadline - 30:
        raise URLError("trusted eligibility metadata budget exhausted; next schedule retries")
    api.requests += 1
    from .dependencies import fetch_metadata

    return fetch_metadata(url, headers)


def evaluate(
    api: GitHub,
    candidate: Candidate,
    state: dict[str, Any],
    now: datetime,
    *,
    historical: bool = False,
) -> dict[str, Any]:
    """Materialize inert dependency evidence only, then run the trusted age policy."""
    from .dependencies import DependencyContext, check_dependencies

    paths = changed_paths(api, candidate)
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

        cache = SnapshotCache()
        try:
            snapshot(api, candidate.base, base, paths, cache)
            snapshot(api, candidate.head, head, paths, cache)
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
    result.update(
        candidate_sha=candidate.head,
        base_sha=candidate.base,
        source_head_sha=candidate.source_head,
        pull_request=candidate.number,
        scope=candidate.scope,
    )
    return result


def still_current(api: GitHub, candidate: Candidate, default_branch: str) -> bool:
    try:
        current = (
            queue_candidate(api, candidate.head, default_branch)
            if candidate.scope == "merge_group"
            else pr_candidate(api, candidate.number)
        )
        return current == candidate
    except EligibilityError:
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
) -> None:
    """After age eligibility changes, rerun once; never repair or expand a workflow."""
    from .recovery import ordinary_subject, spent_reservation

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
        if effect_context is not None:
            from .recovery import require_effect

            require_effect(api, effect_context, revision(implementation), default_branch)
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
        if candidate.scope == "pull_request":
            from .recovery import active_queue_protection

            active_queue_protection(api, default_branch)
        # Reserve the normal path's original run before a possibly ambiguous POST.
        ledger[candidate.head] = run_id
        if candidate.scope == "pull_request" and ordinary_subjects is not None:
            ordinary_subjects[subject] = run_id
        api.post(f"actions/runs/{run_id}/rerun-failed-jobs", {})
        return


def prove_ordinary_retry(
    api: GitHub,
    run: dict[str, Any],
    candidate: Candidate,
    jobs: list[dict[str, Any]],
    implementation: str,
) -> bool:
    from . import fresh_binding, recovery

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
    ):
        if exact.get(key) != run.get(key):
            raise EligibilityError("exact original CI attempt changed during retry proof")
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


def report_status(api: GitHub, report: dict[str, Any], run_id: int) -> None:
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
    context = report.get("ordinary_receipt_context", STATUS_CONTEXT)
    if "fresh_binding" in report:
        from .fresh_binding import status_context

        context = status_context(report["fresh_binding"])
    api.post(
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
) -> dict[str, Any]:
    """One serialized trusted service run; policy failure still persists evidence."""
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
    run_number = current_run.get("run_number")
    history = ObservationHistory(prior_expected=type(run_number) is int and run_number > 1)
    with api.observation_budget():
        previous = previous_state(api, implementation, default_branch, now, history=history)
    from .recovery import (
        RecoveryRefused,
        RecoveryRefusedAfterObservation,
        probe_retained,
        recover,
        recover_retained,
        service_context,
    )

    effect_context = service_context(
        api, current_run, previous, implementation, default_branch, now, observations=history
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
    previous = effect_context.previous
    dependency_state = (
        {"schema_version": 1, "first_seen": {}}
        if previous is None
        else previous["dependency_state"]
    )
    ledger = {} if previous is None else previous["reruns"]
    ordinary_subjects = {} if previous is None else previous.get("ordinary_subjects", {})
    recoveries = {} if previous is None else previous.get("recoveries", {})
    scan_cursor = 0 if previous is None else previous.get("scan_cursor", 0)
    initial_scan_cursor = scan_cursor
    evaluated_cursor: int | None = None
    candidates: list[Candidate] = []
    scheduled_prs: list[dict[str, Any]] = []
    fresh_candidates: list[Binding] = []
    retained: list[tuple[int, int | None]] = []
    errors: list[str] = []
    if "observation_gaps" in effect_context.frontier:
        errors.append("Prior dependency observations remain incomplete within the history window")
    if effect_context.frontier.get("fence"):
        errors.append(f"Recovery suspended: {effect_context.frontier['fence']}")
    if effect_context.frontier.get("pending"):
        errors.append("Recovery deferred: another service attempt has no completed closure yet")
    deferred: list[dict[str, Any]] = []
    no_action: list[dict[str, Any]] = []
    if event_name == "workflow_run":
        with _resolution_context(event):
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
                        api, source, implementation, default_branch, now, absent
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
    else:
        prs = api.items("pulls?state=open&per_page=100&sort=updated&direction=desc")
        if not isinstance(prs, list) or len(prs) >= 100:
            raise EligibilityError("open PR scan exceeds its supported bound")
        numbers = [pr.get("number") for pr in prs]
        if any(type(number) is not int or number < 1 for number in numbers):
            raise EligibilityError("open PR metadata has an invalid PR number")
        ordered = sorted(prs, key=lambda pr: pr["number"])
        selected = (
            [pr for pr in ordered if pr["number"] > scan_cursor]
            + [pr for pr in ordered if pr["number"] <= scan_cursor]
        )[:MAX_SCHEDULED_PRS]
        # Discovery is lazy: evaluate/persist observations for each selected PR
        # before paying for the next full proof. The cursor follows completed work.
        scheduled_prs = selected
        # Queue candidates need rechecks even when their PR's merge SHA differs.
        try:
            queue_heads = scheduled_queue_heads(api, default_branch)
        except EligibilityError as error:
            errors.append(f"Scheduled queue discovery deferred: {error}")
        else:
            for queue_head in queue_heads:
                try:
                    candidate = queue_candidate(api, queue_head, default_branch)
                except EligibilityError:
                    continue  # Old groups are routinely removed; never waive them.
                candidates.append(candidate)
                break  # Reviewed max-build1 means only one live group.
    reports: dict[str, Any] = {}

    def evaluate_fresh(binding: Binding) -> None:
        nonlocal dependency_state, evaluated_cursor, scan_cursor
        candidate = binding.candidate
        try:
            # Always evaluate the located X itself. Equal-tree N is only an admission guard.
            report = evaluate(api, candidate, dependency_state, now)
            dependency_state = report.pop("state")
            from . import fresh_binding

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
            if not fresh_binding.same_descriptor(current.descriptor, binding.descriptor, now):
                raise EligibilityError("fresh PR binding changed during exact-object evaluation")
            report["fresh_binding"] = current.descriptor
            report_status(api, report, run_id)
            reports[candidate.head] = report
            if event_name == "schedule":
                evaluated_cursor = candidate.number
                scan_cursor = candidate.number
            # This source-binding capability authorizes no retry/recovery effect.
        except (EligibilityError, RecoveryRefused) as error:
            errors.append(f"PR {candidate.number}: fresh binding refused: {error}")

    for binding in fresh_candidates:
        evaluate_fresh(binding)
    # Live queue work precedes PR discovery so a backlog cannot starve the queue.
    for item in [*candidates, *scheduled_prs]:
        if api.requests >= 250 or time.monotonic() >= api.deadline - 150:
            errors.append("Remaining candidates deferred to preserve evaluation/state budget")
            break
        if isinstance(item, dict):
            pr = item
            try:
                from . import fresh_binding

                fresh = fresh_binding.scheduled(api, pr, implementation, now=now)
                if fresh is not None:
                    evaluate_fresh(fresh)
                    if api.requests < 450 and time.monotonic() < api.deadline - 30:
                        scan_cursor = pr["number"]
                    continue
                if (
                    probe_retained(
                        api,
                        pr["number"],
                        default_branch,
                        source_head=pr["head"].get("sha")
                        if isinstance(pr.get("head"), dict)
                        else None,
                    )
                    is not None
                ):
                    retained.append((pr["number"], None))
                    continue
                candidate = pr_candidate(api, pr["number"])
            except (EligibilityError, RecoveryRefused):
                errors.append(
                    f"PR {pr['number']}: merge candidate unavailable; next schedule rechecks"
                )
                if api.requests < 450 and time.monotonic() < api.deadline - 30:
                    scan_cursor = pr["number"]
                else:
                    # Exhausted work remains unprocessed; keep the last cursor
                    # and persist queue/prior observations instead of retrying it.
                    break
                continue
        else:
            candidate = item
        try:
            report = evaluate(api, candidate, dependency_state, now)
            dependency_state = report.pop("state")
            if event_name == "schedule" and candidate.scope == "pull_request":
                evaluated_cursor = candidate.number
                scan_cursor = candidate.number
            if not still_current(api, candidate, default_branch):
                errors.append(
                    f"PR {candidate.number}: candidate changed during evaluation; "
                    "next event rechecks"
                )
                continue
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
            if candidate.scope == "pull_request":
                receipt_context = ordinary_receipt_context(
                    api,
                    candidate.base,
                    implementation,
                    candidate.number,
                )
                if receipt_context is not None:
                    report["ordinary_receipt_context"] = receipt_context
            if candidate.scope == "pull_request" and report["status"] == "pass":
                # Global reports cover only the selected scan slice. Resolve the
                # candidate's completed receipt before replacing its status URL;
                # it supplies readiness only, never observations or effect authority.
                try:
                    with api.receipt_budget():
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
                            predecessor_run_id=receipt_run_id if ready_receipt else None,
                            ordinary_context=receipt_context,
                        )
                except EligibilityError:
                    receipt = None
                    publish = False
                ready_receipt = (
                    receipt is not None
                    and receipt.report.get("status") == "pass"
                    and all(receipt.report.get(key) == value for key, value in bindings.items())
                    and _fedora_receipt_proof(receipt.report) == _fedora_receipt_proof(report)
                )
                receipt_run_id = receipt.run_id if ready_receipt and receipt is not None else run_id
            reports[candidate.head] = report
            if publish:
                report_status(api, report, receipt_run_id)
            if ready_receipt and effect_context.can_effect and candidate.head not in ledger:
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
                )
            try:
                if candidate.head in ledger:
                    continue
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
                )
            except RecoveryRefused as error:
                if isinstance(error, RecoveryRefusedAfterObservation):
                    dependency_state = error.dependency_state
                errors.append(f"PR {candidate.number}: older-base recovery refused: {error}")
        except (EligibilityError, RecoveryRefused) as error:
            errors.append(f"PR {candidate.number}: {error}")
            if api.requests >= 450 or time.monotonic() >= api.deadline - 30:
                if event_name == "schedule":
                    scan_cursor = (
                        initial_scan_cursor if evaluated_cursor is None else evaluated_cursor
                    )
                break
    for number, original_run_id in retained:
        try:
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
            if event_name == "schedule" and any(
                report.get("pull_request") == number
                and report.get("protected_queue_required") is True
                for report in reports.values()
            ):
                evaluated_cursor = number
                scan_cursor = number
        except (EligibilityError, RecoveryRefused) as error:
            errors.append(f"PR {number}: retained-original recovery refused: {error}")
            if api.requests >= 450 or time.monotonic() >= api.deadline - 30:
                if event_name == "schedule":
                    scan_cursor = (
                        initial_scan_cursor if evaluated_cursor is None else evaluated_cursor
                    )
                break
    payload = {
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
        "recovery_frontier": effect_context.frontier,
        "scan_cursor": scan_cursor,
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
    validate_state(
        payload, repository=api.repository, run_id=run_id, implementation=implementation, now=now
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if len(serialized.encode()) > MAX_STATE_BYTES:
        raise EligibilityError("trusted service output exceeds its persisted-state budget")
    output.write_text(serialized, encoding="utf-8")
    return payload


def reader_contract(content: bytes) -> int:
    """Inspect an immutable reader's own static capability, never an artifact flag."""
    if len(content) > MAX_FILE_BYTES:
        raise EligibilityError("admission reader capability source exceeds its byte bound")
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


@dataclass(frozen=True)
class VerifiedCandidateReceipt:
    """An authenticated report and the completed service run serving it."""

    report: dict[str, Any]
    run_id: int
    run_attempt: int | None = None
    observed_at: datetime | None = None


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
    strict_discovery: bool = False,
    predecessor_run_id: int | None = None,
    ordinary_context: str | None = None,
) -> VerifiedCandidateReceipt | None:
    """Accept an exact SHA/base/implementation report from a completed trusted run."""
    revision(expected_base_sha)
    context = ordinary_context or STATUS_CONTEXT
    if expected_binding is not None:
        from .fresh_binding import status_context, validate_descriptor

        validate_descriptor(expected_binding, now=now)
        context = status_context(expected_binding)
    statuses = api.items(f"commits/{head}/statuses?per_page=100")
    unavailable: set[int] = set()
    sources: list[tuple[object, int | None]] = [(status, None) for status in statuses[:100]]
    if predecessor_run_id is not None and len(statuses) < 100:
        sources.append((None, predecessor_run_id))
    for status, predecessor in sources:
        if predecessor is not None:
            run_id, status_state = predecessor, "success"
        else:
            if not isinstance(status, dict):
                if strict_discovery:
                    raise EligibilityError("candidate status inventory is malformed")
                return None
            if status.get("context") != context:
                continue
            target = status.get("target_url", "")
            match = (
                re.fullmatch(
                    rf"https://github\.com/{re.escape(api.repository)}/actions/runs/([1-9][0-9]{{0,19}})",
                    target,
                )
                if isinstance(target, str)
                else None
            )
            creator = status.get("creator")
            if (
                not match
                or not isinstance(creator, dict)
                or creator.get("login") != "github-actions[bot]"
            ):
                if strict_discovery:
                    raise EligibilityError("candidate status has no exact trusted receipt link")
                return None
            status_state = status.get("state")
            if status_state not in ("success", "pending", "failure"):
                if strict_discovery:
                    raise EligibilityError("candidate status state is unsupported")
                return None
            run_id = int(match[1])
        if run_id in unavailable and status_state == "success":
            continue
        run = api.get(f"actions/runs/{run_id}")
        if (
            type(run.get("id")) is not int
            or run["id"] != run_id
            or not isinstance(run.get("repository"), dict)
            or not trusted_run(api, run, implementation, default_branch, require_success=False)
        ):
            return None
        if strict_discovery and status_state != "success":
            # Publishing a new independent pass is safe here. Reusing an old
            # pass is not, even if the latest hold/failure artifact is gone.
            return None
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
                unavailable.add(run_id)
                continue
            return None
        artifacts = None
        if strict_discovery:
            artifacts = api.get(f"actions/runs/{run_id}/artifacts?per_page=100")
            entries = artifacts.get("artifacts")
            if (
                not isinstance(entries, list)
                or type(artifacts.get("total_count")) is not int
                or len(entries) != artifacts["total_count"]
                or len(entries) > 100
                or not all(isinstance(item, dict) for item in entries)
            ):
                raise EligibilityError("candidate receipt inventory is incomplete")
            matching = [item for item in entries if item.get("name") == ARTIFACT_NAME]
            if not matching or (len(matching) == 1 and matching[0].get("expired") is True):
                unavailable.add(run_id)
                continue
        payload = validate_state(
            run_artifact(
                api,
                run_id,
                require_explicit_live_artifact=require_explicit_live_artifact,
                inventory=artifacts,
            ),
            repository=api.repository,
            run_id=run_id,
            implementation=implementation,
            now=now,
        )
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
        if report.get("ordinary_receipt_context") != ordinary_context:
            return None
        receipt = VerifiedCandidateReceipt(
            report, run_id, run.get("run_attempt"), utc(payload["observed_at"])
        )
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
    observe: Callable[[VerifiedCandidateReceipt], None] | None = None,
    ordinary_context: str | None = None,
) -> dict[str, Any] | None:
    """Preserve the immutable reader's report-only receipt interface."""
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
        ordinary_context=ordinary_context,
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
    deadline: float | None = None,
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
    try:
        with api.proof_window(deadline):
            default_branch = api.get("").get("default_branch")
    except ProofDeadline:
        return receipt_timeout(head, expected_base_sha, expected_binding)
    if not isinstance(default_branch, str) or not default_branch:
        raise EligibilityError("repository has no authoritative default branch")
    while True:
        try:
            with api.receipt_budget(deadline=deadline):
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
                    observe=observe,
                    ordinary_context=ordinary_context,
                )
        except EligibilityError:
            report = None
        if report is not None and time.monotonic() < deadline:
            return report
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return receipt_timeout(head, expected_base_sha, expected_binding)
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
                        else "Service events and scheduled rechecks retry automatically."
                    ),
                ]
            )
        elif "reason" in payload:
            lines.append(_summary_reason(payload["reason"]) + ".")
    else:
        lines.append("Eligibility receipt returned.")
        results = payload["results"]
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
                path = _summary_field(result.get("path"), r"[A-Za-z0-9._/-]+")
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
                lines.append(
                    f"- {omitted} additional waiting or failed dependency results omitted."
                )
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
        retry = (
            f"; next automatic recheck after {report['retry_at']}" if report.get("retry_at") else ""
        )
        lines.append(f"- PR #{report['pull_request']}, `{head}`: {report['status']}{retry}.")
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


def main(argv: list[str] | None = None) -> int:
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
            child.add_argument("--timeout", type=int, default=90)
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
            )
            code = 0  # A policy hold/failure must retain trusted state and its report.
        else:
            if not 0 <= options.timeout <= 120:
                raise EligibilityError("candidate status wait must be between zero and 120 seconds")
            deadline = time.monotonic() + options.timeout
            try:
                with api.proof_window(deadline):
                    receipt_context = hosted_ordinary_context(
                        api,
                        options.candidate_sha,
                        options.expected_base_sha,
                        options.implementation_revision,
                    )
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
                    deadline=deadline,
                )
            except ProofDeadline:
                payload = receipt_timeout(options.candidate_sha, options.expected_base_sha, None)
            code = 0 if payload.get("status") == "pass" else 1
        rendered = summary(payload)
        if options.command == "wait" and time.monotonic() >= deadline:
            payload = receipt_timeout(options.candidate_sha, options.expected_base_sha, None)
            rendered = summary(payload)
            code = 1
        print(rendered, end="")
        if options.summary:
            with options.summary.open("a", encoding="utf-8") as output:
                output.write(rendered)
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
        return code
    except (EligibilityError, OSError, json.JSONDecodeError) as error:
        print(f"Dependency eligibility infrastructure failure: {error}")
        return 2


if __name__ == "__main__":
    # Dispatch through the canonical module so local helpers share API/error classes.
    raise SystemExit(importlib.import_module("boxferry_ci.eligibility").main())
