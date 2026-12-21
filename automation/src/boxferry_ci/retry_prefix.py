"""Finite read-only preparation for one stock failed-jobs consumer.

Protected launchers supply the reviewed epoch and live invocation. This module
neither selects those launchers nor establishes their exclusive authority.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
import time
import zipfile
import zlib
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from threading import Lock
from typing import Any
from urllib.parse import quote

from . import eligibility as core
from . import recovery, retry_routes
from . import retry_accounting as accounting
from . import retry_ledger_records as records

ARTIFACT_NAME = "boxferry-retry-prefix-v1"
ARTIFACT_MEMBER = "retry-prefix.json"
MAX_INTENT_BYTES = 4096
MAX_SLOTS = 12
_MAX_RECORD_BYTES = 8192
_PREPARATION_PATH = ".github/workflows/dependency-retry-prepare.yml"
_PREPARATION_STEPS = (
    "Require an immutable producer pin",
    "Check out the pinned producer",
    "Verify the executing producer revision",
    "Install locked shared Python tooling",
    "Prepare the exact first-attempt reservation",
    "Retain the completed preparation result",
)
_PREFIX_SLOT_REQUESTS = 10
_USE_LOCK = Lock()
_USED_CONSUMERS: set[tuple[int, int, int]] = set()
_RUN_FIELDS = (
    "id",
    "run_number",
    "run_attempt",
    "workflow_id",
    "check_suite_id",
    "event",
    "path",
    "head_sha",
    "head_branch",
    "status",
    "conclusion",
    "created_at",
    "updated_at",
    "referenced_workflows",
)


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise accounting.Refused(reason)


def _number(value: object) -> bool:
    return type(value) is int and 0 < value < 10**20


def _hex(value: object, length: int) -> bool:
    return (
        type(value) is str and len(value) == length and re.fullmatch("[0-9a-f]+", value) is not None
    )


def _digest(value: object) -> str:
    return hashlib.sha256(records.encode(value).encode()).hexdigest()


def _time(value: object) -> datetime:
    if not isinstance(value, str):
        raise accounting.Refused("missing provider timestamp")
    try:
        result = datetime.fromisoformat(value)
    except ValueError as error:
        raise accounting.Refused("invalid provider timestamp") from error
    _require(result.tzinfo is UTC, "provider timestamp is not UTC")
    return result


def _row(value: object, fields: set[str]) -> dict[str, Any]:
    if not records.exact_row(value, fields):
        raise accounting.Refused("unexpected prefix record fields")
    return value


def _decode(raw: bytes, limit: int) -> dict[str, Any]:
    _require(type(raw) is bytes and 0 < len(raw) <= limit, "prefix record exceeds its bounds")
    try:
        row = json.loads(raw)
        canonical = records.encode(row).encode()
    except (ValueError, RecursionError) as error:
        raise accounting.Refused("invalid prefix record encoding") from error
    _require(type(row) is dict and canonical == raw, "prefix record is not canonical")
    return row


@dataclass(frozen=True, slots=True)
class Workflow:
    workflow_id: int
    path: str
    blob: str
    job: str

    def __post_init__(self) -> None:
        _require(
            _number(self.workflow_id)
            and self.path in {core.WORKFLOW_PATH, _PREPARATION_PATH}
            and _hex(self.blob, 40)
            and type(self.job) is str
            and 0 < len(self.job) <= 128
            and self.job.isprintable(),
            "invalid protected workflow registration",
        )


@dataclass(frozen=True, slots=True)
class Epoch:
    repository: str
    repository_id: int
    default_branch: str
    preparation: Workflow
    consumer: Workflow
    implementation: str
    opens_at: datetime
    expires_at: datetime
    last_ordinal: int
    dispatch_actor_id: int

    def __post_init__(self) -> None:
        _require(
            self.repository == "Strukturpiloten/boxferry"
            and _number(self.repository_id)
            and self.default_branch == "main"
            and type(self.preparation) is Workflow
            and type(self.consumer) is Workflow
            and self.preparation.path == _PREPARATION_PATH
            and self.consumer.path == core.WORKFLOW_PATH
            and self.preparation.workflow_id != self.consumer.workflow_id
            and _hex(self.implementation, 40)
            and self.opens_at.tzinfo is UTC
            and self.expires_at.tzinfo is UTC
            and timedelta(0) < self.expires_at - self.opens_at <= timedelta(days=12)
            and _number(self.last_ordinal)
            and self.last_ordinal <= MAX_SLOTS
            and _number(self.dispatch_actor_id),
            "invalid finite retry epoch",
        )

    @property
    def digest(self) -> str:
        return _digest(["boxferry:retry-prefix:v1", asdict(self)])


@dataclass(frozen=True, slots=True)
class Proposal:
    """The minimum reservation projection. It carries no eligibility verdict."""

    route: accounting.Route
    original_run: int
    original_workflow_id: int
    original: accounting.Graph
    live_base: str
    live: accounting.Graph | None
    readers: tuple[str, ...]
    binding_digest: str
    policy_proof: str
    authority: str
    preparation_proof: str | None

    def __post_init__(self) -> None:
        _require(
            type(self.route) is accounting.Route
            and _number(self.original_run)
            and _number(self.original_workflow_id)
            and type(self.original) is accounting.Graph
            and len({self.original.base, self.original.source, self.original.tested}) == 3
            and _hex(self.live_base, 40)
            and type(self.readers) is tuple
            and len(self.readers) == (1 if self.live is None else 2)
            and all(_hex(reader, 40) for reader in self.readers)
            and all(
                _hex(value, 64)
                for value in (self.binding_digest, self.policy_proof, self.authority)
            )
            and (self.live is not None) == (self.route is accounting.Route.RETAINED_GRAPH)
            and (
                (self.original.base == self.live_base and self.preparation_proof is None)
                if self.route is accounting.Route.ORDINARY
                else (self.original.base != self.live_base and _hex(self.preparation_proof, 64))
            ),
            "invalid reservation projection",
        )
        if self.live is not None:
            _require(
                type(self.live) is accounting.Graph
                and self.live.tested not in {self.live.source, self.live.base, self.original.tested}
                and (self.live.pr, self.live.source, self.live.base)
                == (self.original.pr, self.original.source, self.live_base),
                "reservation graph roles disagree",
            )

    @classmethod
    def from_proof(cls, proof: retry_routes.RouteProof) -> Proposal:
        binding = proof.binding
        proposal = cls(
            binding.route,
            binding.original_run,
            binding.original_workflow_id,
            binding.original,
            binding.live_base,
            binding.live,
            tuple(leaf.reader for leaf in binding.receipts),
            binding.digest,
            binding.policy_proof,
            proof.cutover,
            binding.preparation,
        )
        _require(
            proposal.aliases == binding.allowance_keys
            and _hex(proof.original_attempt_digest, 64)
            and binding.failure_proof == proof.original_attempt_digest,
            "reservation aliases or failed original diverge from stock",
        )
        return proposal

    @property
    def aliases(self) -> tuple[str, ...]:
        graph = self.original
        keys = {
            f"run:{self.original_run}",
            f"tested:{graph.tested}",
            f"subject:{accounting.ordinary_subject(graph.pr, graph.source)}",
        }
        if self.live is not None:
            keys.add(f"tested:{self.live.tested}")
        return tuple(sorted(keys))


def encode_intent(writer: accounting.Writer, proposal: Proposal, nonce: str) -> bytes:
    _require(
        type(writer) is accounting.Writer and type(proposal) is Proposal and _hex(nonce, 64),
        "invalid retry dispatch intent",
    )
    return records.encode(
        {"writer": asdict(writer), "proposal": asdict(proposal), "nonce": nonce}
    ).encode()


def _intent(row: object) -> tuple[accounting.Writer, Proposal, str]:
    intent = _row(row, {"writer", "proposal", "nonce"})
    writer = _row(intent["writer"], {"scope", "job"})
    scope = _row(writer["scope"], set(accounting.RunScope.__dataclass_fields__))
    data = _row(intent["proposal"], set(Proposal.__dataclass_fields__))
    _require(
        type(data["readers"]) is list and _hex(intent["nonce"], 64), "invalid reservation intent"
    )
    try:
        proposal = Proposal(
            accounting.Route(data["route"]),
            data["original_run"],
            data["original_workflow_id"],
            records.graph(data["original"]),
            data["live_base"],
            None if data["live"] is None else records.graph(data["live"]),
            tuple(data["readers"]),
            data["binding_digest"],
            data["policy_proof"],
            data["authority"],
            data["preparation_proof"],
        )
    except ValueError as error:
        raise accounting.Refused("invalid reservation proposal") from error
    return accounting.Writer(accounting.RunScope(**scope), writer["job"]), proposal, intent["nonce"]


def _check_epoch(api: core.GitHub, epoch: Epoch, deadline: float) -> None:
    _require(type(epoch) is Epoch and api.repository == epoch.repository, "wrong epoch repository")
    _require(type(deadline) in {int, float} and math.isfinite(deadline), "invalid prefix deadline")
    _require(epoch.opens_at <= datetime.now(UTC) < epoch.expires_at, "retry epoch is not live")
    _require(time.monotonic() < deadline, "retry prefix deadline expired")
    api.check_deadline()
    api.check_scheduled_work()


def _original_digest(run: dict[str, Any]) -> str:
    try:
        return retry_routes.attempt_digest(run)
    except recovery.RecoveryRefused as error:
        raise accounting.Refused("original failed PR attempt changed") from error


def _pair(api: core.GitHub, run_id: int) -> tuple[dict[str, Any], dict[str, Any]]:
    _require(_number(run_id), "invalid registered run ID")
    return api.get(f"actions/runs/{run_id}"), api.get(f"actions/runs/{run_id}/attempts/1")


def _actor(run: dict[str, Any], key: str) -> int:
    actor = run.get(key)
    if type(actor) is not dict or not _number(actor.get("id")):
        raise accounting.Refused("registered attempt has no numeric actor identity")
    return actor["id"]


def _view(run: dict[str, Any], epoch: Epoch) -> tuple[object, ...]:
    for key in ("repository", "head_repository"):
        owner = run.get(key)
        _require(
            type(owner) is dict
            and type(owner.get("id")) is int
            and (owner["id"], owner.get("full_name")) == (epoch.repository_id, epoch.repository),
            "workflow run repository changed",
        )
    _require(all(field in run for field in _RUN_FIELDS), "incomplete registered run fields")
    _require(
        all(_number(run[key]) for key in ("id", "run_number", "workflow_id", "check_suite_id"))
        and type(run["run_attempt"]) is int
        and run["run_attempt"] == 1,
        "registered run is not an exact first attempt",
    )
    rest = f"https://api.github.com/repos/{epoch.repository}"
    web = f"https://github.com/{epoch.repository}"
    links = {
        "url": f"{rest}/actions/runs/{run['id']}",
        "html_url": f"{web}/actions/runs/{run['id']}",
        "workflow_url": f"{rest}/actions/workflows/{run['workflow_id']}",
        "check_suite_url": f"{rest}/check-suites/{run['check_suite_id']}",
    }
    _require(
        all(run.get(key) == value for key, value in links.items()),
        "registered run links are not canonical",
    )
    return (
        *(run[field] for field in _RUN_FIELDS),
        _actor(run, "actor"),
        _actor(run, "triggering_actor"),
    )


def _jobs(page: dict[str, Any]) -> list[dict[str, Any]]:
    jobs = page.get("jobs")
    if type(jobs) is not list:
        raise accounting.Refused("registered job page is missing")
    _require(
        type(page.get("total_count")) is int and page["total_count"] == len(jobs) <= 1,
        "registered run lacks a complete single-job inventory",
    )
    return jobs


def _job_view(
    api: core.GitHub, run: dict[str, Any], job: dict[str, Any], expected: str
) -> tuple[str, str]:
    _require(
        type(job) is dict
        and _number(job.get("id"))
        and type(job.get("run_id")) is int
        and type(job.get("run_attempt")) is int
        and job.get("name") == expected
        and "conclusion" in job
        and (job["run_id"], job["run_attempt"], job.get("head_sha"))
        == (run["id"], 1, run["head_sha"])
        and (
            (run["status"], run["conclusion"]) == (job.get("status"), job.get("conclusion"))
            or (
                run["conclusion"] == "cancelled"
                and job.get("status") == "completed"
                and job.get("conclusion") in {"cancelled", "skipped", "success", "failure"}
            )
        ),
        "registered job identity or terminal state differs",
    )
    job_id = job["id"]
    rest = f"https://api.github.com/repos/{api.repository}"
    web = f"https://github.com/{api.repository}/actions/runs/{run['id']}/job/{job_id}"
    check_url = f"{rest}/check-runs/{job_id}"
    _require(
        job.get("url") == f"{rest}/actions/jobs/{job_id}"
        and job.get("html_url") == web
        and job.get("run_url") == run["url"]
        and job.get("check_run_url") == check_url
        and (
            "check_suite_id" not in job
            or (_number(job["check_suite_id"]) and job["check_suite_id"] == run["check_suite_id"])
        ),
        "registered job or Check links are not canonical",
    )
    return web, check_url


def _failed_steps(job: dict[str, Any]) -> tuple[tuple[int, str, str], ...]:
    rows = job.get("steps")
    if type(rows) is not list or not 6 <= len(rows) <= 16:
        raise accounting.Refused("incomplete failed preparation steps")
    steps: list[tuple[int, str, str]] = []
    for row in rows:
        _require(
            type(row) is dict
            and _number(row.get("number"))
            and type(row.get("name")) is str
            and row.get("status") == "completed"
            and row.get("conclusion") in ("success", "failure", "skipped")
            and (not steps or steps[-1][0] < row["number"]),
            "invalid failed preparation step",
        )
        steps.append((row["number"], row["name"], row["conclusion"]))
    registered = [(name, conclusion) for _, name, conclusion in steps if name in _PREPARATION_STEPS]
    _require(
        registered
        == list(zip(_PREPARATION_STEPS, ("success",) * 4 + ("failure", "skipped"), strict=True))
        and [name for _, name, conclusion in steps if conclusion == "failure"]
        == [_PREPARATION_STEPS[4]],
        "failed run did not reach the protected preparation step",
    )
    return tuple(steps)


def _job(api: core.GitHub, run: dict[str, Any], expected: str, *, verify_check: bool) -> int | None:
    jobs = _jobs(api.get(f"actions/runs/{run['id']}/attempts/1/jobs?per_page=100"))
    if not jobs and run["conclusion"] == "cancelled":
        return None
    _require(bool(jobs), "registered job is missing")
    job = jobs[0]
    web, check_url = _job_view(api, run, job, expected)
    job_id = job["id"]
    if run["conclusion"] == "failure":
        steps = _failed_steps(job)
        latest = _jobs(api.get(f"actions/runs/{run['id']}/jobs?per_page=100"))
        _require(bool(latest), "latest failed preparation job is missing")
        other = latest[0]
        _job_view(api, run, other, expected)
        _require(
            other["id"] == job_id and _failed_steps(other) == steps,
            "latest and attempt failed preparation job views disagree",
        )
    if verify_check:
        check = api.get(f"check-runs/{job_id}")
        app, suite = check.get("app"), check.get("check_suite")
        _require(
            _number(check.get("id"))
            and check["id"] == job_id
            and check.get("url") == check_url
            and check.get("html_url") == web
            and check.get("details_url") == web
            and check.get("name") == expected
            and check.get("head_sha") == run["head_sha"]
            and "conclusion" in check
            and (check.get("status"), check["conclusion"]) == (job["status"], job["conclusion"])
            and type(app) is dict
            and _number(app.get("id"))
            and (app["id"], app.get("slug")) == (recovery.ACTIONS_APP, "github-actions")
            and type(suite) is dict
            and _number(suite.get("id"))
            and suite["id"] == run["check_suite_id"],
            "registered job lacks the exact GitHub Actions Check and suite",
        )
    return job["id"]


def _registered(
    api: core.GitHub,
    epoch: Epoch,
    run_id: int,
    role: Workflow,
    *,
    states: set[tuple[str, str | None]],
    verify_check: bool = False,
) -> tuple[dict[str, Any], int | None]:
    run, exact = _pair(api, run_id)
    _require(_view(run, epoch) == _view(exact, epoch), "registered attempt views disagree")
    if role == epoch.preparation:
        _require(
            _actor(run, "actor") == _actor(run, "triggering_actor") == epoch.dispatch_actor_id,
            "preparation dispatch actor is outside the protected epoch",
        )
    head = run["head_sha"]
    created, updated = _time(run["created_at"]), _time(run["updated_at"])
    event = "schedule" if role == epoch.consumer else "workflow_dispatch"
    expected_refs = (
        [
            {
                "path": f"{core.SHARED_WORKFLOW_PATH}@{epoch.implementation}",
                "sha": epoch.implementation,
            }
        ]
        if role == epoch.consumer
        else []
    )
    refs = run["referenced_workflows"]
    _require(
        type(refs) is list
        and all(type(ref) is dict for ref in refs)
        and [{key: ref.get(key) for key in ("path", "sha")} for ref in refs] == expected_refs
        and (run["id"], run["workflow_id"], run["path"], run["head_branch"], run["event"])
        == (run_id, role.workflow_id, role.path, epoch.default_branch, event)
        and (run["status"], run["conclusion"]) in states
        and _hex(head, 40)
        and epoch.opens_at <= created <= updated <= datetime.now(UTC),
        "run is outside the protected registration or required state",
    )
    branch = quote(epoch.default_branch, safe="")
    _require(
        api.get(f"compare/{head}...{branch}").get("status") in {"identical", "ahead"}
        and api.get(f"contents/{role.path}?ref={head}").get("sha") == role.blob,
        "registered workflow bytes or protected ancestry changed",
    )
    return run, _job(api, run, role.job, verify_check=verify_check)


def _consumer_identity(epoch: Epoch, scope: accounting.RunScope) -> None:
    _require(
        scope.repository == epoch.repository
        and scope.repository_id == epoch.repository_id
        and scope.workflow == epoch.consumer.path
        and scope.workflow_id == epoch.consumer.workflow_id
        and scope.implementation == epoch.implementation
        and scope.attempt == 1,
        "writer is outside the protected consumer scope",
    )


def _resolve_consumer(
    api: core.GitHub,
    epoch: Epoch,
    scope: accounting.RunScope,
) -> tuple[accounting.Writer, dict[str, Any]]:
    _consumer_identity(epoch, scope)
    run, job = _registered(api, epoch, scope.run, epoch.consumer, states={("in_progress", None)})
    if job is None or run["head_sha"] != scope.caller_sha:
        raise accounting.Refused("consumer job or source differs")
    return accounting.Writer(scope, job), run


def bind_consumer(
    api: core.GitHub,
    epoch: Epoch,
    scope: accounting.RunScope,
    *,
    deadline: float,
) -> accounting.Writer:
    """Resolve the sole active C/1 job using the existing metered provider client."""
    _check_epoch(api, epoch, deadline)
    with retry_routes.scoped_proof_window(api, deadline):
        writer, _ = _resolve_consumer(api, epoch, scope)
        _check_epoch(api, epoch, deadline)
        return writer


def _consumer(api: core.GitHub, epoch: Epoch, writer: accounting.Writer) -> dict[str, Any]:
    actual, run = _resolve_consumer(api, epoch, writer.scope)
    _require(actual == writer, "consumer job differs")
    return run


def _ordered_ids(api: core.GitHub, epoch: Epoch, selected: int | None = None) -> list[int]:
    page = api.get(f"actions/workflows/{epoch.preparation.workflow_id}/runs?per_page=100")
    rows = page.get("workflow_runs")
    if type(rows) is not list:
        raise accounting.Refused("preparation run inventory is missing")
    _require(
        type(page.get("total_count")) is int
        and page["total_count"] == len(rows) <= epoch.last_ordinal,
        "preparation registration is unavailable or overflowed",
    )
    pairs: list[tuple[int, int]] = []
    for row in rows:
        if (
            type(row) is not dict
            or not _number(row.get("id"))
            or not _number(row.get("run_number"))
        ):
            raise accounting.Refused("invalid preparation run number or identifier")
        pairs.append((row["run_number"], row["id"]))
    pairs.sort()
    ids = [run for _, run in pairs]
    _require(
        len(set(ids)) == len(ids)
        and (selected is None or selected in ids)
        and [ordinal for ordinal, _ in pairs] == list(range(1, len(ids) + 1)),
        "preparation registration is not a gapless genesis sequence",
    )
    return ids if selected is None else ids[: ids.index(selected) + 1]


def _archive(
    api: core.GitHub, epoch: Epoch, run: dict[str, Any]
) -> tuple[dict[str, Any], str, datetime]:
    page = api.get(f"actions/runs/{run['id']}/artifacts?per_page=100")
    artifacts = page.get("artifacts")
    if type(artifacts) is not list:
        raise accounting.Refused("preparation archive inventory is missing")
    _require(
        type(page.get("total_count")) is int
        and page["total_count"] == 1
        and len(artifacts) == 1
        and type(artifacts[0]) is dict,
        "preparation lacks its unique immutable archive",
    )
    item = artifacts[0]
    owner = item.get("workflow_run")
    _require(
        type(owner) is dict
        and all(
            type(owner.get(key)) is int for key in ("id", "repository_id", "head_repository_id")
        )
        and (
            owner["id"],
            owner["repository_id"],
            owner["head_repository_id"],
            owner.get("head_sha"),
            owner.get("head_branch"),
        )
        == (
            run["id"],
            epoch.repository_id,
            epoch.repository_id,
            run["head_sha"],
            run["head_branch"],
        )
        and item.get("name") == ARTIFACT_NAME
        and item.get("expired") is False
        and _number(item.get("id"))
        and _number(item.get("size_in_bytes"))
        and item["size_in_bytes"] <= _MAX_RECORD_BYTES
        and _time(run["created_at"]) <= _time(item.get("created_at")) <= _time(run["updated_at"])
        and datetime.now(UTC) < _time(item.get("expires_at")),
        "archive identity, age or ownership differs",
    )
    raw = api.artifact(item["id"])
    digest = hashlib.sha256(raw).hexdigest()
    _require(
        len(raw) <= _MAX_RECORD_BYTES and item.get("digest") == f"sha256:{digest}",
        "preparation archive digest or size differs",
    )
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = archive.infolist()
            _require(
                len(members) == 1
                and members[0].filename == ARTIFACT_MEMBER
                and members[0].compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                and members[0].file_size <= _MAX_RECORD_BYTES
                and not members[0].flag_bits & 1,
                "invalid preparation archive member",
            )
            record = _decode(archive.read(members[0]), _MAX_RECORD_BYTES)
    except (OSError, EOFError, zipfile.BadZipFile, zlib.error, NotImplementedError) as error:
        raise accounting.Refused("cannot read preparation archive") from error
    _require(
        datetime.now(UTC) < _time(item.get("expires_at")), "preparation archive expired during read"
    )
    return record, _digest([item["id"], digest]), _time(item["expires_at"])


class _Prefix:
    def __init__(self, epoch: Epoch) -> None:
        self.digest = epoch.digest
        self.expires_at = epoch.expires_at
        self.aliases: set[str] = set()
        self.consumers: set[tuple[int, int, int]] = set()

    def can_charge(self, writer: accounting.Writer, proposal: Proposal) -> bool:
        return (
            not self.aliases.intersection(proposal.aliases)
            and writer.scope.slot not in self.consumers
        )

    def advance(self, run_id: int, evidence: str) -> None:
        self.digest = _digest([self.digest, run_id, evidence])

    def read(
        self,
        api: core.GitHub,
        epoch: Epoch,
        run_id: int,
        ordinal: int,
        deadline: float,
        *,
        verify_checks: bool = False,
    ) -> dict[str, Any] | None:
        _check_epoch(api, epoch, deadline)
        run, job = _registered(
            api,
            epoch,
            run_id,
            epoch.preparation,
            states={("completed", "success"), ("completed", "cancelled"), ("completed", "failure")},
            verify_check=verify_checks,
        )
        _require(run["run_number"] == ordinal, "preparation ordinal changed")
        if run["conclusion"] in ("cancelled", "failure"):
            # Only a successful terminal P/1 can authorize its named C.
            # Ignore all staged bytes for a proven terminal nonissuer.
            _require(
                _view(api.get(f"actions/runs/{run_id}"), epoch) == _view(run, epoch),
                "nonissuing preparation attempt changed",
            )
            disposition = "cancelled" if run["conclusion"] == "cancelled" else "failed"
            self.advance(
                run_id, _digest([f"terminal-{disposition}-non-issuer", _view(run, epoch), job])
            )
            return None
        row, artifact, expiry = _archive(api, epoch, run)
        row = _row(
            row, {"version", "epoch", "slot", "prior", "intent", "aliases", "original", "charged"}
        )
        writer, proposal, _ = _intent(row["intent"])
        _consumer_identity(epoch, writer.scope)
        _require(
            type(row["version"]) is int
            and row["version"] == 1
            and row["epoch"] == epoch.digest
            and records.encode(row["slot"])
            == records.encode([run_id, ordinal, 1, job, run["head_sha"]])
            and row["prior"] == self.digest
            and row["aliases"] == list(proposal.aliases)
            and _hex(row["original"], 64)
            and row["charged"] is self.can_charge(writer, proposal),
            "preparation archive does not extend the exact charged prefix",
        )
        _require(
            _view(api.get(f"actions/runs/{run_id}"), epoch) == _view(run, epoch),
            "preparation attempt changed after archive verification",
        )
        if row["charged"]:
            self.aliases.update(proposal.aliases)
        self.consumers.add(writer.scope.slot)
        self.expires_at = min(self.expires_at, expiry)
        self.advance(run_id, artifact)
        return row


def preflight_requests(epoch: Epoch) -> int:
    """Reserve one workflow listing and the maximum paid checks per lower slot."""
    return 1 + _PREFIX_SLOT_REQUESTS * (epoch.last_ordinal - 1)


def preflight(
    api: core.GitHub,
    epoch: Epoch,
    writer: accounting.Writer,
    proposal: Proposal,
    *,
    deadline: float,
) -> None:
    """Read the visible prefix before dispatch. P and C still verify independently."""
    _check_epoch(api, epoch, deadline)
    _consumer_identity(epoch, writer.scope)
    price = preflight_requests(epoch)
    api.check_scheduled_work(reserve_requests=price - 1)
    with retry_routes.scoped_proof_window(api, deadline):
        ceiling = api.requests + price
        _require(ceiling <= api.request_limit, "insufficient preparation preflight headroom")
        previous = api.request_limit
        api.request_limit = ceiling
        try:
            ids = _ordered_ids(api, epoch)
            _require(len(ids) < epoch.last_ordinal, "preparation registration is exhausted")
            prefix = _Prefix(epoch)
            for ordinal, run_id in enumerate(ids, 1):
                prefix.read(api, epoch, run_id, ordinal, deadline, verify_checks=True)
        finally:
            api.request_limit = previous
        _require(datetime.now(UTC) < prefix.expires_at, "prior preparation archive expired")
        _require(prefix.can_charge(writer, proposal), "preparation prefix already charged or used")
        _check_epoch(api, epoch, deadline)


def prepare(
    api: core.GitHub,
    epoch: Epoch,
    preparation_run: int,
    intent: bytes,
    *,
    source_sha: str,
    deadline: float,
    retained_policy_present: bool = False,
) -> bytes:
    """Produce one candidate record in the protected, read-only preparation job."""
    _check_epoch(api, epoch, deadline)
    payload = _decode(intent, MAX_INTENT_BYTES)
    writer, proposal, _ = _intent(payload)
    if proposal.route is not accounting.Route.ORDINARY:
        _require(retained_policy_present, "protected source lacks an active retained policy")
        _require(
            writer.scope.caller_sha == source_sha, "retained consumer and preparation source differ"
        )
    with api.proof_window(deadline):
        current, job = _registered(
            api, epoch, preparation_run, epoch.preparation, states={("in_progress", None)}
        )
        _require(current["head_sha"] == source_sha, "preparation is running at a different source")
        ids = _ordered_ids(api, epoch, preparation_run)
        _require(current["run_number"] == len(ids), "preparation genesis ordinal changed")
        prefix = _Prefix(epoch)
        for ordinal, run_id in enumerate(ids[:-1], 1):
            prefix.read(api, epoch, run_id, ordinal, deadline)
        _consumer(api, epoch, writer)
        latest, exact = _pair(api, proposal.original_run)
        digest = _original_digest(latest)
        _require(
            digest == _original_digest(exact)
            and (latest["id"], latest["workflow_id"], latest["head_sha"])
            == (proposal.original_run, proposal.original_workflow_id, proposal.original.source)
            and all(
                type(latest[key]) is dict
                and type(latest[key].get("id")) is int
                and latest[key]["id"] == epoch.repository_id
                and latest[key].get("full_name") == epoch.repository
                for key in ("repository", "head_repository")
            ),
            "requested original attempt differs",
        )
        result = records.encode(
            {
                "version": 1,
                "epoch": epoch.digest,
                "prior": prefix.digest,
                "slot": [preparation_run, len(ids), 1, job, source_sha],
                "intent": payload,
                "aliases": proposal.aliases,
                "original": digest,
                "charged": prefix.can_charge(writer, proposal),
            }
        ).encode()
        _check_epoch(api, epoch, deadline)
        _require(datetime.now(UTC) < prefix.expires_at, "prior preparation archive expired")
        return result


class Permit:
    """One local final decision, created only by the live consumer verifier."""

    def __init__(
        self,
        api: core.GitHub,
        proof: retry_routes.RouteProof,
        expires_at: datetime,
        deadline: float,
    ) -> None:
        self._api = api
        self._proof: retry_routes.RouteProof | None = proof
        self._expires_at = expires_at
        self._deadline = deadline
        self._lock = Lock()

    @property
    def expires_at(self) -> datetime:
        return self._expires_at

    def consume(
        self, api: core.GitHub, final: retry_routes.RouteProof, latest_original: dict[str, Any]
    ) -> None:
        """Use in the stock pre-opener callback, after the last original GET."""
        with self._lock:
            expected, self._proof = self._proof, None
        window = core._RETAINED_RETRY_WINDOW.get()
        original = final.binding.original_run
        path = f"/repos/{api.repository}/actions/runs/{original}/rerun-failed-jobs"
        _require(
            window is not None
            and window.client is api
            and window.path == path
            and window.expires_at <= self.expires_at
            and expected is not None
            and type(final) is retry_routes.RouteProof
            and final == expected
            and api is self._api
            and datetime.now(UTC) < self.expires_at
            and time.monotonic() < self._deadline,
            "preparation permit expired, changed or was already consumed",
        )
        _require(
            _original_digest(latest_original) == final.original_attempt_digest,
            "original attempt changed at the preparation send boundary",
        )
        api.check_deadline()
        _require(
            datetime.now(UTC) < self.expires_at and time.monotonic() < self._deadline,
            "preparation permit expired at the opener",
        )


def authorize(
    api: core.GitHub,
    epoch: Epoch,
    preparation_run: int,
    consumer: accounting.Writer,
    proof: retry_routes.RouteProof,
    *,
    nonce: str,
    deadline: float,
) -> Permit:
    """Verify the complete selected prefix exactly once for this live C/1."""
    _check_epoch(api, epoch, deadline)
    expected = encode_intent(consumer, Proposal.from_proof(proof), nonce)
    _require(proof.scope == consumer.scope, "stock proof is for another consumer")
    with _USE_LOCK:
        slot = consumer.scope.slot
        _require(slot not in _USED_CONSUMERS, "this consumer already attempted authorization")
        _USED_CONSUMERS.add(slot)
    with retry_routes.scoped_proof_window(api, deadline):
        live = _consumer(api, epoch, consumer)
        ids = _ordered_ids(api, epoch, preparation_run)
        prefix = _Prefix(epoch)
        selected = None
        for ordinal, run_id in enumerate(ids, 1):
            selected = prefix.read(api, epoch, run_id, ordinal, deadline, verify_checks=True)
        _require(
            selected is not None
            and selected["charged"] is True
            and records.encode(selected["intent"]).encode() == expected
            and selected["original"] == proof.original_attempt_digest,
            "terminal preparation did not charge this live consumer and original",
        )
        _require(
            _view(api.get(f"actions/runs/{consumer.scope.run}"), epoch) == _view(live, epoch),
            "consumer changed during preparation verification",
        )
        expires_at = min(prefix.expires_at, proof.retained_archive_expires_at or prefix.expires_at)
        _require(
            datetime.now(UTC) < expires_at, "retained proof expired during preparation verification"
        )
        _check_epoch(api, epoch, deadline)
        return Permit(api, proof, expires_at, deadline)
