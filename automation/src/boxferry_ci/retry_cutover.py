"""Read a protected, bounded transition between dependency effect writers."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import quote

from . import eligibility as core
from . import recovery
from .eligibility_state import MAX_PENDING, accounting_digest, bound_accounting_pending

if TYPE_CHECKING:
    from . import retry_accounting as accounting

PATH = ".github/dependency-eligibility-cutover.json"
MAX_RECORD_BYTES = 16_384
WORKFLOW_RUNS = "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
LEGACY_ANCHORS = frozenset(
    {
        "79833af33f6bd48c8989ab36c3353b26c7005995",
        "0aece357141870375bb872d5fd258a4e12961850",
    }
)
WRITER_FILES = frozenset(
    {
        ".github/workflows/shared-dependency-eligibility.yml",
        ".github/actions/shared-python/action.yml",
        "automation/pyproject.toml",
        "automation/uv.lock",
        "automation/uv-artifacts.json",
        "automation/src/boxferry_ci/retry_cutover.py",
        "automation/src/boxferry_ci/recovery.py",
        "automation/src/boxferry_ci/eligibility.py",
        "automation/src/boxferry_ci/retry_evidence.py",
    }
)


@dataclass(frozen=True)
class Cutover:
    identity: str
    workflow: int
    mode: str
    freeze_at: datetime
    freeze_sha: str
    freeze_source: str
    anchor_run: int
    anchor_number: int
    anchor_source: str
    anchor_head: str
    anchor_digest: str
    denials: dict[str, Any]
    writer_contracts: frozenset[str]
    workflow_catalogs: frozenset[str]
    frozen_caller: bytes
    repository_id: int | None = None


@dataclass(frozen=True)
class StatusQuiescence:
    """Independent proof that the retired scope cannot leave a conflicting status."""

    close: accounting.CloseRecord
    cutover: str
    evidence_digest: str
    challenge: str


class StatusWitness(Protocol):
    def verify_quiescence(
        self, close: accounting.CloseRecord, cutover: str, challenge: str
    ) -> StatusQuiescence | None:
        """Authenticate the challenge, exact close and cutover with a fresh status proof.

        Base the proof on independent coverage of conflicting status publishers and
        outstanding sends. A previously observed result must never receive a new echo.
        """
        ...


@dataclass(frozen=True)
class AccountingEnrollment:
    """Complete current membership supplied by independent protected selection."""

    cutover: str
    generation: str
    lineage: str
    scopes: tuple[accounting.RunScope, ...]

    def verified_slots(
        self, api: core.GitHub, cutover: Cutover
    ) -> dict[tuple[int, int, int], accounting.RunScope]:
        from . import retry_accounting as accounting

        if (
            not all(
                accounting_digest(item) for item in (self.cutover, self.generation, self.lineage)
            )
            or self.cutover != cutover.identity
            or type(self.scopes) is not tuple
            or len(self.scopes) > MAX_PENDING
        ):
            raise recovery.RecoveryRefused("predecessor enrollment does not bind the cutover")
        slots = {}
        for scope in self.scopes:
            if (
                type(scope) is not accounting.RunScope
                or _scope_binding(scope) is None
                or scope.repository != api.repository
                or scope.repository_id != cutover.repository_id
                or scope.workflow_id != cutover.workflow
                or scope.slot in slots
            ):
                raise recovery.RecoveryRefused("predecessor enrollment has invalid slot membership")
            slots[scope.slot] = scope
        return slots


@dataclass(frozen=True)
class VerifiedPredecessorInterval:
    """Process-local reconciliation result. This carries no sender authority."""

    writer: accounting.RunScope
    checkpoint: accounting.RunScope
    checkpoint_run_number: int
    interval: core.MetadataCoverage
    cutover: str
    generation: str
    lineage: str


@dataclass(frozen=True)
class PredecessorAccounting:
    """Pre-acquired, bounded read-only inputs from independent trusted witnesses.

    No provider or store operations belong in these callbacks inside reconciliation.
    The minimum is verifier-owned and authenticated outside this process.
    """

    minimum: accounting.Checkpoint
    closes: tuple[accounting.CloseRecord, ...]
    witness: accounting.Witness
    statuses: StatusWitness
    generation: str

    def matches(self, enrollment: AccountingEnrollment) -> bool:
        from . import retry_accounting as accounting

        return (
            accounting_digest(self.generation)
            and self.generation == enrollment.generation
            and type(self.minimum) is accounting.Checkpoint
            and accounting_digest(self.minimum.lineage)
            and self.minimum.lineage == enrollment.lineage
        )

    def close_for(self, scope: accounting.RunScope) -> accounting.CloseRecord | None:
        from . import retry_accounting as accounting

        if type(self.closes) is not tuple or len(self.closes) > 100:
            raise recovery.RecoveryRefused("predecessor accounting proof exceeds its scope bound")
        result = None
        for close in self.closes:
            if (
                type(close) is not accounting.CloseRecord
                or type(close.scope) is not accounting.RunScope
                or _status_close_binding(close) is None
            ):
                raise recovery.RecoveryRefused("predecessor accounting close is malformed")
            if close.scope.slot == scope.slot:
                if close.scope != scope or result is not None:
                    raise recovery.RecoveryRefused("predecessor accounting run slot changed")
                result = close
        return result


def _repository_identity(run: dict[str, Any]) -> tuple[str | None, int | None]:
    repo = run.get("repository")
    if not isinstance(repo, dict) or type(repo.get("id")) is not int:
        return None, None
    return repo.get("full_name"), repo["id"]


def _predecessor_scope(
    api: core.GitHub, cutover: Cutover, run: dict[str, Any], source: str, branch: str
) -> accounting.RunScope:
    from . import retry_accounting as accounting

    api.check_deadline()
    repository, repository_id = _repository_identity(run)
    if (
        repository_id is None
        or repository_id != cutover.repository_id
        or repository != api.repository
        or run.get("path") != core.WORKFLOW_PATH
        or run.get("head_branch") != branch
        or run.get("event") not in {"schedule", "workflow_run"}
    ):
        raise recovery.RecoveryRefused("predecessor accounting registration changed")
    try:
        return accounting.RunScope(
            api.repository,
            repository_id,
            core.WORKFLOW_PATH,
            run["workflow_id"],
            core.revision(run.get("head_sha")),
            source,
            run["id"],
            run["run_attempt"],
        )
    except accounting.Refused as error:
        raise recovery.RecoveryRefused("predecessor accounting registration changed") from error


def _accounted_predecessor(
    api: core.GitHub, scope: accounting.RunScope, proof: PredecessorAccounting
) -> tuple[accounting.CloseRecord, tuple[accounting.ChargeRecord, ...]]:
    from . import retry_accounting as accounting

    api.check_deadline()
    try:
        close = proof.close_for(scope)
        if close is None:
            raise recovery.RecoveryRefused("predecessor accounting lacks a retained exact close")
        charges = accounting.closed_charges(proof.witness, close, proof.minimum)
    except accounting.Refused as error:
        raise recovery.RecoveryRefused("predecessor accounting proof was refused") from error
    if charges is None:
        raise recovery.RecoveryRefused("predecessor accounting lacks complete sender charges")
    if len(charges) > 4096:
        raise recovery.RecoveryRefused("predecessor accounting spend exceeds its state bound")
    api.check_deadline()
    return close, charges


def _scope_binding(scope: object) -> tuple[str | int, ...] | None:
    from . import retry_accounting as accounting

    if type(scope) is not accounting.RunScope:
        return None
    try:
        numbers = (scope.repository_id, scope.workflow_id, scope.run, scope.attempt)
        strings = (scope.repository, scope.workflow, scope.caller_sha, scope.implementation)
    except AttributeError:
        return None
    if (
        any(type(value) is not int or not 0 < value < 10**20 for value in numbers)
        or any(type(value) is not str for value in strings)
        or strings[0] not in core.REPOSITORIES
        or strings[1] != core.WORKFLOW_PATH
        or any(re.fullmatch(r"[a-f0-9]{40}", value) is None for value in strings[2:])
    ):
        return None
    return (*numbers, *strings)


def _status_close_binding(close: object) -> tuple[str | int, ...] | None:
    """Extract canonical primitives before comparing an untrusted status echo."""
    from . import retry_accounting as accounting

    if type(close) is not accounting.CloseRecord:
        return None
    scope = _scope_binding(getattr(close, "scope", None))
    entry = getattr(close, "entry", None)
    if scope is None or type(entry) is not accounting.Checkpoint:
        return None
    try:
        sequence, digest, lineage = entry.sequence, entry.digest, entry.lineage
    except AttributeError:
        return None
    if (
        type(sequence) is not int
        or not 0 < sequence < 10**20
        or not accounting_digest(digest)
        or not accounting_digest(lineage)
    ):
        return None
    return (*scope, sequence, digest, lineage)


def _verify_predecessor_status(
    api: core.GitHub,
    cutover: Cutover,
    proof: PredecessorAccounting,
    close: accounting.CloseRecord,
) -> None:
    api.check_deadline()
    binding = _status_close_binding(close)
    if binding is None:
        raise recovery.RecoveryRefused("predecessor statuses remain unresolved")
    cutover_id = cutover.identity
    challenge = secrets.token_hex(32)
    status = proof.statuses.verify_quiescence(close, cutover_id, challenge)
    if (
        type(status) is not StatusQuiescence
        or type(getattr(status, "challenge", None)) is not str
        or status.challenge != challenge
        or type(getattr(status, "cutover", None)) is not str
        or status.cutover != cutover_id
        or _status_close_binding(getattr(status, "close", None)) != binding
        or type(getattr(status, "evidence_digest", None)) is not str
        or re.fullmatch(r"[a-f0-9]{64}", status.evidence_digest) is None
    ):
        raise recovery.RecoveryRefused("predecessor statuses remain unresolved")
    api.check_deadline()


def _accounted_spend(
    settled: dict[int, tuple[accounting.ChargeRecord, ...]],
    existing: dict[str, Any],
) -> dict[str, Any]:
    """Project permanent charges onto the existing shared retry denial ledgers."""
    seen: set[str] = set()
    reruns: dict[str, int] = {}
    subjects: dict[str, int] = {}
    originals: set[int] = set()
    for charges in settled.values():
        for charge in charges:
            keys = charge.request.allowance_keys
            if seen.intersection(keys):
                raise recovery.RecoveryRefused("predecessor closes contain duplicate allowances")
            seen.update(keys)
            original = next(int(key[4:]) for key in keys if key.startswith("run:"))
            originals.add(original)
            for key in keys:
                if key.startswith("tested:"):
                    reruns[key[7:]] = original
                elif key.startswith("subject:"):
                    subjects[key[8:]] = original
    for ledger, aliases in (("reruns", reruns), ("ordinary_subjects", subjects)):
        if any(
            original in originals and aliases.get(alias) != original
            for alias, original in existing.get(ledger, {}).items()
        ):
            raise recovery.RecoveryRefused("predecessor accounting conflicts with a retained spend")
    return {
        "reruns": reruns,
        "ordinary_subjects": subjects,
        "dependency_state": {"first_seen": {}},
    }


def _check_successful_claim_spend(
    state: dict[str, Any],
    charges: tuple[accounting.ChargeRecord, ...],
    authoritative_prior: dict[str, Any],
    denials: dict[str, Any],
    earlier_spend: dict[str, Any],
) -> None:
    """Check a local mirror using only the baseline and independently ordered debits."""
    closed_spend = _accounted_spend({state["run_id"]: charges}, {})
    for ledger in ("reruns", "ordinary_subjects"):
        baseline = {**authoritative_prior.get(ledger, {}), **denials.get(ledger, {})}
        if any(
            closed_spend[ledger].get(key) != original
            and baseline.get(key) != original
            and earlier_spend.get(ledger, {}).get(key) != original
            for key, original in state.get(ledger, {}).items()
        ):
            raise recovery.RecoveryRefused(
                "successful observer spend disagrees with complete predecessor accounting"
            )


@dataclass(frozen=True)
class _QuietPredecessor:
    close: accounting.CloseRecord
    run_number: int
    cancelled: bool


def _ordered_observer_spend(
    api: core.GitHub,
    anchor: dict[str, Any],
    cutover: Cutover,
    enrollment: AccountingEnrollment,
    evidence: dict[int, tuple[dict[str, Any], dict[str, Any]]],
    charges: dict[int, tuple[accounting.ChargeRecord, ...]],
    quiet_closes: dict[int, _QuietPredecessor],
    settled: set[int],
) -> str | None:
    """Check same-generation cumulative mirrors after fresh close and status reads."""
    verified_prior: dict[int, _QuietPredecessor] = {}
    refusal = None
    # Sorting by the verified ledger position only makes earlier facts
    # available. The comparison still requires the exact provider order.
    ordered = sorted(quiet_closes.items(), key=lambda row: row[1].close.entry.sequence)
    for identifier, writer in ordered:
        own = charges[identifier]
        same_generation = all(charge.request.generation == enrollment.generation for charge in own)
        if not writer.cancelled:
            saved = evidence.get(identifier)
            if saved is None:
                refusal = refusal or "successful predecessor lost its enrolled observation"
                continue
            _, state = saved
            observer = state["recovery_frontier"].get("accounting_observer")
            if observer is None:
                refusal = refusal or "successful predecessor lost its enrolled observation"
                continue
            if any(charge.request.generation != observer["generation"] for charge in own):
                refusal = refusal or "successful observer charge generation disagrees"
                continue
            same_generation = observer["generation"] == enrollment.generation
            # A charged writer has an authenticated debit boundary. For an
            # empty writer, retirement orders earlier denials only. It does
            # not prove that the writer knew those denials at admission.
            boundary = own[0].entry if own else writer.close.entry
            inherited = (
                {
                    earlier: charges[earlier]
                    for earlier, prior in verified_prior.items()
                    if prior.run_number < writer.run_number
                    and prior.close.entry.lineage == boundary.lineage
                    and prior.close.entry.sequence < boundary.sequence
                }
                if same_generation
                else {}
            )
            try:
                api.check_deadline()
                _check_successful_claim_spend(
                    state, own, anchor, cutover.denials, _accounted_spend(inherited, {})
                )
            except (core.EligibilityError, recovery.RecoveryRefused) as error:
                refusal = refusal or str(error)
                continue
        # A cancelled writer has no mirror. Its exact enrolled retirement,
        # complete charges and independent status proof suffice for denials.
        if own and same_generation:
            verified_prior[identifier] = writer
        settled.add(identifier)
    return refusal


def writer_contract(api: core.GitHub, source: str) -> str:
    """Hash the canonical writer workflow, local setup and complete Python package."""
    api.check_deadline()
    if source in api._writer_contracts:
        return api._writer_contracts[source]
    tree = api.request("GET", f"/repos/Strukturpiloten/boxferry/git/trees/{source}?recursive=1")
    if not isinstance(tree, dict) or tree.get("truncated") is not False:
        raise recovery.RecoveryRefused("canonical writer tree is incomplete")
    rows = tree.get("tree")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 20_000:
        raise recovery.RecoveryRefused("canonical writer inventory is outside its bound")
    entries = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str):
            raise recovery.RecoveryRefused("canonical writer tree is malformed")
        path = row["path"]
        if path not in WRITER_FILES and not path.startswith("automation/src/boxferry_ci/"):
            continue
        if row.get("type") == "tree" and path not in WRITER_FILES:
            continue
        if path in entries or row.get("type") != "blob" or row.get("mode") != "100644":
            raise recovery.RecoveryRefused("canonical writer source is not a unique regular file")
        entries[path] = core.revision(row.get("sha"))
    if not WRITER_FILES <= entries.keys() or len(entries) > 160:
        raise recovery.RecoveryRefused("canonical writer contract is incomplete")
    digest = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode())
    api.check_deadline()
    api._writer_contracts[source] = digest.hexdigest()
    return digest.hexdigest()


def normalized_caller(content: bytes, source: str) -> bytes:
    jobs = recovery.job_blocks(content)
    job = jobs.get("eligibility", "")
    exact_use = f"    uses: {core.SHARED_WORKFLOW_PATH}@{source}".encode()
    exact_input = f"      automation-sha: {source}\n".encode()
    if (
        set(jobs) != {"eligibility"}
        or content.count(exact_use) != 1
        or content.count(exact_input) != 1
        or re.findall(r"(?m)^    uses: ([^\s#]+)", job) != [f"{core.SHARED_WORKFLOW_PATH}@{source}"]
        or re.search(rb"(?m)^\s+(?:secrets|steps|run|env):", content) is not None
    ):
        raise recovery.RecoveryRefused("dependency writer caller is outside the protected contract")
    return content.replace(exact_use, exact_use.replace(source.encode(), b"<revision>")).replace(
        exact_input, b"      automation-sha: <revision>\n"
    )


def workflow_catalog(api: core.GitHub, head: str, normalized: bytes) -> str:
    api.check_deadline()
    if head not in api._writer_catalogs:
        modes: dict[str, str] = {}
        tree = recovery.inventory(api, head, modes=modes)
        files = {
            path: (blob, modes[path])
            for path, blob in tree.items()
            if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path)
        }
        if core.WORKFLOW_PATH not in files or len(files) > 100:
            raise recovery.RecoveryRefused("protected workflow catalog is incomplete")
        if any(mode != "100644" for _, mode in files.values()):
            raise recovery.RecoveryRefused("protected workflow catalog has a nonregular workflow")
        files[core.WORKFLOW_PATH] = (hashlib.sha256(normalized).hexdigest(), "100644")
        encoded = json.dumps(files, separators=(",", ":"), sort_keys=True).encode()
        api._writer_catalogs[head] = hashlib.sha256(encoded).hexdigest()
    api.check_deadline()
    return api._writer_catalogs[head]


def verified_caller(
    api: core.GitHub,
    cutover: Cutover,
    head: str,
    *,
    allow_legacy: bool = False,
) -> str:
    caller = core.file_bytes(api, core.WORKFLOW_PATH, head)
    match = re.search(
        rf"(?m)^    uses: {re.escape(core.SHARED_WORKFLOW_PATH)}@([a-f0-9]{{40}})(?: |$)".encode(),
        caller or b"",
    )
    if caller is None or match is None:
        raise recovery.RecoveryRefused("protected commit has no immutable dependency writer caller")
    source = match[1].decode()
    normalized = normalized_caller(caller, source)
    if normalized != cutover.frozen_caller:
        raise recovery.RecoveryRefused("protected dependency writer caller contract changed")
    if workflow_catalog(api, head, normalized) not in cutover.workflow_catalogs:
        raise recovery.RecoveryRefused("protected workflow catalog has not been reviewed")
    if not (allow_legacy and source == cutover.anchor_source and source in LEGACY_ANCHORS):
        if writer_contract(api, source) not in cutover.writer_contracts:
            raise recovery.RecoveryRefused("canonical writer closure is unsupported by this record")
    return source


def load(api: core.GitHub, current: dict[str, Any], branch: str) -> Cutover | None:
    raw = core.file_bytes(api, PATH, core.revision(current.get("head_sha")))
    if raw is None:
        return None
    if len(raw) > MAX_RECORD_BYTES:
        raise recovery.RecoveryRefused("protected dependency cutover record exceeds its byte bound")
    try:
        value = json.loads(raw, object_pairs_hook=recovery.unique_object)
    except (ValueError, RecursionError) as error:
        raise recovery.RecoveryRefused(
            "protected dependency cutover record is malformed"
        ) from error
    if (
        not isinstance(value, dict)
        or set(value)
        != {
            "schema",
            "repository",
            "repository_id",
            "workflow_id",
            "mode",
            "freeze_pr",
            "freeze_sha",
            "freeze_source",
            "anchor",
            "denials",
            "writer_contracts",
            "workflow_catalogs",
        }
        or type(value["schema"]) is not int
        or value["schema"] != 2
        or value["repository"] != api.repository
        or value["mode"]
        not in (
            "first-enablement",
            "continuing",
        )
    ):
        raise recovery.RecoveryRefused("protected dependency cutover identity is unsupported")
    contracts, catalogs = value["writer_contracts"], value["workflow_catalogs"]
    for hashes in (contracts, catalogs):
        if (
            not isinstance(hashes, list)
            or not 1 <= len(hashes) <= 8
            or any(
                not isinstance(item, str) or re.fullmatch(r"[a-f0-9]{64}", item) is None
                for item in hashes
            )
            or len(hashes) != len(set(hashes))
        ):
            raise recovery.RecoveryRefused("cutover has no bounded reviewed writer contract")
    anchor = value["anchor"]
    if (
        not isinstance(anchor, dict)
        or set(anchor) != {"run_id", "run_number", "source", "head", "sha256"}
        or any(
            type(item) is not int or item < 1
            for item in (
                value["repository_id"],
                value["workflow_id"],
                value["freeze_pr"],
                anchor.get("run_id"),
                anchor.get("run_number"),
            )
        )
    ):
        raise recovery.RecoveryRefused("protected dependency cutover anchor is incomplete")
    digest = anchor["sha256"]
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise recovery.RecoveryRefused("protected dependency cutover archive has no exact digest")
    repository = api.get("")
    if (
        repository.get("id") != value["repository_id"]
        or repository.get("full_name") != api.repository
    ):
        raise recovery.RecoveryRefused("protected cutover repository identity changed")
    denials = value["denials"]
    if (
        not isinstance(denials, dict)
        or set(denials) != {"reruns", "recoveries"}
        or not all(isinstance(item, dict) for item in denials.values())
    ):
        raise recovery.RecoveryRefused("protected cutover denial ledger is malformed")
    workflow = api.get("actions/workflows/dependency-eligibility.yml")
    if (
        workflow.get("id") != value["workflow_id"]
        or current.get("workflow_id") != value["workflow_id"]
        or workflow.get("path") != core.WORKFLOW_PATH
    ):
        raise recovery.RecoveryRefused("cutover does not bind the registered dependency writer")
    protected = api.get(f"branches/{quote(branch, safe='')}")
    head = core.target_revision(api, branch)
    if (
        protected.get("protected") is not True
        or protected.get("name") != branch
        or core.file_bytes(api, PATH, head) != raw
    ):
        raise recovery.RecoveryRefused("cutover record is absent from the current protected target")
    frozen = core.revision(value["freeze_sha"])
    core.require_ancestor(api, frozen, head)
    observer = core.revision(value["freeze_source"])
    caller = core.file_bytes(api, core.WORKFLOW_PATH, frozen)
    if (
        caller is None
        or writer_contract(api, observer) not in contracts
        or core.file_bytes(api, PATH, frozen) is not None
    ):
        raise recovery.RecoveryRefused(
            "cutover freeze does not bind the closed observation-only caller"
        )
    normalized = normalized_caller(caller, observer)
    if workflow_catalog(api, frozen, normalized) not in catalogs:
        raise recovery.RecoveryRefused("cutover freeze has an unreviewed full workflow catalog")
    pr = api.get(f"pulls/{value['freeze_pr']}")
    base = pr.get("base")
    if (
        not isinstance(base, dict)
        or not isinstance(base.get("repo"), dict)
        or (
            pr.get("number"),
            pr.get("state"),
            pr.get("merged"),
            pr.get("merge_commit_sha"),
            base.get("ref"),
            base["repo"].get("full_name"),
        )
        != (value["freeze_pr"], "closed", True, frozen, branch, api.repository)
    ):
        raise recovery.RecoveryRefused("cutover freeze lacks its exact protected merge identity")
    return Cutover(
        hashlib.sha256(raw).hexdigest(),
        value["workflow_id"],
        value["mode"],
        core.utc(pr.get("merged_at")),
        frozen,
        observer,
        anchor["run_id"],
        anchor["run_number"],
        core.revision(anchor["source"]),
        core.revision(anchor["head"]),
        digest,
        denials,
        frozenset(contracts),
        frozenset(catalogs),
        normalized,
        repository_id=value["repository_id"],
    )


def contiguous(
    cutover: Cutover, anchor: dict[str, Any], current: dict[str, Any], runs: list[dict[str, Any]]
) -> None:
    first, last = anchor.get("run_number"), current.get("run_number")
    if (
        type(first) is not int
        or type(last) is not int
        or not cutover.anchor_number <= first < last <= first + 99
    ):
        raise recovery.RecoveryRefused("cutover is outside the bounded writer sequence")
    numbers: dict[int, int] = {}
    for run in runs:
        number = run.get("run_number")
        if type(number) is not int or run.get("workflow_id") != cutover.workflow:
            raise recovery.RecoveryRefused(
                "cutover history does not identify one registered workflow sequence"
            )
        if number in numbers:
            raise recovery.RecoveryRefused(
                "cutover history contains duplicate writer sequence numbers"
            )
        numbers[number] = run["id"]
    if (
        numbers.get(first) != anchor["id"]
        or numbers.get(last) != current["id"]
        or any(number not in numbers for number in range(first, last + 1))
    ):
        raise recovery.RecoveryRefused("cutover history has a missing writer execution")


def bootstrap(
    api: core.GitHub, cutover: Cutover, branch: str, now: datetime
) -> tuple[dict[str, Any], dict[str, Any]]:
    run = api.get(f"actions/runs/{cutover.anchor_run}")
    if (
        run.get("id"),
        run.get("run_number"),
        run.get("run_attempt"),
        run.get("workflow_id"),
        run.get("head_sha"),
    ) != (
        cutover.anchor_run,
        cutover.anchor_number,
        1,
        cutover.workflow,
        cutover.anchor_head,
    ) or not core.trusted_run(api, run, cutover.anchor_source, branch):
        raise recovery.RecoveryRefused(
            "cutover anchor is not the exact completed protected attempt"
        )
    state = recovery.checkpoint_payload(
        api,
        run,
        cutover.anchor_source,
        branch,
        recovery.effect_floor(api, cutover.anchor_source),
        now,
        expected_digest=cutover.anchor_digest,
    )
    frontier = state["recovery_frontier"]
    if cutover.mode == "continuing":
        if (
            cutover.anchor_source not in LEGACY_ANCHORS
            or verified_caller(api, cutover, run["head_sha"], allow_legacy=True)
            != cutover.anchor_source
            or frontier.get("pending")
            or frontier.get("fence")
            or frontier.get("authority") is not True
            or core.utc(run["created_at"]) > cutover.freeze_at
        ):
            raise recovery.RecoveryRefused(
                "cutover lacks a clean continuing budget before the freeze"
            )
    else:
        if (
            cutover.anchor_source != cutover.freeze_source
            or frontier.get("observation_only") is not True
            or "observation_gaps" in frontier
            or core.utc(run["created_at"]) <= cutover.freeze_at
            or core.file_bytes(api, PATH, run["head_sha"]) is not None
            or verified_caller(api, cutover, run["head_sha"]) != cutover.freeze_source
        ):
            raise recovery.RecoveryRefused(
                "cutover lacks the required post-freeze observation boundary"
            )
        verify_interval(api, cutover, cutover.freeze_sha, run["head_sha"])
        if cutover.anchor_number != 1 or state["reruns"] or state.get("recoveries"):
            raise recovery.RecoveryRefused(
                "first enablement requires observation of the original registered run"
            )
    return run, state


def verify_interval(api: core.GitHub, cutover: Cutover, lower: str, head: str) -> None:
    if head == lower:
        return
    comparison = api.get(f"compare/{lower}...{head}")
    commits = comparison.get("commits")
    base = comparison.get("merge_base_commit")
    if (
        not isinstance(base, dict)
        or base.get("sha") != lower
        or comparison.get("status") != "ahead"
        or not isinstance(commits, list)
        or not 1 <= len(commits) <= 50
        or comparison.get("total_commits") != len(commits)
    ):
        raise recovery.RecoveryRefused(
            "cutover observation interval lacks complete protected ancestry"
        )
    activated = core.file_bytes(api, PATH, lower) is not None
    for entry in commits:
        if not isinstance(entry, dict):
            raise recovery.RecoveryRefused("protected writer history has malformed commits")
        version = core.revision(entry.get("sha"))
        source = verified_caller(api, cutover, version)
        record = core.file_bytes(api, PATH, version)
        if record is None:
            if activated or source != cutover.freeze_source:
                raise recovery.RecoveryRefused("an alternate writer entered the observation window")
        elif hashlib.sha256(record).hexdigest() != cutover.identity:
            raise recovery.RecoveryRefused("protected cutover records are immutable")
        else:
            activated = True


def import_ordinary_subjects(api: core.GitHub, previous: dict[str, Any]) -> None:
    """Reconstruct legacy PR aliases from positive provider evidence or refuse activation."""
    subjects = previous["ordinary_subjects"]
    unresolved = set(previous["reruns"].values()) - set(subjects.values())
    if len(unresolved) > 20:
        raise recovery.RecoveryRefused("legacy ordinary spends exceed the alias proof bound")
    for identifier in sorted(unresolved):
        run = api.get(f"actions/runs/{identifier}")
        source = core.revision(run.get("head_sha"))
        if run.get("id") != identifier or not core.candidate_run(api, run, source):
            raise recovery.RecoveryRefused("legacy ordinary spend no longer has its original run")
        if run["event"] == "merge_group":
            continue
        prs = run.get("pull_requests")
        if (
            not isinstance(prs, list)
            or len(prs) != 1
            or not isinstance(prs[0], dict)
            or type(prs[0].get("number")) is not int
            or prs[0]["number"] < 1
            or not isinstance(prs[0].get("head"), dict)
            or prs[0]["head"].get("sha") != source
        ):
            raise recovery.RecoveryRefused("legacy ordinary spend lacks an authenticated PR alias")
        subject = recovery.ordinary_subject(prs[0]["number"], source)
        if subject in subjects and subjects[subject] != identifier:
            raise recovery.RecoveryRefused("legacy ordinary spend has a conflicting PR alias")
        subjects[subject] = identifier


def authoritative(state: dict[str, Any], cutover: Cutover) -> bool:
    frontier = state["recovery_frontier"]
    return (
        frontier.get("cutover") == cutover.identity
        and frontier.get("authority") is True
        and not frontier.get("pending")
        and not frontier.get("fence")
    )


def saved_checkpoint(
    api: core.GitHub,
    cutover: Cutover,
    run: dict[str, Any],
    branch: str,
    now: datetime,
) -> dict[str, Any]:
    source = recovery.immutable_service_source(run)
    head = core.revision(run.get("head_sha"))
    record = core.file_bytes(api, PATH, head)
    if record is None or hashlib.sha256(record).hexdigest() != cutover.identity:
        raise recovery.RecoveryRefused("protected cutover records are immutable")
    if run.get("workflow_id") != cutover.workflow or verified_caller(api, cutover, head) != source:
        raise recovery.RecoveryRefused("prior writer does not match the protected caller")
    state = recovery.checkpoint_payload(
        api, run, source, branch, recovery.effect_floor(api, source), now
    )
    if state["recovery_frontier"].get("cutover") != cutover.identity:
        raise recovery.RecoveryRefused("checkpoint does not bind the exact cutover record")
    return state


def select_anchor(
    api: core.GitHub,
    cutover: Cutover,
    current: dict[str, Any],
    branch: str,
    now: datetime,
    evidence: dict[int, tuple[dict[str, Any], dict[str, Any]]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Search this writer's recent successes across compatible pins in either direction."""
    items = api.get(WORKFLOW_RUNS).get("workflow_runs")
    if (
        not isinstance(items, list)
        or len(items) > 30
        or not all(isinstance(item, dict) for item in items)
    ):
        raise recovery.RecoveryRefused("cutover checkpoint discovery is incomplete")
    checked = set()
    for item in items:
        identifier = item.get("id")
        if (
            type(identifier) is not int
            or identifier < 1
            or identifier in checked
            or type(item.get("run_number")) is not int
        ):
            raise recovery.RecoveryRefused(
                "cutover checkpoint discovery has ambiguous run identities"
            )
        checked.add(identifier)
    for item in sorted(items, key=lambda row: row["run_number"], reverse=True):
        if item["run_number"] >= current["run_number"]:
            continue
        identifier = item["id"]
        run = api.get(f"actions/runs/{identifier}")
        if (
            run.get("id") != identifier
            or run.get("workflow_id") != cutover.workflow
            or run.get("run_number") != item["run_number"]
        ):
            raise recovery.RecoveryRefused("cutover checkpoint discovery changed writer identity")
        record = core.file_bytes(api, PATH, core.revision(run.get("head_sha")))
        if record is None:
            continue
        if hashlib.sha256(record).hexdigest() != cutover.identity:
            raise recovery.RecoveryRefused("protected cutover records are immutable")
        try:
            state = saved_checkpoint(api, cutover, run, branch, now)
        except (core.EligibilityError, recovery.RecoveryRefused):
            # The full interval scan still has to reconcile this exact execution.
            continue
        evidence[run["id"]] = (run, state)
        if authoritative(state, cutover):
            return run, state
        last_anchor = state["recovery_frontier"].get("predecessor_run_id")
        if (
            last_anchor is not None
            and last_anchor not in checked
            and last_anchor != cutover.anchor_run
        ):
            older = api.get(f"actions/runs/{last_anchor}")
            if (
                older.get("id") != last_anchor
                or type(older.get("run_number")) is not int
                or older["run_number"] >= run["run_number"]
            ):
                raise recovery.RecoveryRefused("stored cutover predecessor changed identity")
            old_state = saved_checkpoint(api, cutover, older, branch, now)
            if authoritative(old_state, cutover):
                evidence[last_anchor] = (older, old_state)
                return older, old_state
    return bootstrap(api, cutover, branch, now)


def context(
    api: core.GitHub,
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    implementation: str,
    branch: str,
    now: datetime,
    floor: datetime,
    cutover: Cutover,
    *,
    observations: core.ObservationHistory | None = None,
    accounting_enrollment: AccountingEnrollment | None = None,
    accounting_proof: PredecessorAccounting | None = None,
    accounting_result: Callable[[VerifiedPredecessorInterval], None] | None = None,
) -> recovery.ServiceContext:
    limit, deadline = api.request_limit, api.deadline
    api.request_limit = limit - 32
    api.deadline = min(time.monotonic() + 180, deadline - 40)
    try:
        return reconcile(
            api,
            current,
            previous,
            implementation,
            branch,
            now,
            floor,
            cutover,
            observations=observations,
            accounting_enrollment=accounting_enrollment,
            accounting_proof=accounting_proof,
            accounting_result=accounting_result,
        )
    finally:
        api.request_limit, api.deadline = limit, deadline


def _same_writer_identity(left: dict[str, Any], right: dict[str, Any]) -> bool:
    """Compare the exact fields shared by the fresh and pending writer reads."""
    identity = (
        "id",
        "run_attempt",
        "run_number",
        "created_at",
        "head_sha",
        "workflow_id",
        "event",
        "head_branch",
        "path",
        "referenced_workflows",
        "status",
        "conclusion",
    )
    if not all(
        type(left.get(key)) is int for key in ("id", "run_attempt", "run_number", "workflow_id")
    ):
        return False
    return all(
        key in left
        and key in right
        and type(left[key]) is type(right[key])
        and left[key] == right[key]
        for key in identity
    )


def reconcile(
    api: core.GitHub,
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    implementation: str,
    branch: str,
    now: datetime,
    floor: datetime,
    cutover: Cutover,
    *,
    observations: core.ObservationHistory | None = None,
    accounting_enrollment: AccountingEnrollment | None = None,
    accounting_proof: PredecessorAccounting | None = None,
    accounting_result: Callable[[VerifiedPredecessorInterval], None] | None = None,
) -> recovery.ServiceContext:
    """Reconcile all executions since the last authoritative checkpoint."""
    created = core.utc(current.get("created_at"))
    prior = (previous or {}).get("recovery_frontier", {})
    previous_record = prior.get("cutover")
    evidence: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}
    pending = {(item["run_id"], item["run_attempt"]) for item in prior.get("pending", [])}
    # Typed archives make earlier claim attempts durable even when there was no
    # local spend mirror. No later provider outcome can remove such a pair alone.
    accounting_pending = set(pending) if "accounting_observer" in prior else set()
    accounting_candidates: dict[int, tuple[dict[str, Any], str]] = {}
    unread_checkpoints = set() if observations is None else set(observations.unbound_accounting)
    accounting_requested = (
        "accounting_observer" in prior
        or bool(unread_checkpoints)
        or accounting_enrollment is not None
        or accounting_proof is not None
        or accounting_result is not None
    )
    enrollment = None
    slots: dict[tuple[int, int, int], accounting.RunScope] = {}
    carried_overflow = prior.get("pending_overflow")
    checkpoint = None
    transient = None
    terminal = (
        prior.get("fence") or "prior cutover has unresolved effect history"
        if accounting_requested and prior.get("cutover_terminal") is True
        else None
    )
    if accounting_requested and (
        prior.get("cutover_refused") is True or prior.get("legacy_fence") is not None
    ):
        terminal = terminal or "prior cutover has unresolved legacy history"
    admitted = False
    verified_interval = None
    settled_checkpoints: set[int] = set()
    settled_skips: set[int] = set()
    accounted: dict[int, tuple[accounting.ChargeRecord, ...]] = {}
    pending_read: dict[int, dict[str, Any]] = {}
    status_quiet: set[int] = set()
    try:
        if accounting_enrollment is not None:
            if type(accounting_enrollment) is not AccountingEnrollment:
                raise recovery.RecoveryRefused("predecessor enrollment is malformed")
            slots = accounting_enrollment.verified_slots(api, cutover)
            enrollment = accounting_enrollment
        if accounting_proof is not None and (
            enrollment is None
            or type(accounting_proof) is not PredecessorAccounting
            or not accounting_proof.matches(enrollment)
        ):
            transient = "predecessor accounting proof does not bind the enrolled generation"
            accounting_proof = None
        retained_observer = prior.get("accounting_observer")
        if (
            enrollment is not None
            and retained_observer is not None
            and retained_observer["lineage"] != enrollment.lineage
        ):
            terminal = terminal or "prior enrolled observation uses another ledger lineage"
        if previous_record is not None and previous_record != cutover.identity:
            raise recovery.RecoveryRefused("protected cutover records are immutable")
        if (
            type(current.get("run_number")) is not int
            or current.get("run_attempt") != 1
            or created < floor
        ):
            raise recovery.RecoveryRefused("cutover writer and predecessor are out of sequence")
        head = core.revision(current.get("head_sha"))
        if verified_caller(api, cutover, head) != implementation:
            raise recovery.RecoveryRefused("current cutover run did not use the protected caller")
        checkpoint, anchor_state = select_anchor(api, cutover, current, branch, now, evidence)
        evidence[checkpoint["id"]] = (checkpoint, anchor_state)
        settled_checkpoints.add(checkpoint["id"])
        admitted = authoritative(anchor_state, cutover)
        if core.utc(checkpoint["created_at"]) > created or checkpoint["id"] >= current["id"]:
            raise recovery.RecoveryRefused("cutover writer and predecessor are out of sequence")
        interval_start = checkpoint["head_sha"] if admitted else cutover.freeze_sha
        verify_interval(api, cutover, interval_start, head)
        start = core.utc(checkpoint["created_at"])
        records = recovery.history_runs(api, start)
        contiguous(cutover, checkpoint, current, records)
        observed_by_id = {run["id"]: run for run in records}
        # The proof window uses the same exact anchor and executing attempt
        # returned by the registered sequence, not merely its run numbers.
        if (
            current.get("status") == "in_progress"
            and "conclusion" in current
            and current["conclusion"] is None
            and all(
                _same_writer_identity(observed_by_id[run["id"]], run)
                for run in (checkpoint, current)
            )
            and all(core.utc(run.get("created_at")) >= start for run in records)
        ):
            verified_interval = core.MetadataCoverage(start, created)
        if prior.get("cutover_terminal") is True:
            terminal = prior.get("fence") or "prior cutover has unresolved effect history"
        if accounting_requested and any(
            front.get("cutover_refused") is True or front.get("legacy_fence") is not None
            for front in (prior, anchor_state["recovery_frontier"])
        ):
            terminal = terminal or "prior cutover has unresolved legacy history"
        for _, observed_state in evidence.values():
            frontier = observed_state["recovery_frontier"]
            observed_pending = {
                (item["run_id"], item["run_attempt"]) for item in frontier.get("pending", [])
            }
            pending.update(observed_pending)
            if "accounting_observer" in frontier:
                accounting_pending.update(observed_pending)
            if frontier.get("cutover_terminal") is True:
                terminal = (
                    terminal or frontier.get("fence") or "prior cutover has unresolved effects"
                )
        known = {run["id"]: run for run in records}
        # A recorded pending actor is an independent identity, even if a later
        # query no longer returns it. A missing actor supplies no such closure.
        for identifier, attempt in sorted(pending):
            try:
                run = api.get(f"actions/runs/{identifier}")
            except core.MissingResource:
                terminal = "a recorded pending writer is missing; retry budget remains suspended"
                continue
            if (
                run.get("id") != identifier
                or run.get("run_attempt") != attempt
                or run.get("workflow_id") != cutover.workflow
            ):
                terminal = "a recorded pending writer changed its provider identity"
            elif identifier not in known:
                terminal = "the bounded writer sequence omits a recorded pending execution"
            elif identifier == checkpoint["id"]:
                if (
                    (identifier, attempt) not in accounting_pending
                    and verified_interval is not None
                    and _same_writer_identity(run, checkpoint)
                ):
                    pending.discard((identifier, attempt))
                else:
                    transient = transient or prior.get("fence")
                    if verified_interval is not None:
                        transient = (
                            transient or "the pending predecessor changed during verification"
                        )
            else:
                known[identifier] = run
                if enrollment is not None:
                    pending_read[identifier] = run
        observer_seen = cutover.mode == "first-enablement" or admitted
        newer_completed = False
        for run in sorted(known.values(), key=lambda item: item["run_number"]):
            if run["id"] in (checkpoint["id"], current["id"]):
                continue
            try:
                source = recovery.immutable_service_source(run)
                run_head = core.revision(run.get("head_sha"))
                legacy = not admitted and core.utc(run.get("created_at")) <= cutover.freeze_at
                if verified_caller(api, cutover, run_head, allow_legacy=legacy) != source:
                    raise recovery.RecoveryRefused("intervening execution used another writer")
                record = core.file_bytes(api, PATH, run_head)
                if run.get("run_attempt") != 1:
                    terminal = "cutover history contains an ambiguous earlier attempt"
                    continue
                pair_key = (run["id"], run["run_attempt"])
                if run.get("status") != "completed":
                    pending.add(pair_key)
                    continue
                if run["run_number"] > current["run_number"]:
                    newer_completed = True
                if run.get("conclusion") == "skipped" and recovery.skipped_service(
                    api, run, source, branch
                ):
                    pending.discard(pair_key)
                    settled_skips.add(run["id"])
                    continue
                protected_predecessor = (
                    enrollment is not None
                    and (cutover.repository_id, *pair_key) in slots
                    and admitted
                    and not legacy
                    and record is not None
                    and hashlib.sha256(record).hexdigest() == cutover.identity
                    and checkpoint["run_number"] < run["run_number"] < current["run_number"]
                )
                if run.get("conclusion") != "success":
                    if protected_predecessor and run.get("conclusion") == "cancelled":
                        # A known cancellation or claim marker is unresolved until
                        # the accounting merge and validation succeed.
                        accounting_pending.add(pair_key)
                        pending.add(pair_key)
                        accounting_candidates[run["id"]] = (run, source)
                    else:
                        terminal = "a prior writer ended without a completed checkpoint"
                    continue
                if record is not None:
                    pair = evidence.get(run["id"])
                    if (
                        pair is not None
                        and (
                            accounting_requested
                            or "accounting_observer" in pair[1]["recovery_frontier"]
                        )
                        and (
                            not _same_writer_identity(pair[0], run)
                            or _repository_identity(pair[0]) != _repository_identity(run)
                        )
                    ):
                        del evidence[run["id"]]
                        unread_checkpoints.add(run["id"])
                        raise recovery.RecoveryRefused(
                            "intervening checkpoint and current writer rows disagree"
                        )
                    state = (
                        pair[1]
                        if pair is not None
                        else saved_checkpoint(api, cutover, run, branch, now)
                    )
                else:
                    state = recovery.checkpoint_payload(
                        api, run, source, branch, recovery.effect_floor(api, source), now
                    )
                    frontier = state["recovery_frontier"]
                    if legacy and source == cutover.anchor_source:
                        if (
                            frontier.get("fence")
                            or frontier.get("pending")
                            or frontier.get("authority") is not True
                        ):
                            terminal = (
                                "legacy writer history is unresolved before protected cutover"
                            )
                    elif (
                        not admitted
                        and source == cutover.freeze_source
                        and frontier.get("observation_only") is True
                    ):
                        inherited = recovery.merge_budgets(
                            anchor_state, [item for _, item in evidence.values()]
                        )
                        if any(
                            inherited.get(ledger, {}).get(key) != value
                            for ledger in ("reruns", "recoveries")
                            for key, value in state.get(ledger, {}).items()
                        ):
                            terminal = "the observer checkpoint introduces an unaccounted spend"
                        elif "observation_gaps" not in frontier:
                            observer_seen = True
                    else:
                        terminal = "an unreconciled writer executed outside the protected record"
                evidence[run["id"]] = (run, state)
                frontier = state["recovery_frontier"]
                # A writer can publish useful facts while still carrying its own
                # unresolved execution. That payload cannot settle the writer.
                recorded_pending = {
                    (item["run_id"], item["run_attempt"]) for item in frontier.get("pending", [])
                }
                observer = frontier.get("accounting_observer")
                if observer is not None:
                    accounting_pending.update(recorded_pending)
                    pending.update(recorded_pending)
                if observer is not None and pair_key in recorded_pending:
                    if (
                        protected_predecessor
                        and enrollment is not None
                        and (observer["lineage"] == enrollment.lineage)
                    ):
                        accounting_candidates[run["id"]] = (run, source)
                    else:
                        transient = transient or "pending observer lacks exact protected enrollment"
                elif run["id"] not in frontier.get("observation_gaps", []):
                    settled_checkpoints.add(run["id"])
                    pending.discard(pair_key)
                if frontier.get("cutover_terminal") is True:
                    terminal = (
                        terminal or frontier.get("fence") or "prior cutover has unresolved effects"
                    )
                if accounting_requested and (
                    frontier.get("cutover_refused") is True
                    or frontier.get("legacy_fence") is not None
                ):
                    terminal = terminal or "prior cutover has unresolved legacy history"
                for item in frontier.get("pending", []):
                    actor = known.get(item["run_id"])
                    if actor is None or actor.get("run_attempt") != item["run_attempt"]:
                        if accounting_requested:
                            pending.add((item["run_id"], item["run_attempt"]))
                        terminal = (
                            "a saved pending identity escaped the verified checkpoint interval"
                        )
            except (core.EligibilityError, recovery.RecoveryRefused) as error:
                transient = str(error)
                if isinstance(error, core.UnboundAccountingArchive) or (
                    accounting_requested and run.get("conclusion") == "success"
                ):
                    unread_checkpoints.add(run["id"])
                pending.add((run["id"], 1))
        pending.update(accounting_pending)
        if enrollment is not None:
            quiet_closes: dict[int, _QuietPredecessor] = {}
            for identifier, (run, source) in accounting_candidates.items():
                if identifier in unread_checkpoints:
                    continue
                try:
                    detail = pending_read.get(identifier)
                    if detail is None:
                        detail = api.get(f"actions/runs/{identifier}")
                    listed = observed_by_id[identifier]
                    if (
                        not _same_writer_identity(listed, detail)
                        or not _same_writer_identity(run, detail)
                        or _repository_identity(listed) != _repository_identity(detail)
                    ):
                        raise recovery.RecoveryRefused("predecessor accounting rows disagree")
                    if detail["conclusion"] == "cancelled" and (
                        identifier in evidence
                        or (observations is not None and identifier in observations.writers)
                    ):
                        raise recovery.RecoveryRefused(
                            "cancelled predecessor contradicts a successful observation"
                        )
                    scope = _predecessor_scope(api, cutover, detail, source, branch)
                    if slots.get(scope.slot) != scope:
                        terminal = "the predecessor writer differs from protected enrollment"
                        continue
                    if verified_interval is None or accounting_proof is None:
                        transient = transient or "predecessor accounting evidence is unavailable"
                        continue
                    close, charges = _accounted_predecessor(api, scope, accounting_proof)
                    accounted[identifier] = charges
                    _verify_predecessor_status(api, cutover, accounting_proof, close)
                    quiet_closes[identifier] = _QuietPredecessor(
                        close, detail["run_number"], detail["conclusion"] == "cancelled"
                    )
                except (core.EligibilityError, recovery.RecoveryRefused) as error:
                    transient = transient or str(error)
            refusal = _ordered_observer_spend(
                api,
                anchor_state,
                cutover,
                enrollment,
                evidence,
                accounted,
                quiet_closes,
                status_quiet,
            )
            transient = transient or refusal
        if not observer_seen:
            transient = (
                "continuing activation has no authenticated observation-only writer after freeze"
            )
        if newer_completed:
            transient = "a newer execution completed before this writer could reconcile"
    except (core.EligibilityError, recovery.RecoveryRefused) as error:
        transient = str(error)

    selected = previous
    candidates = [state for _, state in evidence.values()]
    if candidates:
        nearest = max(candidates, key=lambda state: state["run_id"])
        selected = (
            nearest if selected is None or nearest["run_id"] >= selected["run_id"] else selected
        )
    if selected is not None:
        try:
            selected = recovery.merge_budgets(selected, candidates)
            denied = recovery.validate_state(
                {**selected, **cutover.denials, "ordinary_subjects": {}},
                repository=api.repository,
                run_id=selected["run_id"],
                implementation=selected["implementation_revision"],
                now=now,
            )
            if any(entry["phase"] == "prepared" for entry in denied["recoveries"].values()):
                raise recovery.RecoveryRefused(
                    "approved denial record contains a prepared reservation"
                )
            selected = recovery.merge_budgets(selected, [denied])
            if (
                cutover.mode == "continuing"
                and not admitted
                and not (terminal or transient or pending)
            ):
                import_ordinary_subjects(api, selected)
            for entry in selected["recoveries"].values():
                if entry["phase"] == "prepared" and entry["authority"] != implementation:
                    entry["phase"] = "suspended"
            if selected["implementation_revision"] != implementation:
                selected["reports"] = {}
            if accounted:
                projected = recovery.merge_budgets(
                    selected, [_accounted_spend(accounted, selected)]
                )
                verified_spend = recovery.validate_state(
                    projected,
                    repository=api.repository,
                    run_id=selected["run_id"],
                    implementation=selected["implementation_revision"],
                    now=now,
                )
                api.check_deadline()
                selected = verified_spend
                # Even a complete bound close can import denials. It cannot
                # remove obligations from a saturated, lossy union.
                if (
                    carried_overflow is not None
                    or len(pending) > MAX_PENDING
                    or any(
                        state["recovery_frontier"].get("pending_overflow") is not None
                        for _, state in evidence.values()
                    )
                ):
                    status_quiet.clear()
                for identifier in status_quiet:
                    pending.discard((identifier, observed_by_id[identifier]["run_attempt"]))
                    saved = evidence.get(identifier)
                    if saved is not None and identifier not in saved[1]["recovery_frontier"].get(
                        "observation_gaps", []
                    ):
                        settled_checkpoints.add(identifier)
        except (core.EligibilityError, recovery.RecoveryRefused) as error:
            transient = transient or str(error)
    history = observations if observations is not None else core.ObservationHistory()
    known_gaps = history.retained_gaps | set(prior.get("observation_gaps", [])) | unread_checkpoints
    unidentified_gap = history.gaps == [] or prior.get("observation_gaps") == []
    history.overflow |= prior.get("observation_gap_overflow") is True
    for _run, state in sorted(
        evidence.values(), key=lambda pair: pair[0]["run_number"], reverse=True
    ):
        saved = state["recovery_frontier"]
        if carried_overflow is None:
            carried_overflow = saved.get("pending_overflow")
        saved_observer = saved.get("accounting_observer")
        if (
            enrollment is not None
            and saved_observer is not None
            and saved_observer["lineage"] != enrollment.lineage
        ):
            terminal = terminal or "prior enrolled observation uses another ledger lineage"
        history.read_metadata_frontier(saved)
        known_gaps.update(saved.get("observation_gaps", []))
        unidentified_gap |= saved.get("observation_gaps") == []
        history.overflow |= saved.get("observation_gap_overflow") is True
    if carried_overflow is not None or (accounting_requested and len(pending) > MAX_PENDING):
        history.overflow = True
        terminal = terminal or "prior pending writer identities exceeded their bound"
    if history.overflow:
        known_gaps.update(history.gaps or [])
        terminal = terminal or "prior observation gap identities exceeded their bound"
    try:
        api.check_deadline()
    except core.ProofDeadline as error:
        transient = transient or str(error)
    complete_interval = (
        verified_interval if not (terminal or transient or pending or unread_checkpoints) else None
    )
    if complete_interval is not None:
        history.cover_metadata_interval(complete_interval, created)
        # The time range only proves enumeration. Clear exact IDs separately
        # where this sequence authenticated a checkpoint or a guarded skip.
        known_gaps -= settled_checkpoints | settled_skips
    if history.metadata_since is not None or complete_interval is None:
        known_gaps.update(history.gaps or [])
    history.record_gaps(
        known_gaps,
        incomplete=bool(known_gaps)
        or history.metadata_since is not None
        or (complete_interval is None and unidentified_gap),
    )
    if history.metadata_since is not None or history.gaps:
        transient = transient or "protected writer proof leaves unresolved observation history"
    if verified_interval is None:
        transient = transient or "protected writer proof lacks a fresh exact interval"
    fence = terminal or transient
    if (
        accounting_result is not None
        and enrollment is not None
        and admitted
        and checkpoint is not None
        and complete_interval is not None
        and fence is None
        and not any(cutover.denials.values())
        and observations is not None
        and not history.unidentified_gap
        and history.gaps is None
        and history.unavailable is None
        and history.metadata_since is None
        and not history.overflow
        and recovery.immutable_service_source(checkpoint) == implementation
    ):
        try:
            writer = _predecessor_scope(api, cutover, current, implementation, branch)
            checkpoint_scope = _predecessor_scope(api, cutover, checkpoint, implementation, branch)
            api.check_deadline()
        except (core.EligibilityError, recovery.RecoveryRefused) as error:
            fence = str(error)
        else:
            if slots.get(writer.slot) == writer:
                accounting_result(
                    VerifiedPredecessorInterval(
                        writer,
                        checkpoint_scope,
                        checkpoint["run_number"],
                        complete_interval,
                        enrollment.cutover,
                        enrollment.generation,
                        enrollment.lineage,
                    )
                )
    # The disconnected participant can settle accounting and retain proof of
    # the exact interval. Only the existing effect path can authorize a sender.
    if accounting_requested:
        fence = fence or "scoped predecessor accounting is observation-only"
    authority = (
        verified_interval is not None and checkpoint is not None and fence is None and not pending
    )
    can_effect = (
        authority
        and admitted
        and checkpoint is not None
        and recovery.immutable_service_source(checkpoint) == implementation
    )
    retained_anchor = prior.get("predecessor_run_id") if checkpoint is None else checkpoint["id"]
    frontier = {
        "protocol": 1,
        "floor": floor.isoformat(),
        "service_created_at": created.isoformat(),
        "authority": authority,
        "fence": fence,
        "pending": [],
        "predecessor_run_id": retained_anchor,
        "cutover": previous_record if previous_record is not None else cutover.identity,
        "cutover_terminal": terminal is not None,
        "observation_only": not can_effect,
    }
    if enrollment is not None:
        frontier["accounting_observer"] = {
            "generation": enrollment.generation,
            "lineage": enrollment.lineage,
        }
    if accounting_requested:
        restored = (prior, *(state["recovery_frontier"] for _, state in evidence.values()))
        if any(saved.get("cutover_refused") is True for saved in restored):
            frontier["cutover_refused"] = True
        inherited_legacy = next(
            (saved["legacy_fence"] for saved in restored if saved.get("legacy_fence") is not None),
            None,
        )
        if inherited_legacy is not None:
            frontier["legacy_fence"] = inherited_legacy
    history.write_gaps(frontier)
    if carried_overflow is not None:
        frontier["pending_overflow"] = carried_overflow
    if accounting_requested or carried_overflow is not None:
        bound_accounting_pending(frontier, pending)
    else:
        frontier["pending"] = [
            {"run_id": run, "run_attempt": attempt} for run, attempt in sorted(pending)
        ]
    return recovery.ServiceContext(
        selected,
        frontier,
        created,
        current["id"],
        current["run_attempt"],
        can_effect,
        can_effect,
        checkpoint,
    )
