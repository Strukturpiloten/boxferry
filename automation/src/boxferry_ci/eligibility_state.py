"""Validate decoded eligibility artifacts against verified run provenance."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

WORKFLOW_PATH = ".github/workflows/dependency-eligibility.yml"
BOXFERRY_REPOSITORY = "Strukturpiloten/boxferry"
ADMISSION_RECEIPT_CONTEXT = "admission_receipt_context"
ADMISSION_CONTEXT_PREFIX = "boxferry admission v2/"
HISTORICAL_REPORT = "independently-evaluated-historical-hint"
NATIVE_OBSERVATION_ROOT = "native_observation_root"
NATIVE_OBSERVATION_INTERRUPTED = "native_observation_interrupted"
NATIVE_OBSERVATION_DEFERRED = "native_observation_deferred"
MAX_OBSERVATION_GAPS = 100
MAX_PENDING = 100
SHA = re.compile(r"[0-9a-f]{40}\Z")
NATIVE_RETAINED_PREPARATION_LOCATOR = "native_retained_preparation_locator"
SCOPED_RETAINED_OBSERVATION = "scoped_retained_observation"


class EligibilityError(ValueError):
    """Unavailable or inconsistent authoritative eligibility evidence."""


def revision(value: object) -> str:
    """Require a complete immutable Git object identifier."""
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise EligibilityError("authoritative metadata has an invalid commit revision")
    return value


def utc(value: object) -> datetime:
    """Parse timezone-bearing persisted evidence, never a local wall-clock date."""
    if not isinstance(value, str):
        raise EligibilityError("persisted time must be an RFC3339 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise EligibilityError("persisted time is malformed") from error
    if parsed.tzinfo is None:
        raise EligibilityError("persisted time has no timezone")
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class MetadataCoverage:
    """The inclusive interval enumerated by an authenticated metadata read."""

    since: datetime
    through: datetime

    def covers(self, since: datetime, through: datetime) -> bool:
        return self.since <= since <= through <= self.through

    @classmethod
    def from_frontier(cls, frontier: dict[str, Any]) -> MetadataCoverage | None:
        if "observation_metadata_coverage" not in frontier:
            return None
        value = frontier["observation_metadata_coverage"]
        if not isinstance(value, dict) or set(value) != {"since", "through"}:
            raise EligibilityError("trusted metadata coverage is malformed")
        since, through = utc(value["since"]), utc(value["through"])
        if not since <= through <= utc(frontier["service_created_at"]):
            raise EligibilityError("trusted metadata coverage is outside its observation")
        return cls(since, through)


def scheduled_cursor(value: object) -> str | None:
    """Read an opaque scheduling hint without invalidating the trusted checkpoint."""
    if isinstance(value, str) and re.fullmatch(r"[!-~]{1,512}", value):
        return value
    return None


@dataclass
class ScheduledScan:
    """Keep optional scheduling hints separate from authenticated policy evidence."""

    number: int
    after: str | None
    backup: tuple[str | None, int] = (None, 0)
    refusals: int = 0
    ordinary_next: bool = False

    @classmethod
    def restore(cls, state: dict[str, Any]) -> ScheduledScan:
        number = state.get("scan_cursor", 0)
        after = scheduled_cursor(state.get("scan_after")) if number else None
        scan = cls(number, after, ordinary_next=state.get("scan_ordinary_next") is True)
        saved = state.get("scan_recovery")
        if after is None or not isinstance(saved, dict):
            return scan
        count = saved.get("refusals")
        if type(count) is int and 0 <= count <= 2:
            scan.refusals = count
        backup_number, value = saved.get("number"), saved.get("after")
        backup = scheduled_cursor(value)
        if (
            type(backup_number) is int
            and 0 < backup_number < number
            and backup is not None
            and backup != after
        ):
            scan.backup = backup, backup_number
        return scan

    @property
    def position(self) -> tuple[str | None, int]:
        if self.refusals == 2:
            return self.backup
        return self.after, self.number if self.after else 0

    def refused(self, *, invalid_cursor: bool = False) -> None:
        if self.refusals == 2:
            self.wrap()  # The overlap was unusable too. Start a new rotation.
        elif self.after is not None:
            self.refusals = 2 if invalid_cursor else self.refusals + 1

    def advance(self, cursor: str, number: int, previous: tuple[str | None, int]) -> None:
        self.after, self.number, self.backup, self.refusals = cursor, number, previous, 0

    def wrap(self) -> None:
        self.after, self.backup, self.refusals = None, (None, 0), 0

    def checkpoint(self) -> dict[str, Any]:
        return {
            "scan_cursor": self.number,
            "scan_after": self.after,
            "scan_recovery": {
                "after": self.backup[0],
                "number": self.backup[1],
                "refusals": self.refusals,
            },
            "scan_ordinary_next": self.ordinary_next,
        }


def accounting_digest(value: object) -> bool:
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def bound_accounting_pending(frontier: dict[str, Any], pending: set[tuple[int, int]]) -> None:
    """Keep exact pairs within the state cap and retain a denial for any omitted pairs."""
    pairs = sorted(pending)
    frontier["pending"] = [
        {"run_id": run, "run_attempt": attempt} for run, attempt in pairs[:MAX_PENDING]
    ]
    if len(pairs) <= MAX_PENDING:
        return
    inventory = "\n".join(f"{run}/{attempt}" for run, attempt in pairs).encode()
    frontier.setdefault(
        "pending_overflow",
        {"count": len(pairs), "sha256": hashlib.sha256(inventory).hexdigest()},
    )
    omitted = {run for run, _ in pairs[MAX_PENDING:]}
    gaps = set(frontier.get("observation_gaps", []))
    frontier["observation_gaps"] = (sorted(omitted) + sorted(gaps - omitted))[:MAX_OBSERVATION_GAPS]
    frontier["observation_gap_overflow"] = True
    frontier["cutover_terminal"] = True
    frontier["authority"] = False
    frontier["observation_only"] = True


def ordinary_status_name(implementation: str, pull_request: int) -> str:
    return f"Dependency eligibility / ordinary {revision(implementation)} PR {pull_request}"


def admission_status_name(implementation: str, scope: str, pull_request: object = None) -> str:
    authority = revision(implementation)
    if scope == "merge_group" and pull_request is None:
        return f"{ADMISSION_CONTEXT_PREFIX}queue/{authority}"
    if scope == "pull_request" and type(pull_request) is int and 0 < pull_request < 2**31:
        return f"{ADMISSION_CONTEXT_PREFIX}pr/{authority}/{pull_request}"
    raise EligibilityError("BoxFerry admission context has an invalid receipt role or PR")


def admission_report_context(report: dict[str, Any]) -> str | None:
    if ADMISSION_RECEIPT_CONTEXT not in report:
        return None
    name = report[ADMISSION_RECEIPT_CONTEXT]
    if (
        not isinstance(name, str)
        or not name.startswith(ADMISSION_CONTEXT_PREFIX)
        or report.keys() & {"ordinary_receipt_context", "fresh_binding"}
        or (
            report.keys() & {"evidence_kind", "protected_queue_required"}
            and (
                report.get("scope") != "pull_request"
                or report.get("evidence_kind") != HISTORICAL_REPORT
                or report.get("protected_queue_required") is not True
            )
        )
    ):
        raise EligibilityError("BoxFerry admission receipt has ambiguous evidence roles")
    return name


def scoped_report_digest(report: dict[str, Any]) -> str:
    try:
        wire = json.dumps([report], sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise EligibilityError("invalid scoped retained history report") from error
    return hashlib.sha256(wire.encode()).hexdigest()


def _observation_record(value: object, keys: str) -> dict[str, Any]:
    if not isinstance(value, dict) or type(value) is not dict or set(value) != set(keys.split()):
        raise EligibilityError("invalid scoped retained observation record")
    return value


def _observation_id(value: object) -> bool:
    return type(value) is int and 0 < value < 10**20


def _observation_hash(value: object, length: int) -> bool:
    return (
        type(value) is str
        and len(value) == length
        and value != "0" * length
        and re.fullmatch(r"[a-f0-9]+", value) is not None
    )


def decode_scoped_observation(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate inert S/R data entirely within the admitted reader's closure."""
    raw = _observation_record(
        payload.get(SCOPED_RETAINED_OBSERVATION),
        "stage binding publisher observed_at preparation report",
    )
    bound = _observation_record(
        raw["binding"],
        "birth target record cutover generation lineage history "
        "original_attempt pr_identity protection",
    )
    birth = _observation_record(
        bound["birth"], "repository repository_id pr node ref head base tested run attempt"
    )
    publisher = _observation_record(
        raw["publisher"],
        "repository repository_id workflow workflow_id caller_sha implementation run attempt",
    )
    frontier = payload.get("recovery_frontier")
    instant = utc(raw["observed_at"])
    if not (
        type(raw["stage"]) is str
        and raw["stage"] in ("preparation", "historical")
        and type(frontier) is dict
        and frontier.get("authority") is False
        and frontier.get("observation_only") is True
        and birth["repository"]
        == publisher["repository"]
        == payload.get("repository")
        == BOXFERRY_REPOSITORY
        and all(_observation_id(birth[key]) for key in ("repository_id", "pr", "run", "attempt"))
        and all(
            _observation_id(publisher[key])
            for key in ("repository_id", "workflow_id", "run", "attempt")
        )
        and publisher["repository_id"] == birth["repository_id"]
        and publisher["workflow"] == WORKFLOW_PATH
        and birth["pr"] < 2**31
        and publisher["run"] > birth["run"]
        and publisher["run"] == payload.get("run_id")
        and birth["attempt"] == publisher["attempt"] == payload.get("run_attempt") == 1
        and publisher["implementation"] == payload.get("implementation_revision")
        and _observation_hash(publisher["implementation"], 40)
        and publisher["caller_sha"] == bound["target"]
        and bound["target"] not in (birth["head"], birth["base"], birth["tested"])
        and _observation_hash(bound["target"], 40)
        and all(_observation_hash(birth[key], 40) for key in ("tested", "base", "head"))
        and all(_observation_hash(bound[key], 64) for key in bound.keys() - {"target", "birth"})
        and type(birth["node"]) is str
        and re.fullmatch(r"[A-Za-z0-9_=-]{1,128}", birth["node"])
        and type(birth["ref"]) is str
        and re.fullmatch(r"[A-Za-z0-9._/-]{1,255}", birth["ref"])
        and raw["observed_at"] == instant.isoformat()
        and instant == utc(payload.get("observed_at"))
    ):
        raise EligibilityError("invalid scoped retained observation binding")
    reports = payload.get("reports")
    if raw["stage"] == "preparation":
        if raw["preparation"] is not None or raw["report"] is not None or reports != {}:
            raise EligibilityError("invalid scoped retained preparation role")
        return raw
    report = reports.get(birth["tested"]) if isinstance(reports, dict) else None
    if not (
        isinstance(reports, dict)
        and len(reports) == 1
        and isinstance(report, dict)
        and _observation_hash(raw["preparation"], 64)
        and _observation_hash(raw["report"], 64)
        and raw["report"] == scoped_report_digest(report)
        and report.get("status") == "pass"
        and report.get("scope") == "pull_request"
        and type(report.get("pull_request")) is int
        and report["pull_request"] == birth["pr"]
        and report.get("candidate_sha") == birth["tested"]
        and report.get("base_sha") == birth["base"]
        and report.get("source_head_sha") == birth["head"]
        and report.get("evidence_kind") == HISTORICAL_REPORT
        and report.get("protected_queue_required") is True
        and admission_report_context(report)
        == admission_status_name(publisher["implementation"], "pull_request", birth["pr"])
    ):
        raise EligibilityError("invalid scoped retained historical role")
    return raw


def decode_native_retained_locator(payload: dict[str, Any]) -> dict[str, Any] | None:
    """A carried locator can point to S, but cannot itself establish S or R."""
    if NATIVE_RETAINED_PREPARATION_LOCATOR not in payload:
        return None
    raw = _observation_record(
        payload[NATIVE_RETAINED_PREPARATION_LOCATOR],
        "implementation run attempt pr original target",
    )
    if not (
        payload.get("repository") == BOXFERRY_REPOSITORY
        and _observation_hash(raw["implementation"], 40)
        and raw["implementation"] == payload.get("implementation_revision")
        and _observation_hash(raw["target"], 40)
        and all(_observation_id(raw[key]) for key in ("run", "attempt", "pr", "original"))
        and type(payload.get("run_id")) is int
        and raw["attempt"] == 1
        and raw["pr"] < 2**31
        and raw["original"] < raw["run"] <= payload["run_id"]
    ):
        raise EligibilityError("invalid native retained preparation locator")
    if raw["run"] == payload["run_id"]:
        observation = decode_scoped_observation(payload)
        binding = observation["binding"]
        if observation["stage"] != "preparation" or (raw["pr"], raw["original"], raw["target"]) != (
            binding["birth"]["pr"],
            binding["birth"]["run"],
            binding["target"],
        ):
            raise EligibilityError("native retained locator does not bind this preparation")
    return raw


def validate_state(
    value: dict[str, Any],
    *,
    repository: str,
    run_id: int,
    implementation: str,
    now: datetime,
) -> dict[str, Any]:
    """Validate persisted provenance and all first-seen times before their reuse."""
    if (
        type(value.get("schema")) is not int
        or value.get("schema") != 1
        or value.get("repository") != repository
        or value.get("run_id") != run_id
        or value.get("implementation_revision") != implementation
        or value.get("workflow_path") != WORKFLOW_PATH
    ):
        raise EligibilityError("trusted artifact provenance does not match the verified run")
    if "run_attempt" in value and (
        type(value["run_attempt"]) is not int or value["run_attempt"] < 1
    ):
        raise EligibilityError("trusted service artifact has an invalid run attempt")
    native_markers = value.keys() & {
        NATIVE_OBSERVATION_ROOT,
        NATIVE_OBSERVATION_INTERRUPTED,
        NATIVE_OBSERVATION_DEFERRED,
    }
    if native_markers:
        root = value[next(iter(native_markers))]
        frontier = value.get("recovery_frontier")
        if (
            len(native_markers) != 1
            or repository != BOXFERRY_REPOSITORY
            or (NATIVE_OBSERVATION_INTERRUPTED not in value and value.get("run_attempt") != 1)
            or not isinstance(root, str)
            or not re.fullmatch(r"[0-9a-f]{64}", root)
            or not isinstance(frontier, dict)
            or frontier.get("observation_only") is not True
            or frontier.get("authority") is not False
        ):
            raise EligibilityError("native observation root is invalid for this checkpoint")
    observed = utc(value.get("observed_at"))
    if observed > now:
        raise EligibilityError("trusted artifact observation is in the future")
    dependency = value.get("dependency_state")
    if (
        not isinstance(dependency, dict)
        or type(dependency.get("schema_version")) is not int
        or dependency.get("schema_version") != 1
    ):
        raise EligibilityError("trusted dependency state schema is invalid")
    first_seen = dependency.get("first_seen")
    if not isinstance(first_seen, dict) or len(first_seen) > 4096:
        raise EligibilityError("trusted first-seen state exceeds its bounds")
    for key, instant in first_seen.items():
        if not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key):
            raise EligibilityError("trusted first-seen key is not an immutable artifact identity")
        if utc(instant) > observed:
            raise EligibilityError("trusted first-seen time is later than its observation")
    if not isinstance(value.get("reports"), dict) or len(value["reports"]) > 100:
        raise EligibilityError("trusted candidate reports are malformed")
    for head, report in value["reports"].items():
        if isinstance(report, dict) and (name := admission_report_context(report)) is not None:
            scope, number = report.get("scope"), report.get("pull_request")
            if (
                repository != BOXFERRY_REPOSITORY
                or scope not in ("pull_request", "merge_group")
                or type(number) is not int
                or not 0 < number < 2**31
                or report.get("candidate_sha") != revision(head)
                or name
                != admission_status_name(
                    implementation, scope, number if scope == "pull_request" else None
                )
            ):
                raise EligibilityError("BoxFerry admission receipt does not match its exact role")
            revision(report.get("base_sha"))
            revision(report.get("source_head_sha"))
        if isinstance(report, dict) and "ordinary_receipt_context" in report:
            number = report.get("pull_request")
            if (
                type(number) is not int
                or number < 1
                or report.get("scope") != "pull_request"
                or report.get("candidate_sha") != revision(head)
                or report["ordinary_receipt_context"]
                != ordinary_status_name(implementation, number)
            ):
                raise EligibilityError("ordinary receipt does not match its protected PR context")
        if isinstance(report, dict) and "fresh_binding" in report:
            from .fresh_binding import validate_descriptor

            binding = validate_descriptor(report["fresh_binding"], now=observed)
            if (
                binding["candidate_sha"] != head
                or binding["repository"] != repository
                or binding["service_implementation_sha"] != implementation
                or any(
                    report.get(key) != binding[key]
                    for key in ("candidate_sha", "base_sha", "source_head_sha", "pull_request")
                )
                or report.get("scope") != "pull_request"
            ):
                raise EligibilityError("fresh report and exact binding descriptor disagree")
    for metadata_key in ("deferred_candidates", "no_action_candidates"):
        items = value.get(metadata_key, [])
        if not isinstance(items, list) or len(items) > 1:
            raise EligibilityError("trusted noncandidate metadata exceeds its bound")
        for item in items:
            if (
                not isinstance(item, dict)
                or type(item.get("pull_request")) is not int
                or item["pull_request"] < 1
                or type(item.get("source_run_id")) is not int
                or item["source_run_id"] < 1
                or not isinstance(item.get("reason"), str)
                or not isinstance(item.get("next_action"), str)
            ):
                raise EligibilityError("trusted noncandidate metadata is malformed")
            revision(item.get("source_head_sha"))
            if "queue_movement" in item:
                movement = item["queue_movement"]
                if (
                    metadata_key != "deferred_candidates"
                    or not isinstance(movement, dict)
                    or set(movement)
                    != {
                        "kind",
                        "stage",
                        "target_branch",
                        "before_sha",
                        "after_sha",
                        "tested_sha",
                        "source_run_attempt",
                    }
                    or movement.get("kind") != "queue-target-moved"
                    or movement.get("stage") != "queue-current"
                    or not isinstance(movement.get("target_branch"), str)
                    or not 1 <= len(movement["target_branch"]) <= 512
                    or movement["target_branch"].startswith("/")
                    or any(char in movement["target_branch"] for char in "\r\n\0")
                    or type(movement.get("source_run_attempt")) is not int
                    or movement["source_run_attempt"] < 1
                ):
                    raise EligibilityError("trusted queue movement metadata is malformed")
                for key in ("before_sha", "after_sha", "tested_sha"):
                    revision(movement[key])
                if movement["before_sha"] == movement["after_sha"]:
                    raise EligibilityError("trusted queue movement has no changed target")
    cursor = value.get("scan_cursor", 0)
    if type(cursor) is not int or cursor < 0:
        raise EligibilityError("trusted scheduled scan cursor is malformed")
    reruns = value.get("reruns")
    if not isinstance(reruns, dict) or len(reruns) > 4096:
        raise EligibilityError("trusted rerun ledger is malformed")
    for key, run in reruns.items():
        revision(key)
        if type(run) is not int or run < 1:
            raise EligibilityError("trusted rerun ledger has an invalid run identifier")
    subjects = value.get("ordinary_subjects", {})
    if not isinstance(subjects, dict) or len(subjects) > 4096:
        raise EligibilityError("trusted ordinary retry subject ledger is malformed")
    spent_runs = set(reruns.values())
    if any(
        not isinstance(key, str)
        or re.fullmatch(r"[0-9a-f]{64}", key) is None
        or type(run) is not int
        or run not in spent_runs
        for key, run in subjects.items()
    ):
        raise EligibilityError("ordinary retry subject does not bind a spent run")
    frontier = value.get("recovery_frontier")
    if frontier is not None:
        if (
            not isinstance(frontier, dict)
            or type(frontier.get("protocol")) is not int
            or frontier["protocol"] != 1
            or type(frontier.get("authority")) is not bool
            or not (frontier.get("fence") is None or isinstance(frontier["fence"], str))
            or len(frontier.get("fence") or "") > 2000
            or not isinstance(frontier.get("pending", []), list)
            or len(frontier.get("pending", [])) > MAX_PENDING
        ):
            raise EligibilityError("trusted recovery frontier is malformed")
        utc(frontier.get("service_created_at"))
        for flag in ("cutover_refused", "cutover_terminal", "observation_only"):
            if flag in frontier and type(frontier[flag]) is not bool:
                raise EligibilityError("trusted recovery frontier has a malformed writer flag")
        if "observation_gaps" in frontier:
            gaps = frontier["observation_gaps"]
            if (
                not isinstance(gaps, list)
                or len(gaps) > MAX_OBSERVATION_GAPS
                or any(type(identifier) is not int or identifier < 1 for identifier in gaps)
                or len(set(gaps)) != len(gaps)
                or frontier.get("observation_only") is not True
                or frontier["authority"] is not False
            ):
                raise EligibilityError("trusted prior observation gaps are malformed")
        MetadataCoverage.from_frontier(frontier)
        if "observation_metadata_since" in frontier:
            if "observation_gaps" not in frontier or utc(
                frontier["observation_metadata_since"]
            ) > utc(frontier["service_created_at"]):
                raise EligibilityError("trusted prior observation interval is malformed")
        if "observation_metadata_through" in frontier and (
            "observation_metadata_since" not in frontier
            or not utc(frontier["service_created_at"])
            < utc(frontier["observation_metadata_through"])
            <= observed
        ):
            raise EligibilityError("trusted prior observation interval has an invalid end")
        if "observation_gap_overflow" in frontier and (
            frontier["observation_gap_overflow"] is not True or "observation_gaps" not in frontier
        ):
            raise EligibilityError("trusted prior observation overflow is malformed")
        proof = frontier.get("cutover")
        if proof is not None and (
            not isinstance(proof, str) or re.fullmatch(r"[a-f0-9]{64}", proof) is None
        ):
            raise EligibilityError("trusted recovery frontier has a malformed cutover digest")
        observer = frontier.get("accounting_observer")
        if "accounting_observer" in frontier and (
            type(observer) is not dict
            or set(observer) != {"generation", "lineage"}
            or any(not accounting_digest(value) for value in observer.values())
            or not accounting_digest(proof)
            or frontier.get("observation_only") is not True
            or frontier["authority"] is not False
        ):
            raise EligibilityError("trusted enrolled observation provenance is malformed")
        overflow = frontier.get("pending_overflow")
        if "pending_overflow" in frontier and (
            type(overflow) is not dict
            or set(overflow) != {"count", "sha256"}
            or type(overflow["count"]) is not int
            or not MAX_PENDING < overflow["count"] <= 10_000
            or not accounting_digest(overflow["sha256"])
            or frontier.get("observation_gap_overflow") is not True
            or frontier.get("cutover_terminal") is not True
            or frontier.get("observation_only") is not True
            or frontier["authority"] is not False
        ):
            raise EligibilityError("trusted pending overflow denial is malformed")
        legacy_fence = frontier.get("legacy_fence")
        if legacy_fence is not None and (
            not isinstance(legacy_fence, str) or len(legacy_fence) > 2000
        ):
            raise EligibilityError("trusted recovery frontier has a malformed legacy fence")
        if frontier.get("floor") is not None:
            utc(frontier["floor"])
        elif frontier["authority"]:
            raise EligibilityError("trusted recovery frontier has no immutable effect floor")
        predecessor = frontier.get("predecessor_run_id")
        if predecessor is not None and (type(predecessor) is not int or predecessor < 1):
            raise EligibilityError("trusted recovery frontier predecessor is malformed")
        for pending in frontier.get("pending", []):
            if not isinstance(pending, dict) or any(
                type(pending.get(key)) is not int or pending[key] < 1
                for key in ("run_id", "run_attempt")
            ):
                raise EligibilityError("trusted recovery frontier attempt fence is malformed")
    recoveries = value.get("recoveries", {})
    if not isinstance(recoveries, dict) or len(recoveries) > 4096:
        raise EligibilityError("trusted recovery reservation ledger is malformed")
    for key, entry in recoveries.items():
        if (
            not isinstance(key, str)
            or re.fullmatch(r"[0-9a-f]{64}", key) is None
            or not isinstance(entry, dict)
            or entry.get("phase") not in ("prepared", "attempted", "uncertain", "suspended")
            or entry.get("kind")
            not in ("retained-graph", "handoff", "native-legacy-handoff", "retained-original")
            or (
                "pull_request" in entry
                and (type(entry["pull_request"]) is not int or entry["pull_request"] < 1)
            )
            or type(entry.get("original_run_id")) is not int
            or entry["original_run_id"] < 1
            or type(entry.get("original_attempt")) is not int
            or entry["original_attempt"] < 1
            or type(entry.get("prepared_service_run")) is not int
            or entry["prepared_service_run"] < 1
        ):
            raise EligibilityError("trusted recovery reservation has invalid bindings")
        for binding_name in ("source_head_sha", "authority"):
            revision(entry.get(binding_name))
        if entry["kind"] == "retained-original" and (
            not isinstance(entry.get("original_identity_sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", entry["original_identity_sha256"]) is None
        ):
            raise EligibilityError("retained-original reservation lacks exact PR identity")
        if entry["kind"] == "native-legacy-handoff":
            revision(entry.get("merge_base_sha"))
            if (
                not isinstance(entry.get("transition_fingerprint"), str)
                or re.fullmatch(r"[0-9a-f]{64}", entry["transition_fingerprint"]) is None
                or "hinted_candidate_sha" in entry
                or "hinted_base_sha" in entry
            ):
                raise EligibilityError("native handoff reservation has invalid current-only proof")
        else:
            for binding_name in ("hinted_candidate_sha", "hinted_base_sha"):
                revision(entry.get(binding_name))
        if utc(entry.get("prepared_at")) > observed:
            raise EligibilityError("trusted recovery reservation is from the future")
    if SCOPED_RETAINED_OBSERVATION in value:
        decode_scoped_observation(value)
    return value
