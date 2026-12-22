"""Protected policy and historical exclusion for one prospective ordinary native retry.

Only trusted scheduled code may use this module. The owner attestation is an
independent scoped observation of effective grant enforcement; a signed commit,
visible provider settings or a run's token context cannot supply it by themselves.
This module only reads evidence. It does not activate the route, debit or send.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from dataclasses import field as dataclass_field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from . import eligibility as core
from . import recovery
from . import retry_native_lineage as lineage
from . import retry_subject as subject
from .recovery import _NATIVE_OBSERVATION_PATH, unique_object

if TYPE_CHECKING:
    from .recovery import NativeObservationCheckpoint
    from .retry_accounting import Writer
    from .retry_prefix import Epoch

PATH = "automation/data/retry-native-policy.json"
PREPARE = ".github/workflows/dependency-retry-prepare.yml"
REPO = "Strukturpiloten/boxferry"
REPO_ID = 1318220645
CI = 324427239
C = 406525455
TOPIC = "renovate/cargo-lock-file-maintenance"
ANCHOR = "7b6f78d46f4867ac19ba71e6b53f38b80759fff5d6360291d982f3e536312be6"
# Canonical JSON commitments to the full 1769 successor inventory and its
# separate exact-attempt source assessment. Neither commits current grants.
HISTORY_FRAGMENT_SHA256 = "9373eb645c1324ebfa39850ebf6284c637386cdd7a634fd031ca3ccca8807d00"
HISTORY_ASSESSMENTS_SHA256 = "c9c43f390356969abf5aeb03799ea7219697f1d7b0fa0ee0273c22b3d49519a7"
# This separate reviewed artifact never enters a publisher or receipt predicate.
_SOURCE_EFFECT_SLOT = "gap:49848205612"
_SOURCE_EFFECT_SHA256 = "cadb6e0e5cf3db58417900244a5110e7ce9b6fd6434558a26f91097335488bbe"
_FIXED_EFFECTS = {"failed-jobs": "direct", "rebase-label": "labels", "head-ref": "refs"}

_LEGACY_FAILED_JOB_READER = "322024da130587ba14ea9f7eb499e5f41a07e43d"
_OLD_DIRECT_CUTOFFS = {
    "prehistory:run:42414619543:1": "2026-11-07T21:10:56Z",
    "prehistory:run:42482580493:1": "2026-11-08T12:56:41Z",
    "prehistory:run:45768472490:1": "2026-11-26T06:28:50Z",
}
# Commitments to the exact anchored row and source-reviewed numeric label sink.
# These only bound direct labels, leaving accepted delivery and ref custody open.
_OLD_LABEL_SCOPES = {
    "prehistory:run:42414619543:1": (
        "2fc4d74634b8ff1cda7d856f47cc4c4c90483488411b10825e14ed854195da7a"
    ),
    "prehistory:run:42482580493:1": (
        "ec16dd4eb4bab5703e8c946d185c6e74a6e28f3e8f9d0438a39bf2e5f9624913"
    ),
    "prehistory:run:45768472490:1": (
        "43a322cb9393b156ba1b69b10f321fd6458eb0f805edcdf190d31204534743ff"
    ),
}
# These are the sealed evidence commitments and full domains, not evidence
# that any interval was observed or any actor was confined.
_AGGREGATE_DOMAINS = {
    "prehistory:interval:1": (
        "0d9cb360b3aa2f640df56a83d8d8c343e5e1198f6e48591ec15f21ae0e790045",
        ("before", "2026-12-14T01:29:06Z"),
    ),
    "prehistory:interval:2": (
        "ee2cdeab52799ed6c6d114c6cd9ac2fea30c633b4e684206ec1192d872c8f24a",
        ("inclusive", "2026-12-14T01:29:06Z", "2026-12-17T10:11:10Z"),
    ),
    "prehistory:interval:3": (
        "f443b7487da2adb13b102addb81f49916e827270dccba60a89e7a48927e407d9",
        ("after-or-delayed", "2026-12-17T10:11:10Z"),
    ),
    "prehistory:other-actor:1": (
        "b5a11a62b2dfd0b949ae62b3a709b61ab5c9d55403fb5e3d3b377ba19a183665",
        ("renovate-app", lineage.RENOVATE_APP),
    ),
    "prehistory:other-actor:2": (
        "cf13d7a53cb0e40c5fff80b90f0833d56e5029749f3bb61d38f051d63c46b197",
        ("alternate-callers-and-credential-issuers",),
    ),
}
_AGGREGATE_EFFECTS = ("direct", "labels", "refs", "downstream")
UNATTRIBUTED = (1709, 1747, 1748, 1754, 1756, 1763, 1766)
MAX_RECORD = 128 * 1024
POLICY_COLD_REQUESTS = 3
HISTORY_REQUESTS = 5
PENDING_CALLBACK_REQUESTS = 1
TOPIC_LINEAGE_REQUESTS = lineage.MAX_REQUESTS
MAX_LIST = 50
WRITER_PAGE = 100
MAX_WRITER_PAGES = 10
# Filtered workflow-run queries have a 1,000-result provider ceiling. A
# saturated inventory cannot distinguish an exact count from truncation.
_MAX_WRITERS = MAX_WRITER_PAGES * WRITER_PAGE - 1
MAX_WRITER_BASES = 10
_PREACTIVATION_CHECKPOINT_ORDINAL = 1769
_PREACTIVATION_CHECKPOINT_RUN = 50590256585
_PREACTIVATION_CHECKPOINT_CREATED = "2026-12-20T06:17:03Z"
_MAX_PREACTIVATION_BRIDGE = 600
_MAX_PREACTIVATION_BRIDGE_SOURCES = 16
_PREACTIVATION_DENY = "preparation-rerun-label-ref-outbound-denied"
_CALLBACK_GROUP = "dependency-eligibility-strukturpiloten/boxferry"
_CALLBACK_KIND = "same-group-pending-replacement-v2"
_HISTORICAL_CALLBACK_KIND = "historical-pending-replacement-v1"
# P is already paid by read_native_policy. Price the remaining signed
# revisions including the pre-activation parent, plus a live main ref read.
WRITER_SOURCE_REQUESTS = 2 * MAX_WRITER_BASES + 1
_APPROVAL_PATH = "automation/data/retry-native-approval.json"
_EPOCH_PATH = "automation/data/retry-prefix-epoch.json"
_RETAINED_POLICY_PATH = ".github/dependency-native-retained-policy.json"
_STAGED_RETAINED_POLICY_PATH = ".github/dependency-native-retained-policy.staged.json"
_WRITER_ROOTS = frozenset({_APPROVAL_PATH, _EPOCH_PATH})
_WRITER_CONTROLS = _WRITER_ROOTS | {
    _NATIVE_OBSERVATION_PATH,
    PATH,
    _RETAINED_POLICY_PATH,
    _STAGED_RETAINED_POLICY_PATH,
    ".github/renovate.json",
    ".github/dependency-eligibility-cutover.json",
    ".github/dependency-retry-accounting.json",
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
    "scripts/shared-validation-policy.json",
}
MAX_BASES = 12


class Refused(subject.Refused):
    """The native policy has no affirmative history or issuer proof."""


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise Refused(reason)


def _digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    ).hexdigest()


def _object(value: object, fields: str) -> dict[str, Any]:
    _require(type(value) is dict and set(value) == set(fields.split()), "noncanonical policy row")
    assert isinstance(value, dict)
    return value


def _hash(value: object, size: int = 64) -> str:
    _require(subject._sha(value, size), "noncanonical protected digest")
    assert isinstance(value, str)
    return value


def _time(value: object) -> datetime:
    _require(type(value) is str and value.endswith("Z"), "noncanonical protected timestamp")
    assert isinstance(value, str)
    try:
        return datetime.fromisoformat(value)
    except ValueError as error:
        raise Refused("invalid protected timestamp") from error


def _utc_key(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _positive(value: object) -> int:
    _require(subject._id(value), "noncanonical provider identity")
    assert isinstance(value, int)
    return value


def _decode(raw: bytes) -> dict[str, Any]:
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_RECORD, "invalid protected record size")
    try:
        row = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as error:
        raise Refused("malformed protected record") from error
    _require(type(row) is dict, "protected record is not an object")
    return row


@dataclass(frozen=True, slots=True)
class PolicyApproval:
    """Supplied by an independently reviewed protected root, never by opening or dispatch data.

    Roots can pin the owner evidence and source inventory in advance. The record
    digest is optional when protected signed main itself selects the exact record.
    No field requires the record to contain its own base, tree or blob identity.
    """

    owner_evidence_sha256: str
    source_inventory_sha256: str
    record_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class _WriterRevision:
    sha: str
    parent: str
    controls: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class _BridgeEdge:
    run: int
    caller: str
    reader: str
    event: str
    attempt_digest: str


@dataclass(frozen=True, slots=True)
class _ScheduledExecution:
    run: int
    ordinal: int
    job: int
    created_at: datetime
    executed_at: datetime
    completed_at: datetime
    read_at: datetime
    attempt_digest: str


@dataclass(frozen=True, slots=True)
class _PendingReplacement:
    pending_at: datetime
    terminal_read_at: datetime
    terminal_evidence_through: datetime
    after: _ScheduledExecution
    checkpoint: str
    scheduled_publisher: str | None = None


@dataclass(frozen=True, slots=True)
class _Preactivation:
    created_at: datetime
    run: int
    attempt_digest: str
    bridge_slots: frozenset[str]
    bridge_runs: frozenset[int]
    same_second: tuple[_BridgeEdge, ...]
    commitment: str
    callback: _PendingReplacement | None = None


@dataclass(frozen=True, slots=True)
class ProtectedNativePolicy:
    opening: subject.NativePolicy
    record: str
    owner_evidence: str
    source_inventory: str
    expires: datetime
    consumer_job: str
    listener_first_ordinal: int
    preparation_workflow: int
    issuer_inventory: str
    restrictions: tuple[subject.Restriction, ...]
    history_slots: frozenset[str]
    fixed_targets: frozenset[subject.Alias]
    writer_source: tuple[dict[str, Any], dict[str, Any]] | None = dataclass_field(
        default=None, compare=False, repr=False
    )
    preactivation: _Preactivation | None = None
    topic_controls: lineage.TopicControls | None = None
    epoch: dict[str, Any] | None = None
    retained_admin_bypass_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class WitnessedHistory:
    """Exact same-visit inputs from the stock ordinary and opening qualifiers.

    `writer` and `consumer_job` are the authenticated Actions job and not a
    service caller's claim. `restrictions` carries the stock checkpoint's known
    and unknown denials. Missing checkpoint authentication must refuse upstream.
    """

    writer: Writer
    consumer_job: str
    original_attempt: str
    restrictions: tuple[subject.Restriction, ...]
    unresolved_slots: frozenset[str]
    topic_checkpoint: dict[str, Any] | None = None
    observation_blob: str | None = None
    observation_checkpoint: NativeObservationCheckpoint | None = None


@dataclass(frozen=True, slots=True)
class NativePolicyProof:
    facts: subject.VerifiedSubject
    commitment: str
    excluded: tuple[str, ...]
    expires: datetime
    writer_depth: int


def _aliases(rows: object) -> frozenset[subject.Alias]:
    _require(type(rows) is list and len(rows) <= 16, "invalid fixed-target aliases")
    assert isinstance(rows, list)
    aliases: set[subject.Alias] = set()
    for row in rows:
        _require(type(row) is list and len(row) == 2, "malformed fixed-target alias")
        kind, value = row
        try:
            aliases.add(subject.Alias(subject.AliasKind(kind), value))
        except (ValueError, TypeError) as error:
            raise Refused("unsupported fixed-target alias") from error
    _require(len(aliases) == len(rows), "ambiguous fixed-target aliases")
    # The stock verifier treats multiple aliases as a union, never as an intersection.
    return frozenset(aliases)


def _ref_aliases(ref: object) -> set[subject.Alias]:
    _require(type(ref) is str and not ref.startswith("refs/"), "require a short fixed head ref")
    assert isinstance(ref, str)
    return {
        subject.Alias(subject.AliasKind.REF, ref),
        subject.Alias(subject.AliasKind.REF, f"refs/heads/{ref}"),
    }


def _tested_aliases(sha: object) -> set[subject.Alias]:
    value = _hash(sha, 40)
    return {
        subject.Alias(subject.AliasKind.HEAD, value),
        subject.Alias(subject.AliasKind.TESTED, value),
    }


def _fixed_graph(target: dict[str, Any]) -> set[subject.Alias]:
    graph = _object(
        target,
        "effect evidence event run attempt pr node ref head base tested live_tested queues",
    )
    _require(
        type(graph["attempt"]) is int
        and graph["attempt"] == 1
        and graph["event"] in ("pull_request", "merge_group"),
        "fixed retry target lacks an exact original event and first attempt",
    )
    original = subject.Subject(
        REPO,
        REPO_ID,
        _positive(graph["pr"]),
        graph["node"],
        graph["ref"],
        _hash(graph["head"], 40),
        _hash(graph["base"], 40),
        _hash(graph["tested"], 40),
        _positive(graph["run"]),
        1,
    )
    # Bind the PR, node and ref as original evidence. A fixed failed-jobs
    # endpoint cannot address a new PR head via its former mutable ref or label.
    _ref_aliases(original.ref)
    subject.Alias(subject.AliasKind.NODE, original.node)
    aliases = {
        subject.Alias(subject.AliasKind.RUN, str(original.run)),
        *_tested_aliases(original.head),
        *_tested_aliases(original.tested),
    }
    live, queues = graph["live_tested"], graph["queues"]
    _require(
        type(live) is list
        and len(live) <= 3
        and all(subject._sha(sha) for sha in live)
        and len(set(live)) == len(live)
        and type(queues) is list
        and len(queues) <= 3,
        "fixed retry target has incomplete or excessive tested or queue scopes",
    )
    for sha in live:
        aliases.update(_tested_aliases(sha))
    queue_tested: set[str] = set()
    queue_tests_by_base: dict[str, str] = {}
    for queue in queues:
        item = _object(queue, "base tested")
        base, tested = _hash(item["base"], 40), _hash(item["tested"], 40)
        _require(
            base not in queue_tests_by_base and tested not in queue_tested,
            "fixed retry target has an ambiguous queue scope",
        )
        queue_tests_by_base[base] = tested
        queue_tested.add(tested)
        aliases.update(_ref_aliases(f"gh-readonly-queue/main/pr-{original.pr}-{base}"))
        aliases.update(_tested_aliases(tested))
    _require(
        graph["event"] != "merge_group"
        or queue_tests_by_base.get(original.base) == original.tested,
        "fixed queue retry target lacks the original base and tested association",
    )
    return aliases


def _fixed_targets(
    value: object, *, direct: bool = False
) -> tuple[frozenset[subject.Alias], frozenset[str]]:
    _require(
        type(value) is list and 0 < len(value) <= 16, "fixed scope lacks bounded target evidence"
    )
    assert isinstance(value, list)
    aliases: set[subject.Alias] = set()
    effects: set[str] = set()
    for target in value:
        _require(type(target) is dict, "malformed fixed target evidence")
        assert isinstance(target, dict)
        selector = target.get("effect")
        _require(
            type(selector) is str
            and selector in _FIXED_EFFECTS
            and (not direct or selector == "failed-jobs"),
            "unclassified fixed target effect",
        )
        _hash(target.get("evidence"))
        if selector == "failed-jobs":
            aliases.update(_fixed_graph(target))
        elif selector == "rebase-label":
            label = _object(target, "effect evidence pr node")
            aliases.add(subject.Alias(subject.AliasKind.PR, str(_positive(label["pr"]))))
            aliases.add(subject.Alias(subject.AliasKind.NODE, label["node"]))
        else:
            aliases.update(_ref_aliases(_object(target, "effect evidence ref")["ref"]))
        effects.add(_FIXED_EFFECTS[selector])
    _require(len(aliases) <= 16, "fixed target aliases exceed the reviewed representation bound")
    return frozenset(aliases), frozenset(effects)


def _review_empty_effect(
    effect: str, selected: dict[str, Any], row: dict[str, Any], publishers: dict[str, Any]
) -> None:
    scope = _object(selected, "selector issuer evidence")
    issuer = scope["issuer"]
    entry = publishers.get(issuer) if type(issuer) is str else None
    _require(
        entry is not None
        and entry["selector"] in {"fixed-target", "no-rerun"}
        and (row["issuer"] is None or row["issuer"] == issuer)
        and row["source"] == entry["source"]
        and row["caller"] in entry["callers"]
        and type(row["workflow"]) is int
        and row["workflow"] == entry["workflow"]
        and subject._id(row["run"])
        and subject._id(row["attempt"])
        and effect in entry["no_effects"],
        "empty historical effect lacks an exact known caller and reviewed issuer scope",
    )
    assert entry is not None
    reviewed = entry["no_effects"][effect]
    _require(
        (row["run"], row["attempt"], _hash(scope["evidence"]))
        == (reviewed["run"], reviewed["attempt"], reviewed["evidence"]),
        "empty historical effect lacks an exact reviewed operation witness",
    )


def _review_1528(value: object, row: dict[str, Any] | None) -> None:
    assessment = _object(
        value, "schema slot history_evidence effects source_proof clocks provenance"
    )
    _require(
        _digest(assessment) == _SOURCE_EFFECT_SHA256
        and row is not None
        and row["issuer"] is None
        and row["outcome"] == "unresolved"
        and row["aliases"] == []
        and row["evidence"] == assessment["history_evidence"]
        and (row["run"], row["attempt"], row["workflow"], row["caller"], row["source"])
        == (
            49848205612,
            1,
            C,
            "27be1fa6d3a4a37acc1557cec100f0d6dd8980a5",
            "a2b0a4b79ef890076a7868a3eca30ed2cf5d7dff",
        ),
        "exact 1528 source-effect assessment or its anchored row changed",
    )


def _restriction_rows(
    key: str,
    kind: subject.RestrictionKind,
    aliases: frozenset[subject.Alias],
    issuer: str | None = None,
) -> tuple[subject.Restriction, ...]:
    ordered = sorted(aliases, key=lambda alias: (alias.kind.value, alias.value))
    capacity = len(subject.AliasKind)
    if len(ordered) <= capacity:
        return (subject.Restriction(key, kind, aliases, issuer),)
    return tuple(
        subject.Restriction(
            _digest((key, index)), kind, frozenset(ordered[index : index + capacity]), issuer
        )
        for index in range(0, len(ordered), capacity)
    )


def _exact_assessment(row: dict[str, Any], assessments: dict[str, Any]) -> bool:
    name = row["issuer"]
    if not isinstance(name, str) or name not in assessments:
        return False
    entry = assessments[name]
    return (
        (row["source"], row["workflow"]) == (entry["source"], entry["workflow"])
        and row["caller"] in entry["callers"]
        and f"{row['run']}:{row['attempt']}" in entry["attempt_scopes"]
        and subject._id(row["run"])
        and subject._id(row["attempt"])
    )


def _domain_rows(
    slot: str,
    row: dict[str, Any],
    domain: dict[str, Any],
    publishers: dict[str, Any],
    inventory: str,
    starts: datetime,
    *,
    observed_incapable: bool = False,
) -> tuple[subject.Restriction, ...]:
    # The cutoff bounds direct CI. Only a separate exact review can also
    # bind its fixed numeric PR label. Ref and downstream effects stay separate.
    cutoff = _OLD_DIRECT_CUTOFFS.get(slot)
    if cutoff is not None:
        _require("direct" not in domain, "reviewed old direct identity cannot be replaced")
        direct_is_old = _time(cutoff) <= starts
    else:
        direct_is_old = False
    result = []
    for effect in ("direct", "labels", "refs"):
        if effect == "direct" and direct_is_old:
            continue
        selected = domain.get(effect)
        _require(effect not in domain or selected is not None, "historical domain is null")
        if observed_incapable and effect in ("direct", "labels"):
            _require(selected is None, "1528 source effect cannot be reassigned")
            continue
        if type(selected) is dict and selected.get("selector") == "no-effect":
            _review_empty_effect(effect, selected, row, publishers)
            continue
        kind = subject.RestrictionKind.DENIAL
        aliases: frozenset[subject.Alias] = frozenset()
        if (
            effect == "labels"
            and type(selected) is dict
            and selected.get("selector") == "numeric-pr-label-cutoff"
        ):
            scope = _object(selected, "selector cutoff evidence")
            _require(
                cutoff is not None
                and scope["cutoff"] == cutoff
                and _digest((slot, row, scope)) == _OLD_LABEL_SCOPES.get(slot),
                "historical numeric PR label cutoff lacks its exact reviewed source scope",
            )
            # starts becomes the protected routing_since. Both routes authenticate
            # the numeric PR birth strictly after it, including any prior topic PR.
            if _time(cutoff) <= starts:
                continue
        elif effect == "direct" and selected is not None:
            _require(type(selected) is dict, "malformed historical direct domain")
            if selected.get("selector") == "legacy-failed-job":
                selectors = _object(selected, "selector issuers")["issuers"]
                _require(
                    type(selectors) is list
                    and 0 < len(selectors) <= 16
                    and all(
                        type(name) is str
                        and name in publishers
                        and publishers[name]["selector"] == "legacy-failed-job"
                        for name in selectors
                    )
                    and selectors == sorted({str(name) for name in selectors}),
                    "historical selector domain lacks exact audited issuer coverage",
                )
                kind = subject.RestrictionKind.AUDITED_LEGACY
            else:
                fixed = _object(selected, "selector targets")
                _require(fixed["selector"] == "fixed-run", "invalid fixed historical selector")
                aliases, _ = _fixed_targets(fixed["targets"], direct=True)
        elif effect != "direct" and selected is not None:
            aliases = _aliases(selected)
            expected = subject.AliasKind.PR if effect == "labels" else subject.AliasKind.REF
            _require(
                aliases and all(alias.kind is expected for alias in aliases),
                "historical mutable scope has the wrong identity domain",
            )
            if effect == "refs":
                refs = {alias.value for alias in aliases}
                short = {ref for ref in refs if not ref.startswith("refs/")}
                _require(
                    bool(short) and refs == short | {f"refs/heads/{ref}" for ref in short},
                    "historical mutable ref scope must bind both canonical spellings",
                )
        result.extend(
            _restriction_rows(
                _digest(("native-history-domain", slot, row, domain, effect)),
                kind,
                aliases,
                inventory if kind is subject.RestrictionKind.AUDITED_LEGACY else None,
            )
        )
    return tuple(result)


type _AggregateCapabilities = dict[tuple[int, str, str, str, str], dict[str, bool]]


def _aggregate_scopes_overlap(left: str, right: str) -> bool:
    # Only the two anchored time partitions can establish disjointness.
    # Delayed delivery can cross a date boundary, and actor domains can span it.
    first, second = sorted(_AGGREGATE_DOMAINS[slot][1] for slot in (left, right))
    match first, second:
        case ("before", upper), ("inclusive", lower, _):
            return _time(upper) > _time(lower)
    return True


def _aggregate_rows(
    slot: str,
    row: dict[str, Any],
    review: dict[str, Any],
    publishers: dict[str, Any],
    inventory: str,
    capabilities: _AggregateCapabilities,
) -> tuple[subject.Restriction, ...]:
    # The protected review attests complete membership and custody for the
    # whole sealed domain, including effects accepted late or delivered downstream.
    approved = _object(review, "history_evidence review aggregate")
    domain = _object(approved["aggregate"], "scope issuers effects")
    expected = _AGGREGATE_DOMAINS.get(slot)
    _require(
        expected is not None
        and approved["history_evidence"] == row["evidence"] == expected[0]
        and domain["scope"] == list(expected[1])
        and all(
            row[name] is None
            for name in ("issuer", "source", "caller", "workflow", "run", "attempt")
        ),
        "aggregate assessment lacks the exact anchored slot and whole domain",
    )
    _hash(approved["review"])
    issuers, effects = domain["issuers"], domain["effects"]
    _require(
        type(issuers) is dict
        and 0 < len(issuers) <= 16
        and issuers.keys() <= publishers.keys()
        and type(effects) is dict
        and effects.keys() == issuers.keys(),
        "aggregate issuer coverage is missing or incomplete",
    )
    assert expected is not None
    aliases: set[subject.Alias] = set()
    audited = False
    for name, binding in sorted(issuers.items()):
        member = _object(binding, "source enforcement endpoints")
        issuer = publishers[name]
        _require(
            (member["source"], member["enforcement"]) == (issuer["source"], issuer["enforcement"])
            and issuer["selector"] != "scheduled-c"
            and (
                expected[1][0] != "renovate-app"
                or issuer["principal"] == subject.NATIVE_RENOVATE_ID
            ),
            "aggregate issuer source, custody or actor does not match the reviewed inventory",
        )
        membership = _object(member["endpoints"], " ".join(_AGGREGATE_EFFECTS))
        by_effect = _object(effects[name], " ".join(_AGGREGATE_EFFECTS))
        for effect in _AGGREGATE_EFFECTS:
            covered = _object(by_effect[effect], "custody routes")
            _hash(covered["custody"])
            endpoints, routes = membership[effect], covered["routes"]
            _require(
                type(endpoints) is list
                and len(endpoints) <= 8
                and type(routes) is dict
                and endpoints == sorted(_hash(endpoint) for endpoint in routes),
                "aggregate endpoint coverage is missing or incomplete",
            )
            for endpoint, item in routes.items():
                selector = item.get("selector") if type(item) is dict else None
                fields = (
                    "selector evidence targets"
                    if selector == "fixed-target"
                    else "selector evidence"
                )
                witness = _object(item, fields)
                _hash(witness["evidence"])
                if selector == "fixed-target":
                    fixed, target_effects = _fixed_targets(witness["targets"])
                    _require(
                        effect == "downstream" or target_effects == {effect},
                        "aggregate fixed target belongs to another effect domain",
                    )
                    aliases.update(fixed)
                elif selector == "legacy-failed-job":
                    _require(
                        effect == "direct" and issuer["selector"] == "legacy-failed-job",
                        "aggregate late selector lacks exact audited issuer coverage",
                    )
                    audited = True
                else:
                    _require(selector == "no-effect", "aggregate effect is unproved")
                identity = (
                    issuer["principal"],
                    issuer["source"],
                    issuer["enforcement"],
                    endpoint,
                    effect,
                )
                prior = capabilities.setdefault(identity, {})
                capable = selector != "no-effect"
                _require(
                    all(
                        known == capable or not _aggregate_scopes_overlap(slot, other)
                        for other, known in prior.items()
                    ),
                    "aggregate endpoint capability conflicts across overlapping reviews",
                )
                prior[slot] = capable
    result = ()
    key = _digest(("native-history-aggregate", slot, row, review))
    if aliases:
        result = _restriction_rows(key, subject.RestrictionKind.DENIAL, frozenset(aliases))
    if audited:
        result += (
            subject.Restriction(
                _digest((key, "direct")),
                subject.RestrictionKind.AUDITED_LEGACY,
                frozenset(),
                inventory,
            ),
        )
    return result


def _inherited(
    value: object,
    publishers: dict[str, Any],
    inventory: str,
    anchor: str,
    starts: datetime,
    *,
    assessments: object = None,
    domains: object = None,
    source_effect: object = None,
) -> tuple[subject.Restriction, ...]:
    try:
        raw = base64.b64decode(anchor, validate=True)
    except (ValueError, TypeError) as error:
        raise Refused("invalid checkpoint anchor") from error
    _require(hashlib.sha256(raw).hexdigest() == ANCHOR, "historical checkpoint anchor changed")
    state = _decode(raw)
    frontier = state["recovery_frontier"]
    required = {f"gap:{run}" for run in frontier["observation_gaps"]}
    required.update(f"pending:{row['run_id']}:{row['run_attempt']}" for row in frontier["pending"])
    required.update(f"unattributed:{slot}" for slot in UNATTRIBUTED)
    _require(
        type(value) is dict and required <= value.keys() and len(value) < subject.MAX_RESTRICTIONS,
        "historical slots were omitted or exceed the bounded catalog",
    )
    _require(
        _digest({"anchor": anchor, "history": value}) == HISTORY_FRAGMENT_SHA256,
        "complete independently reviewed historical fragment changed",
    )
    assert isinstance(value, dict)
    if assessments is None:
        assessments = {}
    else:
        _require(
            type(assessments) is dict and _digest(assessments) == HISTORY_ASSESSMENTS_SHA256,
            "independently reviewed historical attempt assessments changed",
        )
    effect_slots: frozenset[str] = frozenset()
    if source_effect is not None:
        _review_1528(source_effect, value.get(_SOURCE_EFFECT_SLOT))
        effect_slots = frozenset({_SOURCE_EFFECT_SLOT})
    if domains is None:
        domains = {}
    _require(
        type(domains) is dict
        and domains.keys()
        <= value.keys() & (_AGGREGATE_DOMAINS.keys() | _OLD_DIRECT_CUTOFFS.keys() | effect_slots),
        "historical domain review names an unknown or contradictory slot",
    )
    assert isinstance(domains, dict) and isinstance(assessments, dict)
    capabilities: _AggregateCapabilities = {}
    restrictions = []
    for slot, raw_row in sorted(value.items()):
        row = _object(raw_row, "issuer source caller workflow run attempt evidence outcome aliases")
        _hash(row["evidence"])
        aliases = _aliases(row["aliases"])
        outcome = row["outcome"]
        _require(outcome in ("unresolved", "spent", "shared-cap"), "unknown historical outcome")
        issuer = publishers.get(row["issuer"]) if type(row["issuer"]) is str else None
        exact = (
            issuer is not None
            and row["source"] == issuer["source"]
            and row["workflow"] == issuer["workflow"]
            and row["caller"] in issuer["callers"]
            and subject._id(row["run"])
            and subject._id(row["attempt"])
        )
        parts = slot.split(":")
        if parts[0] == "gap":
            _require(
                len(parts) == 2 and (row["run"] is None or str(row["run"]) == parts[1]),
                "historical gap evidence is bound to another run",
            )
        elif parts[0] == "pending":
            _require(
                len(parts) == 3
                and (row["run"] is None or str(row["run"]) == parts[1])
                and (row["attempt"] is None or str(row["attempt"]) == parts[2]),
                "historical pending evidence is bound to another attempt",
            )
        if outcome == "unresolved" and _exact_assessment(row, assessments):
            _require(not aliases, "source-incapable history cannot assert a target override")
            continue
        if slot in domains or slot in _OLD_DIRECT_CUTOFFS or slot in effect_slots:
            _require(
                outcome == "unresolved" and not aliases,
                "domain review cannot narrow a spent or already bounded slot",
            )
            review = {}
            if slot in domains:
                review = domains[slot]
                if type(review) is dict and "aggregate" in review:
                    restrictions.extend(
                        _aggregate_rows(slot, row, review, publishers, inventory, capabilities)
                    )
                    continue
                if slot in _AGGREGATE_DOMAINS:
                    _require(
                        row["run"] is not None,
                        "aggregate history needs complete issuer and effect coverage",
                    )
                _require(
                    type(review) is dict
                    and {"history_evidence", "review"}
                    <= review.keys()
                    <= {"history_evidence", "review", "direct", "labels", "refs"}
                    and review["history_evidence"] == row["evidence"],
                    "historical domain assessment lacks the exact anchored row",
                )
                _hash(review["review"])
            restrictions.extend(
                _domain_rows(
                    slot,
                    row,
                    review,
                    publishers,
                    inventory,
                    starts,
                    observed_incapable=slot in effect_slots,
                )
            )
            continue
        if slot == "prehistory:shared-cap:legacy-unresolved":
            # The pinned row documents the shared target aliases already covered
            # by the underlying effect denials and stock spent ledgers. It has
            # no distinct repository-wide allowance to debit.
            _require(
                outcome == "shared-cap" and not aliases,
                "historical shared-cap summary changed scope",
            )
            continue
        kind = subject.RestrictionKind.DENIAL
        if outcome == "shared-cap":
            kind = subject.RestrictionKind.SHARED_CAP
        elif outcome == "unresolved" and exact and issuer["selector"] == "legacy-failed-job":
            kind = subject.RestrictionKind.AUDITED_LEGACY
        elif outcome == "unresolved":
            if not (
                exact and issuer["selector"] == "fixed-target" and aliases == issuer["aliases"]
            ):
                aliases = frozenset()
        restrictions.extend(
            _restriction_rows(
                _digest(("native-history-slot", slot, row)),
                kind,
                aliases,
                inventory if kind is subject.RestrictionKind.AUDITED_LEGACY else None,
            )
        )
    aliases_362 = _aliases(
        [
            ["pr", "362"],
            ["node", "PR_kwDOTpJzZc8AAAABFabPyA"],
            ["run", "50283160025"],
            ["head", "fac021f97c718da8e60d2e4767b9c421c3bca07c"],
            ["tested", "aa7e888425b808a339a8ddf01135326e82852e7a"],
            ["ref", "renovate/lock-file-maintenance"],
            ["ref", "refs/heads/renovate/lock-file-maintenance"],
        ]
    )
    restrictions.extend(
        _restriction_rows(
            _digest(("native-original-denial", 362)), subject.RestrictionKind.DENIAL, aliases_362
        )
    )
    return tuple(restrictions)


def _writer_slot_keys(run: int, ordinal: int) -> set[str]:
    return {f"gap:{run}", f"pending:{run}:1", f"unattributed:{ordinal}"}


def _preactivation(
    value: object, consumer: dict[str, Any], starts: datetime, caller: str, reader: str
) -> _Preactivation:
    fields = "run created_at attempt_digest denial_scope denial_evidence bridge"
    if type(value) is dict and "callback" in value:
        fields += " callback"
    row = _object(value, fields)
    run = _positive(row["run"])
    created = _time(row["created_at"])
    first = _positive(consumer["first_ordinal"])
    bridge_count = first - (_PREACTIVATION_CHECKPOINT_ORDINAL + 1)
    _require(
        row["denial_scope"] == _PREACTIVATION_DENY
        and run != _PREACTIVATION_CHECKPOINT_RUN
        and _utc_key(created) == row["created_at"]
        and _time(_PREACTIVATION_CHECKPOINT_CREATED) < created < starts
        and 0 <= bridge_count <= _MAX_PREACTIVATION_BRIDGE,
        "preactivation bridge is unbounded or outside its protected scope",
    )
    _hash(row["denial_evidence"])
    slots, runs, same_second = _preactivation_bridge(row["bridge"], bridge_count, run, created)
    witness = row.get("callback")
    if type(witness) is dict and witness.get("kind") == _HISTORICAL_CALLBACK_KIND:
        callback = _historical_callback(row, consumer, caller, reader, starts)
    else:
        callback = (
            _callback_replacement(row, first, caller, reader, starts, runs)
            if "callback" in row
            else None
        )
    return _Preactivation(
        created, run, _hash(row["attempt_digest"]), slots, runs, same_second, _digest(row), callback
    )


def _callback_replacement(
    anchor: dict[str, Any],
    first: int,
    caller: str,
    reader: str,
    starts: datetime,
    bridge_runs: frozenset[int],
) -> _PendingReplacement:
    # Approval of the exact enclosing record binds each typed reviewed
    # statement. One reviewed artifact may support several statements.
    row = _object(
        anchor["callback"],
        "kind group job pending_at replaced_at terminal_read_at pending_evidence "
        "replacement_evidence before after checkpoint",
    )
    _require(
        (row["kind"], row["group"]) == (_CALLBACK_KIND, _CALLBACK_GROUP),
        "unknown preactivation callback witness or concurrency group",
    )
    job = _positive(row["job"])
    _hash(row["pending_evidence"])
    _hash(row["replacement_evidence"])
    before = _scheduled_execution(row["before"], caller, reader)
    after = _scheduled_execution(row["after"], caller, reader)
    _require(
        len({job, before.job, after.job}) == 3,
        "preactivation callback schedule and cancelled listener jobs must be distinct",
    )
    pending, replaced, terminal = (
        _callback_time(row[name]) for name in ("pending_at", "replaced_at", "terminal_read_at")
    )
    _require(
        _time(anchor["created_at"]) <= pending < replaced < terminal < starts
        and before.executed_at < pending
        and before.read_at < starts
        and replaced < after.executed_at
        and after.read_at < starts,
        "preactivation callback observations are out of order",
    )

    bridge = _object(anchor["bridge"], "sources manifest_sha256 rows")
    index = before.ordinal - (_PREACTIVATION_CHECKPOINT_ORDINAL + 1)
    _require(
        0 <= index < len(bridge["rows"]),
        "preactivation callback has no preceding schedule in the protected bridge",
    )
    # The complete bridge was validated before this lookup. Use a digest of
    # the exact successful C/1 execution, not a supplied terminal-state digest.
    run, source, event, created, digest = bridge["rows"][index]
    _require(
        (run, event, created, digest)
        == (before.run, "schedule", _utc_key(before.created_at), before.attempt_digest)
        and (bridge["sources"][source]["caller"], bridge["sources"][source]["reader"])
        == (caller, reader),
        "preactivation callback preceding schedule disagrees with the protected bridge",
    )
    _require(
        first < after.ordinal < first + _MAX_WRITERS
        and after.run not in bridge_runs | {anchor["run"]},
        "preactivation callback has an ambiguous later schedule",
    )
    return _PendingReplacement(
        pending,
        terminal,
        max(terminal, before.read_at, after.read_at),
        after,
        _hash(row["checkpoint"]),
    )


def _historical_sources(
    value: object,
    bridge: dict[str, Any],
    caller: str,
    reader: str,
    caller_blob: str,
    denial_evidence: str,
) -> None:
    # Each source decision is independently reviewed under exact record approval.
    # An object ID alone proves neither signature nor confinement.
    _require(
        type(value) is list and 0 < len(value) <= _MAX_PREACTIVATION_BRIDGE_SOURCES,
        "historical callback lacks a bounded reviewed source chain",
    )
    assert isinstance(value, list)
    chain: dict[str, tuple[int, str, str]] = {}
    parent = None
    for position, item in enumerate(value):
        source = _object(
            item, "caller parent tree caller_blob reader reader_tree verification denial_evidence"
        )
        sha = _hash(source["caller"], 40)
        previous = _hash(source["parent"], 40)
        _require(
            sha != previous and sha not in chain and (parent is None or previous == parent),
            "historical callback source chain has a missing or repeated first parent",
        )
        for field in ("tree", "caller_blob", "reader_tree"):
            _hash(source[field], 40)
        _hash(source["verification"])
        chain[sha] = (position, _hash(source["reader"], 40), _hash(source["denial_evidence"]))
        parent = sha
    _require(
        value[0]["parent"] not in chain
        and (parent, value[-1]["reader"], value[-1]["caller_blob"], value[-1]["denial_evidence"])
        == (caller, reader, caller_blob, denial_evidence),
        "historical callback source chain does not end at the exact inactive caller",
    )
    positions = []
    for source in bridge["sources"]:
        audited = chain.get(source["caller"])
        _require(
            audited is not None and audited[1:] == (source["reader"], source["denial_evidence"]),
            "historical callback bridge source lacks the exact independent source review",
        )
        assert audited is not None
        positions.append(audited[0])
    rows = [positions[row[1]] for row in bridge["rows"]]
    _require(
        rows[0] == 0 and rows == sorted(rows),
        "historical callback bridge writer source rolled back or omits its starting source",
    )


def _historical_attempt(
    value: object, edge: list[Any], ordinal: int, caller: str, reader: str
) -> tuple[datetime, datetime]:
    row = _object(
        value,
        "ordinal run suite actor triggering_actor pulls created_at updated_at terminal_evidence",
    )
    created, updated = (_callback_time(row[name]) for name in ("created_at", "updated_at"))
    _hash(row["terminal_evidence"])
    pulls = row["pulls"]
    _require(
        type(pulls) is list and len(pulls) <= MAX_LIST,
        "historical cancelled callback PR associations are not exact and bounded",
    )
    assert isinstance(pulls, list)
    numbers = [_positive(pr) for pr in pulls]
    _require(
        numbers == sorted(set(numbers)), "historical cancelled callback PR associations repeated"
    )
    identity = {
        "id": _positive(row["run"]),
        "run_number": _positive(row["ordinal"]),
        "run_attempt": 1,
        "check_suite_id": _positive(row["suite"]),
        "path": core.WORKFLOW_PATH,
        "head_sha": caller,
        "event": "workflow_run",
        "status": "completed",
        "conclusion": "cancelled",
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    digest = recovery.rehearsal_digest(
        identity, reader, [_positive(row["actor"]), _positive(row["triggering_actor"])], numbers
    )
    _require(
        identity["run_number"] == ordinal
        and created <= updated
        and (identity["id"], "workflow_run", row["created_at"], digest)
        == (edge[0], edge[2], edge[3], edge[4]),
        "historical cancelled attempt disagrees with the exact protected bridge row",
    )
    return created, updated


def _historical_callback(
    anchor: dict[str, Any], consumer: dict[str, Any], caller: str, reader: str, starts: datetime
) -> _PendingReplacement:
    row = _object(
        anchor["callback"],
        "kind group job pending_at replaced_at terminal_read_at pending_evidence "
        "replacement_evidence before after checkpoint replacement source_chain "
        "scope scheduled_publisher",
    )
    _require(row["group"] == _CALLBACK_GROUP, "unknown historical callback concurrency group")
    cancel_job = _positive(row["job"])
    for field in ("pending_evidence", "replacement_evidence"):
        _hash(row[field])
    bridge = _object(anchor["bridge"], "sources manifest_sha256 rows")
    _require(len(bridge["rows"]) >= 2, "historical callback bridge lacks both witness roles")
    _historical_sources(
        row["source_chain"], bridge, caller, reader, consumer["blob"], anchor["denial_evidence"]
    )
    _require(
        _hash(row["scope"])
        == _digest(
            (
                _HISTORICAL_CALLBACK_KIND,
                REPO_ID,
                TOPIC,
                C,
                core.WORKFLOW_PATH,
                caller,
                reader,
                consumer,
                _utc_key(starts),
                {key: value for key, value in anchor.items() if key != "callback"},
                {key: value for key, value in row.items() if key != "scope"},
            )
        ),
        "historical callback witness is outside its exact protected scope",
    )
    require_ord = "historical callback lacks ordered earlier schedule and cancelled bridge rows"
    lower = _PREACTIVATION_CHECKPOINT_ORDINAL + 1
    before_ordinal = _positive(
        _object(
            row["before"],
            (
                "run ordinal job suite actor triggering_actor created_at executed_at completed_at "
                "terminal_read_at evidence"
            ),
        )["ordinal"]
    )
    cancelled_ordinal = _positive(
        _object(
            row["replacement"],
            (
                "ordinal run suite actor triggering_actor pulls created_at updated_at "
                "terminal_evidence"
            ),
        )["ordinal"]
    )
    first = _positive(consumer["first_ordinal"])
    _require(lower <= before_ordinal < cancelled_ordinal < first, require_ord)
    prior = bridge["rows"][before_ordinal - lower]
    cancelled = bridge["rows"][cancelled_ordinal - lower]
    prior_source, cancel_source = (bridge["sources"][edge[1]] for edge in (prior, cancelled))
    before = _scheduled_execution(row["before"], prior_source["caller"], prior_source["reader"])
    _require(
        (prior[0], prior[2], prior[3], prior[4])
        == (before.run, "schedule", _utc_key(before.created_at), before.attempt_digest),
        "historical callback prior schedule disagrees with its exact protected bridge row",
    )
    created, updated = _historical_attempt(
        row["replacement"],
        cancelled,
        cancelled_ordinal,
        cancel_source["caller"],
        cancel_source["reader"],
    )
    after = _scheduled_execution(row["after"], caller, reader)
    _require(
        (after.run, after.ordinal, _utc_key(after.created_at), after.attempt_digest)
        == (anchor["run"], first, anchor["created_at"], anchor["attempt_digest"])
        and len({cancel_job, before.job, after.job}) == 3,
        "historical callback later schedule is not the distinct exact live anchor",
    )
    pending, replaced, terminal = (
        _callback_time(row[name]) for name in ("pending_at", "replaced_at", "terminal_read_at")
    )
    _require(
        created <= pending < replaced < terminal < starts
        and pending <= updated <= terminal
        and before.completed_at < pending
        and replaced < after.executed_at
        and max(before.read_at, after.read_at) < starts,
        "historical callback observations are out of order or outside the terminal bounds",
    )
    return _PendingReplacement(
        pending,
        terminal,
        max(terminal, before.read_at, after.read_at),
        after,
        _hash(row["checkpoint"]),
        _hash(row["scheduled_publisher"]),
    )


def _callback_time(value: object) -> datetime:
    instant = _time(value)
    _require(_utc_key(instant) == value, "noncanonical callback witness timestamp")
    return instant


def _scheduled_execution(value: object, caller: str, reader: str) -> _ScheduledExecution:
    row = _object(
        value,
        "run ordinal job suite actor triggering_actor created_at executed_at completed_at "
        "terminal_read_at evidence",
    )
    run, ordinal = _positive(row["run"]), _positive(row["ordinal"])
    job = _positive(row["job"])
    _hash(row["evidence"])
    created, executed, completed, terminal = (
        _callback_time(row[name])
        for name in ("created_at", "executed_at", "completed_at", "terminal_read_at")
    )
    _require(
        created <= executed <= completed < terminal,
        "preactivation schedule has unsupported execution or terminal chronology",
    )
    identity = {
        "id": run,
        "run_number": ordinal,
        "run_attempt": 1,
        "check_suite_id": _positive(row["suite"]),
        "path": core.WORKFLOW_PATH,
        "head_sha": caller,
        "event": "schedule",
        "status": "completed",
        "conclusion": "success",
        "created_at": row["created_at"],
        "updated_at": row["completed_at"],
    }
    digest = recovery.rehearsal_digest(
        identity, reader, [_positive(row["actor"]), _positive(row["triggering_actor"])], []
    )
    return _ScheduledExecution(run, ordinal, job, created, executed, completed, terminal, digest)


def _preactivation_bridge(
    value: object, count: int, anchor_run: int, anchor_created: datetime
) -> tuple[frozenset[str], frozenset[int], tuple[_BridgeEdge, ...]]:
    reserved = {anchor_run, _PREACTIVATION_CHECKPOINT_RUN}
    if not count:
        _require(value == [], "preactivation empty bridge must be exact")
        return frozenset(), frozenset({_PREACTIVATION_CHECKPOINT_RUN}), ()
    block = _object(value, "sources manifest_sha256 rows")
    _hash(block["manifest_sha256"])
    sources, rows = block["sources"], block["rows"]
    _require(
        type(sources) is list
        and 0 < len(sources) <= _MAX_PREACTIVATION_BRIDGE_SOURCES
        and type(rows) is list
        and len(rows) == count,
        "preactivation protected bridge is incomplete",
    )
    assert isinstance(sources, list) and isinstance(rows, list)
    verified = []
    for item in sources:
        source = _object(item, "caller reader denial_scope denial_evidence")
        _require(
            source["denial_scope"] == _PREACTIVATION_DENY,
            "preactivation bridge source lacks physical effect denial",
        )
        _hash(source["denial_evidence"])
        verified.append((_hash(source["caller"], 40), _hash(source["reader"], 40)))
    _require(len(set(verified)) == len(verified), "preactivation bridge repeats a source")
    previous = _time(_PREACTIVATION_CHECKPOINT_CREATED)
    run_ids: set[int] = set()
    used_sources: set[int] = set()
    slots: set[str] = set()
    same_second: list[_BridgeEdge] = []
    for ordinal, raw in enumerate(rows, _PREACTIVATION_CHECKPOINT_ORDINAL + 1):
        # The approved evidence manifest contains the full provider observations.
        # Its ordinal-sorted compact index retains every exact run and attempt.
        _require(type(raw) is list and len(raw) == 5, "invalid preactivation bridge index")
        assert isinstance(raw, list)
        raw_run, index, event, timestamp, digest = raw
        run = _positive(raw_run)
        observed = _time(timestamp)
        _require(
            run not in reserved
            and run not in run_ids
            and type(index) is int
            and 0 <= index < len(verified)
            and event in ("schedule", "workflow_run")
            and _utc_key(observed) == timestamp
            and previous <= observed <= anchor_created,
            "preactivation bridge has an unknown or out-of-order writer",
        )
        attempt_digest = _hash(digest)
        if observed == anchor_created:
            caller, reader = verified[index]
            same_second.append(_BridgeEdge(run, caller, reader, event, attempt_digest))
        previous = observed
        run_ids.add(run)
        used_sources.add(index)
        slots.update(_writer_slot_keys(run, ordinal))
    _require(len(used_sources) == len(verified), "preactivation bridge has unused source evidence")
    return (
        frozenset(slots),
        frozenset(run_ids | {_PREACTIVATION_CHECKPOINT_RUN}),
        tuple(same_second),
    )


def _policy(
    raw: bytes, base: str, approval: PolicyApproval, files: dict[str, str]
) -> ProtectedNativePolicy:
    decoded = _decode(raw)
    fields = (
        "schema repository_id topic reader generation route_baseline starts expires protection "
        "caller_digest owner_evidence source_inventory consumer preparation issuers history anchor"
    )
    for optional in (
        "history_assessments",
        "history_domains",
        "history_source_effect",
        "topic_controls",
        "preactivation",
        "epoch",
        "retained_admin_bypass_sha256",
    ):
        if optional in decoded:
            fields += " " + optional
    row = _object(decoded, fields)
    record = hashlib.sha256(raw).hexdigest()
    retained_admin_bypass_sha256 = None
    if "retained_admin_bypass_sha256" in row:
        _require(
            approval.record_sha256 is not None and "epoch" in row,
            "retained administrator review requires exact native approval and epoch",
        )
        retained_admin_bypass_sha256 = _hash(row["retained_admin_bypass_sha256"])
    owner_evidence = _digest({key: value for key, value in row.items() if key != "owner_evidence"})
    _require(
        (row["schema"], row["repository_id"], row["topic"])
        == ("boxferry.native-retry-policy.v1", REPO_ID, TOPIC)
        and row["owner_evidence"] == owner_evidence == _hash(approval.owner_evidence_sha256)
        and row["source_inventory"] == _hash(approval.source_inventory_sha256)
        and (approval.record_sha256 is None or record == _hash(approval.record_sha256)),
        "protected native policy is outside the independently approved scope",
    )
    consumer = _object(row["consumer"], "workflow path blob job first_ordinal protocol")
    prepare = _object(row["preparation"], "workflow path blob job")
    _require(
        (consumer["workflow"], consumer["path"]) == (C, core.WORKFLOW_PATH)
        and prepare["path"] == PREPARE
        and _positive(prepare["workflow"]) not in (CI, C)
        and consumer["protocol"] == "opaque-prefix-only-scheduled-v1"
        and consumer["blob"] == files.get(core.WORKFLOW_PATH)
        and prepare["blob"] == files.get(PREPARE)
        and type(consumer["job"]) is str
        and 0 < len(consumer["job"]) <= 128
        and prepare["job"] == "Dependency retry preparation",
        "protected C/P roles or workflow objects changed",
    )
    starts, expires = _time(row["starts"]), _time(row["expires"])
    _require(starts < expires, "protected owner control window is not finite")
    preactivation = None
    if "preactivation" in row:
        _require(
            approval.record_sha256 is not None,
            "preactivation requires approval of the exact source record",
        )
        preactivation = _preactivation(
            row["preactivation"], consumer, starts, row["route_baseline"], row["reader"]
        )
    issuers = row["issuers"]
    _require(
        type(issuers) is dict and 0 < len(issuers) <= 64, "effective issuer inventory is missing"
    )
    inventory = _digest(issuers)
    parsed = {}
    for name, value in issuers.items():
        fields = "principal source callers workflow selector enforcement"
        selector = value.get("selector") if type(value) is dict else None
        fixed = selector == "fixed-target"
        fields += " targets" if fixed else " aliases"
        if selector in ("fixed-target", "no-rerun") and "no_effects" in value:
            fields += " no_effects"
        entry = _object(value, fields)
        _positive(entry["principal"])
        _hash(entry["source"], 40)
        _hash(entry["enforcement"])
        no_effects = entry.get("no_effects", {})
        if fixed:
            aliases, effects = _fixed_targets(entry["targets"])
        else:
            aliases, effects = _aliases(entry["aliases"]), frozenset()
        _require(
            type(no_effects) is dict
            and no_effects.keys() <= set(_FIXED_EFFECTS.values()) - effects,
            "reviewed empty issuer effect conflicts with its target scope",
        )
        for scope in no_effects.values():
            bound = _object(scope, "run attempt evidence")
            _positive(bound["run"])
            _positive(bound["attempt"])
            _hash(bound["evidence"])
        callers = entry["callers"]
        _require(
            type(callers) is list
            and len(callers) <= 16
            and all(subject._sha(caller) for caller in callers)
            and len(set(callers)) == len(callers),
            "issuer caller inventory is not exact and bounded",
        )
        if entry["selector"] in ("scheduled-c", "legacy-failed-job") or callers:
            _positive(entry["workflow"])
        _require(
            entry["selector"] in ("scheduled-c", "legacy-failed-job", "fixed-target", "no-rerun")
            and bool(aliases) == (entry["selector"] == "fixed-target")
            and (
                entry["selector"] != "legacy-failed-job"
                or entry["source"] == _LEGACY_FAILED_JOB_READER
            ),
            "effective issuer has a generic, overlapping or unclassified grant",
        )
        parsed[name] = {**entry, "aliases": aliases, "no_effects": no_effects}
    scheduled = [entry for entry in parsed.values() if entry["selector"] == "scheduled-c"]
    _require(
        len(scheduled) == 1
        and (scheduled[0]["source"], scheduled[0]["workflow"], scheduled[0]["callers"])
        == (row["reader"], C, []),
        "unique approved scheduled sender is absent",
    )
    opening = subject.NativePolicy(
        base,
        _hash(row["generation"]),
        record,
        _hash(row["route_baseline"], 40),
        starts,
        inventory,
        _hash(row["protection"]),
        _hash(row["caller_digest"]),
        _hash(row["reader"], 40),
    )
    inherited = _inherited(
        row["history"],
        parsed,
        inventory,
        row["anchor"],
        starts,
        assessments=row.get("history_assessments"),
        domains=row.get("history_domains"),
        source_effect=row.get("history_source_effect"),
    )
    active = tuple(
        rule
        for name, entry in sorted(parsed.items())
        if entry["selector"] == "fixed-target"
        for rule in _restriction_rows(
            _digest(("native-fixed-issuer", name, issuers[name])),
            subject.RestrictionKind.DENIAL,
            entry["aliases"],
        )
    )
    # A still-runnable legacy selector is live through the owner window,
    # regardless of how fixed or time-bounded its earlier deliveries were.
    legacy = tuple(
        subject.Restriction(
            _digest(("native-live-legacy-issuer", name, issuers[name])),
            subject.RestrictionKind.AUDITED_LEGACY,
            frozenset(),
            inventory,
        )
        for name, entry in sorted(parsed.items())
        if entry["selector"] == "legacy-failed-job"
    )
    restrictions = inherited + active + legacy
    topic_controls = None
    if "topic_controls" in row:
        try:
            topic_controls = lineage.TopicControls.from_record(
                row["topic_controls"], files.get(lineage.CONFIG_PATH)
            )
        except lineage.Refused as error:
            raise Refused(str(error)) from error
    _require(
        len(restrictions) <= subject.MAX_RESTRICTIONS,
        "authenticated historical restrictions overflow",
    )
    return ProtectedNativePolicy(
        opening,
        record,
        row["owner_evidence"],
        row["source_inventory"],
        expires,
        consumer["job"],
        _positive(consumer["first_ordinal"]),
        prepare["workflow"],
        inventory,
        restrictions,
        frozenset(row["history"]),
        frozenset(alias for item in active for alias in item.aliases),
        preactivation=preactivation,
        topic_controls=topic_controls,
        epoch=row.get("epoch"),
        retained_admin_bypass_sha256=retained_admin_bypass_sha256,
    )


def require_epoch(
    policy: ProtectedNativePolicy,
    tree: dict[str, Any],
    *,
    created_at: datetime,
    now: datetime,
    expected: Epoch | None = None,
) -> Epoch:
    """Join the approved epoch, signed C/P blobs and phase clock without another read."""
    from . import fresh_binding, retry_prepare

    declared = policy.epoch
    _require(type(declared) is dict, "protected owner policy lacks the approved native epoch")
    compact = json.dumps(declared, sort_keys=True, separators=(",", ":")).encode()
    formatted = (json.dumps(declared, sort_keys=True, indent=2) + "\n").encode()
    files, modes = {}, {}
    for item in tree["tree"]:
        path = item["path"]
        if path not in {_EPOCH_PATH, core.WORKFLOW_PATH, PREPARE}:
            continue
        _require(
            path not in files and item["type"] == "blob" and item["mode"] == "100644",
            "protected epoch or workflow is not an exact regular tracked file",
        )
        files[path], modes[path] = item["sha"], item["mode"]
    _require(
        files.get(_EPOCH_PATH) in (core._git_blob_id(compact), core._git_blob_id(formatted)),
        "protected epoch differs from the independently approved native epoch",
    )
    epoch = retry_prepare.parse_epoch(
        compact, REPO_ID, policy.opening.reader, files, modes, now=now
    )
    _require(
        (epoch.consumer.workflow_id, epoch.consumer.job, epoch.preparation.workflow_id)
        == (C, policy.consumer_job, policy.preparation_workflow)
        and epoch.consumer.job == fresh_binding.LISTENER_JOB
        and epoch.opens_at <= created_at <= now < min(epoch.expires_at, policy.expires)
        and (expected is None or expected == epoch),
        "native epoch and owner policy name different C/P registrations or window",
    )
    return epoch


def read_native_policy(
    api: core.GitHub,
    *,
    base: str,
    approval: PolicyApproval | None,
    commit: dict[str, Any] | None = None,
    tree: dict[str, Any] | None = None,
    paid_record: bytes | None = None,
) -> ProtectedNativePolicy:
    """At most three paid requests; supplied raw rows must already be paid by this visit."""
    _require(
        api.repository == REPO and type(approval) is PolicyApproval,
        "protected owner approval is unavailable",
    )
    assert approval is not None
    _hash(base, 40)
    commit = api.get(f"git/commits/{base}") if commit is None else commit
    verification = commit.get("verification")
    _require(
        commit.get("sha") == base
        and type(verification) is dict
        and verification.get("verified") is True
        and verification.get("reason") == "valid",
        "event base is not the exact signed protected commit",
    )
    pointer = _hash(commit.get("tree", {}).get("sha"), 40)
    tree = api.get(f"git/trees/{pointer}?recursive=1") if tree is None else tree
    rows = tree.get("tree")
    _require(
        tree.get("sha") == pointer
        and tree.get("truncated") is False
        and type(rows) is list
        and 0 < len(rows) <= 20_000,
        "protected source inventory is incomplete",
    )
    assert isinstance(rows, list)
    files = {}
    workflows = {}
    for row in rows:
        _require(type(row) is dict and type(row.get("path")) is str, "malformed protected tree row")
        path = row["path"]
        if path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")):
            _require(
                path not in workflows and (row.get("type"), row.get("mode")) == ("blob", "100644"),
                "nonregular or duplicate workflow in complete catalog",
            )
            workflows[path] = _hash(row.get("sha"), 40)
        if path not in {PATH, core.WORKFLOW_PATH, PREPARE, lineage.CONFIG_PATH}:
            continue
        _require(
            path not in files and (row.get("type"), row.get("mode")) == ("blob", "100644"),
            "nonregular or duplicate protected file",
        )
        files[path] = _hash(row.get("sha"), 40)
    _require(
        {PATH, core.WORKFLOW_PATH, PREPARE} <= files.keys()
        and ".github/workflows/ci.yml" in workflows,
        "protected native policy or C/P/CI source is absent",
    )
    _require(
        _digest(workflows) == _hash(approval.source_inventory_sha256),
        "complete protected workflow inventory differs from the independently reviewed source",
    )
    if paid_record is None:
        blob = api.get(f"git/blobs/{files[PATH]}")
        size, content = blob.get("size"), blob.get("content")
        _require(
            type(size) is int
            and 0 < size <= MAX_RECORD
            and type(content) is str
            and len(content) <= 2 * MAX_RECORD
            and blob.get("encoding") == "base64"
            and blob.get("sha") == files[PATH],
            "noncanonical protected record blob",
        )
        assert isinstance(content, str)
        try:
            raw = base64.b64decode(content.replace("\n", ""), validate=True)
        except (ValueError, TypeError) as error:
            raise Refused("invalid policy blob encoding") from error
        _require(len(raw) == size, "protected record byte count changed")
    else:
        raw = paid_record
        _require(type(raw) is bytes and 0 < len(raw) <= MAX_RECORD, "invalid paid policy bytes")
    _require(core._git_blob_id(raw) == files[PATH], "protected record bytes changed")
    selected = _policy(raw, base, approval, files)
    return replace(selected, writer_source=(commit, tree))


# Unfiltered timeline. Unknown events, any queue association (including one
# without a CI run), labels, reopen and head/base changes are all refusals.
def read_pr_timeline(
    api: core.GitHub,
    s: subject.Subject,
    opening: subject.NativeOpening,
    *,
    expected_base: str,
    retained_pr_base: str | None = None,
) -> str:
    """Read the exact PR timeline and return its separately observed PR base."""
    _require(
        api.repository == REPO
        and (s.repository, s.repository_id, s.ref) == (REPO, REPO_ID, TOPIC)
        and (opening.number, opening.node, opening.head, opening.base)
        == (s.pr, s.node, s.head, s.base),
        "timeline is outside the exact protected native subject",
    )
    _hash(expected_base, 40)
    try:
        repo = lineage.timeline_payload(api, s.pr)
    except lineage.Refused as error:
        raise Refused(str(error)) from error
    _require(
        repo.get("ref", {}).get("target", {}).get("oid") == expected_base,
        "native origin no longer has the exact protected main",
    )
    pr = repo.get("pullRequest")
    _require(
        type(pr) is dict
        and (
            pr.get("id"),
            pr.get("number"),
            pr.get("state"),
            pr.get("headRefName"),
            pr.get("headRefOid"),
            pr.get("baseRefName"),
            pr.get("isCrossRepository"),
            pr.get("createdAt"),
        )
        == (
            s.node,
            s.pr,
            "OPEN",
            TOPIC,
            s.head,
            "main",
            False,
            _utc_key(opening.opened_at),
        )
        and (
            pr.get("baseRefOid") == expected_base
            or (retained_pr_base is not None and pr.get("baseRefOid") == retained_pr_base)
        )
        and "mergeQueueEntry" in pr
        and pr["mergeQueueEntry"] is None,
        "native origin moved or has an active queue association",
    )
    assert isinstance(pr, dict)
    commits = pr.get("commits")
    _require(
        type(commits) is dict
        and commits.get("totalCount") == 1
        and commits.get("pageInfo", {}).get("hasNextPage") is False
        and commits.get("nodes")
        == [{"commit": {"oid": s.head, "parents": {"totalCount": 1, "nodes": [{"oid": s.base}]}}}],
        "opening is not the exact sole native head commit on original P",
    )
    timeline = pr.get("timelineItems")
    _require(type(timeline) is dict, "native timeline missing")
    page, nodes = timeline.get("pageInfo"), timeline.get("nodes")
    _require(
        type(page) is dict
        and page.get("hasNextPage") is False
        and page.get("hasPreviousPage") is False
        and type(nodes) is list
        and len(nodes) == timeline.get("totalCount")
        and len(nodes) < 100,
        "native timeline is not exhaustively bounded",
    )
    opened_commits = 0
    for node in nodes:
        _require(type(node) is dict, "noncanonical native timeline event")
        if node.get("__typename") == "PullRequestCommit":
            opened_commits += 1
            _require(
                opened_commits == 1 and node.get("commit") == {"oid": s.head},
                "native timeline contains an additional or wrong opening commit",
            )
        else:
            _require(
                node.get("__typename") in {"IssueComment", "CrossReferencedEvent"},
                "native origin has a label, changed lifecycle, queue or unknown timeline event",
            )
    return _hash(pr["baseRefOid"], 40)


def _page(api: core.GitHub, query: str) -> tuple[int, list[dict[str, Any]]]:
    page = api.get(query)
    rows, total = page.get("workflow_runs"), page.get("total_count")
    _require(
        type(rows) is list and type(total) is int and 0 <= total,
        "repository-wide workflow run inventory is incomplete",
    )
    assert isinstance(total, int) and isinstance(rows, list)
    for row in rows:
        _require(
            type(row) is dict
            and type(row.get("id")) is int
            and row["id"] > 0
            and type(row.get("run_attempt")) is int
            and row["run_attempt"] > 0
            and row.get("repository", {}).get("id") == REPO_ID,
            "unusable workflow association in bounded inventory",
        )
    _require(
        len({row["id"] for row in rows}) == len(rows), "duplicate provider workflow associations"
    )
    return total, rows


def _runs(api: core.GitHub, query: str) -> list[dict[str, Any]]:
    total, rows = _page(api, query)
    _require(total == len(rows) < MAX_LIST, "repository-wide workflow run inventory is incomplete")
    return rows


def _writer_revision(
    sha: str,
    commit: dict[str, Any],
    tree: dict[str, Any],
) -> _WriterRevision:
    from .admission import MANIFEST_PATH

    verification, parents, pointer = (
        commit.get(name) for name in ("verification", "parents", "tree")
    )
    _require(
        commit.get("sha") == sha
        and type(verification) is dict
        and verification.get("verified") is True
        and verification.get("reason") == "valid"
        and type(parents) is list
        and 1 <= len(parents) <= 2
        and all(type(parent) is dict and subject._sha(parent.get("sha")) for parent in parents)
        and len({parent["sha"] for parent in parents}) == len(parents)
        and type(pointer) is dict
        and subject._sha(pointer.get("sha"))
        and pointer["sha"] == tree.get("sha")
        and tree.get("truncated") is False,
        "writer source has no exact signed commit, first parent and complete tree",
    )
    assert isinstance(parents, list)
    rows = tree.get("tree")
    _require(type(rows) is list and 0 < len(rows) <= 20_000, "writer source tree is incomplete")
    assert isinstance(rows, list)
    controls: dict[str, str] = {}
    seen: set[str] = set()
    for row in rows:
        _require(type(row) is dict and type(row.get("path")) is str, "malformed writer source tree")
        path = row["path"]
        _require(path not in seen, "writer source tree repeats a path")
        seen.add(path)
        if (
            path in _WRITER_CONTROLS
            or path == MANIFEST_PATH
            or path.startswith(".github/workflows/")
        ):
            _require(
                (row.get("mode"), row.get("type")) == ("100644", "blob"),
                "writer control is not a regular protected file",
            )
            controls[path] = _hash(row.get("sha"), 40)
    return _WriterRevision(sha, parents[0]["sha"], tuple(sorted(controls.items())))


def _writer_sources(
    api: core.GitHub,
    policy: ProtectedNativePolicy,
    graph_bases: tuple[str, ...],
    paid: tuple[tuple[dict[str, Any], dict[str, Any]], ...],
    expected_depth: int | None,
    *,
    observation_blob: str | None = None,
    attest_retained_transition: Callable[[str], None] | None = None,
) -> tuple[tuple[str, ...], str]:
    from .admission import MANIFEST_PATH

    paid_base = policy.writer_source
    _require(
        paid_base is not None and policy.opening.revision == graph_bases[0],
        "writer source proof lacks the paid signed original base",
    )
    assert paid_base is not None
    source = _writer_revision(graph_bases[0], *paid_base)
    required = _WRITER_ROOTS | {
        PATH,
        MANIFEST_PATH,
        "scripts/shared-validation-policy.json",
        ".github/renovate.json",
        ".github/workflows/ci.yml",
        core.WORKFLOW_PATH,
        PREPARE,
    }
    _require(
        required <= dict(source.controls).keys(), "writer source lacks a protected activation root"
    )
    _require(
        dict(source.controls).get(_NATIVE_OBSERVATION_PATH) == observation_blob,
        "protected writer observation root differs from the restored service root",
    )
    reusable = {source.sha: source}
    for commit, tree in paid:
        sha = _hash(commit.get("sha"), 40)
        _require(sha in graph_bases, "paid writer revision is outside the graph interval")
        row = _writer_revision(sha, commit, tree)
        _require(
            reusable.setdefault(sha, row) == row, "paid writer revision contradicts the policy"
        )

    def read(sha: str) -> _WriterRevision:
        if sha in reusable:
            return reusable[sha]
        api.check_scheduled_work()
        commit = api.get(f"git/commits/{sha}")
        pointer = commit.get("tree")
        _require(type(pointer) is dict, "writer commit has no protected tree")
        assert isinstance(pointer, dict)
        tree_sha = _hash(pointer.get("sha"), 40)
        return _writer_revision(sha, commit, api.get(f"git/trees/{tree_sha}?recursive=1"))

    parent = policy.opening.route_baseline
    expected_controls = dict(source.controls)
    staged_retained = expected_controls.get(_STAGED_RETAINED_POLICY_PATH)
    original_retained = (
        expected_controls.pop(_RETAINED_POLICY_PATH, None) if staged_retained is not None else None
    )
    saw_dormant = False
    promotion = None
    seen = []
    sha = graph_bases[-1]
    # The policy pins the pre-activation parent. The next actual signed
    # first-parent commit introduces both roots. It never names its own SHA.
    _require(
        expected_depth is None
        or (type(expected_depth) is int and 1 <= expected_depth <= MAX_WRITER_BASES),
        "invalid final writer-source depth bound",
    )
    for _ in range(MAX_WRITER_BASES if expected_depth is None else expected_depth):
        _require(
            sha != parent and sha not in seen, "writer source crossed or repeated its activation"
        )
        row = read(sha)
        controls = dict(row.controls)
        retained = None
        if staged_retained is not None:
            retained = controls.pop(_RETAINED_POLICY_PATH, None)
            _require(
                retained is None or (retained == staged_retained and not saw_dormant),
                "retained writer leaf differs from its stage or was removed",
            )
            _require(
                sha != graph_bases[-1] or retained == original_retained,
                "original graph crosses the retained writer transition",
            )
            # The walk runs newest to oldest. Once dormant, it must stay dormant
            # until B. A removal followed by a re-addition also fails this check.
            saw_dormant = saw_dormant or retained is None
            if retained is not None:
                promotion = sha
        _require(
            controls == expected_controls,
            "protected writer controls changed at an intermediate revision",
        )
        seen.append(sha)
        if row.parent == parent:
            previous = read(parent)
            previous_controls = dict(previous.controls)
            _require(
                (
                    _WRITER_ROOTS | {_NATIVE_OBSERVATION_PATH, _STAGED_RETAINED_POLICY_PATH}
                ).isdisjoint(previous_controls),
                "writer baseline already had a protected activation root",
            )
            _require(
                retained is None,
                "staged activation must begin with the retained writer leaf absent",
            )
            active_controls = dict(source.controls)
            _require(
                previous_controls.get(core.WORKFLOW_PATH) == active_controls[core.WORKFLOW_PATH]
                and previous_controls.get(MANIFEST_PATH) == active_controls[MANIFEST_PATH],
                "rehearsal registered caller or admission manifest differs from activation",
            )
            ordered = tuple(reversed(seen))
            _require(
                expected_depth is None or len(ordered) == expected_depth,
                "writer-source depth changed from the priced proof",
            )
            _require(
                source.sha in ordered and ordered[ordered.index(source.sha) :] == graph_bases,
                "original graph is outside the exact protected writer lineage",
            )
            if promotion is not None and attest_retained_transition is not None:
                attest_retained_transition(promotion)
            return ordered, _digest((parent, previous.controls, sha, row.controls))
        sha = row.parent
    raise Refused("protected writer ancestry exceeds the exact interval bound")


def _rehearsal_attempt(row: dict[str, Any], api: core.GitHub, reader: str) -> str:
    try:
        return recovery.rehearsal_attempt(row, api, reader)
    except recovery.RecoveryRefused as error:
        raise Refused(str(error)) from error


def _checkpoint_publisher(row: dict[str, Any], api: core.GitHub, reader: str) -> tuple[str, str]:
    try:
        return recovery.checkpoint_publisher(row, api, reader)
    except recovery.RecoveryRefused as error:
        raise Refused(str(error)) from error


def _writers(
    api: core.GitHub,
    policy: ProtectedNativePolicy,
    preactivation: _Preactivation,
    checkpoint: NativeObservationCheckpoint | None = None,
) -> list[dict[str, Any]]:
    start = quote(">=" + _utc_key(preactivation.created_at), safe="")
    route = f"actions/workflows/{C}/runs?created={start}&per_page={WRITER_PAGE}"
    total, rows = _page(api, route + "&page=1")
    _require(
        0 < total <= _MAX_WRITERS and len(rows) == min(total, WRITER_PAGE),
        "writer coverage exceeds the exact interval bound",
    )
    for offset in range(WRITER_PAGE, total, WRITER_PAGE):
        count, page = _page(api, route + f"&page={offset // WRITER_PAGE + 1}")
        _require(
            count == total and len(page) == min(total - offset, WRITER_PAGE),
            "writer interval shifted during pagination",
        )
        rows.extend(page)
    overlap = preactivation.same_second
    first = policy.listener_first_ordinal - len(overlap)
    ordered = sorted(rows, key=lambda row: _positive(row.get("run_number")))
    _require(
        len({row["id"] for row in ordered}) == total
        and [row["run_number"] for row in ordered] == list(range(first, first + total))
        and len(ordered) > len(overlap),
        "writer interval omits or duplicates a protected ordinal",
    )
    created = _utc_key(preactivation.created_at)
    for row, edge in zip(ordered[: len(overlap)], overlap, strict=True):
        _require(
            (row["id"], row.get("head_sha"), row.get("event"), row.get("created_at"))
            == (edge.run, edge.caller, edge.event, created)
            and _rehearsal_attempt(row, api, edge.reader) == edge.attempt_digest,
            "writer interval contradicts the sealed same-second bridge",
        )
    live = ordered[len(overlap) :]
    _require(
        preactivation.bridge_runs.isdisjoint(row["id"] for row in live),
        "writer census repeats a protected preactivation bridge run",
    )
    anchor = live[0]
    callback = preactivation.callback
    historical = callback is not None and callback.scheduled_publisher is not None
    event = "workflow_run" if callback is not None and not historical else "schedule"
    conclusion = "success" if historical else "cancelled"
    _require(
        (
            anchor["id"],
            anchor.get("created_at"),
            anchor.get("head_sha"),
            anchor.get("event"),
            anchor.get("conclusion"),
        )
        == (preactivation.run, created, policy.opening.route_baseline, event, conclusion)
        and (event == "workflow_run" or anchor.get("pull_requests") == [])
        and _rehearsal_attempt(anchor, api, policy.opening.reader) == preactivation.attempt_digest,
        "writer interval lacks the exact historical scheduled anchor"
        if historical
        else "writer interval lacks the exact cancelled rehearsal attempt",
    )
    if callback is not None:
        _require(
            historical
            or callback.pending_at <= _time(anchor.get("updated_at")) <= callback.terminal_read_at,
            "cancelled callback attempt contradicts the reviewed replacement window",
        )
        _callback_successors(api, policy, callback, live, checkpoint)
    return live


def _callback_successors(
    api: core.GitHub,
    policy: ProtectedNativePolicy,
    callback: _PendingReplacement,
    live: list[dict[str, Any]],
    checkpoint: NativeObservationCheckpoint | None,
) -> None:
    _require(
        checkpoint is not None
        and checkpoint.commitment == callback.checkpoint
        and (checkpoint.caller, checkpoint.reader)
        == (policy.opening.route_baseline, policy.opening.reader)
        and callback.after.ordinal <= checkpoint.ordinal
        and callback.after.executed_at <= checkpoint.observed_at
        and (
            callback.after.ordinal == checkpoint.ordinal
            or callback.after.completed_at < checkpoint.observed_at
        )
        and callback.terminal_evidence_through <= checkpoint.reviewed_at
        and checkpoint.acquired_at <= checkpoint.reviewed_at < policy.opening.routing_since,
        "cancelled callback does not bind the authenticated observation checkpoint",
    )
    assert checkpoint is not None
    if callback.scheduled_publisher is not None:
        _require(
            checkpoint.publisher_digest is not None
            and (callback.after.ordinal == checkpoint.ordinal)
            == (callback.after.run == checkpoint.run)
            and (
                callback.after.run != checkpoint.run
                or callback.after.created_at <= checkpoint.observed_at
            ),
            "historical callback lacks the committed exact restored publisher",
        )
    for run, ordinal, digest, publisher, role in (
        (
            callback.after.run,
            callback.after.ordinal,
            callback.after.attempt_digest,
            callback.scheduled_publisher,
            "schedule",
        ),
        (
            checkpoint.run,
            checkpoint.ordinal,
            checkpoint.attempt_digest,
            checkpoint.publisher_digest if callback.scheduled_publisher is not None else None,
            "checkpoint",
        ),
    ):
        index = ordinal - policy.listener_first_ordinal
        _require(0 <= index < len(live), "cancelled callback lacks a later rehearsal witness")
        row = live[index]
        _require(
            (row["id"], row.get("head_sha"), row.get("conclusion"))
            == (run, policy.opening.route_baseline, "success")
            and (role != "schedule" or row.get("event") == "schedule")
            and _rehearsal_attempt(row, api, policy.opening.reader) == digest,
            "cancelled callback later rehearsal witness disagrees with the writer census",
        )
        if publisher is not None:
            _require(
                _checkpoint_publisher(row, api, policy.opening.reader) == (digest, publisher)
                and (
                    role != "schedule"
                    or _callback_time(row["run_started_at"]) <= callback.after.executed_at
                ),
                "historical callback live publisher disagrees with reviewed and restored metadata",
            )
        if role == "checkpoint":
            _require(
                _time(row["created_at"])
                <= checkpoint.observed_at
                <= _time(row["updated_at"])
                < checkpoint.acquired_at,
                "cancelled callback checkpoint has unsupported state and custody chronology",
            )


def _pending_callback_view(
    api: core.GitHub, row: dict[str, Any], current: dict[str, Any], reader: str
) -> tuple[object, ...]:
    from .admission_job import check_receipt_publisher_origin

    try:
        check_receipt_publisher_origin(api, row)
    except core.EligibilityError as error:
        raise Refused("pending callback has the wrong publisher registration") from error
    references = row.get("referenced_workflows")
    _require(
        row.get("event") == "workflow_run"
        and row["run_attempt"] == 1
        and row.get("status") in {"pending", "queued"}
        and "conclusion" in row
        and row["conclusion"] is None
        and row["head_sha"] == current["head_sha"]
        and row["run_number"] > current["run_number"]
        and _time(row.get("created_at")) >= _time(current.get("created_at"))
        and type(references) is list
        and len(references) == 1
        and core.service_revision(row) == reader
        and row.get("pull_requests") == [],
        "unsettled writer lacks the exact pending callback scope",
    )
    rest = f"https://api.github.com/repos/{REPO}"
    _require(
        row.get("url") == f"{rest}/actions/runs/{row['id']}"
        and row.get("html_url") == f"https://github.com/{REPO}/actions/runs/{row['id']}"
        and row.get("workflow_url") == f"{rest}/actions/workflows/{C}"
        and row.get("check_suite_url") == f"{rest}/check-suites/{row['check_suite_id']}",
        "pending callback links do not bind its exact registration",
    )
    actors = []
    for field in ("actor", "triggering_actor"):
        actor = row.get(field)
        _require(type(actor) is dict, "pending callback has no numeric actor identity")
        assert isinstance(actor, dict)
        actors.append(_positive(actor.get("id")))
    return row["id"], row["run_number"], row["check_suite_id"], row["created_at"], *actors


def read_provider_history(
    api: core.GitHub,
    policy: ProtectedNativePolicy,
    s: subject.Subject,
    opening: subject.NativeOpening,
    *,
    current_run_id: int,
    protected_bases: tuple[str, ...],
    original_attempt_digest: str | None = None,
    recorded_slots: frozenset[str] = frozenset(),
    original_failures: frozenset[str] | None = None,
    paid_writer_revisions: tuple[tuple[dict[str, Any], dict[str, Any]], ...] = (),
    expected_writer_depth: int | None = None,
    attest_writer_depth: Callable[[int], None] | None = None,
    attest_retained_adoption: Callable[[tuple[str, datetime]], None] | None = None,
    topic_checkpoint: dict[str, Any] | None = None,
    retained_pr_base: str | None = None,
    observation_blob: str | None = None,
    observation_checkpoint: NativeObservationCheckpoint | None = None,
) -> tuple[frozenset[subject.Alias], str]:
    """Acquire shared observations, never a retained or ordinary authority grant.

    The retained caller independently authenticates the complete ordered first-parent
    interval, extra source aliases and unchanged owner scope before using this reader.
    """
    _require(
        type(protected_bases) is tuple
        and 0 < len(protected_bases) <= MAX_BASES
        and protected_bases[0] == s.base == policy.opening.revision
        and len(set(protected_bases)) == len(protected_bases),
        "protected base interval is incomplete",
    )
    for base in protected_bases:
        _hash(base, 40)
    _require(
        retained_pr_base is None
        or (len(protected_bases) > 1 and retained_pr_base in protected_bases),
        "retained REST PR base is outside the protected interval",
    )
    _positive(current_run_id)
    preactivation = policy.preactivation
    _require(preactivation is not None, "protected preactivation census is missing")
    assert preactivation is not None
    _require(
        policy.opening.routing_since < opening.opened_at,
        "historical scope must precede the exact opening",
    )
    timeline_pr_base = read_pr_timeline(
        api, s, opening, expected_base=protected_bases[-1], retained_pr_base=retained_pr_base
    )
    try:
        topic_lineage = lineage.read_topic_lineage(
            api,
            policy.topic_controls,
            s,
            opening,
            routing_since=policy.opening.routing_since,
            live_base=protected_bases[-1],
            checkpoint=topic_checkpoint,
            retained_pr_base=retained_pr_base,
        )
    except lineage.Refused as error:
        raise Refused(str(error)) from error
    queue_refs = tuple(f"gh-readonly-queue/main/pr-{s.pr}-{base}" for base in protected_bases)
    by_source = _runs(api, f"actions/runs?head_sha={s.head}&per_page={MAX_LIST}")
    by_tested = _runs(api, f"actions/runs?head_sha={s.tested}&per_page={MAX_LIST}")
    for queue_ref in queue_refs:
        by_queue = _runs(
            api, f"actions/runs?branch={quote(queue_ref, safe='')}&per_page={MAX_LIST}"
        )
        _require(
            not by_queue, "a selectable queue workflow exists even without active queue membership"
        )
    for lookup, expected in ((by_source, s.head), (by_tested, s.tested)):
        for row in lookup:
            _require(
                (
                    row["id"],
                    row["run_attempt"],
                    row.get("workflow_id"),
                    row.get("event"),
                    row.get("head_sha"),
                    row.get("status"),
                    row.get("conclusion"),
                )
                == (s.run, 1, CI, "pull_request", expected, "completed", "failure")
                and expected == s.head,
                "alternate source-wide, tested or repeated attempt is outside the opening",
            )
    _require(
        len(by_source) == 1 and opening.opened_at <= _time(by_source[0].get("created_at")),
        "exact stock attempt absent or precedes the protected opening",
    )

    if original_attempt_digest is not None:
        from .retry_routes import attempt_digest

        _require(
            attempt_digest(by_source[0]) == original_attempt_digest,
            "source-wide original identity differs from the paid exact attempt",
        )
    transitions: list[str] = []
    writer_bases, activation = _writer_sources(
        api,
        policy,
        protected_bases,
        paid_writer_revisions,
        expected_writer_depth,
        observation_blob=observation_blob,
        attest_retained_transition=transitions.append,
    )
    retained_binding = ()
    if retained_pr_base is not None and transitions:
        from .recovery import _observation_merge_time

        (promotion,) = transitions
        api.check_scheduled_work(reserve_requests=1)
        adopted_at = _observation_merge_time(api, promotion)
        _require(
            adopted_at < opening.opened_at,
            "retained writer transition did not land before the original opening",
        )
        _require(attest_retained_adoption is not None, "retained adoption has no proof consumer")
        assert attest_retained_adoption is not None
        attest_retained_adoption((promotion, adopted_at))
        retained_binding = (("retained-adoption", promotion, _utc_key(adopted_at)),)
    position = {sha: index for index, sha in enumerate(writer_bases)}
    rehearsal = policy.opening.route_baseline
    position[rehearsal] = -1
    writers = _writers(api, policy, preactivation, observation_checkpoint)
    current = next((row for row in writers if row["id"] == current_run_id), None)
    if current is None or (
        current.get("head_sha"),
        current.get("event"),
        current.get("status"),
    ) != (protected_bases[-1], "schedule", "in_progress"):
        raise Refused("exact active C missing from writer inventory")

    covered_slots = set(preactivation.bridge_slots)
    non_sender_pending: set[str] = set()
    latest_position = -1
    latest_creation = preactivation.created_at
    for row in writers:
        caller_position = position.get(row.get("head_sha"), -2)
        created = _time(row.get("created_at"))
        # Registration ordinals may share a source and timestamp. Neither
        # can move backward through the authenticated first-parent interval.
        _require(
            caller_position >= latest_position
            and (row.get("workflow_id"), row["run_attempt"], core.service_revision(row))
            == (C, 1, policy.opening.reader)
            and row.get("event") in {"schedule", "workflow_run"}
            and row.get("head_branch") == "main"
            and row.get("path") == core.WORKFLOW_PATH
            and row.get("head_repository", {}).get("id") == REPO_ID
            and created >= latest_creation
            and (caller_position == -1 or created >= policy.opening.routing_since),
            "writer rollback, alternate attempt or unknown issuer appeared inside the lease",
        )
        latest_position, latest_creation = caller_position, created
        if caller_position == -1:
            _require(
                created < opening.opened_at and row["run_number"] < current["run_number"],
                "rehearsal writer is outside the protected preopening interval",
            )
            _rehearsal_attempt(row, api, policy.opening.reader)
            _require(
                all(pr["number"] != s.pr for pr in row["pull_requests"]),
                "preactivation writer intersects the new PR association",
            )
            covered_slots.update(_writer_slot_keys(row["id"], row["run_number"]))
            continue
        if row["id"] == current_run_id:
            _require("conclusion" in row and row["conclusion"] is None, "active C has a conclusion")
            continue
        if row["event"] == "workflow_run" and row.get("status") in {"pending", "queued"}:
            from .retry_selection import ProducerPolicy, source_policy

            # Under native source the exact shared callback has no sender path.
            # The later callback also cannot run inside the current C's serialized
            # visit. An empty PR list is not evidence of its source payload.
            _require(
                source_policy(api.repository) is ProducerPolicy.NATIVE_PREFIX
                and len(non_sender_pending) < PENDING_CALLBACK_REQUESTS,
                "pending callback is outside the native source or single-slot bound",
            )
            listed = _pending_callback_view(api, row, current, policy.opening.reader)
            exact = api.get(f"actions/runs/{row['id']}/attempts/1")
            _require(
                _pending_callback_view(api, exact, current, policy.opening.reader) == listed,
                "exact pending callback attempt changed after listing",
            )
            non_sender_pending.add(f"pending:{row['id']}:1")
            continue
        associated = row.get("pull_requests", [])
        _require(
            type(associated) is list
            and all(type(pr) is dict and type(pr.get("number")) is int for pr in associated)
            and all(pr["number"] != s.pr for pr in associated),
            "earlier writer reports an ambiguous or intersecting PR association",
        )
        conclusion = row.get("conclusion")
        _require(
            row.get("status") == "completed"
            and conclusion in {"success", "failure", "cancelled", "skipped"}
            and (row["event"] != "schedule" or row["run_number"] < current["run_number"]),
            "unsettled or unknown writer appeared inside the lease",
        )
        # The approved exact caller and reader make callbacks incapable of the
        # native send. Every scheduled send requires the independent complete P
        # prefix. Terminal failure/cancellation never proves absence of a debit.
        covered_slots.update(_writer_slot_keys(row["id"], row["run_number"]))
    _require(
        type(recorded_slots) is frozenset
        and recorded_slots <= policy.history_slots | covered_slots | non_sender_pending,
        "fresh unresolved slots are missing from the protected source and exact writer interval",
    )
    aliases = subject._subject_aliases(s)
    for queue_ref in queue_refs:
        aliases.update(
            (
                subject.Alias(subject.AliasKind.REF, queue_ref),
                subject.Alias(subject.AliasKind.REF, f"refs/heads/{queue_ref}"),
            )
        )
    for base in protected_bases if len(protected_bases) > 1 else ():
        aliases.update(
            (
                subject.Alias(subject.AliasKind.HEAD, base),
                subject.Alias(subject.AliasKind.TESTED, base),
            )
        )
    _require(
        aliases.isdisjoint(policy.fixed_targets),
        "a live fixed-target issuer intersects the covered aliases",
    )
    excluded = _check_history_restrictions(
        policy.restrictions, frozenset(aliases), original_failures
    )
    _require(
        core.target_revision(api, "main") == protected_bases[-1],
        "protected main moved during writer-source verification",
    )
    # Join every recorded slot freshly above. The stable identity instead
    # binds the exact activation, subject and exclusions. Classification of
    # native C terminal rows cannot waive the independent full P prefix at W:
    # preflight checks disjointness and authorization includes W's own debit.
    if attest_writer_depth is not None:
        attest_writer_depth(len(writer_bases))
    raw_original = by_source[0]
    original = tuple(
        raw_original.get(key)
        for key in (
            "id",
            "run_attempt",
            "workflow_id",
            "event",
            "head_sha",
            "check_suite_id",
            "created_at",
            "updated_at",
            "status",
            "conclusion",
        )
    )
    # Both individually valid GraphQL shapes are distinct retained observations.
    # This identity reaches S/R bindings and both W proofs through the association.
    retained_base_frame = (
        ((protected_bases[-1], retained_pr_base, timeline_pr_base),)
        if retained_pr_base is not None
        else ()
    )
    return frozenset(aliases), _digest(
        (
            original,
            queue_refs,
            s.pr,
            opening.pr_id,
            opening.node,
            activation,
            preactivation.commitment,
            topic_lineage,
            *retained_binding,
            *retained_base_frame,
            [_restriction_binding(row) for row in policy.restrictions],
            sorted(excluded),
        )
    )


def _restriction_binding(row: subject.Restriction) -> tuple[object, ...]:
    return (
        row.key,
        row.kind.value,
        sorted((alias.kind.value, alias.value) for alias in row.aliases),
        row.selector_inventory,
    )


def _check_history_restrictions(
    restrictions: tuple[subject.Restriction, ...],
    aliases: frozenset[subject.Alias],
    original_failures: frozenset[str] | None,
) -> frozenset[str]:
    audited = set()
    for row in restrictions:
        if row.aliases and aliases.isdisjoint(row.aliases):
            continue
        _require(
            row.kind is subject.RestrictionKind.AUDITED_LEGACY,
            "an inherited denial, unresolved writer or shared cap can reach the original",
        )
        _require(
            original_failures == frozenset({subject.WAITER, subject.GATE}),
            "legacy selector lacks the exact v2 failure and paid alternate route exclusion",
        )
        audited.add(row.key)
    return frozenset(audited)


def verify_native_history(
    api: core.GitHub,
    policy: ProtectedNativePolicy,
    catalog: subject.ProtectedCatalog,
    facts: subject.VerifiedSubject,
    *,
    witnessed: WitnessedHistory,
    expected_writer_depth: int | None = None,
) -> NativePolicyProof:
    """Acquire live exclusion from the same scheduled client; compare the result after P.

    The authenticated owner has to bind exact issuer confinement, selector bodies
    and custody of inherited restrictions. This is separate from listing APIs and
    from the manual race in ADR 0098. No verified owner record means no read path.
    """
    api.check_deadline()
    now = datetime.now(UTC)
    s = facts.subject
    native = facts.native
    writer = witnessed.writer.scope
    selected = policy.opening
    _require(
        api.repository == REPO
        and (
            writer.repository,
            writer.repository_id,
            writer.workflow,
            writer.workflow_id,
            writer.caller_sha,
            writer.implementation,
            writer.attempt,
            witnessed.consumer_job,
        )
        == (REPO, REPO_ID, core.WORKFLOW_PATH, C, s.base, selected.reader, 1, policy.consumer_job)
        and catalog.subject == s
        and catalog.native_pr_id is not None
        and (
            catalog.revision,
            catalog.generation,
            catalog.route_baseline,
            catalog.routing_since,
            catalog.writer_inventory,
            catalog.protection,
            catalog.ordinary.reader,
            catalog.queue.reader,
            catalog.ordinary.caller_digest,
            catalog.queue.caller_digest,
        )
        == (
            selected.revision,
            selected.generation,
            selected.route_baseline,
            selected.routing_since,
            selected.writer_inventory,
            selected.protection,
            selected.reader,
            selected.reader,
            selected.caller_digest,
            selected.caller_digest,
        )
        and s.base == selected.revision
        and s.ref == TOPIC
        and type(native) is subject.NativeSubjectProof
        and selected.routing_since < facts.opened_at <= now < policy.expires,
        "native ordinary original or live writer is outside the exact protected window",
    )
    assert native is not None
    _hash(witnessed.original_attempt)
    restrictions: dict[str, subject.Restriction] = {}
    for row in (*policy.restrictions, *facts.restrictions, *witnessed.restrictions):
        _require(
            type(row) is subject.Restriction
            and (row.key not in restrictions or restrictions[row.key] == row),
            "inherited historical denial conflicts with protected history",
        )
        restrictions[row.key] = row
    _require(
        len(restrictions) <= subject.MAX_RESTRICTIONS, "restriction union overflows closed history"
    )
    # Stop known hard denials before spending the wider inventory budget.
    for row in restrictions.values():
        if row.kind is not subject.RestrictionKind.AUDITED_LEGACY:
            _require(
                bool(row.aliases) and subject._subject_aliases(s).isdisjoint(row.aliases),
                "an inherited denial, unresolved writer or shared cap can reach the original",
            )
    original_failures = frozenset(
        job.name
        for attempt in facts.attempts
        for job in attempt.jobs
        if job.conclusion == "failure"
    )
    writer_depth: list[int] = []
    aliases, association = read_provider_history(
        api,
        policy,
        s,
        native.opening,
        current_run_id=writer.run,
        protected_bases=(s.base,),
        original_attempt_digest=witnessed.original_attempt,
        recorded_slots=witnessed.unresolved_slots,
        original_failures=original_failures,
        expected_writer_depth=expected_writer_depth,
        attest_writer_depth=writer_depth.append,
        topic_checkpoint=witnessed.topic_checkpoint,
        observation_blob=witnessed.observation_blob,
        observation_checkpoint=witnessed.observation_checkpoint,
    )
    # Only the protected projection can discharge an audited legacy row.
    # A same-visit record may add denials, but cannot supply an exclusion key.
    excluded = _check_history_restrictions(policy.restrictions, aliases, original_failures)
    coverage = subject.NativeSubjectProof(
        native.opening,
        subject.LegacyRouteCoverage(catalog.ordinary, aliases, excluded),
        subject.LegacyRouteCoverage(catalog.queue, aliases, excluded),
    )
    facts = replace(
        facts,
        native=coverage,
        restrictions=tuple(sorted(restrictions.values(), key=lambda row: row.key)),
    )
    proof = subject.verify_subject_snapshot(catalog, facts, facts.challenge)
    commitment = _digest(
        (
            "boxferry:native-policy-history:v1",
            policy.record,
            policy.owner_evidence,
            policy.source_inventory,
            policy.issuer_inventory,
            witnessed.original_attempt,
            association,
            native.opening.event_digest,
            sorted((alias.kind.value, alias.value) for alias in aliases),
            [_restriction_binding(row) for row in facts.restrictions],
            proof.excluded_restrictions,
        )
    )
    api.check_deadline()
    _require(
        datetime.now(UTC) < policy.expires, "native owner control window expired during acquisition"
    )
    return NativePolicyProof(
        facts, commitment, proof.excluded_restrictions, policy.expires, writer_depth[0]
    )
