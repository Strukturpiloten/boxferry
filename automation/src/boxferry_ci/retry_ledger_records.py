"""Canonical local accounting records and their deterministic replay."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Set
from dataclasses import dataclass, field, fields
from datetime import datetime
from typing import Any, TypeGuard

from . import retry_accounting as core

MAX_RECORD_BYTES = 65536
_BINDING_FIELDS = frozenset(item.name for item in fields(core.Binding))
_POLICY_FIELDS = frozenset({"generation", "spent_keys", "denied_prs", "denied_sources", "blocked"})
_IDENTITY = re.compile(r"[0-9a-f]{64}")
_SOURCE = re.compile(r"[0-9a-f]{40}")
_ALIAS = re.compile(r"(?:run:[1-9][0-9]{0,19}|tested:[0-9a-f]{40}|subject:[0-9a-f]{64})")
_MAX_DENIALS_PER_FIELD = 512


def require(condition: object, reason: str) -> None:
    if not condition:
        raise core.Refused(reason)


def encode(value: object) -> str:
    def timestamp(item: object) -> str:
        if not isinstance(item, datetime):
            raise core.Refused("unsupported accounting record field")
        return item.isoformat()

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        default=timestamp,
        allow_nan=False,
    )


def next_entry(previous: core.Checkpoint, body: str) -> core.Checkpoint:
    sequence = previous.sequence + 1
    digest = hashlib.sha256(
        encode([previous.lineage, sequence, previous.digest, body]).encode()
    ).hexdigest()
    return core.Checkpoint(sequence, digest, previous.lineage)


def exact_row(value: object, keys: Set[str]) -> TypeGuard[dict[str, object]]:
    return type(value) is dict and value.keys() == keys and all(type(key) is str for key in value)


def graph(row: object) -> core.Graph:
    if not exact_row(row, {"pr", "source", "tested", "base"}):
        raise core.Refused("invalid ledger graph schema")
    pr, source, tested, base = row["pr"], row["source"], row["tested"], row["base"]
    if (
        type(pr) is not int
        or type(source) is not str
        or type(tested) is not str
        or type(base) is not str
    ):
        raise core.Refused("invalid ledger graph field")
    return core.Graph(pr=pr, source=source, tested=tested, base=base)


def receipt(row: object) -> core.ReceiptBinding:
    if not exact_row(
        row,
        {
            "graph",
            "reader",
            "publisher_run",
            "publisher_attempt",
            "artifact",
            "report",
            "proof",
        },
    ):
        raise core.Refused("invalid ledger receipt schema")
    reader, report, proof = row["reader"], row["report"], row["proof"]
    publisher, attempt, artifact = row["publisher_run"], row["publisher_attempt"], row["artifact"]
    if (
        type(reader) is not str
        or type(report) is not str
        or type(proof) is not str
        or type(publisher) is not int
        or type(attempt) is not int
        or type(artifact) is not int
    ):
        raise core.Refused("invalid ledger receipt field")
    return core.ReceiptBinding(
        graph=graph(row["graph"]),
        reader=reader,
        publisher_run=publisher,
        publisher_attempt=attempt,
        artifact=artifact,
        report=report,
        proof=proof,
    )


def graph_binding(row: dict[str, Any]) -> core.Binding:
    if type(row) is not dict or row.keys() != _BINDING_FIELDS:
        raise core.Refused("invalid ledger binding schema")
    if type(row["route"]) is not str or type(row["receipts"]) is not list:
        raise core.Refused("invalid ledger binding fields")
    values = dict(row)
    values["route"] = core.Route(values["route"])
    values["original"] = graph(row["original"])
    values["live"] = None if row["live"] is None else graph(row["live"])
    values["receipts"] = tuple(receipt(item) for item in row["receipts"])
    return core.Binding(**values)


def writer(row: dict[str, Any]) -> core.Writer:
    return core.Writer(core.RunScope(**row["scope"]), row["job"])


def admission(row: dict[str, Any]) -> core.Admission:
    return core.Admission(
        writer(row["writer"]),
        row["invocation"],
        graph_binding(row["binding"]),
        row["generation"],
        datetime.fromisoformat(row["deadline"]),
        datetime.fromisoformat(row["leaf_expires_at"]),
    )


def request(row: dict[str, Any]) -> core.ClaimRequest:
    return core.ClaimRequest(
        writer(row["writer"]),
        row["invocation"],
        row["nonce"],
        row["binding_digest"],
        tuple(row["allowance_keys"]),
        datetime.fromisoformat(row["deadline"]),
        row["generation"],
    )


def canonical_denials[T: (str, int)](
    values: tuple[T, ...], element: type[T], valid: Callable[[T], object]
) -> bool:
    return (
        type(values) is tuple
        and len(values) <= _MAX_DENIALS_PER_FIELD
        and all(type(value) is element and valid(value) for value in values)
        and values == tuple(sorted(set(values)))
    )


@dataclass(frozen=True)
class Policy:
    """Externally authenticated cumulative exclusion for one repository ledger."""

    generation: str
    spent_keys: tuple[str, ...] = ()
    denied_prs: tuple[int, ...] = ()
    denied_sources: tuple[str, ...] = ()
    blocked: bool = False

    def fields(self) -> dict[str, object]:
        """One canonical JSON policy shape, also used to verify typed input."""
        require(
            canonical_denials(self.spent_keys, str, _ALIAS.fullmatch)
            and canonical_denials(self.denied_prs, int, lambda value: 0 < value < 10**20)
            and canonical_denials(self.denied_sources, str, _SOURCE.fullmatch),
            "invalid or noncanonical policy denials",
        )
        require(
            type(self.generation) is str
            and _IDENTITY.fullmatch(self.generation)
            and type(self.blocked) is bool,
            "invalid policy generation or fence",
        )
        return {
            "generation": self.generation,
            "spent_keys": list(self.spent_keys),
            "denied_prs": list(self.denied_prs),
            "denied_sources": list(self.denied_sources),
            "blocked": self.blocked,
        }

    @classmethod
    def read(cls, row: dict[str, Any]) -> Policy:
        require(
            type(row) is dict
            and row.keys() == _POLICY_FIELDS
            and all(
                type(row[key]) is list for key in ("spent_keys", "denied_prs", "denied_sources")
            ),
            "invalid ledger policy schema",
        )
        policy = cls(
            row["generation"],
            tuple(row["spent_keys"]),
            tuple(row["denied_prs"]),
            tuple(row["denied_sources"]),
            row["blocked"],
        )
        policy.fields()
        return policy

    def covers(self, prior: Policy) -> bool:
        return (
            set(prior.spent_keys).issubset(self.spent_keys)
            and set(prior.denied_prs).issubset(self.denied_prs)
            and set(prior.denied_sources).issubset(self.denied_sources)
            and (not prior.blocked or self.blocked)
        )

    def permits(self, candidate: core.Admission) -> bool:
        return (
            not self.blocked
            and self.generation == candidate.generation
            and candidate.binding.original.pr not in self.denied_prs
            and candidate.binding.original.source not in self.denied_sources
            and not set(candidate.binding.allowance_keys).intersection(self.spent_keys)
        )


@dataclass
class State:
    repository_id: int
    checkpoints: list[core.Checkpoint]
    scopes: dict[tuple[int, int, int], core.RunScope] = field(default_factory=dict)
    reserved: set[core.RunScope] = field(default_factory=set)
    admitted: dict[core.RunScope, dict[str, core.Admission]] = field(default_factory=dict)
    senders: dict[core.RunScope, tuple[core.Writer, str]] = field(default_factory=dict)
    leaf_leases: dict[core.RunScope, datetime] = field(default_factory=dict)
    invocation_owners: dict[str, core.RunScope] = field(default_factory=dict)
    closed: dict[core.RunScope, core.CloseRecord] = field(default_factory=dict)
    charges: dict[core.RunScope, list[core.ChargeRecord]] = field(default_factory=dict)
    spent: set[str] = field(default_factory=set)
    nonces: set[tuple[str, str]] = field(default_factory=set)
    generations: set[str] = field(default_factory=set)
    policy: Policy | None = None
    scoped_intents: bool = False
    intents: dict[core.RunScope, tuple[str, core.ClaimRequest, core.Checkpoint]] = field(
        default_factory=dict
    )
    settled: set[core.RunScope] = field(default_factory=set)

    @property
    def tip(self) -> core.Checkpoint:
        return self.checkpoints[-1]

    def includes(self, point: core.Checkpoint) -> bool:
        return (
            type(point) is core.Checkpoint
            and 0 <= point.sequence <= self.tip.sequence
            and self.checkpoints[point.sequence] == point
        )

    def scoped(self, scope: core.RunScope) -> None:
        require(scope.repository_id == self.repository_id, "wrong repository ledger")
        require(self.scopes.setdefault(scope.slot, scope) == scope, "provider slot changed")

    def approved(self, req: core.ClaimRequest, now: datetime) -> core.Admission:
        scope = req.writer.scope
        admitted = self.admitted.get(scope, {}).get(req.binding_digest)
        policy = self.policy
        if (
            admitted is None
            or policy is None
            or scope in self.closed
            or not core.matches_admission(req, admitted)
            or not policy.permits(admitted)
            or not now < min(req.deadline, admitted.leaf_expires_at)
        ):
            raise core.Refused("current exact live admission is unavailable")
        return admitted

    def apply(self, body: str, entry: core.Checkpoint) -> None:
        row = json.loads(body)
        require(
            encode(row) == body and next_entry(self.tip, body) == entry,
            "invalid record or lineage",
        )
        kind = row["kind"]
        if kind == "policy":
            require(row.keys() == {"kind", "policy"}, "invalid policy event schema")
            new = Policy.read(row["policy"])
            require(
                new.generation not in self.generations
                and (self.policy is None or new.covers(self.policy)),
                "policy attempted to reset accounting history",
            )
            self.generations.add(new.generation)
            self.policy = new
        elif kind == "reserve":
            scope = core.RunScope(**row["scope"])
            self.scoped(scope)
            require(
                scope not in self.reserved
                and scope not in self.admitted
                and scope not in self.closed,
                "provider scope already ordered",
            )
            self.reserved.add(scope)
        elif kind == "admit":
            candidate = admission(row["admission"])
            scope = candidate.writer.scope
            self.scoped(scope)
            pair = candidate.writer, candidate.invocation
            approvals = self.admitted.setdefault(scope, {})
            require(
                scope not in self.closed
                and self.senders.setdefault(scope, pair) == pair
                and self.leaf_leases.setdefault(scope, candidate.leaf_expires_at)
                == candidate.leaf_expires_at
                and self.invocation_owners.setdefault(candidate.invocation, scope) == scope
                and candidate.binding.digest not in approvals
                and self.policy is not None
                and self.policy.permits(candidate)
                and datetime.fromisoformat(row["at"]) < candidate.deadline,
                "enrollment is closed, conflicting or unapproved",
            )
            approvals[candidate.binding.digest] = candidate
        elif kind == "intent":
            req = request(row["request"])
            scope = req.writer.scope
            record = row["record"]
            require(
                self.scoped_intents
                and row.keys() == {"kind", "request", "record", "at"}
                and type(record) is str
                and _IDENTITY.fullmatch(record)
                and not (self.intents.keys() - self.settled)
                and scope not in self.intents
                and not self.spent.intersection(req.allowance_keys),
                "scoped intent conflicts with an outstanding or spent allowance",
            )
            self.approved(req, datetime.fromisoformat(row["at"]))
            self.intents[scope] = record, req, entry
        elif kind == "charge":
            req = request(row["request"])
            if self.scoped_intents:
                scope = req.writer.scope
                intent = self.intents.get(scope)
                require(
                    intent is not None
                    and intent[:2] == (row["record"], req)
                    and scope not in self.settled,
                    "scoped charge lacks its exact ordered intent",
                )
            self.approved(req, datetime.fromisoformat(row["at"]))
            nonce = req.invocation, req.nonce
            require(
                nonce not in self.nonces and not self.spent.intersection(req.allowance_keys),
                "allowance or claim identity already spent",
            )
            self.nonces.add(nonce)
            self.spent.update(req.allowance_keys)
            self.charges.setdefault(req.writer.scope, []).append(core.ChargeRecord(req, entry))
        elif kind == "close":
            scope = core.RunScope(**row["scope"])
            self.scoped(scope)
            require(scope not in self.closed, "provider scope already closed")
            self.closed[scope] = core.CloseRecord(scope, entry)
        elif kind == "settle":
            scope = core.RunScope(**row["scope"])
            close = self.closed.get(scope)
            require(
                self.scoped_intents
                and scope in self.intents
                and scope not in self.settled
                and close is not None
                and close.entry == core.Checkpoint(**row["close"]),
                "settlement lacks its exact retired intent",
            )
            self.settled.add(scope)
        else:
            raise core.Refused("unknown ledger record")
        self.checkpoints.append(entry)
