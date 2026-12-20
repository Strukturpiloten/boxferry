"""Stock retained service with a separately appointed, disconnected owner."""

from __future__ import annotations

import base64
import json
import sqlite3
import tempfile
import time
import unittest
from collections.abc import Callable, Generator
from contextlib import closing, contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_hex
from typing import Any, Never
from unittest.mock import patch
from urllib.request import Request

import test_joined_ordinary_service as joined
import test_scoped_preparation as archives
import test_scoped_retry_service as route_fixture
from test_recovery import blob

from boxferry_ci import (
    dependencies,
    recovery,
    retained_quote,
    retry_routes,
    retry_selection,
    retry_subject,
    scoped_preparation,
    scoped_retry,
)
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_approval_source as approval
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_scoped as scoped_host
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci import retry_subject_selection as subject
from boxferry_ci.retry_cutover import SubjectBoundary, SubjectSettlement
from boxferry_ci.retry_ledger_records import Policy

S, R, W = archives.S, archives.R, archives.W
P, B, C = route_fixture.P, route_fixture.B, route_fixture.C
TRACE_WIRE = False
PRESENT_LOCKS = (
    "package-lock.json",
    "automation/devcontainer/package-lock.json",
    "automation/uv.lock",
)


def trace_wire(label: str, values: object) -> None:
    if TRACE_WIRE:
        print(label + " " + json.dumps(values, sort_keys=True), flush=True)


class _RetainedArchives(archives.ScopedPreparationTests):
    """Reuse the real observation and publication code on the joined fixture's provider."""

    lane: RetainedOwnerFixture

    def context(self, run: int) -> recovery.ServiceContext:
        result = super().context(run)
        result.frontier.update(
            floor=self.lane.api.floor.isoformat(),
            cutover=self.lane.cutover,
            fence="scoped archive observation only",
            pending=[],
            predecessor_run_id=None,
            accounting_observer={
                "generation": self.port.source.backend.ledger.generation,
                "lineage": self.lane.minimum.lineage,
            },
        )
        return result


@dataclass(frozen=True)
class Appointment:
    writer: ledger.Writer
    invocation: str
    record: subject.ScopedSubjectRecord
    birth: retry_subject.VerifiedSubject
    boundary: SubjectBoundary
    preparation: subject.ScopedPreparationProof
    history: scoped_preparation.HistoricalCommitment
    expires: datetime
    created: datetime
    issue_deadline: float

    def wire(self) -> str:
        def encode(item: object) -> str | list[tuple[str, str]]:
            if type(item) is datetime:
                return item.isoformat()
            if type(item) is frozenset:
                pairs = []
                for alias in item:
                    if type(alias) is not retry_subject.Alias:
                        raise TypeError("appointment contains an unsupported alias")
                    pairs.append((alias.kind.value, alias.value))
                return sorted(pairs)
            raise TypeError("appointment contains an unsupported field")

        return json.dumps(asdict(self), default=encode, sort_keys=True, separators=(",", ":"))


class RetainedOwnerFixture(joined.OrdinaryJoinedTests):
    """Run retained service visits through the shared receiver and protected owner."""

    def __init__(
        self,
        owner: unittest.TestCase,
        *,
        cold: bool = True,
        fault: str = "",
        present_locks: bool = False,
    ) -> None:
        super().__init__()
        owner.addCleanup(self.doCleanups)
        self.use_cold = cold
        self.fault = fault
        self.appointment: Appointment | None = None
        self.leaf: approval.LeafAuthority | None = None
        self.initial: scoped_preparation.WriterEvidence | None = None
        self.pull: dict[str, Any] | None = None
        self.protection: dict[str, Any] | None = None
        self.policy: approval.PolicyInput | None = None
        self.witness: ledger.VerifiedClaim | None = None
        self.events: list[dict[str, Any]] = []
        self.signals: list[ledger.VerifiedClaim] = []
        self._cutoff_witnesses: list[ledger.VerifiedClaim] | None = None
        self.requests_opened: list[int] = []
        self.appointed: dict[ledger.RunScope, tuple[ledger.Writer, str]] = {}
        self.approvals: list[str] = []
        self.maintenance_phases: list[tuple[str, int, int]] = []
        self.previsit_clients: list[core.GitHub] = []
        self.previsit_wire = 0
        self.quote_settlement: SubjectSettlement | None = None
        self.final_phase = False
        self.late_changed = False
        consume_cutoff = local._Custody.consume_initiation

        def observe_cutoff(
            custody: local._Custody,
            decision: local._Initiation,
            witness: ledger.VerifiedClaim,
            meter: retry_routes.RequestMeter,
        ) -> None:
            witnesses = self._cutoff_witnesses
            consume_cutoff(custody, decision, witness, meter)
            if witnesses is not None:
                self.assertIs(decision.consumed, True)
                witnesses.append(witness)
                self.ordered_cutoff_completed(witness)

        # Both routes call the same bound cutoff on the original lifetime.
        with patch.object(local._Custody, "consume_initiation", observe_cutoff):
            self.setup_receiver(self._fixture_storage)
        self._retain_graph()
        if present_locks:
            self._retain_optional_locks()
        self._publish_archives()
        self.writes.clear()  # S maintenance is outside the W visit.
        self._writer(W, 4, self.history.starts[W])

    def ordered_cutoff_completed(self, _witness: ledger.VerifiedClaim, /) -> None:
        """Observe the completed ordered cutoff before the transport opens."""

    def appointed_issue_deadline(self) -> float:
        return self.bridge.issue_deadline

    def scope(self, identifier: int, *, head: str = P) -> ledger.RunScope:
        row = self.api.runs.get(identifier)
        return super().scope(identifier, head=head if row is None else row["head_sha"])

    def _retain_graph(self) -> None:
        responses = self.api.responses
        responses["git/ref/heads/main"]["object"]["sha"] = B
        responses[f"compare/{P}...main"] = {"status": "ahead"}
        responses[f"compare/{B}...main"] = {"status": "identical"}
        responses[f"compare/{B}...{route_fixture.ORIGINAL_MERGE}"] = {
            "status": "diverged",
            "merge_base_commit": {"sha": P},
        }
        responses[f"compare/{P}...{B}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": P},
            "total_commits": 1,
            "commits": [{"sha": B}],
        }
        responses[f"compare/{joined.FREEZE}...{B}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": joined.FREEZE},
            "total_commits": 2,
            "commits": [{"sha": P}, {"sha": B}],
        }
        responses["rulesets/83?includes_parents=true"] = {
            "id": 83,
            "bypass_actors": [
                {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"},
            ],
        }
        # The protected enrollment and unchanged registered caller are present
        # on B. O and H still carry only the original decision inputs.
        responses[f"git/trees/{B}?recursive=1"] = deepcopy(responses[f"git/trees/{P}?recursive=1"])
        for path, value in tuple(responses.items()):
            if path.startswith("contents/") and path.endswith(f"?ref={P}"):
                responses[path.removesuffix(P) + B] = deepcopy(value)
        for run in (joined.EDGE, joined.WRITER):
            self.api.runs.pop(run)
        status_path = f"commits/{self.route.birth.tested}/statuses?per_page=100"
        responses[status_path] = [
            row
            for row in responses[status_path]
            if not (row.get("target_url") or "").endswith(f"/actions/runs/{joined.EDGE}")
        ]
        self.api.posts.clear()

    def _retain_optional_locks(self) -> None:
        responses = self.api.responses
        heads = (P, route_fixture.ORIGINAL_MERGE, route_fixture.H, B)
        for head in heads:
            tree = responses[f"git/trees/{head}?recursive=1"]["tree"]
            for parent in ("automation", "automation/devcontainer"):
                if not any(row["path"] == parent for row in tree):
                    tree.append(
                        {
                            "path": parent,
                            "type": "tree",
                            "mode": "040000",
                            "sha": blob(parent.encode()),
                        }
                    )
        for path in PRESENT_LOCKS:
            data = (joined.ROOT / path).read_bytes()
            oid = blob(data)
            for head in heads:
                responses[f"git/trees/{head}?recursive=1"]["tree"].append(
                    {"path": path, "type": "blob", "mode": "100644", "sha": oid}
                )
                responses[f"contents/{path}?ref={head}"] = {
                    "type": "file",
                    "sha": oid,
                    "size": len(data),
                    "encoding": "base64",
                    "content": base64.b64encode(data).decode(),
                }

    def _publish_prior_archives(self) -> None:
        history = self.history = _RetainedArchives()
        history.lane = self
        history.provider = self.api
        history.birth = self.route.birth
        history.starts = {
            run: route_fixture.CREATED + timedelta(hours=hours)
            for run, hours in ((S, 77), (R, 78), (W, 79))
        }
        history.port = archives.ObservationPort(
            self.subject, retry_routes._digest(recovery.protection(self.api, "main"))
        )
        history.port.cutover = self.cutover
        history.actors = {}
        history.scopes = {}
        for run, serial, stage in (
            (S, 2, scoped_preparation.Stage.PREPARATION),
            (R, 3, scoped_preparation.Stage.HISTORICAL),
        ):
            actor = self.provider.actor(run, serial, history.starts[run], B)
            self.api.add(actor)
            self.api.responses[f"actions/runs/{run}/attempts/1"] = actor.copy()
            history.actors[run] = actor
            scope = history.scopes[run] = self.scope(run)
            history.port.publishers[scope] = stage
        client = scoped_preparation.ObservationGitHub(self.api.repository, "offline-only")
        with patch.object(
            dependencies,
            "fetch_metadata",
            return_value=route_fixture.cargo_metadata(
                "serde", "1.0.228", route_fixture.CREATED.isoformat()
            ),
        ):
            history.observed_archive(confirm=False)
            self.s = scoped_preparation._load_archive(
                client, history.birth, S, C, history.starts[R]
            ).completed()
            preparation_scope = history.scopes[S]
            self.known[preparation_scope] = None
            self.entry = self.store.reserve(preparation_scope, self.maintenance)
            self.preparation_close = self.store.close(preparation_scope, self.maintenance)
            # Pair the exact authenticated archive with the actual ordered
            # checkpoint in the fixture's independent preparation authority.
            history.port.preparations[preparation_scope] = scoped_preparation.DurablePreparation(
                self.s.commitment, "3" * 64, self.entry
            )
            result = history.historical()
        assert result.observation is not None and result.report is not None
        history.complete(
            R, result.observation, {history.birth.tested: result.report}, result.dependency_state
        )

        self.r = scoped_preparation._load_archive(
            client, history.birth, R, C, history.starts[W]
        ).completed()
        self.commitment = scoped_preparation.HistoricalCommitment(self.s, self.entry, self.r)
        self.assertEqual(self.r.observation.preparation, self.s.commitment)
        self.assertEqual(self.s.observation.binding, self.r.observation.binding)
        self.assertEqual(self.r.observation.publisher.implementation, C)
        # R is the completed observation edge. S is historical evidence from
        # before this edge. The first W interval therefore has no predecessor.
        self.boundary = replace(
            self.boundary,
            observer=history.scopes[R],
            run_number=3,
            established_at=self.r.completed + timedelta(seconds=1),
        )
        original_live = self.subject.read_live
        policy = recovery.authority(client, P, recovery.inventory(client, P))

        def read_live(
            record: subject.ScopedSubjectRecord,
            challenge: str,
            route: ledger.Route,
            live: str,
            meter: retry_routes.RequestMeter,
            deadline: float,
        ) -> subject.VerifiedLiveSubject:
            facts = original_live(record, challenge, route, live, meter, deadline)
            return replace(
                facts,
                ancestry=((B, P),),
                graph_proof=self.r.observation.binding.pr_identity,
                policy_proof=retry_routes._digest(policy[0], policy[1], policy[2].hex()),
                protection_proof=self.r.observation.binding.protection,
                preparation=subject.ScopedPreparationProof(
                    record.catalog.subject,
                    record.digest,
                    history.scopes[S],
                    self.s.archive_digest,
                    self.commitment.digest,
                    self.s.observation.observed_at,
                    self.s.completed,
                    self.entry,
                ),
            )

        self.enterContext(patch.object(self.subject, "read_live", side_effect=read_live))

    def _writer(self, run: int, serial: int, instant: datetime) -> None:
        self.writer_row = self.provider.actor(run, serial, instant, B)
        self.api.add(self.writer_row)
        self.api.responses[f"actions/runs/{run}/attempts/1"] = self.writer_row.copy()
        scope = self.scope(run)
        self.subject.writer = ledger.Writer(scope, 900 + run)
        self.subject.invocation = f"{run:064x}"
        self.subject.writer_created = instant
        self.subject.expires = datetime.now(UTC) + timedelta(seconds=140)
        self.history.port.publishers[scope] = scoped_preparation.Stage.DISPATCH

    def _rotate(self) -> dict[str, Any]:
        row = self.writer_row
        self._writer(
            row["id"] + 1,
            row["run_number"] + 1,
            core.utc(row["created_at"]) + timedelta(hours=1),
        )
        return self.writer_row

    def _fixture_storage(self) -> None:
        path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.view = path / "owner.sqlite"
        lineage = token_hex(32)
        place = disk.Placement(
            path / "ledger",
            path / "witness",
            joined.admission.REPO_ID,
            ledger.Checkpoint(0, "0" * 64, lineage),
            64,
            requires_intent=True,
            scoped=True,
        )
        anchor = path / "anchor"
        lifetime = time.monotonic() + 140.0
        deadline = lifetime - 10.0

        def maintenance_charge() -> float:
            self.external_requests += 1
            return 2.0

        self.maintenance = retry_routes.RequestMeter(
            maintenance_charge, lambda: None, lambda _: None
        )
        with closing(sqlite3.connect(self.view, timeout=maintenance_charge())) as db:
            db.execute("CREATE TABLE appointment (scope INTEGER PRIMARY KEY, raw TEXT NOT NULL)")

        def authorize(
            proposed: disk.Placement,
            owner_path: Path,
            expires: float,
            meter: retry_routes.RequestMeter,
        ) -> bool:
            meter.charge()
            return (proposed, owner_path, expires) == (place, anchor, lifetime)

        def covered(
            scope: ledger.RunScope,
            leaf: tuple[ledger.Writer, str] | None,
            meter: retry_routes.RequestMeter,
        ) -> bool:
            meter.charge()
            return self.coverage_ok and scope in self.known and self.known[scope] == leaf

        self.source = approval.ApprovalSource(
            approval.ApprovalPorts(self.read_approval, lambda: self.receiver),
            issue_deadline=deadline,
            cost=ledger.Cost(1, 0.5),
        )

        def authenticate(
            challenge: str, meter: retry_routes.RequestMeter
        ) -> bridge.ApprovedSelection | None:
            self.event("approval-start")
            selected = self.source.authenticate(challenge, meter)
            self.event("approval-return", selected=selected is not None)
            return selected

        generation = self.subject.backend.ledger.generation
        unit = scoped_host.Bound(1, 1)
        self.bridge_ports = bridge.BridgePorts(
            authorize,
            authenticate,
            disk.ControllerAuthority(
                lambda policy: policy.generation == generation,
                self.permits_admission,
                lambda scope: scope in self.known,
                lambda scope: scope in self.known,
                lambda: True,
                lambda admitted, request: (
                    self.permits_admission(admitted) and ledger.matches_admission(request, admitted)
                ),
            ),
            covered,
        )
        self.bridge = self.make_bridge(
            place,
            anchor,
            lifetime,
            local.LocalBounds(
                unit,
                3,
                unit,
                scoped_host.Bounds(
                    scoped_host.Bound(0, 0.5), unit, unit, scoped_host.Bound(3, 3), unit, 2
                ),
            ),
            Policy(generation),
            deadline,
        )
        self.store = self.bridge.owner.controller
        self.minimum = self.subject.minimum = self.bridge.minimum
        record = self.subject.record
        assert record is not None
        self.subject.record = replace(record, lineage=lineage)
        self.maintenance_phases.append(("ordered-boot-and-view-schema", 0, self.external_requests))

    def make_bridge(
        self,
        place: disk.Placement,
        anchor: Path,
        lifetime: float,
        bounds: local.LocalBounds,
        policy: Policy,
        deadline: float,
    ) -> bridge.ScopedLocalHostBridge:
        return bridge.ScopedLocalHostBridge(
            place,
            anchor,
            lifetime,
            self.bridge_ports,
            bounds,
            policy,
            subject.RETAINED_LIMITS,
            self.maintenance,
            issue_deadline=deadline,
            allow_cold_retained=self.use_cold,
            approve_cold_retained=retained_quote.approve_cold_retained,
        )

    def _publish_archives(self) -> None:
        before = self.external_requests
        start = len(self.provider.requests_seen)
        initialize = scoped_preparation.ObservationGitHub.__init__

        def observe(client: core.GitHub, repository: str, token: str) -> None:
            initialize(client, repository, token)
            self.previsit_clients.append(client)

        with patch.object(
            scoped_preparation.ObservationGitHub, "__init__", autospec=True, side_effect=observe
        ):
            self._publish_prior_archives()
        self.previsit_wire = len(self.provider.requests_seen) - start
        self.api.posts.clear()  # Completed R status remains visible.
        self.maintenance_phases.append(
            ("prior-S-reserve-and-close", before, self.external_requests)
        )

    def allocate(self, *, present: bool = True, wrong_job: bool = False) -> None:
        record = self.subject.record
        assert record is not None
        scope = self.scope(self.writer_row["id"])
        writer = ledger.Writer(scope, {W: 900 + W, W + 1: 901 + W}[scope.run])
        if wrong_job:
            writer = replace(writer, job=writer.job + 1)
        prep = self.commitment.preparation
        appointment = Appointment(
            writer,
            f"{scope.run:064x}",
            deepcopy(record),
            deepcopy(self.subject.old),
            self.boundary,
            subject.ScopedPreparationProof(
                record.catalog.subject,
                record.digest,
                prep.observation.publisher,
                prep.archive_digest,
                self.commitment.digest,
                prep.observation.observed_at,
                prep.completed,
                self.commitment.preparation_entry,
            ),
            self.commitment,
            self.subject.expires,
            core.utc(self.writer_row["created_at"]),
            self.appointed_issue_deadline(),
        )
        self.appointment = appointment
        self.appointed[scope] = writer, appointment.invocation
        before = self.external_requests
        if present:
            with closing(sqlite3.connect(self.view, timeout=self.maintenance.charge())) as db:
                db.execute("INSERT INTO appointment VALUES (?, ?)", (scope.run, appointment.wire()))
                db.commit()
            self.maintenance.check_deadline()
        self.maintenance_phases.append(("prospective-appointment", before, self.external_requests))

    def permits_admission(self, admission: ledger.Admission) -> bool:
        allocated, leaf = self.appointment, self.leaf
        return (
            allocated is not None
            and leaf is not None
            and admission.writer == allocated.writer == leaf.writer
            and admission.invocation == allocated.invocation == leaf.invocation
            and admission.generation == leaf.generation
            and admission.deadline == leaf.deadline
            and admission.leaf_expires_at == leaf.expires_at
            and admission.binding.route is ledger.Route.RETAINED_ORIGINAL
            and admission.binding.original == allocated.boundary.original
            and admission.binding.original_run == allocated.boundary.original_run
            and admission.binding.history_proof == leaf.history_proof
            and admission.binding.preparation == allocated.history.digest
        )

    def retained_approval_receiver(self) -> recovery.ServiceContext | None:
        return self.receiver

    def observe_retained_dispatch(self, _context: recovery.ServiceContext) -> None:
        """Observe the stock dispatch argument without supplying an approval receiver."""

    def read_approval(
        self, challenge: str, meter: retry_routes.RequestMeter, deadline: float
    ) -> approval.ApprovalInputs | None:
        allocated, client, context = (
            self.appointment,
            self.client,
            self.retained_approval_receiver(),
        )
        assert allocated is not None and client is not None and context is not None
        self.assertEqual(deadline, allocated.issue_deadline)
        self.assertNotIn(challenge, self.approvals)
        self.approvals.append(challenge)
        before = client.requests
        timeout = meter.charge()
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 0.5)
        with closing(
            sqlite3.connect(
                self.view.as_uri() + "?mode=ro", uri=True, timeout=timeout, isolation_level=None
            )
        ) as db:
            current = db.execute(
                "SELECT raw, ? FROM appointment WHERE scope=?", (challenge, context.run_id)
            ).fetchone()
        meter.check_deadline()
        scheduled = client._scheduled_work
        assert scheduled is not None
        self.event(
            "owner-view",
            before=before,
            found=current is not None,
            timeout=timeout,
            scheduled_deferred=scheduled.deferred,
            seconds_left=min(deadline, client.deadline, scheduled.deadline) - time.monotonic(),
        )
        self.assertEqual(client.requests - before, 1)
        if self.fault == "owner-timeout":
            raise core.ProofDeadline("fixture owner response missed its bound")
        if self.fault == "owner-transport":
            raise OSError("fixture owner read failed")
        if current is None:
            return None
        self.assertEqual(current, (allocated.wire(), challenge))
        evidence, pull, protection, policy = self.initial, self.pull, self.protection, self.policy
        assert (
            evidence is not None
            and pull is not None
            and protection is not None
            and policy is not None
        )
        self.assertEqual(evidence.commitment, allocated.history)
        self.assertEqual(evidence.writer, allocated.writer.scope)
        self.assertEqual(evidence.retained.target, allocated.writer.scope.caller_sha)
        self.assertEqual(evidence.retained.historical.base, allocated.record.catalog.subject.base)
        self.assertEqual(evidence.receipt.run_id, R)
        self.assertEqual(
            retry_routes._digest(protection),
            allocated.history.historical.observation.binding.protection,
        )
        record = allocated.record
        birth = replace(allocated.birth, challenge=challenge)
        attempt = retry_routes.attempt_digest(evidence.original_run)
        live = subject.VerifiedLiveSubject(
            record.digest,
            birth,
            allocated.writer,
            allocated.invocation,
            allocated.expires,
            ledger.Route.RETAINED_ORIGINAL,
            allocated.writer.scope.caller_sha,
            ((allocated.writer.scope.caller_sha, record.catalog.subject.base),),
            attempt,
            attempt,
            evidence.retained.identity,
            retry_routes._digest(policy[0], policy[1], policy[2].hex()),
            retry_routes._digest(protection),
            allocated.preparation,
            core.utc(evidence.original_run["created_at"]),
            allocated.created,
            allocated.boundary,
        )
        settlement = retry_selection.require_subject_settlement(
            context, allocated.boundary, allocated.writer.scope
        )
        observer = context.claim_observer
        assert observer is not None
        expiry = min(allocated.expires, settlement.expires_at, observer.deadline)
        exclusion = retry_subject.verify_subject_snapshot(
            record.catalog, birth, challenge, extra_base=live.live_base
        )
        self.leaf = approval.LeafAuthority(
            allocated.writer,
            allocated.invocation,
            record.catalog.generation,
            allocated.boundary.minimum,
            subject._history_proof(record, live, exclusion.excluded_restrictions, settlement),
            expiry,
            expiry,
        )
        leaf = (
            replace(self.leaf, generation="") if self.fault == "malformed-approval" else self.leaf
        )
        return approval.ApprovalInputs(
            challenge,
            deadline,
            record,
            live,
            leaf,
            policy,
            approval.RetainedEvidence(evidence, pull, protection),
        )

    def route_for_visit(self) -> scoped_retry.ScopedRetry:
        return scoped_retry.ScopedRetry(
            self.route.birth,
            subject.ScopedSubjectSelection(
                self.subject, proof_cost=route_fixture.selected.PROOF_COST, bridge=self.bridge
            ),
            scoped_retry.RetainedObservation(
                self.history.port,
                self.history.scopes[S],
                subject.RETAINED_LIMITS.before_claim,
                ledger.Cost(1, 1),
            ),
        )

    def event(self, name: str, **fields: object) -> None:
        assert self.client is not None
        outer = self.client._receipt_service_budget
        self.events.append(
            {
                "name": name,
                "at": self.client.requests,
                "cap": self.client.request_limit,
                "receipt_service_cap": None if outer is None else outer[0],
                "receipt_seconds_reserved": None
                if outer is None
                else outer[1] - self.client.deadline,
                **fields,
            }
        )

    def visit_joined(
        self, close: ledger.CloseRecord | None = None, admission: ledger.Admission | None = None
    ) -> dict[str, Any]:
        self.initial = self.pull = self.protection = self.policy = self.leaf = None
        self.quote_settlement = None
        self.witness = None
        self.late_changed = False
        self.final_phase = False
        self.events.clear()
        self.hops.clear()
        self.failures.clear()
        self.approvals.clear()
        self.requests_opened.clear()
        self.signals.clear()
        self.writes.clear()
        self.provider.debits.clear()
        self.provider.send_hops.clear()
        wire_start = len(self.provider.requests_seen)
        approved_policy = recovery.authority
        paid_protection = recovery.protection
        paid_pull = recovery.renovate_source_ref
        verify = scoped_preparation.verify_historical
        paid_confirm = self.history.port.confirm_preparation
        dispatch_retained = scoped_retry.dispatch_retained
        consume = bridge._LiveHost.consume_initiation
        paid_open = self.api.open
        advance = local._Custody.advance
        live_debit = scoped_host.ScopedController._live_debit
        live_read = self.subject.read_live
        live_reads = 0

        def observe_reader[Result](
            name: str, closure: Callable[[core.GitHub, str], Result]
        ) -> Callable[[core.GitHub, str], Result]:
            def verify_source(client: core.GitHub, implementation: str) -> Result:
                before = client.requests
                at = len(self.provider.requests_seen)
                result = closure(client, implementation)
                if client is not self.client:
                    return result
                prefix = f"/repos/{client.repository}/contents/"
                suffix = f"?ref={implementation}"
                reads = self.provider.requests_seen[at:]
                self.event(
                    name,
                    before=before,
                    contents=[
                        path.removeprefix(prefix).removesuffix(suffix)
                        for method, path, status in reads
                        if method == "GET"
                        and status == 200
                        and path.startswith(prefix)
                        and path.endswith(suffix)
                    ],
                    trees=sum(
                        (method, path, status)
                        == (
                            "GET",
                            f"/repos/{client.repository}/git/trees/{implementation}?recursive=1",
                            200,
                        )
                        for method, path, status in reads
                    ),
                )
                return result

            return verify_source

        def observe_policy(
            client: core.GitHub,
            base: str,
            tree: dict[str, str],
            *,
            modes: dict[str, str] | None = None,
        ) -> approval.PolicyInput:
            value = approved_policy(client, base, tree, modes=modes)
            if client is self.client and base == P and self.policy is None:
                self.policy = value
            return value

        def observe_pull(
            pull: dict[str, Any], repository: str, identity: tuple[str, str, str, str, str]
        ) -> str | None:
            value = paid_pull(pull, repository, identity)
            if value and pull.get("number") == self.route.birth.pr and not self.final_phase:
                self.pull = deepcopy(pull)
            return value

        def observe_protection(client: core.GitHub, branch: str) -> dict[str, Any]:
            value = paid_protection(client, branch)
            if client is self.client and not self.final_phase:
                self.protection = deepcopy(value)
            return value

        def observe_verify(
            client: core.GitHub,
            port: scoped_preparation.PreparationAuthority,
            birth: retry_subject.Subject,
            context: recovery.ServiceContext,
            implementation: str,
            now: datetime,
            preparation_scope: ledger.RunScope,
            receipt: core.VerifiedCandidateReceipt | None,
            *,
            dependency_state: dict[str, Any],
            prior: scoped_preparation.WriterEvidence | None = None,
            snapshots: core._HistoricalSnapshots | None = None,
        ) -> scoped_preparation.WriterEvidence:
            self.final_phase = prior is not None
            before = client.requests
            raw_start = len(self.provider.requests_seen)
            self.event("W-reproof-start" if self.final_phase else "W-proof-start")
            value = verify(
                client,
                port,
                birth,
                context,
                implementation,
                now,
                preparation_scope,
                receipt,
                dependency_state=dependency_state,
                prior=prior,
                snapshots=snapshots,
            )
            if prior is None:
                self.initial = value
            else:
                self.assertIs(prior, self.initial)
                self.assertEqual(value.commitment, prior.commitment)
                self.assertEqual(value.receipt.artifact_identity, prior.receipt.artifact_identity)
                self.assertIs(value.preparation_archive, prior.preparation_archive)
                self.assertIs(value.historical_archive, prior.historical_archive)
                self.assertEqual(
                    value.historical_archive_expires_at, prior.historical_archive_expires_at
                )
            self.event(
                "W-reproof" if self.final_phase else "W-proof",
                before=before,
                physical=self.provider.requests_seen[raw_start:],
                receipt=value.receipt.run_id,
                artifact=value.receipt.artifact_id,
                expiry=value.historical_archive_expires_at.isoformat(),
                preparation=value.commitment.preparation.observation.publisher.run,
                checkpoint=asdict(value.commitment.preparation_entry),
                commitment=value.commitment.digest,
            )
            return value

        def confirm(
            entry: scoped_preparation.CompletedObservation,
            challenge: str,
            meter: retry_routes.RequestMeter,
            deadline: float,
        ) -> scoped_preparation.DurablePreparation | None:
            result = paid_confirm(entry, challenge, meter, deadline)
            if self.final_phase and self.fault == "late-R" and not self.late_changed:
                assert self.initial is not None and self.initial.receipt.artifact_id is not None
                artifact = self.initial.receipt.artifact_id
                detail = self.api.responses[f"actions/artifacts/{artifact}"]
                detail["expired"] = True
                self.late_changed = True
                self.event("late-R-withdrawal", run=R, artifact=artifact)
            return result

        def pad(
            record: subject.ScopedSubjectRecord,
            challenge: str,
            route: ledger.Route,
            base: str,
            meter: retry_routes.RequestMeter,
            deadline: float,
        ) -> subject.VerifiedLiveSubject:
            nonlocal live_reads
            value = live_read(record, challenge, route, base, meter, deadline)
            live_reads += 1
            if self.fault in ("exact-fit", "one-short") and live_reads == 2:
                assert self.client is not None
                cap = 468
                target = (
                    cap
                    - retained_quote.SETUP.requests
                    - retained_quote.LIMITS.before_claim.requests
                    + (self.fault == "one-short")
                )
                before = self.client.requests
                self.assertLess(before, target)
                while self.client.requests < target:
                    with closing(
                        sqlite3.connect(
                            self.view.as_uri() + "?mode=ro", uri=True, timeout=meter.charge()
                        )
                    ) as db:
                        row = db.execute(
                            "SELECT scope FROM appointment WHERE scope=?", (self.writer_row["id"],)
                        ).fetchone()
                    meter.check_deadline()
                    self.assertEqual(row, (self.writer_row["id"],))
                self.event("paid-owner-read-padding", before=before)
            return value

        def capture_quote[**P_ARGS](
            name: str, action: Callable[P_ARGS, subject.ScopedAdmissionQuote | None]
        ) -> Callable[P_ARGS, subject.ScopedAdmissionQuote | None]:
            def quoted(
                *args: P_ARGS.args, **kwargs: P_ARGS.kwargs
            ) -> subject.ScopedAdmissionQuote | None:
                option = action(*args, **kwargs)
                observed = self.retained_approval_receiver()
                assert observed is not None and observed.claim_observer is not None
                self.quote_settlement = observed.claim_observer.subject_settlement
                self.event(
                    name,
                    offered=None if option is None else asdict(option),
                    settlement=None
                    if self.quote_settlement is None
                    else self.quote_settlement.commitment,
                )
                return option

            return quoted

        def check_witness(
            host: bridge._LiveHost, ack: ledger.ClaimAck, minimum: ledger.Checkpoint, challenge: str
        ) -> ledger.VerifiedClaim | None:
            assert self.client is not None
            before = self.client.requests
            result = paid_witness(host, ack, minimum, challenge)
            self.event(
                "debit-witness",
                before=before,
                minimum=asdict(minimum),
                checkpoint=None if result is None else asdict(result.checkpoint),
            )
            if result is not None:
                self.witness = result
            return result

        def initiate(host: bridge._LiveHost, proof: retry_routes.RouteProof) -> None:
            witnesses: list[ledger.VerifiedClaim] = []
            self.assertIsNone(self._cutoff_witnesses)
            self._cutoff_witnesses = witnesses
            try:
                consume(host, proof)
            finally:
                self._cutoff_witnesses = None
            self.assertEqual(len(witnesses), 1)
            (witness,) = witnesses
            self.assertIs(self.witness, witness)
            self.assertEqual(witness.admission.binding, proof.binding)
            self.signals.append(witness)
            self.event("initiation", writer=witness.admission.writer.scope.run)

        def observe_dispatch(
            client: core.GitHub,
            route: scoped_retry.ScopedRetry,
            context: recovery.ServiceContext,
            implementation: str,
            now: datetime,
            state: dict[str, Any],
            spend: Callable[[], None],
        ) -> dict[str, Any]:
            self.observe_retained_dispatch(context)
            try:
                return dispatch_retained(client, route, context, implementation, now, state, spend)
            except recovery.RecoveryProofDeferred as error:
                cause = error.__cause__
                self.event(
                    "retained-deferral",
                    reason=str(error),
                    cause=str(cause),
                    cause_kind=type(cause).__name__,
                    preclaim=isinstance(cause, recovery.AccountingPreclaimDeferred),
                )
                raise

        def record_advance(
            custody: local._Custody, intent: disk.CommitIntent, meter: retry_routes.RequestMeter
        ) -> scoped_host.Anchor:
            result = advance(custody, intent, meter)
            self.assertEqual(result.pin.minimum, intent.entry)
            self.writes.append(json.loads(intent.body)["kind"])
            return result

        def record_debit(
            controller: scoped_host.ScopedController,
            selected: scoped_host.Selection,
            request: ledger.ClaimRequest,
            meter: retry_routes.RequestMeter,
        ) -> ledger.ChargeRecord:
            self.assertIs(controller, self.store)
            charge = live_debit(controller, selected, request, meter)
            self.assertEqual(charge.request, request)
            self.assertEqual(self.writes, ["admit", "intent", "charge"])
            self.provider.debits.append(charge)
            return charge

        @contextmanager
        def record_storage() -> Generator[None]:
            with (
                patch.object(local._Custody, "advance", record_advance),
                patch.object(scoped_host.ScopedController, "_live_debit", record_debit),
                patch.object(
                    disk.Storage,
                    "scoped_debit",
                    autospec=True,
                    side_effect=self._trace("ordered-debit", disk.Storage.scoped_debit),
                ),
            ):
                yield

        def opener(request: Request, timeout: float) -> object:
            if request.get_method() == "POST" and request.selector.endswith("/rerun-failed-jobs"):
                assert self.client is not None
                self.assertEqual(len(self.signals), 1)
                self.assertEqual(self.events[-1]["name"], "initiation")
                self.assertEqual(self.events[-1]["at"], self.client.requests)
                self.assertEqual(
                    request.selector, f"/repos/{self.api.repository}/{joined.RAW_POST[0]}"
                )
                self.assertIs(self.provider.service_client, self.client)
                self.assertEqual(self.provider.debits, [self.signals[0].charge])
                response = paid_open(request, timeout)
                self.assertEqual(self.provider.send_hops, [self.client.requests])
                self.requests_opened.append(self.client.requests)
                self.event("opener", path=request.selector, timeout=timeout)
                if self.fault == "lost-opener":
                    raise OSError("inert opener lost response after initiation")
                return response
            return paid_open(request, timeout)

        def no_fallback(*_args: object, **_kwargs: object) -> Never:
            raise AssertionError("unexpected retry fallback")

        @contextmanager
        def retained_receiver() -> Generator[None]:
            with (
                patch.object(joined, "EDGE", R),
                patch.object(self.subject, "host", side_effect=no_fallback),
                patch.object(subject, "_ordinary_admission", side_effect=no_fallback),
                patch.object(
                    recovery,
                    "scoped_reader_closure",
                    side_effect=observe_reader("scoped-source", recovery.scoped_reader_closure),
                ),
                patch.object(
                    recovery,
                    "reader_closure",
                    side_effect=observe_reader("shared-source", recovery.reader_closure),
                ),
            ):
                yield

        paid_witness = bridge._LiveHost.verify_claim
        start = time.monotonic()
        result: dict[str, Any] = {}
        with (
            retained_receiver(),
            patch.object(recovery, "authority", side_effect=observe_policy),
            patch.object(recovery, "renovate_source_ref", side_effect=observe_pull),
            patch.multiple(recovery, protection=observe_protection, recover_retained=no_fallback),
            patch.object(scoped_preparation, "verify_historical", side_effect=observe_verify),
            patch.object(self.history.port, "confirm_preparation", side_effect=confirm),
            patch.object(self.subject, "read_live", side_effect=pad),
            patch.object(
                self.bridge,
                "cold_retained_quote",
                side_effect=capture_quote("cold-quote", self.bridge.cold_retained_quote),
            ),
            patch.object(
                self.bridge,
                "admission_quote",
                side_effect=capture_quote("full-quote", self.bridge.admission_quote),
            ),
            patch.object(
                self.bridge,
                "cold_retained_host",
                side_effect=self._trace("cold-host", self.bridge.cold_retained_host),
            ),
            patch.object(
                self.store,
                "enroll",
                side_effect=self._trace("ordered-enrollment", self.store.enroll),
            ),
            patch.object(
                disk.Storage,
                "scoped_intent",
                autospec=True,
                side_effect=self._trace("ordered-intent", disk.Storage.scoped_intent),
            ),
            record_storage(),
            patch.object(
                bridge._LiveHost, "verify_claim", autospec=True, side_effect=check_witness
            ),
            patch.object(bridge._LiveHost, "consume_initiation", initiate),
            patch.object(self.api, "open", side_effect=opener),
            patch.object(core, "rerun_ready", side_effect=no_fallback),
            patch.multiple(scoped_retry, dispatch_retained=observe_dispatch, dispatch=no_fallback),
        ):
            try:
                result = self.visit_receiver(
                    route=self.route_for_visit(), close=close, admission_record=admission
                )
            finally:
                assert self.client is not None
                trace_wire(
                    "JOINED_RETAINED_REAL",
                    {
                        "writer": self.writer_row["id"],
                        "controls": self.fault or "normal",
                        "requests": self.client.requests,
                        "elapsed": time.monotonic() - start,
                        "stages": self.events,
                        "provider_attempts": (
                            self.provider.requests_seen[wire_start:] if TRACE_WIRE else []
                        ),
                        "hops": self.hops,
                        "failures": self.failures,
                        "maintenance": self.maintenance_phases,
                        "maintenance_total": self.external_requests,
                        "previsit_archive_and_policy_clients": [
                            client.requests for client in self.previsit_clients
                        ],
                        "previsit_wire": self.previsit_wire,
                        "status_reads": self.subject_status_reads,
                        "coverage_reads": self.subject_coverage_reads,
                        "errors": result.get("infrastructure_errors"),
                        "writes": self.writes,
                        "debits": [asdict(charge.entry) for charge in self.provider.debits],
                        "send_hops": self.provider.send_hops,
                        "posts": self.api.posts,
                    },
                )
        return result

    def phases(self, name: str) -> list[dict[str, Any]]:
        return [phase for phase in self.events if phase["name"] == name]
