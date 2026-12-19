"""Disconnected ordinary retry through the real receiver and protected initiation bridge."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import test_admission_job as admission
import test_scoped_retry_service as route_fixture
from test_dependencies import cargo_metadata
from test_first_subject_settlement import SubjectStatusFixture, SubjectWitnessFixture

from boxferry_ci import (
    dependencies,
    recovery,
    retry_cutover,
    retry_routes,
    retry_selection,
    scoped_retry,
)
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_scoped as host
from boxferry_ci import retry_subject_selection as scoped

P, C = route_fixture.P, route_fixture.C
WRITER, EDGE, ANCHOR = route_fixture.WRITER, 218, 217
FREEZE = "1" * 40
WORKFLOW = route_fixture.WORKFLOW
RAW_POST = route_fixture.RAW_POST
ROOT = Path(__file__).resolve().parents[2]


class OrdinaryJoinedTests(unittest.TestCase):
    custody: local._Custody
    maintenance: retry_routes.RequestMeter
    minimum: ledger.Checkpoint
    store: host.ScopedController

    def setUp(self) -> None:
        from ordinary_prospective_fixture import ProspectiveOrdinaryFixture

        self.sender = ProspectiveOrdinaryFixture(self, case=self)

    def setup_receiver(self, open_lifetime: Callable[[], None]) -> None:
        self.provider = route_fixture.ScopedServiceTests()
        self.addCleanup(self.provider.doCleanups)
        self.provider.setUp()
        self.route, self.subject = self.provider.setup_subject(retained=False)
        self.api = self.provider.api
        # This lane models a boundary receipt and an ordinary writer before
        # unrelated later visits. Keep its independently enumerable sequence.
        for run in (219, 220):
            self.api.runs.pop(run)
        self.writer_row = dict(self.api.runs[WRITER], run_number=3)
        self.api.add(self.writer_row)
        self.api.responses[f"actions/runs/{WRITER}/attempts/1"] = self.writer_row.copy()
        self.known: dict[ledger.RunScope, tuple[ledger.Writer, str] | None] = {}
        self.coverage_ok = True
        self.change_at_witness = False
        self.lost_reply = False
        self.writes = self.provider.writes
        self.enrolled: list[host.Selection] = []
        self.pending: list[ledger.ClaimRequest] = []
        self.grants: list[scoped.ScopedSubjectGrant] = []
        self.hops: list[tuple[str, int, int, int]] = []
        self.quote: dict[str, int | float] | None = None
        self.quoted_grant: scoped.ScopedSubjectGrant | None = None
        self.quoted_route: retry_routes.RouteProof | None = None
        self.receipts: list[core.VerifiedCandidateReceipt] = []
        self.failures: list[tuple[str, list[tuple[str, str]], int]] = []
        self.subject_status_reads = 0
        self.subject_coverage_reads = 0
        self.close_challenges: list[str] = []
        self.receiver: recovery.ServiceContext | None = None
        self.external_requests = 0
        self.client: core.GitHub | None = None
        open_lifetime()
        self._fixture_cutover()
        self.api.posts.clear()

    def scope(self, identifier: int, *, head: str = P) -> ledger.RunScope:
        return ledger.RunScope(
            self.api.repository,
            admission.REPO_ID,
            core.WORKFLOW_PATH,
            WORKFLOW,
            head,
            C,
            identifier,
            1,
        )

    def _artifact(self, actor: dict[str, Any], state: dict[str, Any]) -> None:
        self.api.add({**actor, "status": "completed", "conclusion": "success"}, state)
        admission.complete_enrolled_publisher(self.api, actor["id"])

    def _observer_state(
        self,
        actor: dict[str, Any],
        state: dict[str, Any],
        *,
        cutover: str | None,
    ) -> dict[str, Any]:
        frontier: dict[str, Any] = {
            "protocol": 1,
            "floor": self.api.floor.isoformat(),
            "service_created_at": core.utc(actor["created_at"]).isoformat(),
            "authority": False,
            "observation_only": True,
            "fence": None,
            "pending": [],
            "predecessor_run_id": None,
        }
        if cutover is not None:
            frontier.update(
                cutover=cutover,
                accounting_observer={
                    "generation": self.subject.backend.ledger.generation,
                    "lineage": self.minimum.lineage,
                },
            )
        return {**state, "recovery_frontier": frontier}

    def _fixture_cutover(self) -> None:
        api = self.api
        provider = self.provider
        api.responses[f"/repos/{api.repository}/git/commits/{C}"] = {
            "sha": C,
            "committer": {"date": api.floor.isoformat()},
        }
        edge = api.runs[EDGE]
        edge_time = core.utc(edge["created_at"])
        anchor = provider.actor(ANCHOR, 1, edge_time - timedelta(minutes=5), FREEZE)
        provider.complete(anchor, {})
        anchor_state = core.decode_artifact(api.archives[ANCHOR + 10000])
        self._artifact(anchor, self._observer_state(anchor, anchor_state, cutover=None))
        files = {
            **admission.enrolled_files(C),
            "Cargo.toml": b'[workspace.dependencies]\nserde = "1"\n',
            "Cargo.lock": (
                "version = 4\n" + route_fixture.cargo_record("serde", "1.0.219")
            ).encode(),
        }
        api.files(FREEZE, files)
        api.files(
            C,
            {
                path: (ROOT / path).read_bytes()
                for path in (
                    set(recovery.READER_CLOSURE)
                    | set(recovery.SCOPED_READER_CLOSURE)
                    | retry_cutover.WRITER_FILES
                )
            },
        )
        canonical_tree = f"git/trees/{C}?recursive=1"
        api.responses[f"/repos/{api.repository}/{canonical_tree}"] = api.responses[canonical_tree]
        api.responses[f"compare/{FREEZE}...main"] = {"status": "ahead"}
        api.responses[f"compare/{FREEZE}...{P}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": FREEZE},
            "total_commits": 1,
            "commits": [{"sha": P}],
        }
        api.responses["pulls/7"] = {
            "number": 7,
            "state": "closed",
            "merged": True,
            "merge_commit_sha": FREEZE,
            "base": {"ref": "main", "repo": admission.SIDE},
            "merged_at": (edge_time - timedelta(minutes=6)).isoformat(),
        }
        caller = retry_cutover.normalized_caller(files[core.WORKFLOW_PATH], C)
        record = {
            "schema": 2,
            "repository": api.repository,
            "repository_id": admission.REPO_ID,
            "workflow_id": WORKFLOW,
            "mode": "first-enablement",
            "freeze_pr": 7,
            "freeze_sha": FREEZE,
            "freeze_source": C,
            "anchor": {
                "run_id": ANCHOR,
                "run_number": 1,
                "source": C,
                "head": FREEZE,
                "sha256": hashlib.sha256(api.archives[ANCHOR + 10000]).hexdigest(),
            },
            "denials": {"reruns": {}, "recoveries": {}},
            "writer_contracts": [retry_cutover.writer_contract(api, C)],
            "workflow_catalogs": [retry_cutover.workflow_catalog(api, FREEZE, caller)],
        }
        raw = json.dumps(record).encode()
        self.cutover = hashlib.sha256(raw).hexdigest()
        enrollment = f'{{"schema":1,"cutover":"{self.cutover}"}}\n'.encode()
        self.enrollment_record = hashlib.sha256(enrollment).hexdigest()
        api.files(P, {**files, retry_cutover.PATH: raw, retry_selection.PATH: enrollment})
        edge_state = core.decode_artifact(api.archives[EDGE + 10000])
        self._artifact(edge, self._observer_state(edge, edge_state, cutover=self.cutover))
        catalog = self.subject.record
        assert catalog is not None

        def digest(role: str) -> str:
            return hashlib.sha256(role.encode()).hexdigest()

        self.boundary = retry_cutover.SubjectBoundary(
            self.scope(EDGE),
            2,
            core.utc(edge["updated_at"]) + timedelta(seconds=1),
            self.cutover,
            self.subject.backend.ledger.generation,
            self.minimum,
            catalog.digest,
            ledger.Graph.from_candidate(self.provider.graph),
            admission.RUN,
            admission.WORKFLOW_ID,
            1,
            "main",
            digest(catalog.catalog.ordinary.status_context),
            digest(catalog.catalog.queue.status_context),
        )

    def _trace[**P_ARGS, T](self, name: str, action: Callable[P_ARGS, T]) -> Callable[P_ARGS, T]:
        def invoke(*args: P_ARGS.args, **kwargs: P_ARGS.kwargs) -> T:
            client = self.client
            assert client is not None
            before, cap = client.requests, client.request_limit
            try:
                return action(*args, **kwargs)
            except Exception as error:
                causes: list[tuple[str, str]] = []
                cause: BaseException | None = error
                while cause is not None:
                    causes.append((type(cause).__name__, str(cause)))
                    cause = cause.__cause__
                self.failures.append((name, causes, client.requests))
                raise
            finally:
                self.hops.append((name, before, client.requests, cap))

        return invoke

    def _rotate(self) -> dict[str, Any]:
        previous = self.writer_row
        instant = core.utc(previous["created_at"]) + timedelta(hours=1)
        row = self.provider.actor(previous["id"] + 1, 4, instant, P)
        self.writer_row = row
        self.api.add(row)
        self.api.responses[f"actions/runs/{row['id']}/attempts/1"] = row.copy()
        scope = self.scope(row["id"])
        self.subject.writer = ledger.Writer(scope, 900 + scope.run)
        self.subject.invocation = f"{scope.run:064x}"
        self.subject.writer_created = instant
        self.subject.expires = datetime.now(UTC) + timedelta(seconds=140)
        return row

    def retire_empty(self) -> ledger.CloseRecord:
        earlier = self.writer_row
        retired = self.scope(earlier["id"])
        self.known[retired] = None  # The independent fixture issued no execution leaf.
        self.store.reserve(retired, self.maintenance)
        closed = self.store.close(retired, self.maintenance)
        self.api.add({**earlier, "status": "completed", "conclusion": "cancelled"})
        self._rotate()
        return closed

    def retire_lost(self) -> tuple[ledger.CloseRecord, ledger.Admission]:
        """Lose the ordered debit reply on a fully protected prior service visit."""
        scope = self.scope(self.writer_row["id"])
        appointment = self.sender.appointment
        assert appointment is not None
        self.assertEqual(appointment.writer.scope, scope)
        self.known[scope] = appointment.writer, appointment.invocation
        self.lost_reply = True
        try:
            state = self.visit()
        finally:
            self.lost_reply = False
        (selection,) = self.enrolled
        approval = selection.admission
        self.assertEqual(selection.proof.scope, scope)
        self.assertEqual(self.writes, ["admit", "intent", "charge"])
        self.assertEqual(self.api.posts, [])
        self.assertEqual(self.sender.initiations, [])
        self.assertEqual(self.sender.lane.protected_enrollment.call_count, 1)
        self.assertEqual(self.sender.lane.protected_intent.call_count, 1)
        self.assertEqual(self.sender.lane.protected_debit.call_count, 1)
        self.assertIn("PR 17: scoped debit outcome is unavailable", state["infrastructure_errors"])
        (request,) = self.pending
        self.assertTrue(ledger.matches_admission(request, approval))
        self.assertEqual((approval.writer, approval.invocation), self.known[scope])
        close = self.store.close(scope, self.maintenance)
        charges = self.store.settle(close, self.maintenance)
        self.assertEqual(tuple(charge.request for charge in charges), (request,))

        actor = self.writer_row
        self.assertIn(
            {"run_id": scope.run, "run_attempt": scope.attempt},
            state["recovery_frontier"]["pending"],
        )
        self._artifact(actor, state)
        self._rotate()
        return close, approval

    def visit(
        self,
        *,
        close: ledger.CloseRecord | None = None,
        admission_record: ledger.Admission | None = None,
        fault: str = "",
        reuse: bool = True,
        paid_enrollment_reads: int = 0,
        extra_attempt_reads: int = 0,
    ) -> dict[str, Any]:
        current = self.sender.appointment
        if current is None or current.writer.scope != self.scope(self.writer_row["id"]):
            self.sender.allocate()
        return self.sender.visit(
            close,
            prior_admission=admission_record,
            fault=fault,
            reuse=reuse,
            paid_enrollment_reads=paid_enrollment_reads,
            extra_attempt_reads=extra_attempt_reads,
        )

    def read_subject_close(
        self,
        record: ledger.CloseRecord,
        minimum: ledger.Checkpoint,
        challenge: str,
        meter: retry_routes.RequestMeter,
    ) -> ledger.VerifiedClosed | None:
        return self.store.read_closed(record, minimum, challenge, meter)

    def use_stock_receiver(self) -> bool:
        return False

    def receiver_ready(self, _context: recovery.ServiceContext) -> None:
        """Observe the actual receiver after its stock reconciliation."""

    def new_receiver_client(self) -> core.GitHub:
        return core.GitHub(self.api.repository, "offline-only")

    def visit_receiver(
        self,
        *,
        route: scoped_retry.ScopedRetry,
        close: ledger.CloseRecord | None = None,
        admission_record: ledger.Admission | None = None,
        fault: str = "",
        reuse: bool = True,
        paid_enrollment_reads: int = 0,
        excluded_observations: tuple[ledger.RunScope, ...] = (),
    ) -> dict[str, Any]:
        client = self.new_receiver_client()
        self.client = client
        self.grants.clear()
        self.pending.clear()
        row = self.writer_row
        writer = self.scope(row["id"])
        edge = self.api.runs[EDGE]
        rows = [edge]
        if close is not None:
            rows.append(self.api.runs[close.scope.run])
        rows.append(row)
        # Excluded slots still belong to the independently observed interval.
        # They do not join its protected enrollment roster.
        enrolled = tuple(self.scope(item["id"]) for item in rows)
        if excluded_observations:
            for scope in excluded_observations:
                item = self.api.runs[scope.run]
                self.assertEqual(scope, self.scope(item["id"]))
                self.assertNotIn(scope, enrolled)
                rows.append(item)
            rows.sort(key=lambda item: item["run_number"])
        inventory = retry_cutover._subject_digest(
            "inventory",
            [
                (
                    retry_cutover._scope_binding(self.scope(item["id"])),
                    item["run_number"],
                    core.utc(item["created_at"]).isoformat(),
                    item["event"],
                    item["conclusion"],
                )
                for item in rows
            ],
        )
        coverage = SubjectWitnessFixture(self.boundary, None if close is None else close.scope)
        coverage.expected[writer.run] = writer, inventory, excluded_observations
        if fault == "missing-coverage":
            coverage.failure = "omitted"
        coverage.admissions = () if admission_record is None else (admission_record,)
        statuses = SubjectStatusFixture()
        statuses.expected[writer.run] = (
            self.boundary.digest(),
            inventory,
            self.boundary.pr_role,
            self.boundary.queue_role,
        )
        statuses.failure = "wrong-queue-role" if fault == "status" else ""
        self.coverage_ok = fault != "closure"
        from test_scoped_predecessor_accounting import StatusWitness

        old_statuses = StatusWitness()
        if close is not None:
            old_statuses.closed[close] = (
                retry_cutover._subject_digest(
                    "status",
                    self.boundary.digest(),
                    retry_cutover._scope_binding(writer),
                    inventory,
                ),
                "a" * 64,
            )

        # The local witness has no pre-acquired close. The selected path must
        # go through the metered controller for this exact close and challenge.
        from test_scoped_predecessor_accounting import Witness

        local = Witness()
        expiry = self.subject.expires

        def read_closed(
            record: ledger.CloseRecord,
            minimum: ledger.Checkpoint,
            challenge: str,
            meter: retry_routes.RequestMeter,
        ) -> ledger.VerifiedClosed | None:
            self.assertEqual(record, close)
            self.assertEqual(minimum, self.minimum)
            self.assertNotIn(challenge, self.close_challenges)
            self.close_challenges.append(challenge)
            return self.read_subject_close(record, minimum, challenge, meter)

        proof = retry_cutover.SubjectAccounting(
            self.boundary,
            retry_cutover.PredecessorAccounting(
                self.minimum,
                () if close is None else (close,),
                local,
                old_statuses,
                self.boundary.generation,
            ),
            coverage,
            expiry,
            statuses,
            read_closed=self._trace("closure", read_closed),
        )
        owners = retry_cutover.AccountingEnrollment(
            self.cutover,
            self.boundary.generation,
            self.minimum.lineage,
            enrolled,
        )

        def enroll(
            receiver: ledger.RunScope,
            record: str,
            meter: retry_routes.RequestMeter,
        ) -> retry_selection.EnrollmentRead | None:
            meter.charge()
            for _ in range(paid_enrollment_reads):
                assert close is not None
                observed = self.custody.read(meter)
                self.assertIsNone(observed.pending)
                self.assertEqual(observed.pin.minimum, close.entry)
            if receiver != writer or record != self.enrollment_record:
                return None
            return retry_selection.EnrollmentRead(
                receiver, record, owners, expiry, None, None, proof
            )

        def receive(
            api: core.GitHub,
            current: dict[str, Any],
            previous: dict[str, Any] | None,
            implementation: str,
            branch: str,
            now: datetime,
            floor: datetime,
            cutover: retry_cutover.Cutover,
            *,
            observations: core.ObservationHistory | None,
        ) -> recovery.ServiceContext:
            result = select(
                api,
                current,
                previous,
                implementation,
                branch,
                now,
                floor,
                cutover,
                observations=observations,
            )
            self.receiver = result
            self.receiver_ready(result)
            return result

        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            self.provider.pr
        ]

        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }

        def registry(url: str, headers: object = None) -> bytes:
            self.assertIn("serde", url)
            return cargo_metadata("serde", "1.0.228", route_fixture.CREATED.isoformat())

        select = self._trace("receiver", retry_selection.select)
        confirm = self._trace("confirm-receipt", core.confirm_or_publish_candidate_pass)

        def confirm_receipt(
            api: core.GitHub,
            report: dict[str, Any],
            service_run: int,
            before: tuple[core.StatusIdentity, ...],
            receipt: core.VerifiedCandidateReceipt | None,
            *,
            stage: Callable[[tuple[core.StatusIdentity, ...]], None] | None = None,
        ) -> tuple[bool, core.VerifiedCandidateReceipt | None]:
            published, current = confirm(api, report, service_run, before, receipt, stage=stage)
            if current is not None:
                self.receipts.append(current)
                if admission_record is not None:
                    self.assertIsNotNone(stage)
                    assert self.receiver is not None and self.receiver.claim_observer is not None
                    settlement = self.receiver.claim_observer.subject_settlement
                    assert settlement is not None
                    self.assertIs(
                        retry_selection.source_policy(api.repository),
                        retry_selection.ProducerPolicy.SINGLE_ORIGINAL,
                    )
                    with self.assertRaisesRegex(recovery.RecoveryRefused, "retains a denial"):
                        retry_selection.require_subject_settlement(
                            self.receiver, self.boundary, settlement.receiver, prior=settlement
                        )
                    self.checked_live_spend_denial = True
            return published, current

        self.quote = None
        self.quoted_grant = self.quoted_route = None
        self.receipts.clear()
        self.checked_live_spend_denial = False
        self.failures.clear()
        self.hops.clear()
        self.receiver = None
        scope = core._ordinary_immutable_scope

        def selected_visit(api: core.GitHub, enabled: bool) -> AbstractContextManager[None]:
            # The scoped source verifier itself opens a cold scope before the
            # scheduled visit. Preserve it when disabling optional reuse.
            return scope(api, enabled and reuse)

        state: dict[str, Any] = {}
        try:
            with (
                tempfile.TemporaryDirectory() as output,
                patch.object(
                    retry_selection,
                    "_PRODUCER_POLICY",
                    retry_selection.ProducerPolicy.SINGLE_ORIGINAL,
                ),
                patch.object(retry_selection, "_controller", return_value=self),
                patch.object(
                    self, "read", create=True, side_effect=self._trace("enrollment-read", enroll)
                ),
                nullcontext()
                if self.use_stock_receiver()
                else patch.object(retry_selection, "select", side_effect=receive),
                nullcontext()
                if reuse
                else patch.object(core, "_ordinary_immutable_scope", side_effect=selected_visit),
                patch.object(
                    core, "immutable_tree", side_effect=self._trace("tree", core.immutable_tree)
                ),
                patch.object(
                    core, "confirm_or_publish_candidate_pass", side_effect=confirm_receipt
                ),
                patch.object(
                    scoped.ScopedSubjectSelection,
                    "issue",
                    autospec=True,
                    side_effect=self._trace("issue", scoped.ScopedSubjectSelection.issue),
                ),
                patch.object(
                    scoped_retry,
                    "dispatch",
                    side_effect=self._trace("route", scoped_retry.dispatch),
                ),
                patch.object(self.subject, "boundary", return_value=self.boundary),
                patch.object(self.provider, "service_client", client),
                patch.object(core, "still_current", side_effect=route_fixture.STILL_CURRENT),
                patch.object(dependencies, "fetch_metadata", side_effect=registry),
            ):
                self.api.status_clock = core.utc(row["created_at"])
                state = core.service(
                    client,
                    event_name="schedule",
                    event={},
                    implementation=C,
                    run_id=row["id"],
                    output=Path(output) / "state.json",
                    now=self.api.status_clock,
                    scoped_retry=route,
                )
        finally:
            self.assertIsNone(client._ordinary_objects)
            self.subject_status_reads = len(statuses.reads)
            self.subject_coverage_reads = len(coverage.reads)
        self.assertIsNotNone(self.receiver)
        assert self.receiver is not None and self.receiver.claim_observer is not None
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertTrue(state["recovery_frontier"]["observation_only"])
        self.assertIsNotNone(state["recovery_frontier"]["fence"])
        self.assertEqual(len(local.reads), 0)
        return state

    def assert_quote_refusal(
        self,
        requests: int,
        expected_error: str,
        *,
        prior: ledger.CloseRecord | None = None,
    ) -> None:
        assert self.receiver is not None and self.receiver.claim_observer is not None
        settlement = self.receiver.claim_observer.subject_settlement
        self.assertIsNotNone(settlement)
        assert settlement is not None
        self.assertEqual(settlement.spent_aliases, ())
        self.assertEqual(
            tuple(item.close for item in settlement.retirements), () if prior is None else (prior,)
        )
        self.assertEqual(self.subject_coverage_reads, 1)
        self.assertEqual(self.subject_status_reads, 1)
        self.assertEqual([item.run_id for item in self.receipts], [EDGE])
        self.assertIsNotNone(self.quoted_grant)
        self.assertIsNotNone(self.quoted_route)
        assert self.quoted_route is not None and self.quoted_grant is not None
        self.assertEqual(self.quoted_route.scope, self.scope(self.writer_row["id"]))
        self.assertIs(self.quoted_grant.settlement, settlement)
        self.assertEqual(self.quoted_grant.subject_boundary.minimum, self.minimum)
        self.assertEqual(
            [(item.publisher_run, item.reader) for item in self.quoted_route.binding.receipts],
            [(EDGE, C)],
        )
        self.assertEqual(self.quoted_route.binding.original_run, admission.RUN)
        self.assertIsNotNone(self.quote)
        assert self.quote is not None
        self.assertEqual(
            {key: self.quote[key] for key in ("before", "cap", "required", "scheduled_cap")},
            {"before": requests, "cap": 468, "required": 208, "scheduled_cap": 500},
        )
        self.assertGreater(self.quote["time_left"], self.quote["time_required"])
        [(chain, at)] = [(chain, at) for name, chain, at in self.failures if name == "route"]
        self.assertEqual(at, requests)
        self.assertEqual(chain[0], ("AccountingPreclaimDeferred", expected_error))
        if prior is None:
            self.assertEqual(chain[1][0], "AccountingPreclaimDeferred")
            self.assertLessEqual(requests + 208, self.quote["scheduled_cap"])
        else:
            self.assertEqual(chain[1][0], "ScheduledBudgetDeferred")
            self.assertGreater(requests + 208, self.quote["scheduled_cap"])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.grants, [])
        self.assertEqual(self.pending, [])
        self.assertEqual(self.api.posts, [])

    def assert_first_receipt_ceiling_refusal(self) -> None:
        # Projected combined q250. Eleven physical exact-attempt GETs leave
        # one request short under the receipt ceiling but inside the scheduler.
        extra_attempt_reads = 11
        self.visit(extra_attempt_reads=extra_attempt_reads)
        self.assertEqual(
            [end - start for _, start, end in self.sender.lane.acquisition_reads],
            [1] * extra_attempt_reads,
        )
        self.assert_quote_refusal(
            261, "accounting cannot leave the receipt service reserve for enrollment and claim"
        )

    def assert_cold_send(
        self, state: dict[str, Any], *, prior: ledger.CloseRecord | None = None
    ) -> None:
        assert self.receiver is not None and self.receiver.claim_observer is not None
        settlement = self.receiver.claim_observer.subject_settlement
        assert settlement is not None
        self.assertEqual(
            tuple(item.close for item in settlement.retirements),
            () if prior is None else (prior,),
        )
        self.assertEqual(settlement.spent_aliases, ())
        self.assertEqual([item.run_id for item in self.receipts], [EDGE])
        self.assertIsNotNone(self.quote)
        assert self.quote is not None
        self.assertEqual(self.quote["required"], 208)
        self.assertEqual(self.quote["cap"], 468)
        self.assertLessEqual(self.quote["before"], 260)
        self.assertEqual(self.writes, ["admit", "intent", "charge"], state["infrastructure_errors"])
        self.assertEqual(
            [
                (name, end - start)
                for name, start, end, _ in self.hops
                if name in {"protected-host", "admit"}
            ],
            [("protected-host", 10), ("admit", 3)],
        )
        self.assertEqual(len(self.pending), 1)
        self.assertEqual(len(self.grants), 1)
        self.assertEqual(
            [
                (name, end - start)
                for name, start, end, _ in self.hops
                if name in {"intent", "debit", "witness"}
            ],
            [("intent", 9), ("debit", 9), ("witness", 3), ("witness", 3)],
        )
        self.assertEqual([end - start for _, start, end in self.sender.lane.approval_reads], [1])
        self.assertEqual(self.sender.initiations, self.sender.opened)
        (opened_at,) = self.sender.opened
        last_witness = [end for name, _, end, _ in self.hops if name == "witness"][-1]
        self.assertEqual(opened_at - last_witness, 2)
        self.assertEqual(self.provider.send_hops, self.sender.opened)
        self.assertEqual(self.api.posts, [RAW_POST])
        self.assertEqual(
            self.provider.requests_seen.count(
                ("GET", f"/repos/{self.api.repository}/git/commits/{C}", 200)
            ),
            1,
        )
        self.assertEqual(state["reruns"], {self.boundary.original.tested: admission.RUN})

    def assert_no_write(self) -> None:
        assert self.receiver is not None and self.receiver.claim_observer is not None
        self.assertIsNone(self.receiver.claim_observer.subject_settlement)
        self.assertIsNone(self.quote)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.grants, [])
        self.assertEqual(self.pending, [])
        self.assertNotIn(RAW_POST, self.api.posts)
