"""Measure the first honest protected-input boundary of the cold ordinary service."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
from collections.abc import Callable
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch
from uuid import uuid4

import test_joined_ordinary_service as fixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_routes, retry_selection, scoped_retry
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_approval_source as approval
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_scoped as scoped_host
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci import retry_subject_selection as subject
from boxferry_ci.retry_ledger_records import Policy

APPROVAL_READ_SECONDS = 0.5
# The reader-gated empty successor projects q256 before two
# factual acquisitions. This default-quote lane still needs 208 requests.
SUCCESSOR_ACQUIRED_QUOTE = 258
SUCCESSOR_ONE_SHORT_QUOTE = 261
SUCCESSOR_EXTRA_READS = SUCCESSOR_ONE_SHORT_QUOTE - SUCCESSOR_ACQUIRED_QUOTE


class ColdOrdinaryBridgeFixture(unittest.TestCase):
    bounded_ordinary = False
    immutable_blob_batches = False

    def setUp(self) -> None:
        case = fixture.OrdinaryJoinedTests()
        self.addCleanup(case.doCleanups)
        self.setup_lane(case)

    def setup_lane(
        self, case: fixture.OrdinaryJoinedTests, *, ordinary_quote: bool = False
    ) -> None:
        self.ordinary_quote = ordinary_quote
        self.case = case
        case.setup_receiver(self.open_protected_lifetime)
        self.approval_reads: list[tuple[str, int, int]] = []
        self.approval_timeouts: list[float] = []
        self.approval_elapsed: list[float] = []
        self.acquisition_reads: list[tuple[str, int, int]] = []
        self.protected_enrollment = Mock()
        self.protected_intent = Mock()
        self.protected_debit = Mock()

    def permits_admission(self, _admission: ledger.Admission) -> bool:
        return False

    def permits_claim(self, _admission: ledger.Admission, _request: ledger.ClaimRequest) -> bool:
        return False

    def open_protected_lifetime(self) -> None:
        case = self.case
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.view = home / "approved-views"
        case.external_requests += 1
        with closing(sqlite3.connect(self.view, isolation_level=None)) as connection:
            connection.execute("CREATE TABLE current_approval (challenge TEXT PRIMARY KEY)")
        lineage = uuid4().hex * 2
        place = disk.Placement(
            home / "journal",
            home / "witness",
            fixture.admission.REPO_ID,
            ledger.Checkpoint(0, "0" * 64, lineage),
            64,
            requires_intent=True,
            scoped=True,
        )
        anchor = home / "anchor"
        lifetime = time.monotonic() + 140
        issue_deadline = lifetime - 10

        def maintenance_charge() -> float:
            case.external_requests += 1
            return 2.0

        maintenance = retry_routes.RequestMeter(maintenance_charge, lambda: None, lambda _: None)
        case.maintenance = maintenance

        def authorize(
            proposed: disk.Placement, path: Path, expires: float, meter: retry_routes.RequestMeter
        ) -> bool:
            meter.charge()
            return (proposed, path, expires) == (place, anchor, lifetime)

        def covered(
            scope: ledger.RunScope,
            leaf: tuple[ledger.Writer, str] | None,
            meter: retry_routes.RequestMeter,
        ) -> bool:
            meter.charge()
            return case.coverage_ok and scope in case.known and case.known[scope] == leaf

        self.approval = approval.ApprovalSource(
            approval.ApprovalPorts(self.read_approval, lambda: case.receiver),
            issue_deadline=issue_deadline,
            cost=ledger.Cost(1, APPROVAL_READ_SECONDS),
        )
        generation = case.subject.backend.ledger.generation
        unit = scoped_host.Bound(1, 1)
        limits = subject.ORDINARY_LIMITS if self.ordinary_quote else subject.RETAINED_LIMITS
        self.bridge_ports = bridge.BridgePorts(
            authorize,
            self.approval.authenticate,
            disk.ControllerAuthority(
                lambda policy: policy.generation == generation,
                self.permits_admission,
                lambda scope: scope in case.known,
                lambda scope: scope in case.known,
                lambda: True,
                self.permits_claim,
            ),
            covered,
        )
        self.bridge = bridge.ScopedLocalHostBridge(
            place,
            anchor,
            lifetime,
            self.bridge_ports,
            local.LocalBounds(
                unit,
                3,
                unit,
                scoped_host.Bounds(
                    scoped_host.Bound(0, 0.5), unit, unit, scoped_host.Bound(3, 3), unit, 2
                ),
            ),
            Policy(generation),
            limits=limits,
            maintenance=maintenance,
            issue_deadline=issue_deadline,
            allow_bounded_ordinary=self.bounded_ordinary,
            allow_immutable_blob_batches=self.immutable_blob_batches,
        )
        case.store = self.bridge.owner.controller
        custody = getattr(self.bridge.owner.refresh_selection, "__self__", None)
        assert type(custody) is local._Custody
        case.custody = custody
        case.minimum = case.subject.minimum = self.bridge.minimum
        assert case.subject.record is not None
        case.subject.record = replace(case.subject.record, lineage=lineage)

    def read_approval(
        self, challenge: str, meter: retry_routes.RequestMeter, deadline: float
    ) -> approval.ApprovalInputs | None:
        self.assertEqual(deadline, self.approval.issue_deadline)
        client = self.case.client
        assert client is not None
        before = client.requests
        started = time.monotonic()
        timeout = meter.charge()
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, APPROVAL_READ_SECONDS)
        with closing(
            sqlite3.connect(
                self.view.as_uri() + "?mode=ro",
                uri=True,
                timeout=timeout,
                isolation_level=None,
            )
        ) as connection:
            result = connection.execute(
                "SELECT challenge FROM current_approval WHERE challenge=?", (challenge,)
            ).fetchone()
        meter.check_deadline()
        self.approval_reads.append((challenge, before, client.requests))
        self.approval_timeouts.append(timeout)
        self.approval_elapsed.append(time.monotonic() - started)
        self.assertIsNone(result)
        # No independently authenticated receipt-bearing view is present.
        # Neither the route request nor the actual receiver can invent it.
        return None

    def visit(
        self,
        close: ledger.CloseRecord | None = None,
        *,
        acquire: bool = False,
        one_short: bool = False,
        fault: str = "",
        prior_admission: ledger.Admission | None = None,
        assert_no_effect: bool = True,
        reuse: bool = True,
        paid_enrollment_reads: int = 0,
        extra_attempt_reads: int = 0,
    ) -> dict[str, Any]:
        case = self.case
        if one_short:
            self.assertTrue(acquire)
            self.assertIsNotNone(close)
        selector = subject.ScopedSubjectSelection(
            case.subject, proof_cost=fixture.route_fixture.selected.PROOF_COST, bridge=self.bridge
        )
        route = scoped_retry.ScopedRetry(case.route.birth, selector, retained=None)
        calculate = self.bridge.admission_quote
        original_dispatch = scoped_retry.dispatch

        def quote(
            grant: subject.ScopedSubjectGrant, proof: retry_routes.RouteProof
        ) -> subject.ScopedAdmissionQuote:
            client = case.client
            assert client is not None
            self.assertEqual(grant.deadline, self.approval.issue_deadline)
            assert case.receiver is not None and case.receiver.claim_observer is not None
            self.assertIs(grant.settlement, case.receiver.claim_observer.subject_settlement)
            self.assertEqual(grant.subject_boundary.minimum, self.bridge.minimum)
            result = calculate(grant, proof)
            if self.ordinary_quote:
                assert case.subject.record is not None
                self.assertEqual(
                    case.subject.record.routes,
                    (ledger.Route.ORDINARY, ledger.Route.RETAINED_ORIGINAL),
                )
                self.assertIs(grant.route, ledger.Route.ORDINARY)
                self.assertIs(proof.binding.route, ledger.Route.ORDINARY)
                limits = (
                    subject.BOUNDED_ORDINARY_LIMITS
                    if self.bridge.bounded_ordinary
                    else subject.ORDINARY_LIMITS
                )
                self.assertEqual(result.before_claim, limits.before_claim)
            case.quoted_grant, case.quoted_route = grant, proof
            case.quote = {
                "before": client.requests,
                "cap": client.request_limit,
                "required": result.setup.requests + result.before_claim.requests,
                "scheduled_cap": (
                    client._scheduled_work.request_limit if client._scheduled_work else -1
                ),
                "setup": result.setup.requests,
                "claim": result.before_claim.requests,
                "time_required": result.setup.seconds + result.before_claim.seconds,
                "time_left": min(
                    min(client.deadline, subject.live_deadline(grant)) - time.monotonic(),
                    (grant.expires_at - datetime.now(UTC)).total_seconds(),
                ),
            }
            return result

        def cold_dispatch(
            client: core.GitHub,
            selected: scoped_retry.ScopedRetry,
            receiver: recovery.ServiceContext,
            original: core.Candidate,
            receipt: core.VerifiedCandidateReceipt,
            implementation: str,
            branch: str,
            record_spend: Callable[[], None],
        ) -> None:
            self.assertIs(client, case.client)
            self.assertIs(receiver, case.receiver)
            if acquire:
                # The owner has neither fact in its authenticated view. Pay
                # for independent acquisitions before the real route reproof.
                before = client.requests
                failed = client.get(f"actions/runs/{fixture.admission.RUN}")
                self.assertEqual(
                    retry_routes.attempt_digest(failed),
                    retry_routes.attempt_digest(case.provider.original_run),
                )
                self.acquisition_reads.append(("original-detail", before, client.requests))
                before = client.requests
                recovery.active_queue_protection(client, "main")
                self.acquisition_reads.append(("effective-protection", before, client.requests))
            # Repeated readbacks spend real provider budget without adding approval.
            for _ in range(extra_attempt_reads + (SUCCESSOR_EXTRA_READS if one_short else 0)):
                before = client.requests
                attempt = client.get(f"actions/runs/{fixture.admission.RUN}/attempts/1")
                self.assertEqual(
                    retry_routes.attempt_digest(attempt),
                    retry_routes.attempt_digest(case.provider.original_run),
                )
                self.acquisition_reads.append(("exact-attempt-recheck", before, client.requests))
            original_dispatch(
                client, selected, receiver, original, receipt, implementation, branch, record_spend
            )

        enroll = case.store.enroll
        advance = local._Custody.advance
        disk_intent = disk.Storage.scoped_intent
        disk_debit = disk.Storage.scoped_debit

        def ordered_enroll(
            selected: scoped_host.Selection, meter: retry_routes.RequestMeter
        ) -> ledger.Checkpoint:
            self.protected_enrollment(selected, meter)
            result = enroll(selected, meter)
            case.enrolled.append(selected)
            return result

        def ordered_advance(
            owner: local._Custody, request: disk.CommitIntent, meter: retry_routes.RequestMeter
        ) -> scoped_host.Anchor:
            result = advance(owner, request, meter)
            if owner is case.custody:
                kind = json.loads(request.body)["kind"]
                case.writes.append(kind)
                if kind == "charge" and case.lost_reply:
                    raise OSError("disconnected lost debit reply after protected minimum advance")
            return result

        def record_intent(
            store: disk.Storage,
            record: str,
            claim: ledger.ClaimRequest,
            meter: retry_routes.RequestMeter,
        ) -> ledger.Checkpoint:
            self.protected_intent(record, claim)
            return disk_intent(store, record, claim, meter)

        def record_debit(
            store: disk.Storage,
            record: str,
            claim: ledger.ClaimRequest,
            meter: retry_routes.RequestMeter,
        ) -> ledger.ChargeRecord:
            self.protected_debit(record, claim)
            return disk_debit(store, record, claim, meter)

        open_host = self.bridge.host
        observe = bridge._LiveHost.observe_claim
        verify = bridge._LiveHost.verify_claim

        def protected_host(
            grant: subject.ScopedSubjectGrant,
            proof: retry_routes.RouteProof,
            deadline: float,
            meter: retry_routes.RequestMeter,
        ) -> bridge.InitiatingScopedClaimHost | None:
            current = open_host(grant, proof, deadline, meter)
            if current is not None:
                case.grants.append(grant)
            return current

        def pending(
            current: bridge._LiveHost,
            request: ledger.ClaimRequest,
            meter: retry_routes.RequestMeter,
        ) -> bool:
            assert case.receiver is not None
            self.assertIn(
                {"run_id": request.writer.scope.run, "run_attempt": request.writer.scope.attempt},
                retry_selection.observer_frontier(case.receiver)["pending"],
            )
            case.pending.append(request)
            return observe(current, request, meter)

        def witness(
            current: bridge._LiveHost,
            ack: ledger.ClaimAck,
            minimum: ledger.Checkpoint,
            challenge: str,
        ) -> ledger.VerifiedClaim | None:
            result = verify(current, ack, minimum, challenge)
            if result is not None and case.change_at_witness:
                case.api.responses["pulls/17"]["mergeable"] = False
                case.change_at_witness = False
            return result

        with (
            patch.object(self.bridge, "admission_quote", side_effect=quote),
            patch.object(
                self.bridge, "host", side_effect=case._trace("protected-host", protected_host)
            ),
            patch.object(scoped_retry, "dispatch", side_effect=cold_dispatch),
            patch.object(case.store, "enroll", side_effect=ordered_enroll),
            patch.object(local._Custody, "advance", ordered_advance),
            patch.object(disk.Storage, "scoped_intent", record_intent),
            patch.object(disk.Storage, "scoped_debit", record_debit),
            patch.object(bridge._LiveHost, "admit", case._trace("admit", bridge._LiveHost.admit)),
            patch.object(bridge._LiveHost, "observe_claim", case._trace("intent", pending)),
            patch.object(bridge._LiveHost, "claim", case._trace("debit", bridge._LiveHost.claim)),
            patch.object(bridge._LiveHost, "verify_claim", case._trace("witness", witness)),
        ):
            state = case.visit_receiver(
                route=route,
                close=close,
                fault=fault,
                admission_record=prior_admission,
                reuse=reuse,
                paid_enrollment_reads=paid_enrollment_reads,
            )
        if assert_no_effect:
            self.protected_enrollment.assert_not_called()
            self.protected_intent.assert_not_called()
            self.protected_debit.assert_not_called()
            self.assertEqual(case.api.posts, [])
            self.assertEqual(state["reruns"], {})
        self.assertFalse(state["recovery_frontier"]["authority"])
        return state
