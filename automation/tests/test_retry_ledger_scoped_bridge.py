"""Offline selection bridge controls with actual local custody and one route meter."""

from __future__ import annotations

import json
import sqlite3
import time
import unittest
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from io import BytesIO
from typing import Any
from unittest.mock import patch
from urllib.request import Request

import test_retry_ledger_local_custody as local_fixture
import test_retry_subject_selection as subject_fixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_routes, retry_selection, retry_subject
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci import retry_subject_selection as subject
from boxferry_ci.retry_ledger_records import Policy
from boxferry_ci.retry_ledger_scoped import Selection

RETAINED_LIMITS = ledger.Limits(
    ledger.Cost(195, 87.5),
    ledger.Cost(177, 68.5),
    ledger.Cost(174, 65),
    ledger.Cost(5, 8),
    ledger.Cost(2, 4.5),
)


class ScopedHostBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.custody = local_fixture.LocalCustodyTests()
        self.custody.setUp()
        self.addCleanup(self.custody.doCleanups)
        self.case = subject_fixture.ScopedSubjectTests()
        self.case.setUp()
        self.controller = self.case.controller
        self.custody.place = replace(
            self.custody.place, repository_id=self.controller.subject.repository_id
        )
        self.auth_reads = 0
        self.fault = ""
        self.live_changes: dict[str, Any] = {}
        self.time_limit: float | None = None
        self.reserves: list[ledger.Cost] = []
        self.limit: int | None = None
        self.meter = retry_routes.RequestMeter(self.custody.charge, lambda: None, self.reserve)
        self.deadline = self.custody.end - 10
        self.custody.limits = RETAINED_LIMITS
        ports = self.custody.ports
        self.bridge = bridge.ScopedLocalHostBridge(
            self.custody.place,
            self.custody.anchor,
            self.custody.end,
            bridge.BridgePorts(
                ports.authorize_new, self.authenticate, ports.authority, ports.covers_senders
            ),
            self.custody.bounds,
            Policy(self.controller.backend.ledger.generation),
            self.custody.limits,
            self.meter,
            issue_deadline=self.deadline,
        )
        self.controller.minimum = self.controller.backend.ledger.head = self.bridge.minimum
        record = self.controller.record
        assert record is not None
        self.record = replace(record, lineage=self.bridge.minimum.lineage)
        self.controller.record = self.record
        writer = self.controller.writer.scope
        self.context = subject_fixture.with_observer(
            recovery.ServiceContext(
                None, {}, self.controller.writer_created, writer.run, writer.attempt, False, False
            ),
            self.controller,
        )
        self.bind_route(ledger.Route.ORDINARY)

    def bind_route(self, route: ledger.Route, archive_expiry: datetime | None = None) -> None:
        self.route = route
        self.live_base = (
            self.controller.subject.base
            if route is ledger.Route.ORDINARY
            else subject_fixture.LIVE_B
        )
        observation = self.context.claim_observer
        assert observation is not None and observation.subject_settlement is not None
        live = self.controller.snapshot(self.record, "a" * 64, route, self.live_base)
        approval = subject_fixture.protected_approval(
            self.record,
            live,
            observation.subject_settlement,
            subject_fixture.model_receipt(
                self.record.catalog.subject,
                self.record.catalog.ordinary.reader,
                publisher=196 if route is ledger.Route.RETAINED_ORIGINAL else 190,
            ),
            self.bridge.issue_deadline,
            archive_expiry=archive_expiry,
        )
        self.expected = approval.grant
        self.expected_live_proof = approval.selection.proof
        self.approved = approval.selection.admission
        self.case.selector = subject.ScopedSubjectSelection(
            self.controller, proof_cost=subject_fixture.PROOF_COST
        )
        self.grant = self.issue(self.case.selector)
        self.proof = self.route_proof(self.grant, archive_expiry)
        self.assertIsNot(self.expected, self.grant)
        self.assertIsNot(self.expected_live_proof, self.proof)

    def route_proof(
        self, grant: subject.ScopedSubjectGrant, archive_expiry: datetime | None
    ) -> retry_routes.RouteProof:
        proof = self.case.route_proof(grant)
        binding = proof.binding
        if grant.route is ledger.Route.RETAINED_ORIGINAL:
            # The protected historical publisher R follows S=195 and precedes W=200.
            binding = replace(binding, receipts=(replace(binding.receipts[0], publisher_run=196),))
        return replace(proof, binding=binding, retained_archive_expires_at=archive_expiry)

    def issue(self, selector: subject.ScopedSubjectSelection) -> subject.ScopedSubjectGrant:
        with patch.object(
            retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
        ):
            return selector.issue(
                self.controller.subject,
                self.route,
                self.live_base,
                self.meter,
                self.bridge.issue_deadline,
                context=self.context,
            )

    def reserve(self, cost: ledger.Cost) -> None:
        self.reserves.append(cost)
        if self.time_limit is not None and cost.seconds > self.time_limit:
            raise recovery.AccountingPreclaimDeferred("fixture route duration exhausted")
        if self.limit is not None and self.custody.hops + cost.requests > self.limit:
            raise recovery.AccountingPreclaimDeferred("fixture route reserve exhausted")

    def authenticate(
        self, challenge: str, meter: retry_routes.RequestMeter
    ) -> bridge.ApprovedSelection:
        self.auth_reads += 1
        live = self.controller.read_live(
            self.record,
            challenge,
            self.route,
            self.live_base,
            meter,
            self.deadline,
        )
        if self.fault == "extra-hop":
            meter.charge()
        live = replace(live, **self.live_changes)
        expected = self.expected
        if self.fault == "stale-settlement":
            expected = replace(
                expected, settlement=replace(expected.settlement, coverage_evidence="f" * 64)
            )
        selected = Selection(
            self.expected_live_proof,
            self.approved,
            self.bridge.minimum.lineage,
            self.bridge.issue_deadline,
        )
        return bridge.ApprovedSelection(expected, selected, self.record, live)

    def host(self) -> bridge.InitiatingScopedClaimHost:
        host = self.bridge.host(
            self.grant, self.proof, subject.live_deadline(self.grant), self.meter
        )
        assert host is not None
        return host

    def request(self) -> ledger.ClaimRequest:
        approved = self.approved
        return ledger.ClaimRequest(
            approved.writer,
            approved.invocation,
            "f" * 64,
            approved.binding.digest,
            approved.binding.allowance_keys,
            approved.deadline,
            approved.generation,
        )

    def test_retained_195_request_ladder_with_real_host(self) -> None:
        expiry = datetime.now(UTC) + timedelta(seconds=106)
        self.bind_route(ledger.Route.RETAINED_ORIGINAL, expiry)
        before = self.custody.hops
        self.limit = before + 13 + 195
        self.time_limit = 101.5
        host = self.host()
        qualified = host.admit(self.proof, self.meter)
        assert qualified is not None
        self.assertEqual(self.custody.hops - before, 13)
        self.assertEqual(qualified.admission, self.approved)
        self.assertIsNotNone(qualified.admission.binding.preparation)
        self.assertEqual(qualified.limits, RETAINED_LIMITS)
        self.assertIn(ledger.Cost(208, 101.5), self.reserves)

        observed = subject._ObservedHost(host, lambda _request: None, self.meter, lambda: None)
        ceiling = self.limit
        budget = ledger.Budget(
            self.deadline, time.monotonic, disk.utc_now, lambda: ceiling - self.custody.hops
        )
        session = ledger.ClaimSession(
            observed,
            observed,
            qualified.admission,
            qualified.checkpoint,
            budget,
            qualified.limits,
            enabled=True,
        )
        before = self.custody.hops
        session.claim()
        self.assertEqual(self.custody.hops - before, 9 + 9 + 3)

        def final_reproof() -> ledger.Binding:
            for _ in range(169):
                self.meter.charge()
            return self.proof.binding

        before = self.custody.hops
        session.consume(final_reproof)
        self.assertEqual(self.custody.hops - before, 169 + 3)
        self.meter.charge()  # Final original-attempt GET.
        before = self.custody.hops
        altered = replace(self.proof, original_attempt_digest="f" * 64)
        with self.assertRaisesRegex(ledger.Refused, "lacks this live final proof and debit"):
            host.consume_initiation(altered)
        host.consume_initiation(self.proof)
        self.assertEqual(self.custody.hops, before)
        self.meter.charge()  # Inert provider request.
        self.assertEqual(self.custody.hops, ceiling)
        with self.assertRaisesRegex(ledger.Refused, "already consumed"):
            host.consume_initiation(self.proof)

    def test_retained_substituted_and_omitted_expiry_never_enroll(self) -> None:
        expiry = datetime.now(UTC) + timedelta(seconds=106)
        self.bind_route(ledger.Route.RETAINED_ORIGINAL, expiry)
        durable = self.custody.images()
        for supplied, message, reads in (
            (None, "retained archive expiry is unavailable", 0),
            (expiry - timedelta(seconds=1), "protected selection differs", 1),
            (expiry + timedelta(seconds=1), "protected selection differs", 1),
        ):
            with self.subTest(supplied=supplied):
                before, auth_reads = self.custody.hops, self.auth_reads
                proof = replace(self.proof, retained_archive_expires_at=supplied)
                with self.assertRaisesRegex(ledger.Refused, message):
                    self.bridge.host(self.grant, proof, self.deadline, self.meter)
                self.assertEqual(self.auth_reads - auth_reads, reads)
                self.assertEqual(self.custody.hops - before, reads)
                self.assertEqual(self.custody.images(), durable)

        self.expected_live_proof = replace(
            self.expected_live_proof,
            retained_archive_expires_at=expiry.astimezone(timezone(timedelta(hours=1))),
        )
        with self.assertRaisesRegex(
            ledger.Refused, "protected retained archive expiry is not exact UTC"
        ):
            self.host()
        self.assertEqual(self.custody.images(), durable)

    def test_retained_archive_expiry_after_admission_blocks_intent(self) -> None:
        expiry = datetime.now(UTC) + timedelta(seconds=106)
        self.bind_route(ledger.Route.RETAINED_ORIGINAL, expiry)
        host = self.host()
        host.admit(self.proof, self.meter)
        durable = self.custody.images()
        with patch.object(bridge, "datetime", wraps=datetime) as clock:
            clock.now.return_value = expiry
            with self.assertRaisesRegex(ledger.Refused, "scoped bridge authorization expired"):
                host.observe_claim(self.request(), self.meter)
        self.assertIsNone(host.claim(self.request()))
        self.assertEqual(self.custody.images(), durable)

    def test_exact_quote_real_claim_and_two_fresh_confirmations(self) -> None:
        before = self.custody.hops
        quote = self.bridge.admission_quote(self.grant, self.proof)
        self.assertEqual(self.custody.hops, before)
        self.assertEqual(quote.setup.requests, 13)
        self.assertEqual(quote.before_claim, self.custody.limits.before_claim)
        self.limit = before + quote.setup.requests + quote.before_claim.requests
        host = self.host()
        self.assertEqual(self.custody.hops - before, 10)
        before = self.custody.hops
        verdict = host.admit(self.proof, self.meter)
        assert verdict is not None
        self.assertIs(verdict.ledger, host)
        self.assertIs(verdict.witness, host)
        self.assertEqual(verdict.admission, self.approved)
        self.assertEqual(verdict.checkpoint.sequence, self.bridge.minimum.sequence + 1)
        self.assertEqual(self.custody.hops - before, 3)
        request = self.request()
        before = self.custody.hops
        self.assertTrue(host.observe_claim(request, self.meter))
        self.assertEqual(self.custody.hops - before, 9)
        before = self.custody.hops
        ack = host.claim(request)
        assert ack is not None
        self.assertEqual(self.custody.hops - before, 9)
        self.assertEqual(ack.entry.sequence, verdict.checkpoint.sequence + 2)
        for challenge in ("8" * 64, "9" * 64):
            before = self.custody.hops
            confirmed = host.verify_claim(ack, verdict.checkpoint, challenge)
            assert confirmed is not None
            self.assertEqual((confirmed.charge, confirmed.challenge), (ack.charge, challenge))
            self.assertEqual(self.custody.hops - before, 3)
        self.assertIsNone(host.claim(request))
        after = self.custody.images()
        self.limit = None
        with self.assertRaises(ledger.Refused):
            self.host()
        self.assertEqual(self.custody.images(), after)

    def test_one_short_and_extra_protected_hop_refuse_before_enrollment(self) -> None:
        images = self.custody.images()
        before = self.custody.hops
        self.limit = before + 207
        with self.assertRaisesRegex(recovery.AccountingPreclaimDeferred, "reserve exhausted"):
            self.host()
        self.assertEqual((self.custody.hops, self.auth_reads), (before, 0))
        self.assertEqual(self.custody.images(), images)

        self.limit += 1
        self.time_limit = 100.5
        with self.assertRaisesRegex(recovery.AccountingPreclaimDeferred, "duration exhausted"):
            self.host()
        self.assertEqual((self.custody.hops, self.auth_reads), (before, 0))
        self.assertEqual(self.custody.images(), images)

        self.time_limit = None
        self.fault = "extra-hop"
        with self.assertRaisesRegex(
            recovery.RecoveryRefused, "qualified ledger hop limit exceeded"
        ):
            self.host()
        self.assertEqual((self.custody.hops, self.auth_reads), (before + 1, 1))
        self.assertEqual(self.custody.images(), images)

    def test_substituted_receipt_writer_deadline_and_settlement_refuse(self) -> None:
        before = self.custody.images()
        receipt = replace(self.proof.binding.receipts[0], artifact=911)
        foreign = replace(self.proof, binding=replace(self.proof.binding, receipts=(receipt,)))
        with self.assertRaisesRegex(ledger.Refused, "protected selection differs"):
            self.bridge.host(self.grant, foreign, self.deadline, self.meter)
        with self.assertRaisesRegex(ledger.Refused, "exact original deadline"):
            self.bridge.host(self.grant, self.proof, self.deadline - 1, self.meter)
        scope = replace(self.grant.writer.scope, run=self.grant.writer.scope.run + 1)
        foreign_grant = replace(self.grant, writer=replace(self.grant.writer, scope=scope))
        with self.assertRaisesRegex(ledger.Refused, "protected selection differs"):
            self.bridge.host(
                foreign_grant, replace(self.proof, scope=scope), self.deadline, self.meter
            )
        self.fault = "stale-settlement"
        with self.assertRaisesRegex(ledger.Refused, "protected selection differs"):
            self.host()
        self.assertEqual(self.custody.images(), before)

    def test_live_evidence_substitution_does_not_publish_or_enroll(self) -> None:
        self.bind_route(ledger.Route.RETAINED_ORIGINAL, datetime.now(UTC) + timedelta(seconds=106))
        before = self.custody.images()
        preparation = self.expected.preparation
        assert preparation is not None
        for changes in (
            {"original_attempt": "a" * 64},
            {"failure_proof": "b" * 64},
            {"graph_proof": "c" * 64},
            {"policy_proof": "d" * 64},
            {"protection_proof": "e" * 64},
            {"preparation": replace(preparation, preparation_entry=None)},
            {"subject_boundary": replace(self.expected.subject_boundary, branch="other")},
        ):
            with self.subTest(field=next(iter(changes))):
                self.live_changes = changes
                with self.assertRaisesRegex(ledger.Refused, "protected history differs"):
                    self.host()
                self.assertEqual(self.custody.images(), before)

    def test_original_deadline_shared_independent_earlier_bound_wins(self) -> None:
        early = self.deadline - 3
        self.expected = replace(self.expected, monotonic_expiry=early)
        host = self.host()
        host.admit(self.proof, self.meter)
        before = self.custody.images()
        with patch.object(bridge.time, "monotonic", return_value=early):
            with self.assertRaisesRegex(ledger.Refused, "scoped bridge authorization expired"):
                host.observe_claim(self.request(), self.meter)
        self.assertEqual(self.custody.images(), before)

    def test_scoped_dispatch_sends_once_after_real_debit(self) -> None:
        self.dispatch_with_initiation(revoke_in_get=False)

    def test_revocation_during_final_get_blocks_initiation_after_debit(self) -> None:
        self.dispatch_with_initiation(revoke_in_get=True)

    def test_ambiguous_request_initiation_cannot_be_replayed(self) -> None:
        self.dispatch_with_initiation(revoke_in_get=False, lost_post=True)

    def dispatch_with_initiation(self, *, revoke_in_get: bool, lost_post: bool = False) -> None:
        effects: list[str] = []
        debits: list[ledger.ChargeRecord] = []
        hosts: list[bridge.InitiatingScopedClaimHost] = []
        constructed: list[tuple[str, str, bytes | None, int]] = []
        opened: list[str] = []
        sends: list[tuple[Callable[[datetime], object], datetime]] = []
        api = self.case.api
        path = f"/repos/{api.repository}/actions/runs/{self.controller.subject.run}"
        debit = disk.Storage.scoped_debit

        def capture_debit(
            store: disk.Storage,
            record: str,
            request: ledger.ClaimRequest,
            meter: retry_routes.RequestMeter,
        ) -> ledger.ChargeRecord:
            charge = debit(store, record, request, meter)
            debits.append(charge)
            return charge

        original_host = self.bridge.host

        def attach(
            grant: subject.ScopedSubjectGrant,
            proof: retry_routes.RouteProof,
            deadline: float,
            meter: retry_routes.RequestMeter,
        ) -> bridge.InitiatingScopedClaimHost:
            host = original_host(grant, proof, deadline, meter)
            assert host is not None
            hosts.append(host)
            return host

        def construct(
            url: str, *, data: bytes | None, headers: dict[str, str], method: str
        ) -> Request:
            request = Request(url, data=data, headers=headers, method=method)
            constructed.append((method, request.selector, data, api.requests))
            return request

        original_post = api.scoped_retry_post

        def capture_post(
            identifier: int, authorize: Callable[[], None], /
        ) -> Callable[[datetime], object]:
            post = original_post(identifier, authorize)

            def send(expiry: datetime) -> object:
                sends.append((post, expiry))
                return post(expiry)

            return send

        def open_request(request: Request, timeout: float) -> BytesIO:
            del timeout
            method = request.get_method()
            opened.append(method)
            if method == "GET":
                self.assertEqual(request.selector, path)
                if revoke_in_get:
                    self.bridge.owner.revoke(grant.writer.scope, self.meter)
                return BytesIO(json.dumps(self.controller.original_run).encode())
            self.assertEqual(
                (request.get_method(), request.selector, request.data),
                ("POST", f"{path}/rerun-failed-jobs", b"{}"),
            )
            self.assertEqual(len(debits), 1)
            self.assertEqual(debits[0].request.allowance_keys, self.approved.binding.allowance_keys)
            self.assertEqual(effects, ["debit", "attempt"])
            effects.append("actions/runs/100/rerun-failed-jobs")
            if lost_post:
                self.bridge.owner.revoke(grant.writer.scope, self.meter)
                raise OSError("ambiguous local transport response")
            return BytesIO(b"{}")

        selector = subject.ScopedSubjectSelection(
            self.controller, proof_cost=subject_fixture.PROOF_COST, bridge=self.bridge
        )
        with patch.object(
            retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
        ):
            grant = selector.issue_for_route(
                self.controller.subject,
                self.route,
                self.live_base,
                retry_routes.request_meter(api),
                context=self.context,
            )
        proof = self.route_proof(grant, None)

        before_dispatch, prior_reads = api.requests, self.auth_reads

        def dispatch() -> None:
            selector.dispatch(
                grant,
                api,
                proof,
                lambda: proof,
                lambda: effects.append("debit"),
                lambda: effects.append("attempt"),
                context=self.context,
            )

        with (
            patch.object(self.bridge, "host", side_effect=attach),
            patch.object(disk.Storage, "scoped_debit", capture_debit),
            patch.object(core, "Request", side_effect=construct),
            patch.object(core, "build_opener", return_value=self),
            patch.object(self, "open", open_request, create=True),
            patch.object(api, "scoped_retry_post", side_effect=capture_post),
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            ),
        ):
            if revoke_in_get:
                with self.assertRaisesRegex(
                    ledger.Refused, r"^protected selection revoked before request initiation$"
                ):
                    dispatch()
            elif lost_post:
                with self.assertRaisesRegex(
                    core.EligibilityError, "GitHub metadata transport failed: OSError"
                ):
                    dispatch()
            else:
                dispatch()
            durable = self.custody.images()
            auth_reads = self.auth_reads
            requests = api.requests
            with self.assertRaisesRegex(
                retry_subject.Refused, r"^dispatch lacks this live one-use scoped grant$"
            ):
                dispatch()
            ((send, expiry),) = sends
            with self.assertRaisesRegex(
                core.EligibilityError, r"^scoped failed-jobs POST was already attempted$"
            ):
                send(expiry)
        (charge,) = debits
        self.assertEqual(charge.request.allowance_keys, self.approved.binding.allowance_keys)
        self.assertEqual(self.auth_reads - prior_reads, 1)
        self.assertEqual(
            constructed,
            [
                ("GET", path, None, before_dispatch + 42),
                ("POST", f"{path}/rerun-failed-jobs", b"{}", before_dispatch + 43),
            ],
        )
        self.assertEqual(opened, ["GET"] if revoke_in_get else ["GET", "POST"])
        self.assertEqual(api.requests - before_dispatch, 43)
        self.assertEqual(self.custody.images(), durable)
        self.assertEqual((self.auth_reads, api.requests), (auth_reads, requests))
        expected_effects = ["debit", "attempt"]
        if not revoke_in_get:
            expected_effects.append("actions/runs/100/rerun-failed-jobs")
            with self.assertRaisesRegex(ledger.Refused, "already consumed"):
                hosts[0].consume_initiation(proof)
        self.assertEqual(effects, expected_effects)

    def test_revoke_after_enrollment_keeps_claim_closed(self) -> None:
        sender = self.host()
        sender.admit(self.proof, self.meter)
        self.bridge.owner.revoke(self.grant.writer.scope, self.meter)
        before = self.custody.images()
        with self.assertRaisesRegex(ledger.Refused, "selection"):
            sender.observe_claim(self.request(), self.meter)
        self.assertIsNone(sender.claim(self.request()))
        with self.assertRaisesRegex(ledger.Refused, "current local selection"):
            self.host()
        self.assertEqual(self.custody.images(), before)

    def test_lost_durable_debit_reply_has_no_ack_or_second_enrollment(self) -> None:
        sender = self.host()
        sender.admit(self.proof, self.meter)
        request = self.request()
        self.assertTrue(sender.observe_claim(request, self.meter))
        debit = disk.Storage.scoped_debit

        def lost(
            store: disk.Storage,
            record: str,
            req: ledger.ClaimRequest,
            hop: retry_routes.RequestMeter,
        ) -> ledger.ChargeRecord:
            debit(store, record, req, hop)
            raise sqlite3.OperationalError("isolated lost debit reply")

        with (
            patch.object(disk.Storage, "scoped_debit", lost),
            self.assertRaisesRegex(ledger.Refused, "debit outcome"),
        ):
            sender.claim(request)
        self.assertIsNone(sender.claim(request))
        owner = self.bridge.owner
        checkpoint = owner.controller.reconcile(owner.meter(self.meter))
        self.assertIs(type(checkpoint), ledger.Checkpoint)
        scope = self.grant.writer.scope
        close = owner.controller.close(scope, owner.meter(self.meter))
        self.custody.covered[scope] = self.approved.writer, self.approved.invocation
        self.assertEqual(
            owner.controller.settle(close, owner.meter(self.meter)),
            (ledger.ChargeRecord(request, checkpoint),),
        )
        before = self.custody.images()
        with self.assertRaisesRegex(ledger.Refused, "spent"):
            self.host()
        self.assertEqual(self.custody.images(), before)

    def test_lost_enrollment_reply_cannot_issue_a_host_or_retry_the_write(self) -> None:
        enroll = disk.Storage.enroll

        def lost(
            store: disk.Storage, approved: ledger.Admission, hop: retry_routes.RequestMeter
        ) -> ledger.Checkpoint:
            enroll(store, approved, hop)
            raise sqlite3.OperationalError("isolated lost enrollment reply")

        with (
            patch.object(disk.Storage, "enroll", lost),
            self.assertRaisesRegex(OSError, "enrollment reply"),
        ):
            self.host()
        uncertain = self.custody.images()
        with self.assertRaisesRegex(ledger.Refused, "unresolved"):
            self.host()
        self.assertEqual(self.custody.images(), uncertain)
        owner = self.bridge.owner
        checkpoint = owner.controller.reconcile(owner.meter(self.meter))
        self.assertEqual(checkpoint.sequence, self.bridge.minimum.sequence + 1)
        settled = self.custody.images()
        with self.assertRaisesRegex(
            ledger.Refused, "enrollment is closed, conflicting or unapproved"
        ):
            self.host()
        self.assertEqual(self.custody.images(), settled)
