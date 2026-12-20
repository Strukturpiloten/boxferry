"""Scoped route, real local custody and real GitHub request construction, offline."""

from __future__ import annotations

import json
import time
import unittest
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from io import BytesIO
from unittest.mock import patch
from urllib.request import Request

import test_retry_ledger_scoped_bridge as fixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_routes, retry_selection, retry_subject
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci import retry_subject_selection as subject


class ScopedDispatchCutoffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fx = fixture.ScopedHostBridgeTests()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.api = fx.case.api
        self.wall = datetime.now(UTC)
        self.mono = time.monotonic()
        self.mode = ""
        self.opens: list[tuple[str, str, bytes | None]] = []
        self.timeout: float | None = None
        self.prepared_method = ""
        self.charges: list[ledger.ChargeRecord] = []
        self.hosts: list[bridge.InitiatingScopedClaimHost] = []
        self.posts: list[tuple[Callable[[datetime], object], datetime]] = []
        self.authorized = 0
        self.redispatch: Callable[[], None] | None = None

    def prepare(
        self, route: ledger.Route
    ) -> tuple[subject.ScopedSubjectSelection, subject.ScopedSubjectGrant, retry_routes.RouteProof]:
        expiry = (
            self.wall + timedelta(seconds=106) if route is ledger.Route.RETAINED_ORIGINAL else None
        )
        fx = self.fixture
        fx.bind_route(route, expiry)
        selector = subject.ScopedSubjectSelection(
            fx.controller, proof_cost=fixture.subject_fixture.PROOF_COST, bridge=fx.bridge
        )
        with patch.object(
            retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
        ):
            grant = selector.issue_for_route(
                fx.controller.subject,
                route,
                fx.live_base,
                retry_routes.request_meter(self.api),
                context=fx.context,
            )
        self.assertEqual(grant.deadline, fx.bridge.issue_deadline)
        self.assertIsNot(grant, fx.expected)
        return selector, grant, fx.route_proof(grant, expiry)

    def construct(
        self, url: str, *, data: bytes | None, headers: dict[str, str], method: str
    ) -> Request:
        self.prepared_method = method
        return Request(url, data=data, headers=headers, method=method)

    def build(self, _handler: type[core.NoRedirect]) -> ScopedDispatchCutoffTests:
        if self.prepared_method == "POST":
            if self.mode == "revoke-construction":
                self.revoke()
            if self.mode == "construction-fails":
                raise ValueError("isolated request construction failure")
            if self.mode == "archive-expires":
                expiry = self.fixture.proof.retained_archive_expires_at
                assert expiry is not None
                self.assertEqual(self.posts[0][1], expiry)
                self.wall = expiry
            if self.mode in {"rollback-live", "rollback-expired"}:
                self.mono = self.hosts[0].initiation_deadline - 1
        return self

    def revoke(self) -> None:
        fx = self.fixture
        fx.bridge.owner.revoke(fx.grant.writer.scope, fx.meter)

    def open(self, request: Request, timeout: float) -> BytesIO:
        method = request.get_method()
        data = request.data
        assert data is None or isinstance(data, bytes)
        self.opens.append((method, request.full_url, data))
        self.assertTrue(
            request.full_url.startswith(
                f"https://api.github.com/repos/{self.api.repository}/actions/runs/"
            )
        )
        if method == "GET":
            if self.mode == "revoke-get":
                self.revoke()
            original = self.fixture.controller.original_run
            run = dict(original)
            if self.mode == "stale-attempt":
                run["check_suite_id"] += 1
                self.assertNotEqual(
                    retry_routes.attempt_digest(run), retry_routes.attempt_digest(original)
                )
            return BytesIO(json.dumps(run).encode())
        self.assertEqual((method, data), ("POST", b"{}"))
        self.assertEqual(self.authorized, 1)
        self.assertEqual(len(self.charges), 1)
        self.timeout = timeout
        if self.mode == "lost-reply":
            raise OSError("isolated lost provider reply")
        return BytesIO(b"{}")

    def instrument(self) -> None:
        original_host = self.fixture.bridge.host
        original_post = self.api.scoped_retry_post
        original_debit = disk.Storage.scoped_debit
        original_consume = bridge._LiveHost.consume_initiation

        def admit(
            grant: subject.ScopedSubjectGrant,
            proof: retry_routes.RouteProof,
            deadline: float,
            meter: retry_routes.RequestMeter,
        ) -> bridge.InitiatingScopedClaimHost:
            host = original_host(grant, proof, deadline, meter)
            assert host is not None
            self.hosts.append(host)
            return host

        def capture(
            identifier: int, authorize: Callable[[], None], /
        ) -> Callable[[datetime], object]:
            if self.mode == "uncharged-callback":
                authorize()
            if self.mode in {"rollback-live", "rollback-expired"}:
                # Roll back before the client's own UTC-to-monotonic projection.
                self.wall -= timedelta(seconds=30)
            send = original_post(identifier, authorize)

            def once(expiry: datetime) -> object:
                self.posts.append((send, expiry))
                return send(expiry)

            return once

        def debit(
            store: disk.Storage,
            record: str,
            request: ledger.ClaimRequest,
            meter: retry_routes.RequestMeter,
        ) -> ledger.ChargeRecord:
            charge = original_debit(store, record, request, meter)
            self.charges.append(charge)
            return charge

        def consume(host: bridge._LiveHost, proof: retry_routes.RouteProof) -> None:
            original_consume(host, proof)
            self.authorized += 1
            if self.mode == "rollback-expired":
                self.mono = host.initiation_deadline

        self.enterContext(patch.object(core.time, "monotonic", lambda: self.mono))
        clock = self.enterContext(patch.object(core, "datetime", wraps=datetime))
        clock.now.side_effect = lambda _tz: self.wall
        self.enterContext(patch.object(bridge, "_utc_now", lambda: self.wall))
        self.enterContext(patch.object(core, "Request", side_effect=self.construct))
        self.enterContext(patch.object(core, "build_opener", side_effect=self.build))
        self.enterContext(patch.object(self.fixture.bridge, "host", side_effect=admit))
        self.enterContext(patch.object(self.api, "scoped_retry_post", side_effect=capture))
        self.enterContext(patch.object(disk.Storage, "scoped_debit", debit))
        self.enterContext(patch.object(bridge._LiveHost, "consume_initiation", consume))

    def ordinary(self, mode: str = "") -> None:
        self.mode = mode
        selector, grant, proof = self.prepare(ledger.Route.ORDINARY)
        self.instrument()
        self.enterContext(
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            )
        )

        def dispatch() -> None:
            selector.dispatch(
                grant,
                self.api,
                proof,
                lambda: proof,
                lambda: None,
                lambda: None,
                context=self.fixture.context,
            )

        self.redispatch = dispatch
        dispatch()

    def retained(self, mode: str = "", *, extra: int = 0, duration_short: bool = False) -> None:
        self.mode = mode
        _, grant, proof = self.prepare(ledger.Route.RETAINED_ORIGINAL)
        self.api.request_limit = (
            self.api.requests + 13 + 195 + core.RECEIPT_SERVICE_REQUESTS + extra
        )
        if duration_short:
            self.api.deadline = self.mono + core.RECEIPT_SERVICE_SECONDS + 100.5
        self.instrument()

        def admit(
            proof: retry_routes.RouteProof, meter: retry_routes.RequestMeter
        ) -> retry_routes.QualifiedAdmission:
            host = self.fixture.bridge.host(grant, proof, subject.live_deadline(grant), meter)
            assert host is not None
            verdict = host.admit(proof, meter)
            assert verdict is not None
            sender = subject._ObservedHost(host, lambda _request: None, meter, lambda: None)
            return replace(verdict, ledger=sender, witness=sender)

        def final() -> retry_routes.RouteProof:
            # Exercise the actual retained allowance through the dispatch tail.
            # Historical proof production belongs to the service fixture.
            for _ in range(169):
                self.api._charge_request()
            return proof

        with patch.object(
            retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
        ):
            retry_routes._dispatch(
                self.api,
                admit,
                proof,
                final,
                lambda: None,
                lambda: None,
                authorization_deadline=subject.live_deadline(grant),
                consume_initiation=lambda proved: self.hosts[0].consume_initiation(proved),
                initiation_deadline=lambda: self.hosts[0].initiation_deadline,
            )

    def assert_burned(self) -> None:
        post, expiry = self.posts[0]
        before = self.opens.copy()
        with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
            post(expiry)
        self.assertEqual(self.opens, before)

    def test_ordinary_one_send_and_burned_client_result(self) -> None:
        self.ordinary()
        self.assertEqual([method for method, *_ in self.opens], ["GET", "POST"])
        self.assert_burned()

    def test_retained_exact_two_hop_tail_and_still_live_after_wall_rollback(self) -> None:
        self.retained("rollback-live")
        self.assertEqual([method for method, *_ in self.opens], ["GET", "POST"])
        self.assertEqual(self.api.requests, self.api.request_limit - core.RECEIPT_SERVICE_REQUESTS)
        assert self.timeout is not None
        self.assertGreater(self.timeout, 0)
        self.assertLessEqual(self.timeout, 1)
        self.assert_burned()

    def test_retained_one_short_never_enters_approval(self) -> None:
        with self.assertRaisesRegex(recovery.AccountingPreclaimDeferred, "headroom"):
            self.retained(extra=-1)
        self.assertEqual((self.fixture.auth_reads, self.charges, self.opens), (0, [], []))

    def test_retained_duration_short_never_enters_approval(self) -> None:
        with self.assertRaises(recovery.RecoveryRefused):
            self.retained(duration_short=True)
        self.assertEqual((self.fixture.auth_reads, self.charges, self.opens), (0, [], []))

    def test_ordered_revoke_during_final_get_blocks_open(self) -> None:
        with self.assertRaisesRegex(ledger.Refused, "revoked before request initiation"):
            self.ordinary("revoke-get")
        self.assertEqual([method for method, *_ in self.opens], ["GET"])
        self.assertEqual((len(self.charges), self.authorized), (1, 0))
        self.assert_burned()

    def test_ordered_revoke_during_retained_construction_blocks_open(self) -> None:
        with self.assertRaisesRegex(ledger.Refused, "revoked before request initiation"):
            self.retained("revoke-construction")
        self.assertEqual([method for method, *_ in self.opens], ["GET"])
        self.assertEqual((len(self.charges), self.authorized), (1, 0))
        self.assert_burned()

    def test_retained_archive_expiry_after_debit_vetoes_before_authorization(self) -> None:
        with self.assertRaisesRegex(
            core.EligibilityError, r"^scoped retry authorization expired before transport open$"
        ):
            self.retained("archive-expires")
        self.assertEqual([method for method, *_ in self.opens], ["GET"])
        self.assertEqual((len(self.charges), self.authorized), (1, 0))
        self.assertEqual(
            self.charges[0].request.allowance_keys, self.fixture.approved.binding.allowance_keys
        )
        self.assertEqual(self.api.requests, self.api.request_limit - core.RECEIPT_SERVICE_REQUESTS)
        self.assertLess(self.mono, self.hosts[0].initiation_deadline)
        self.assert_burned()

    def test_construction_failure_has_no_authorization_and_cannot_replay(self) -> None:
        with self.assertRaisesRegex(ValueError, "isolated request construction failure"):
            self.ordinary("construction-fails")
        self.assertEqual([method for method, *_ in self.opens], ["GET"])
        self.assertEqual((len(self.charges), self.authorized), (1, 0))
        self.assert_burned()

    def test_callback_before_exact_precharged_post_cannot_consume(self) -> None:
        with self.assertRaisesRegex(recovery.RecoveryRefused, "requires the precharged exact POST"):
            self.ordinary("uncharged-callback")
        self.assertEqual([method for method, *_ in self.opens], ["GET"])
        self.assertEqual((len(self.charges), self.authorized, self.posts), (1, 0, []))

    def test_changed_original_attempt_preserves_debit_without_constructing_post(self) -> None:
        with self.assertRaisesRegex(
            recovery.RecoveryRefused,
            r"^original attempt changed after final independent confirmation$",
        ):
            self.ordinary("stale-attempt")
        self.assertEqual([method for method, *_ in self.opens], ["GET"])
        self.assertEqual((len(self.charges), self.authorized, self.posts), (1, 0, []))
        self.assertEqual(self.prepared_method, "GET")
        self.assertEqual(
            self.charges[0].request.allowance_keys, self.fixture.approved.binding.allowance_keys
        )
        durable, requests = self.fixture.custody.images(), self.api.requests
        assert self.redispatch is not None
        with self.assertRaisesRegex(
            retry_subject.Refused, r"^dispatch lacks this live one-use scoped grant$"
        ):
            self.redispatch()
        self.assertEqual((self.fixture.custody.images(), self.api.requests), (durable, requests))
        self.assertEqual((len(self.charges), self.authorized, self.posts), (1, 0, []))

    def test_rolled_back_wall_cannot_extend_post_after_ordered_authorization(self) -> None:
        with self.assertRaises(core.ProofDeadline):
            self.retained("rollback-expired")
        self.assertEqual([method for method, *_ in self.opens], ["GET"])
        self.assertEqual((len(self.charges), self.authorized), (1, 1))
        self.assertLess(self.mono, self.fixture.bridge.issue_deadline)
        self.assertLess(self.wall, self.posts[0][1])
        self.assert_burned()

    def test_rolled_back_wall_cannot_extend_initial_projection_during_setup(self) -> None:
        _, grant, proof = self.prepare(ledger.Route.RETAINED_ORIGINAL)
        assert proof.retained_archive_expires_at is not None
        first_cap = self.mono + (proof.retained_archive_expires_at - self.wall).total_seconds()
        original_auth = self.fixture.authenticate
        self.instrument()

        def rollback(challenge: str, meter: retry_routes.RequestMeter) -> bridge.ApprovedSelection:
            approval = original_auth(challenge, meter)
            self.wall -= timedelta(seconds=30)
            self.mono = first_cap
            return approval

        before = self.fixture.custody.images()
        with (
            patch.object(self.fixture.bridge, "_auth", side_effect=rollback),
            self.assertRaisesRegex(ledger.Refused, "authorization expired"),
        ):
            self.fixture.bridge.host(
                grant, proof, subject.live_deadline(grant), retry_routes.request_meter(self.api)
            )
        self.assertLess(self.mono, self.fixture.bridge.issue_deadline)
        self.assertLess(self.wall, proof.retained_archive_expires_at)
        self.assertEqual(self.fixture.custody.images(), before)

    def test_lost_reply_burns_real_request_and_local_initiation(self) -> None:
        with self.assertRaisesRegex(core.EligibilityError, "transport failed"):
            self.ordinary("lost-reply")
        self.assertEqual([method for method, *_ in self.opens], ["GET", "POST"])
        self.assertEqual((len(self.charges), self.authorized), (1, 1))
        self.assert_burned()
        with self.assertRaisesRegex(ledger.Refused, "already consumed"):
            self.hosts[0].consume_initiation(self.fixture.proof)

    def test_independent_shorter_lease_tightens_without_wall_clock_extension(self) -> None:
        _, grant, proof = self.prepare(ledger.Route.RETAINED_ORIGINAL)
        fx = self.fixture
        shorter = self.wall + timedelta(seconds=103)
        fx.approved = replace(fx.approved, deadline=shorter, leaf_expires_at=shorter)
        self.instrument()
        meter = retry_routes.request_meter(self.api)
        host = fx.bridge.host(grant, proof, subject.live_deadline(grant), meter)
        assert host is not None
        host.admit(proof, meter)
        self.assertEqual(host.initiation_deadline, self.mono + 103)
        durable = fx.custody.images()
        self.wall -= timedelta(seconds=30)
        self.mono = host.initiation_deadline
        with self.assertRaisesRegex(ledger.Refused, "scoped bridge authorization expired"):
            host.observe_claim(fx.request(), meter)
        self.assertEqual(fx.custody.images(), durable)

    def test_unavailable_protected_issuance_or_initiation_never_uses_legacy(self) -> None:
        fx = self.fixture
        before = fx.custody.images()
        with self.assertRaisesRegex(retry_subject.Refused, "protected local initiation bridge"):
            fx.case.selector.issue_for_route(
                fx.controller.subject,
                ledger.Route.ORDINARY,
                fx.live_base,
                fx.meter,
                context=fx.context,
            )
        with self.assertRaisesRegex(retry_subject.Refused, "proof-only grant cannot dispatch"):
            fx.case.selector.dispatch(
                fx.grant,
                self.api,
                fx.proof,
                lambda: fx.proof,
                lambda: None,
                lambda: None,
                context=fx.context,
            )
        with self.assertRaisesRegex(recovery.RecoveryRefused, "requires exact local initiation"):
            retry_routes._dispatch(
                self.api,
                lambda _proof, _meter: self.fail("unexpected admission"),
                fx.proof,
                lambda: fx.proof,
                lambda: None,
                lambda: None,
                authorization_deadline=fx.bridge.issue_deadline,
            )
        self.assertEqual(fx.auth_reads, 0)
        self.assertEqual(fx.custody.images(), before)
