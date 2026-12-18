"""Offline retained price selection through the real local host and visit meter."""

from __future__ import annotations

import time
import unittest
from contextvars import copy_context
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import test_retry_ledger_scoped_bridge as fixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_routes
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci import retry_subject_selection as subject
from boxferry_ci.retry_ledger_records import Policy


class ColdRetainedHostTests(unittest.TestCase):
    def setUp(self) -> None:
        self.accepted: bridge.ColdRetainedVisit | None = None
        self.class_current = True
        self.checked = 0

    def install(
        self,
        *,
        opted_in: bool = True,
        with_verifier: bool = True,
        route: ledger.Route = ledger.Route.RETAINED_ORIGINAL,
    ) -> tuple[fixture.ScopedHostBridgeTests, core.GitHub, bridge.ColdRetainedVisit]:
        fx = fixture.ScopedHostBridgeTests()
        init = bridge.ScopedLocalHostBridge.__init__

        def protected_install(
            self_bridge: bridge.ScopedLocalHostBridge,
            placement: disk.Placement,
            anchor_path: Path,
            deadline: float,
            ports: bridge.BridgePorts,
            bounds: local.LocalBounds,
            policy: Policy,
            limits: ledger.Limits,
            maintenance: retry_routes.RequestMeter,
            *,
            issue_deadline: float,
        ) -> None:
            init(
                self_bridge,
                placement,
                anchor_path,
                deadline,
                ports,
                bounds,
                policy,
                limits,
                maintenance,
                issue_deadline=issue_deadline,
                allow_cold_retained=opted_in,
                approve_cold_retained=self.approve if with_verifier else None,
            )

        with patch.object(bridge.ScopedLocalHostBridge, "__init__", protected_install):
            fx.setUp()
        self.addCleanup(fx.doCleanups)
        expiry = (
            datetime.now(UTC) + timedelta(seconds=106)
            if route is ledger.Route.RETAINED_ORIGINAL
            else None
        )
        fx.bind_route(route, expiry)
        api = fx.case.api
        visit = bridge.ColdRetainedVisit(
            fx.grant,
            fx.proof,
            retry_routes.request_meter(api),
            fx.bridge.issue_deadline,
            self.revalidate,
        )
        self.accepted = visit
        return fx, api, visit

    def approve(self, visit: bridge.ColdRetainedVisit) -> bool:
        return visit is self.accepted

    def revalidate(self) -> bool:
        self.checked += 1
        return self.class_current

    def quote(
        self, fx: fixture.ScopedHostBridgeTests, visit: bridge.ColdRetainedVisit
    ) -> subject.ScopedAdmissionQuote | None:
        return fx.bridge.cold_retained_quote(visit.grant, visit.proof, bridge.COLD_RETAINED_LIMITS)

    def host(
        self, fx: fixture.ScopedHostBridgeTests, visit: bridge.ColdRetainedVisit
    ) -> bridge.InitiatingScopedClaimHost | None:
        return fx.bridge.cold_retained_host(
            visit.grant,
            visit.proof,
            subject.live_deadline(visit.grant),
            visit.meter,
            bridge.COLD_RETAINED_LIMITS,
        )

    def test_exact_boundary_with_real_writes_and_both_witnesses(self) -> None:
        fx, api, visit = self.install()
        api.requests = 303
        with fx.bridge.cold_retained_visit(visit):
            before = fx.custody.images()
            quote = self.quote(fx, visit)
            self.assertEqual(
                quote, subject.ScopedAdmissionQuote(ledger.Cost(13, 14), ledger.Cost(152, 87.5))
            )
            self.assertEqual(self.quote(fx, visit), quote)
            self.assertEqual((api.requests, fx.auth_reads, fx.custody.images()), (303, 0, before))
            host = self.host(fx, visit)
            assert host is not None
            self.assertEqual(api.requests, 313)
            with self.assertRaisesRegex(ledger.Refused, "unused visit"):
                self.host(fx, visit)
            qualified = host.admit(visit.proof, visit.meter)
        assert qualified is not None
        self.assertEqual((api.requests, qualified.limits), (316, bridge.COLD_RETAINED_LIMITS))
        observed = subject._ObservedHost(host, lambda _request: None, visit.meter, lambda: None)
        budget = ledger.Budget(
            host.initiation_deadline, time.monotonic, disk.utc_now, lambda: 468 - api.requests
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
        session.claim()
        self.assertEqual(api.requests, 337)

        def final_reproof() -> ledger.Binding:
            for _ in range(126):
                visit.meter.charge()
            return visit.proof.binding

        session.consume(final_reproof)
        self.assertEqual(api.requests, 466)
        self.assertNotEqual(fx.custody.images(), before)

    def test_one_short_refuses_before_refresh_or_enrollment(self) -> None:
        fx, api, visit = self.install()
        api.requests = 304
        before = fx.custody.images()
        with fx.bridge.cold_retained_visit(visit):
            self.assertIsNotNone(self.quote(fx, visit))
            with self.assertRaisesRegex(recovery.AccountingPreclaimDeferred, "headroom"):
                self.host(fx, visit)
            with self.assertRaisesRegex(ledger.Refused, "unused visit"):
                self.host(fx, visit)
            with self.assertRaisesRegex(ledger.Refused, "leaving cold retained pricing"):
                fx.bridge.host(
                    visit.grant, visit.proof, subject.live_deadline(visit.grant), visit.meter
                )
        self.assertEqual((api.requests, fx.auth_reads, fx.custody.images()), (304, 0, before))

    def test_missing_opt_in_or_verifier_keeps_the_full_quote(self) -> None:
        for enabled, verifier in ((False, True), (True, False)):
            with self.subTest(enabled=enabled, verifier=verifier):
                fx, api, visit = self.install(opted_in=enabled, with_verifier=verifier)
                with fx.bridge.cold_retained_visit(visit):
                    self.assertIsNone(self.quote(fx, visit))
                self.assertEqual(self.checked, 0)
                full = fx.bridge.admission_quote(visit.grant, visit.proof)
                self.assertEqual(full.before_claim, ledger.Cost(195, 87.5))
                host = fx.bridge.host(
                    visit.grant, visit.proof, subject.live_deadline(visit.grant), visit.meter
                )
                assert host is not None
                qualified = host.admit(visit.proof, visit.meter)
                assert qualified is not None
                self.assertEqual((qualified.limits, api.requests), (subject.RETAINED_LIMITS, 13))

    def test_unrecognized_visit_and_ordinary_route_cannot_elect_discount(self) -> None:
        fx, api, visit = self.install()
        foreign = replace(visit, revalidate=lambda: True)
        with fx.bridge.cold_retained_visit(foreign):
            self.assertIsNone(self.quote(fx, foreign))
            with self.assertRaisesRegex(ledger.Refused, "differs from the current exact visit"):
                self.host(fx, foreign)
        self.assertEqual((api.requests, self.checked, fx.auth_reads), (0, 0, 0))

        fx, api, visit = self.install(route=ledger.Route.ORDINARY)
        with fx.bridge.cold_retained_visit(visit):
            self.assertIsNone(self.quote(fx, visit))
        self.assertEqual((api.requests, self.checked, fx.auth_reads), (0, 0, 0))

    def test_whole_ladder_and_exact_objects_are_bound(self) -> None:
        fx, api, visit = self.install()
        before = fx.custody.images()
        limits = bridge.COLD_RETAINED_LIMITS
        changed = replace(limits, before_reproof=ledger.Cost(130, 65))
        for supplied_grant, supplied_proof, supplied_meter, supplied_limits in (
            (replace(visit.grant), visit.proof, visit.meter, limits),
            (visit.grant, replace(visit.proof), visit.meter, limits),
            (visit.grant, visit.proof, retry_routes.request_meter(api), limits),
            (visit.grant, visit.proof, visit.meter, changed),
            (visit.grant, visit.proof, visit.meter, subject.RETAINED_LIMITS),
        ):
            with self.subTest(
                grant=supplied_grant is visit.grant,
                proof=supplied_proof is visit.proof,
                meter=supplied_meter is visit.meter,
                limits=supplied_limits,
            ):
                with fx.bridge.cold_retained_visit(visit):
                    self.assertIsNone(
                        fx.bridge.cold_retained_quote(visit.grant, visit.proof, changed)
                    )
                    self.assertIsNotNone(self.quote(fx, visit))
                    with self.assertRaisesRegex(
                        ledger.Refused, "differs from the current exact visit"
                    ):
                        fx.bridge.cold_retained_host(
                            supplied_grant,
                            supplied_proof,
                            subject.live_deadline(visit.grant),
                            supplied_meter,
                            supplied_limits,
                        )
        with fx.bridge.cold_retained_visit(replace(visit, issue_deadline=visit.issue_deadline - 1)):
            self.assertIsNone(self.quote(fx, visit))
        with fx.bridge.cold_retained_visit(visit):
            self.assertIsNotNone(self.quote(fx, visit))
            with self.assertRaisesRegex(ledger.Refused, "exact original deadline"):
                fx.bridge.cold_retained_host(
                    visit.grant,
                    visit.proof,
                    subject.live_deadline(visit.grant) - 1,
                    visit.meter,
                    limits,
                )
        self.assertEqual((api.requests, fx.auth_reads, fx.custody.images()), (0, 0, before))

    def test_class_drift_after_quote_before_refresh_is_terminal(self) -> None:
        fx, api, visit = self.install()
        before = fx.custody.images()
        with fx.bridge.cold_retained_visit(visit):
            self.assertIsNotNone(self.quote(fx, visit))
            self.class_current = False
            with self.assertRaisesRegex(ledger.Refused, "differs from the current exact visit"):
                self.host(fx, visit)
            with self.assertRaisesRegex(ledger.Refused, "leaving cold retained pricing"):
                fx.bridge.host(
                    visit.grant, visit.proof, subject.live_deadline(visit.grant), visit.meter
                )
        self.assertEqual((api.requests, fx.auth_reads, fx.custody.images()), (0, 0, before))

    def test_class_drift_in_protected_refresh_never_enrolls(self) -> None:
        fx, api, visit = self.install()
        before = fx.custody.images()
        authenticate = fx.authenticate

        def drift(challenge: str, meter: retry_routes.RequestMeter) -> bridge.ApprovedSelection:
            value = authenticate(challenge, meter)
            self.class_current = False
            return value

        with (
            fx.bridge.cold_retained_visit(visit),
            patch.object(fx.bridge, "_auth", side_effect=drift),
        ):
            self.assertIsNotNone(self.quote(fx, visit))
            with self.assertRaisesRegex(ledger.Refused, "differs from the current exact visit"):
                self.host(fx, visit)
        self.assertEqual((api.requests, fx.auth_reads, fx.custody.images()), (1, 1, before))

    def test_nested_copied_stale_and_cross_task_scopes_cannot_reuse_quote(self) -> None:
        fx, api, visit = self.install()
        with fx.bridge.cold_retained_visit(visit):
            self.assertIsNotNone(self.quote(fx, visit))
            with self.assertRaisesRegex(ledger.Refused, "nested cold retained"):
                with fx.bridge.cold_retained_visit(visit):
                    self.fail("nested class scope was opened")
            copied = copy_context()
            self.assertIsNone(copied.run(self.quote, fx, visit))
            with self.assertRaisesRegex(ledger.Refused, "unused visit"):
                copied.run(self.host, fx, visit)
            with patch.object(bridge, "current_task", return_value=object()):
                self.assertIsNone(self.quote(fx, visit))
                with self.assertRaisesRegex(ledger.Refused, "unused visit"):
                    self.host(fx, visit)
            self.assertIsNotNone(self.quote(fx, visit))
        self.assertIsNone(self.quote(fx, visit))
        self.assertIsNone(copied.run(self.quote, fx, visit))
        with self.assertRaisesRegex(ledger.Refused, "unused visit"):
            copied.run(self.host, fx, visit)
        self.assertEqual((api.requests, fx.auth_reads), (0, 0))
