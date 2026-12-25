"""Disconnected scoped dispatch controls using the actual same-job ledger gate."""

from __future__ import annotations

import json
import os
import time
import unittest
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from io import BytesIO
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from urllib.request import Request
from weakref import ref

import test_retry_ledger_local_custody as local_fixture
import test_retry_routes as routes
import test_retry_subject as fixtures

from boxferry_ci import eligibility as core
from boxferry_ci import (
    recovery,
    retry_cutover,
    retry_ledger,
    retry_routes,
    retry_selection,
    retry_subject,
)
from boxferry_ci import retry_accounting as accounting
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci import retry_subject_selection as scoped
from boxferry_ci.retry_ledger_records import Policy, State
from boxferry_ci.retry_ledger_scoped import Bound, Selection

ORDINARY = accounting.Route.ORDINARY
RETAINED = accounting.Route.RETAINED_ORIGINAL
LIVE_B = "9" * 40
PROOF_COST = accounting.Cost(2, 1)


class FixtureHost:
    """In-process custody stand-in exercising the same host and meter identity."""

    def __init__(self, backend: routes.AdmissionModel, controller: FixtureController) -> None:
        self.backend = backend
        self.controller = controller
        self.meter: retry_routes.RequestMeter | None = None
        self.intent: accounting.ClaimRequest | None = None

    def admit(
        self, proof: retry_routes.RouteProof, meter: retry_routes.RequestMeter
    ) -> retry_routes.QualifiedAdmission | None:
        self.meter = meter
        verdict = self.backend.admit(proof, meter)
        if verdict is not None and self.controller.meter_sqlite:
            self.spend(3)  # Four including the independent selection above.
        if verdict is None:
            return None
        if self.controller.foreign_returns:
            return verdict
        owned = replace(verdict, ledger=self, witness=self)
        if self.controller.before_admit is not None:
            self.controller.before_admit(owned, meter)
        return owned

    def spend(self, count: int) -> None:
        if self.controller.meter_sqlite:
            assert self.meter is not None
            for _ in range(count):
                self.meter.charge()

    def observe_claim(
        self, request: accounting.ClaimRequest, meter: retry_routes.RequestMeter
    ) -> bool:
        assert meter is self.meter
        self.spend(8)
        if not self.controller.observe(request, meter):
            return False
        self.intent = request
        return True

    def claim(self, request: accounting.ClaimRequest) -> accounting.ClaimAck | None:
        assert request == self.intent
        self.spend(8)
        return self.backend.ledger.claim(request)

    def close_writer(self, scope: accounting.RunScope) -> accounting.CloseRecord | None:
        return self.backend.ledger.close_writer(scope)

    def verify_claim(
        self, ack: accounting.ClaimAck, minimum: accounting.Checkpoint, challenge: str
    ) -> accounting.VerifiedClaim | None:
        self.spend(4)
        return self.backend.witness.verify_claim(ack, minimum, challenge)

    def verify_closed(
        self, close: accounting.CloseRecord, minimum: accounting.Checkpoint, challenge: str
    ) -> accounting.VerifiedClosed | None:
        return self.backend.witness.verify_closed(close, minimum, challenge)


def with_observer(
    context: recovery.ServiceContext, controller: FixtureController
) -> recovery.ServiceContext:
    """Install a test enrollment while retaining the real scoped receiver binder."""
    state = {
        **context.frontier,
        "cutover": "e" * 64,
        "authority": False,
        "observation_only": True,
        "pending": [],
        "accounting_observer": {
            "generation": controller.backend.ledger.generation,
            "lineage": controller.backend.ledger.head.lineage,
        },
    }
    context.frontier = state
    boundary = controller.boundary()
    if controller.settlement_fault == "wrong-boundary":
        boundary = replace(boundary, queue_role="0" * 64)
    settlement = retry_cutover.SubjectSettlement(
        boundary,
        controller.writer.scope,
        "2" * 64,
        (),
        "3" * 64,
        "4" * 64,
        (),
        controller.spent_aliases,
        controller.expires,
        time.monotonic() + 180,
        retry_cutover._subject_retention(context, state, controller.writer.scope),
    )
    context.claim_observer = retry_selection._ClaimObserver(
        controller.writer.scope,
        "e" * 64,
        controller.backend.ledger.generation,
        controller.backend.ledger.head.lineage,
        controller.expires,
        dict(state),
        None if controller.settlement_fault == "missing" else settlement,
        ref(context),
        os.getpid(),
    )
    return context


class FixtureController:
    def __init__(self) -> None:
        seed = fixtures.SubjectExclusionTests()
        seed.setUp()
        self.subject = seed.subject
        self.backend = routes.AdmissionModel()
        self.minimum = self.backend.ledger.head
        self.spent_aliases: tuple[str, ...] = ()
        self.settlement_fault = ""
        self.observe: Callable[[accounting.ClaimRequest, retry_routes.RequestMeter], bool] = (
            lambda _request, _meter: True
        )
        self.before_admit: (
            Callable[[retry_routes.QualifiedAdmission, retry_routes.RequestMeter], None] | None
        ) = None
        self.foreign_returns = False
        self.setup_quote: accounting.Cost | None = None
        self.meter_sqlite = False

        self.record: scoped.ScopedSubjectRecord | None = scoped.ScopedSubjectRecord(
            replace(seed.catalog, generation=self.backend.ledger.generation),
            "1" * 64,
            self.backend.ledger.head.lineage,
            (ORDINARY, RETAINED),
        )
        self.old = replace(seed.facts, generation=self.backend.ledger.generation)
        self.writer = accounting.Writer(
            accounting.RunScope(
                self.subject.repository,
                self.subject.repository_id,
                core.WORKFLOW_PATH,
                89,
                "5" * 40,
                seed.route.reader,
                200,
                1,
            ),
            1100,
        )
        self.invocation = f"{self.writer.scope.run:064x}"
        self.original_created = seed.facts.opened_at
        self.writer_created = self.original_created + timedelta(hours=75)
        self.expires = datetime.now(UTC) + timedelta(seconds=175)
        self.challenges: list[str] = []
        self.reads = 0
        self.fault = ""
        self.original_run: dict[str, Any] = {
            "id": self.subject.run,
            "run_attempt": self.subject.attempt,
            "workflow_id": seed.route.registration,
            "check_suite_id": 60,
            "event": "pull_request",
            "path": retry_subject.CI_PATH,
            "head_sha": self.subject.head,
            "status": "completed",
            "conclusion": "failure",
            "pull_requests": [{"number": self.subject.pr}],
            "referenced_workflows": [{"sha": seed.route.reader}],
            "repository": {"full_name": self.subject.repository},
            "head_repository": {"full_name": self.subject.repository},
            "created_at": self.original_created.isoformat(),
        }

    def boundary(self) -> retry_cutover.SubjectBoundary:
        birth = self.subject
        return retry_cutover.SubjectBoundary(
            replace(self.writer.scope, run=102),
            102,
            self.original_created + timedelta(hours=1),
            "e" * 64,
            self.backend.ledger.generation,
            self.minimum,
            "1" * 64 if self.record is None else self.record.digest,
            accounting.Graph(birth.pr, birth.head, birth.tested, birth.base),
            birth.run,
            self.original_run["workflow_id"],
            birth.attempt,
            "main",
            "9" * 64,
            "a" * 64,
        )

    def read_record(
        self, subject: retry_subject.Subject, meter: retry_routes.RequestMeter, deadline: float
    ) -> scoped.ScopedSubjectRecord | None:
        meter.charge()
        return self.record

    def read_live(
        self,
        record: scoped.ScopedSubjectRecord,
        challenge: str,
        route: accounting.Route,
        live_base: str,
        meter: retry_routes.RequestMeter,
        deadline: float,
    ) -> scoped.VerifiedLiveSubject:
        meter.charge()
        self.reads += 1
        self.challenges.append(challenge)
        return self.snapshot(record, challenge, route, live_base)

    def snapshot(
        self,
        record: scoped.ScopedSubjectRecord,
        challenge: str,
        route: accounting.Route,
        live_base: str,
    ) -> scoped.VerifiedLiveSubject:
        preparation = None
        ancestry = ()
        if route is RETAINED:
            preparation = scoped.ScopedPreparationProof(
                self.subject,
                record.digest,
                replace(self.writer.scope, run=195),
                "7" * 64,
                "8" * 64,
                self.original_created + timedelta(hours=73),
                self.original_created + timedelta(hours=74),
                self.minimum,
            )
            ancestry = ((live_base, "8" * 40), ("8" * 40, self.subject.base))
        facts = replace(self.old, challenge=challenge)
        value = scoped.VerifiedLiveSubject(
            record.digest,
            facts,
            self.writer,
            self.invocation,
            self.expires,
            route,
            live_base,
            ancestry,
            retry_routes.attempt_digest(self.original_run),
            retry_routes.attempt_digest(self.original_run),
            "3" * 64,
            "4" * 64,
            "5" * 64,
            preparation,
            self.original_created,
            self.writer_created,
            self.boundary(),
        )
        if self.fault == "replay":
            return replace(value, birth=replace(facts, challenge=self.challenges[0]))
        if self.fault == "ancestry":
            return replace(value, ancestry=((live_base, "e" * 40),))
        if self.fault == "wrong-base":
            return replace(value, live_base="f" * 40)
        if self.fault == "no-preparation":
            return replace(value, preparation=None)
        if self.fault == "prior-queue":
            return replace(value, birth=replace(facts, queue_groups=("9" * 40,)))
        if self.fault == "record":
            return replace(value, record="9" * 64)
        return value

    def admission_quote(
        self, grant: scoped.ScopedSubjectGrant, proof: retry_routes.RouteProof
    ) -> scoped.ScopedAdmissionQuote:
        setup = self.setup_quote or (
            accounting.Cost(4, 4) if self.meter_sqlite else accounting.Cost(1, 1)
        )
        return scoped.ScopedAdmissionQuote(setup, self.backend.limits.before_claim)

    def host(
        self,
        grant: scoped.ScopedSubjectGrant,
        proof: retry_routes.RouteProof,
        deadline: float,
        meter: retry_routes.RequestMeter,
    ) -> FixtureHost:
        assert deadline == scoped.live_deadline(grant)
        return FixtureHost(self.backend, self)


def model_receipt(
    birth: retry_subject.Subject, reader: str, *, publisher: int = 190
) -> accounting.ReceiptBinding:
    return accounting.ReceiptBinding(
        accounting.Graph(birth.pr, birth.head, birth.tested, birth.base),
        reader,
        publisher,
        1,
        191,
        "a" * 64,
        "b" * 64,
    )


def protected_approval(
    record: scoped.ScopedSubjectRecord,
    live: scoped.VerifiedLiveSubject,
    settlement: retry_cutover.SubjectSettlement,
    receipt: accounting.ReceiptBinding,
    issue_deadline: float,
    *,
    archive_expiry: datetime | None = None,
    lease: int | None = None,
) -> bridge.ApprovedSelection:
    """Freeze the modeled protected read, independent receipt and leaf before route issue."""
    route = live.route
    catalog = record.catalog
    birth = catalog.subject
    exclusion = retry_subject.verify_subject_snapshot(
        catalog,
        live.birth,
        live.birth.challenge,
        extra_base=live.live_base if route is RETAINED else None,
    )
    history = scoped._history_proof(record, live, exclusion.excluded_restrictions, settlement)
    expiry = min(live.expires_at, settlement.expires_at)
    expected = scoped.ScopedSubjectGrant(
        exclusion,
        record.digest,
        history,
        record.lineage,
        live.writer,
        live.invocation,
        expiry,
        issue_deadline,
        issue_deadline,
        route,
        live.live_base,
        catalog.ordinary.registration,
        catalog.ordinary.reader,
        live.original_attempt,
        live.failure_proof,
        live.graph_proof,
        live.policy_proof,
        live.protection_proof,
        live.preparation,
        live.original_created_at,
        live.writer_created_at,
        live.subject_boundary,
        settlement,
    )
    binding = accounting.Binding(
        route,
        birth.run,
        birth.attempt,
        catalog.ordinary.registration,
        live.subject_boundary.original,
        live.live_base,
        "main",
        None,
        (receipt,),
        live.failure_proof,
        live.graph_proof,
        live.policy_proof,
        live.protection_proof,
        history,
        None if live.preparation is None else live.preparation.prepared,
    )
    proof = retry_routes.RouteProof(
        live.writer.scope, binding, record.digest, live.original_attempt, archive_expiry
    )
    latest = expiry if lease is None else min(expiry, datetime.now(UTC) + timedelta(seconds=lease))
    admission = accounting.Admission(
        live.writer,
        live.invocation,
        binding,
        catalog.generation,
        latest if lease is not None else latest - timedelta(seconds=2),
        latest,
    )
    return bridge.ApprovedSelection(
        expected, Selection(proof, admission, record.lineage, issue_deadline), record, live
    )


def answer_approval(
    approval: bridge.ApprovedSelection, challenge: str, meter: retry_routes.RequestMeter
) -> bridge.ApprovedSelection:
    meter.charge()
    return replace(
        approval,
        live=replace(approval.live, birth=replace(approval.live.birth, challenge=challenge)),
    )


@contextmanager
def local_ledger_clock() -> Generator[Callable[[float], None]]:
    """Keep host scheduling delays out of the compact local SQLite test windows."""
    now = time.monotonic()
    local_clock = SimpleNamespace(monotonic=lambda: now)

    def advance(seconds: float) -> None:
        nonlocal now
        now += seconds

    with (
        patch.object(retry_ledger, "time", local_clock),
        patch.object(local, "time", local_clock),
        patch.object(disk, "time", local_clock),
    ):
        yield advance


def local_bridge(
    test: unittest.TestCase,
    controller: FixtureController,
    authenticate: bridge.AuthenticateSelection,
    deadline: float,
) -> tuple[bridge.ScopedLocalHostBridge, local_fixture.LocalCustodyTests]:
    custody = local_fixture.LocalCustodyTests()
    custody.setUp()
    test.addCleanup(custody.doCleanups)
    custody.place = replace(custody.place, repository_id=controller.subject.repository_id)
    # Unit controls use a compact time quote for local SQLite. Real hop counts
    # are unchanged and each local phase remains bounded.
    bounds = custody.bounds
    scoped_bounds = replace(
        bounds.scoped,
        selection=Bound(0, 0.1),
        read=Bound(1, 0.2),
        prepare=Bound(1, 0.2),
        advance=Bound(3, 0.6),
        sqlite_seconds=0.4,
    )
    if controller.backend.limits != scoped.ORDINARY_LIMITS:
        bounds = replace(bounds, scoped=scoped_bounds)
    ports = custody.ports
    scoped_bridge = bridge.ScopedLocalHostBridge(
        custody.place,
        custody.anchor,
        custody.end,
        bridge.BridgePorts(
            ports.authorize_new, authenticate, ports.authority, ports.covers_senders
        ),
        bounds,
        Policy(controller.backend.ledger.generation),
        controller.backend.limits,
        custody.meter,
        issue_deadline=deadline,
    )
    controller.minimum = controller.backend.ledger.head = scoped_bridge.minimum
    if controller.record is not None:
        controller.record = replace(controller.record, lineage=scoped_bridge.minimum.lineage)
    return scoped_bridge, custody


class ScopedSubjectTests(unittest.TestCase):
    def setUp(self) -> None:
        self.controller = FixtureController()
        self.api = core.GitHub(retry_subject.REPOSITORY, "disconnected-fixture")
        self.selector = scoped.ScopedSubjectSelection(self.controller, proof_cost=PROOF_COST)
        self.posted: list[str] = []
        self.mirrors: list[str] = []
        self.pending: list[accounting.ClaimRequest] = []
        self.final_calls = 0
        self.on_attempt: Callable[[], None] | None = None
        self.on_final_get: Callable[[], None] | None = None
        self.meter = retry_routes.request_meter(self.api)
        self.debits: list[accounting.ChargeRecord] = []
        self.protected: bridge.ApprovedSelection | None = None
        self.local: bridge.ScopedLocalHostBridge | None = None
        self.lost_reply = False
        self.next_after_debit: Callable[[], None] | None = None

    def charge(self) -> float:
        self.api._charge_request()
        return self.api._timeout()

    def context_for_writer(self) -> recovery.ServiceContext:
        writer = self.controller.writer.scope
        return with_observer(
            recovery.ServiceContext(
                None, {}, self.controller.writer_created, writer.run, writer.attempt, False, False
            ),
            self.controller,
        )

    def issue(self, route: accounting.Route = ORDINARY) -> scoped.ScopedSubjectGrant:
        base = self.controller.subject.base if route is ORDINARY else LIVE_B
        self.context = self.context_for_writer()
        with patch.object(
            retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
        ):
            return self.selector.issue(
                self.controller.subject,
                route,
                base,
                self.meter,
                self.api.deadline,
                context=self.context,
            )

    def issue_for_dispatch(self, route: accounting.Route = ORDINARY) -> scoped.ScopedSubjectGrant:
        def authenticate(
            challenge: str, meter: retry_routes.RequestMeter
        ) -> bridge.ApprovedSelection:
            assert self.protected is not None
            self.controller.challenges.append(challenge)
            return answer_approval(self.protected, challenge, meter)

        controller = self.controller
        if self.local is None:
            limits = controller.backend.limits
            after = min(limits.after_claim.requests, limits.before_claim.requests - 18)
            after_seconds = min(limits.after_claim.seconds, limits.before_claim.seconds - 4)
            limits = replace(
                limits,
                after_claim=replace(limits.after_claim, requests=after, seconds=after_seconds),
                before_reproof=replace(
                    limits.before_reproof,
                    requests=min(after - 3, limits.before_reproof.requests),
                    seconds=min(after_seconds - 1, limits.before_reproof.seconds),
                ),
            )
            if route is ORDINARY:
                # Extend the generic final-proof span without changing the
                # custody phase charges, confirmation tail or compact test clocks.
                extra = max(
                    0,
                    scoped.ORDINARY_LIMITS.before_claim.requests - limits.before_claim.requests,
                    scoped._ORDINARY_FINAL_REQUESTS
                    - (limits.before_reproof.requests - limits.before_confirmation.requests),
                )
                limits = replace(
                    limits,
                    before_claim=replace(
                        limits.before_claim, requests=limits.before_claim.requests + extra
                    ),
                    after_claim=replace(
                        limits.after_claim, requests=limits.after_claim.requests + extra
                    ),
                    before_reproof=replace(
                        limits.before_reproof, requests=limits.before_reproof.requests + extra
                    ),
                )
            controller.backend.limits = limits
            self.local, self.custody = local_bridge(
                self,
                controller,
                authenticate,
                min(self.api.deadline, time.monotonic() + 110),
            )
        active = self.local
        self.selector = scoped.ScopedSubjectSelection(
            controller, proof_cost=PROOF_COST, bridge=active
        )
        self.context = self.context_for_writer()
        record = controller.record
        observer = self.context.claim_observer
        assert (
            record is not None and observer is not None and observer.subject_settlement is not None
        )
        base = controller.subject.base if route is ORDINARY else LIVE_B
        # The local inputs are fixed before the route requests a grant. This
        # fixture snapshot is outside the physical dispatch meter.
        live = controller.snapshot(record, "a" * 64, route, base)
        self.protected = protected_approval(
            record,
            live,
            observer.subject_settlement,
            model_receipt(record.catalog.subject, record.catalog.ordinary.reader),
            active.issue_deadline,
            lease=controller.backend.lease,
        )
        with patch.object(
            retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
        ):
            return self.selector.issue_for_route(
                controller.subject,
                route,
                base,
                self.meter,
                context=self.context,
            )

    def route_proof(self, grant: scoped.ScopedSubjectGrant) -> retry_routes.RouteProof:
        original = grant.birth.subject
        graph = accounting.Graph(original.pr, original.head, original.tested, original.base)
        receipt = accounting.ReceiptBinding(
            graph, grant.original_reader, 190, 1, 191, "a" * 64, "b" * 64
        )
        binding = accounting.Binding(
            grant.route,
            original.run,
            original.attempt,
            grant.original_workflow_id,
            graph,
            grant.live_base,
            "main",
            None,
            (receipt,),
            grant.failure_proof,
            grant.graph_proof,
            grant.policy_proof,
            grant.protection_proof,
            grant.history_proof,
            None if grant.preparation is None else grant.preparation.prepared,
        )
        return retry_routes.RouteProof(
            grant.writer.scope, binding, grant.authority_record, grant.original_attempt
        )

    def dispatch(
        self, grant: scoped.ScopedSubjectGrant, initial: retry_routes.RouteProof | None = None
    ) -> None:
        def opened(request: Request, timeout: float) -> BytesIO:
            del timeout
            path = f"/repos/{self.api.repository}/actions/runs/{self.controller.subject.run}"
            if request.get_method() == "GET":
                self.assertEqual(request.selector, path)
                if self.on_final_get is not None:
                    self.on_final_get()
                return BytesIO(json.dumps(self.controller.original_run).encode())
            self.assertEqual(
                (request.get_method(), request.selector, request.data),
                ("POST", f"{path}/rerun-failed-jobs", b"{}"),
            )
            self.assertEqual(len(self.debits), 1)
            self.posted.append(f"actions/runs/{self.controller.subject.run}/rerun-failed-jobs")
            return BytesIO(b"{}")

        debit = disk.Storage.scoped_debit

        def captured(
            store: disk.Storage,
            record: str,
            request: accounting.ClaimRequest,
            meter: retry_routes.RequestMeter,
        ) -> accounting.ChargeRecord:
            charge = debit(store, record, request, meter)
            self.debits.append(charge)
            if self.next_after_debit is not None:
                self.next_after_debit()
            if self.lost_reply:
                raise OSError("isolated lost debit reply")
            return charge

        proof = initial or self.route_proof(grant)

        def final() -> retry_routes.RouteProof:
            self.final_calls += 1
            return proof

        writer = self.controller.writer.scope
        context = self.context

        observe = bridge._LiveHost.observe_claim

        def mirror(
            host: bridge._LiveHost,
            request: accounting.ClaimRequest,
            meter: retry_routes.RequestMeter,
        ) -> bool:
            self.assertIn(
                {"run_id": writer.run, "run_attempt": writer.attempt},
                retry_selection.observer_frontier(context)["pending"],
            )
            self.pending.append(request)
            return observe(host, request, meter)

        def record_attempt() -> None:
            self.mirrors.append("attempt")
            if self.on_attempt is not None:
                self.on_attempt()

        with (
            patch.object(core, "build_opener", return_value=self),
            patch.object(self, "open", opened, create=True),
            patch.object(disk.Storage, "scoped_debit", captured),
            patch.object(bridge._LiveHost, "observe_claim", mirror),
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            ),
        ):
            self.selector.dispatch(
                grant,
                self.api,
                proof,
                final,
                lambda: self.mirrors.append("debit"),
                record_attempt,
                context=context,
            )

    @local_ledger_clock()
    def test_ordinary_reproof_charges_before_single_inert_send(self) -> None:
        grant = self.issue_for_dispatch()
        self.dispatch(grant)
        self.assertEqual(self.posted, ["actions/runs/100/rerun-failed-jobs"])
        self.assertEqual(self.mirrors, ["debit", "attempt"])
        self.assertEqual(self.final_calls, 1)
        self.assertEqual(len(self.pending), 1)
        self.assertEqual(len(set(self.controller.challenges)), 4)
        with self.assertRaises(retry_subject.Refused):
            self.dispatch(grant)

    def test_exact_comparison_grant_cannot_dispatch(self) -> None:
        grant = self.issue()
        proof = self.route_proof(grant)
        scoped._check_route(grant, proof)
        requests = self.api.requests
        with self.assertRaisesRegex(
            retry_subject.Refused, "scoped proof-only grant cannot dispatch"
        ):
            self.dispatch(grant, proof)
        self.assertEqual(self.api.requests, requests)
        self.assertEqual((self.debits, self.pending, self.posted), ([], [], []))

    @local_ledger_clock()
    def test_retained_preserves_birth_and_only_binds_b_as_live_target(self) -> None:
        grant = self.issue_for_dispatch(RETAINED)
        self.assertEqual(grant.birth.subject.base, self.controller.subject.base)
        self.assertEqual(grant.live_base, LIVE_B)
        with self.assertRaisesRegex(retry_subject.Refused, "typed S/R"):
            self.dispatch(grant)
        self.assertEqual(len(self.debits), 0)
        self.assertEqual(self.pending, [])
        self.assertEqual(self.posted, [])

    def test_retained_refuses_missing_ancestry_preparation_or_queue_exclusion(self) -> None:
        for fault in ("ancestry", "no-preparation", "wrong-base", "prior-queue", "record"):
            with self.subTest(fault=fault), self.assertRaises(retry_subject.Refused):
                self.controller.fault = fault
                self.selector = scoped.ScopedSubjectSelection(
                    self.controller, proof_cost=PROOF_COST
                )
                self.issue(RETAINED)
        self.assertFalse(self.controller.backend.ledger.charges)

    def test_repository_wide_unknown_or_live_base_shared_cap_stays_fenced(self) -> None:
        for row in (
            retry_subject.Restriction("d" * 64, retry_subject.RestrictionKind.DENIAL, frozenset()),
            retry_subject.Restriction(
                "e" * 64,
                retry_subject.RestrictionKind.SHARED_CAP,
                frozenset({retry_subject.Alias(retry_subject.AliasKind.TESTED, LIVE_B)}),
            ),
        ):
            with self.subTest(row=row), self.assertRaises(retry_subject.Refused):
                self.controller.old = replace(self.controller.old, restrictions=(row,))
                self.selector = scoped.ScopedSubjectSelection(
                    self.controller, proof_cost=PROOF_COST
                )
                self.issue(RETAINED)
        self.assertFalse(self.controller.backend.ledger.charges)

    @local_ledger_clock()
    def test_cached_challenge_and_constructed_copy_are_unusable(self) -> None:
        grant = self.issue_for_dispatch()
        (issued_challenge,) = self.controller.challenges
        requests = self.api.requests
        durable = self.custody.images()
        with self.assertRaisesRegex(
            retry_subject.Refused, r"^dispatch lacks this live one-use scoped grant$"
        ):
            self.dispatch(replace(grant))
        self.assertEqual(self.controller.challenges, [issued_challenge])
        self.assertEqual(self.api.requests, requests)
        self.controller.fault = "replay"
        challenges: list[tuple[str, str]] = []
        snapshot = self.controller.snapshot

        def capture_snapshot(
            record: scoped.ScopedSubjectRecord,
            challenge: str,
            route: accounting.Route,
            live_base: str,
        ) -> scoped.VerifiedLiveSubject:
            live = snapshot(record, challenge, route, live_base)
            challenges.append((challenge, live.birth.challenge))
            return live

        assert self.local is not None
        with (
            patch.object(self.local, "host", wraps=self.local.host) as host,
            patch.object(self.controller, "snapshot", side_effect=capture_snapshot),
            self.assertRaisesRegex(
                accounting.Refused,
                r"^fresh witness disagrees with protected scope or current generation$",
            ) as refusal,
        ):
            self.dispatch(grant)
        host.assert_not_called()
        self.assertIs(type(refusal.exception.__cause__), retry_subject.Refused)
        original, fresh = self.controller.challenges
        self.assertEqual(original, issued_challenge)
        self.assertNotEqual(fresh, issued_challenge)
        self.assertEqual(challenges, [(fresh, issued_challenge)])
        self.assertEqual(self.api.requests - requests, 2)
        self.assertEqual(self.custody.images(), durable)
        self.assertEqual((self.pending, self.debits, self.posted), ([], [], []))

    @local_ledger_clock()
    def test_after_charge_target_drift_and_lost_reply_never_send(self) -> None:
        for fault in ("drift", "lost-reply"):
            with self.subTest(fault=fault):
                self.setUp()
                grant = self.issue_for_dispatch()
                if fault == "drift":
                    self.next_after_debit = self.change_live_base
                else:
                    self.lost_reply = True
                reason = (
                    "scoped live target"
                    if fault == "drift"
                    else "scoped debit outcome is unavailable"
                )
                with self.assertRaisesRegex(ValueError, reason):
                    self.dispatch(grant)
                self.assertEqual(len(self.debits), 1)
                self.assertEqual(self.posted, [])
                with self.assertRaises(retry_subject.Refused):
                    self.dispatch(grant)

    def change_live_base(self) -> None:
        self.controller.fault = "wrong-base"

    @local_ledger_clock()
    def test_unavailable_record_and_wrong_original_binding_never_claim(self) -> None:
        record = self.controller.record
        self.controller.record = None
        with self.assertRaises(retry_subject.Refused):
            self.issue()
        self.controller.record = record
        self.selector = scoped.ScopedSubjectSelection(self.controller, proof_cost=PROOF_COST)
        grant = self.issue_for_dispatch()
        proof = self.route_proof(grant)
        wrong = replace(proof, binding=replace(proof.binding, original_run=98))
        with self.assertRaises(retry_subject.Refused):
            self.dispatch(grant, wrong)
        self.assertFalse(self.debits)
        self.assertEqual(self.posted, [])

    def test_short_scoped_lease_keeps_service_headroom(self) -> None:
        with patch.object(core.time, "monotonic", return_value=100.0):
            self.api.deadline = 195.0
            self.controller.backend.lease = 32
            self.controller.backend.limits = routes.SHORT_LIMITS
            self.controller.expires = datetime.now(UTC) + timedelta(seconds=35)
            grant = self.issue_for_dispatch()

            def check_active_deadline() -> None:
                self.assertEqual(grant.deadline, 195.0)
                self.assertGreater(self.api.deadline, 100.0)
                self.assertLessEqual(self.api.deadline, 132.0)
                self.assertLess(self.api.deadline, scoped.live_deadline(grant))
                self.assertLess(self.api.deadline, 195.0 - core.RECEIPT_SERVICE_SECONDS)

            self.on_attempt = check_active_deadline
            self.dispatch(grant)
            self.assertEqual(self.api.deadline, 195.0)
        self.assertEqual(self.final_calls, 1)
        self.assertEqual(len(self.pending), 1)
        self.assertEqual(len(self.debits), 1)
        self.assertEqual(len(self.posted), 1)

    @local_ledger_clock()
    def test_service_reserve_refuses_before_pending_or_claim(self) -> None:
        self.api.deadline = core.time.monotonic() + 55
        self.controller.backend.limits = routes.SHORT_LIMITS
        with self.assertRaisesRegex(ValueError, "service reserve"):
            self.dispatch(self.issue_for_dispatch())
        self.assertEqual(self.pending, [])
        self.assertFalse(self.debits)
        self.assertEqual(self.posted, [])

    def test_original_after_listener_cannot_issue(self) -> None:
        self.controller.original_created = self.controller.writer_created + timedelta(seconds=1)
        with self.assertRaisesRegex(retry_subject.Refused, "scoped live target"):
            self.issue()
        self.assertEqual(self.pending, [])

    @local_ledger_clock()
    def test_lost_reply_keeps_pending_and_fresh_writer_cannot_debit(self) -> None:
        grant = self.issue_for_dispatch()
        self.lost_reply = True
        with self.assertRaises(ValueError):
            self.dispatch(grant)
        (old_charge,) = self.debits
        self.assertEqual(self.pending, [old_charge.request])
        self.assertEqual(self.posted, [])

        self.lost_reply = False
        active = self.local
        assert active is not None and self.protected is not None
        owner = active.owner
        meter = owner.meter(self.custody.meter)
        self.assertEqual(owner.controller.reconcile(meter), old_charge.entry)
        scope = self.controller.writer.scope
        close = owner.controller.close(scope, meter)
        self.custody.covered[scope] = self.protected.grant.writer, self.protected.grant.invocation
        self.assertEqual(owner.controller.settle(close, meter), (old_charge,))
        writer = self.controller.writer
        self.controller.writer = replace(
            writer, scope=replace(writer.scope, run=writer.scope.run + 1), job=writer.job + 1
        )
        self.controller.invocation = f"{self.controller.writer.scope.run:064x}"
        self.selector = scoped.ScopedSubjectSelection(self.controller, proof_cost=PROOF_COST)
        revisit = self.issue_for_dispatch()
        self.assertEqual(
            self.route_proof(revisit).binding.allowance_keys, old_charge.request.allowance_keys
        )
        durable = self.custody.images()
        authorize = disk.Storage._authorize
        checked: list[int] = []

        def verify_restored_spend(
            store: disk.Storage, value: dict[str, Any], state: State, now: datetime
        ) -> datetime | None:
            self.assertEqual(value["kind"], "admit")
            run = value["admission"]["writer"]["scope"]["run"]
            self.assertEqual(run, self.controller.writer.scope.run)
            self.assertEqual(state.closed[scope], close)
            self.assertEqual(tuple(state.charges[scope]), (old_charge,))
            self.assertFalse(state.intents.keys() - state.settled)
            self.assertEqual(
                state.spent.intersection(old_charge.request.allowance_keys),
                set(old_charge.request.allowance_keys),
            )
            checked.append(run)
            return authorize(store, value, state, now)

        with (
            patch.object(disk.Storage, "_authorize", verify_restored_spend),
            self.assertRaisesRegex(
                accounting.Refused,
                r"^scoped enrollment conflicts with an outstanding or spent allowance$",
            ),
        ):
            self.dispatch(revisit)
        self.assertEqual(checked, [self.controller.writer.scope.run])
        self.assertEqual(self.custody.images(), durable)
        self.assertEqual(self.pending, [old_charge.request])
        self.assertEqual(tuple(self.debits), (old_charge,))
        self.assertEqual((self.final_calls, self.mirrors), (0, []))
        self.assertEqual(self.posted, [])

    def test_expiry_after_debit_during_attempt_recording_never_posts(self) -> None:
        with patch.object(core.time, "monotonic", return_value=100.0) as clock:
            self.api.deadline = 200.0
            self.controller.expires = datetime.now(UTC) + timedelta(seconds=35)
            self.controller.backend.lease = 32
            self.controller.backend.limits = routes.SHORT_LIMITS
            grant = self.issue_for_dispatch()

            def cross_independent_lease() -> None:
                self.assertEqual(grant.deadline, 200.0)
                self.assertLessEqual(self.api.deadline, 132.0)
                self.assertGreater(scoped.live_deadline(grant), 133.0)
                self.assertEqual((len(self.debits), self.mirrors), (1, ["debit", "attempt"]))
                clock.return_value = 133.0

            self.on_attempt = cross_independent_lease
            with (
                patch.object(core, "Request", wraps=Request) as construct,
                self.assertRaisesRegex(
                    core.ProofDeadline, r"^GitHub metadata request/time budget exhausted$"
                ),
            ):
                self.dispatch(grant)
            self.assertEqual([call.kwargs["method"] for call in construct.call_args_list], ["GET"])
            self.assertEqual(self.api.deadline, 200.0)
            self.assertEqual(len(self.pending), 1)
            self.assertEqual(len(self.debits), 1)
            self.assertEqual(self.posted, [])
            with self.assertRaisesRegex(
                retry_subject.Refused, r"^dispatch lacks this live one-use scoped grant$"
            ):
                self.dispatch(grant)

    def test_final_get_crossing_service_reserve_remains_charged_without_post(self) -> None:
        with patch.object(core.time, "monotonic", return_value=100.0) as clock:
            self.api.deadline = 165.0
            self.controller.expires = datetime.now(UTC) + timedelta(seconds=35)
            self.controller.backend.lease = 32
            self.controller.backend.limits = routes.SHORT_LIMITS
            grant = self.issue_for_dispatch()

            def cross_service_cutoff() -> None:
                self.assertEqual(self.api.deadline, 125.0)
                self.assertEqual(self.api.request_limit, 500 - core.RECEIPT_SERVICE_REQUESTS)
                with self.api.receipt_budget():
                    self.assertLessEqual(self.api.deadline, 125.0)
                    self.assertEqual(self.api.request_limit, self.api.requests + 12)
                clock.return_value = 126.0  # Before authorization/leaf expiry.
                self.assertLess(clock.return_value, grant.monotonic_expiry)

            self.on_final_get = cross_service_cutoff
            with self.assertRaises(core.ProofDeadline):
                self.dispatch(grant)
            self.assertEqual(self.api.deadline, 165.0)
            self.assertEqual(self.api.request_limit, 500)
            self.assertIsNone(self.api._receipt_service_budget)
            self.assertEqual(self.posted, [])
            self.assertEqual(len(self.pending), 1)
            self.assertEqual(len(self.debits), 1)
            with self.assertRaises(retry_subject.Refused):
                self.dispatch(grant)

    def test_issue_without_headroom_refuses_before_challenged_reads(self) -> None:
        self.meter = replace(self.meter, require_headroom=None)
        with self.assertRaisesRegex(retry_subject.Refused, "headroom"):
            self.issue()
        self.assertEqual(self.controller.reads, 0)
        self.assertEqual(self.api.requests, 0)
