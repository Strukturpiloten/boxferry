"""Disconnected controls for the actual scoped controller and its lifetime owner."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import test_retry_accounting as model

from boxferry_ci import recovery
from boxferry_ci import retry_accounting as core
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_scoped as scoped
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci.retry_ledger_records import Policy, encode, next_entry
from boxferry_ci.retry_routes import RequestMeter, RouteProof


class LocalCustodyTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        self.place = disk.Placement(
            home / "journal",
            home / "witness",
            model.SCOPE.repository_id,
            core.Checkpoint(0, "0" * 64, uuid4().hex * 2),
            64,
            requires_intent=True,
            scoped=True,
        )
        self.anchor = home / "anchor"
        self.now = disk.utc_now()
        self.end = time.monotonic() + 120
        self.hops = 0
        self.meter = RequestMeter(self.charge, lambda: None, lambda _cost: None)
        self.protected: scoped.Selection | None = None
        self.covered: dict[core.RunScope, tuple[core.Writer, str] | None] = {}
        self.ports = local.LocalPorts(
            self.authorize,
            self.authenticate,
            disk.ControllerAuthority(
                lambda _value: True,
                lambda _value: True,
                lambda _value: True,
                lambda _value: True,
                lambda: True,
                lambda _approval, _request: True,
            ),
            self.cover,
        )
        self.bounds = local.LocalBounds(
            scoped.Bound(1, 1),
            3,
            scoped.Bound(1, 1),
            scoped.Bounds(
                scoped.Bound(0, 0.5),
                scoped.Bound(1, 1),
                scoped.Bound(1, 1),
                scoped.Bound(3, 3),
                scoped.Bound(1, 1),
                2,
            ),
        )
        self.limits = core.Limits(
            core.Cost(55, 60),
            core.Cost(35, 40),
            core.Cost(28, 30),
            core.Cost(12, 18),
            core.Cost(2, 3),
        )

    def charge(self) -> float:
        self.hops += 1
        return 2.0

    def authorize(
        self, place: disk.Placement, path: Path, deadline: float, meter: RequestMeter
    ) -> bool:
        meter.charge()
        return (place, path, deadline) == (self.place, self.anchor, self.end)

    def authenticate(self, meter: RequestMeter) -> scoped.Selection | None:
        meter.charge()
        return self.protected

    def cover(
        self, scope: core.RunScope, leaf: tuple[core.Writer, str] | None, meter: RequestMeter
    ) -> bool:
        meter.charge()
        return scope in self.covered and self.covered[scope] == leaf

    def open(self) -> local.ScopedLifetime:
        before = self.hops
        owner = local.open_scoped_lifetime(
            self.place,
            self.anchor,
            self.end,
            self.ports,
            self.bounds,
            self.meter,
        )
        self.assertEqual(self.hops - before, 4)
        owner.controller.set_policy(Policy(model.GENERATION), owner.meter(self.meter))
        return owner

    def selected(self, run: int, *, binding: core.Binding | None = None) -> scoped.Selection:
        scope = replace(model.SCOPE, run=run)
        approval = core.Admission(
            core.Writer(scope, run + 100),
            f"{run:064x}",
            model.binding() if binding is None else binding,
            model.GENERATION,
            self.now + timedelta(seconds=100),
            self.now + timedelta(seconds=110),
        )
        return scoped.Selection(
            RouteProof(scope, approval.binding, "c" * 64, "a" * 64),
            approval,
            self.place.genesis.lineage,
            self.end,
        )

    def install(self, owner: local.ScopedLifetime, selected: scoped.Selection) -> None:
        self.protected = selected
        self.assertEqual(owner.refresh_selection(self.meter), selected)
        owner.controller.enroll(selected, owner.meter(self.meter))

    def host(
        self,
        owner: local.ScopedLifetime,
        selected: scoped.Selection,
        meter: RequestMeter,
    ) -> scoped.LiveScopedHost:
        sender = owner.controller.route(selected, self.limits)
        before = self.hops
        sender.admit(selected.proof, meter)
        self.assertEqual(self.hops - before, 3)
        return sender

    def request(self, selected: scoped.Selection) -> core.ClaimRequest:
        value = selected.admission
        return core.ClaimRequest(
            value.writer,
            value.invocation,
            "f" * 64,
            value.binding.digest,
            value.binding.allowance_keys,
            value.deadline,
            value.generation,
        )

    def images(self) -> tuple[bytes, bytes, bytes]:
        return (
            self.anchor.read_bytes(),
            self.place.journal.read_bytes(),
            self.place.witness.read_bytes(),
        )

    def test_reserved_zero_leaf_and_enrolled_no_intent_preserve_same_original(self) -> None:
        owner = self.open()
        ctl, meter = owner.controller, owner.meter(self.meter)
        pending = self.selected(100)
        ctl.reserve(pending.proof.scope, meter)
        close = ctl.close(pending.proof.scope, meter)
        self.covered[close.scope] = None
        before = self.images()
        self.assertEqual(ctl.settle(close, meter), ())
        self.assertEqual(self.images(), before)

        first = self.selected(101)
        self.install(owner, first)
        close = ctl.close(first.proof.scope, meter)
        self.covered[close.scope] = (first.admission.writer, first.admission.invocation)
        before = self.images()
        self.assertEqual(ctl.settle(close, meter), ())
        self.assertEqual(self.images(), before)

        next_selected = self.selected(102)
        self.install(owner, next_selected)
        sender = self.host(owner, next_selected, meter)
        request = self.request(next_selected)
        before_hops = self.hops
        self.assertTrue(sender.observe_claim(request, meter))
        self.assertEqual(self.hops - before_hops, 9)
        before_hops = self.hops
        ack = sender.claim(request)
        self.assertIsNotNone(ack)
        self.assertEqual(self.hops - before_hops, 9)
        assert ack is not None
        self.assertIsNotNone(sender.verify_claim(ack, ack.entry, "a" * 64))
        self.assertIsNone(sender.claim(request))

    def test_lost_intent_reply_recovers_empty_and_allows_exact_original(self) -> None:
        owner = self.open()
        ctl, meter = owner.controller, owner.meter(self.meter)
        selected = self.selected(100)
        self.install(owner, selected)
        sender, request = self.host(owner, selected, meter), self.request(selected)
        original = disk.Storage.scoped_intent

        def lost(
            store: disk.Storage,
            record: str,
            req: core.ClaimRequest,
            hop: RequestMeter,
        ) -> core.Checkpoint:
            original(store, record, req, hop)
            raise sqlite3.OperationalError("isolated lost intent reply")

        with patch.object(disk.Storage, "scoped_intent", lost):
            with self.assertRaisesRegex(core.Refused, "intent outcome"):
                sender.observe_claim(request, meter)
        self.assertIsNone(sender.claim(request))
        later = self.selected(101)
        self.protected = later
        self.assertEqual(owner.refresh_selection(meter), later)
        with self.assertRaisesRegex(core.Refused, "unresolved"):
            ctl.enroll(later, meter)
        ctl.reconcile(meter)
        close = ctl.close(selected.proof.scope, meter)
        self.covered[close.scope] = (selected.admission.writer, selected.admission.invocation)
        self.assertEqual(ctl.settle(close, meter), ())
        ctl.enroll(later, meter)
        replacement = self.host(owner, later, meter)
        later_req = self.request(later)
        self.assertEqual(later_req.allowance_keys, request.allowance_keys)
        self.assertTrue(replacement.observe_claim(later_req, meter))
        self.assertIsNotNone(replacement.claim(later_req))

    def test_lost_debit_reply_recovers_spend_and_refuses_paid_alias(self) -> None:
        owner = self.open()
        ctl, meter = owner.controller, owner.meter(self.meter)
        selected = self.selected(100)
        self.install(owner, selected)
        sender, request = self.host(owner, selected, meter), self.request(selected)
        self.assertTrue(sender.observe_claim(request, meter))
        original = disk.Storage.scoped_debit

        def lost(
            store: disk.Storage,
            record: str,
            req: core.ClaimRequest,
            hop: RequestMeter,
        ) -> core.ChargeRecord:
            original(store, record, req, hop)
            raise sqlite3.OperationalError("isolated lost debit reply")

        with patch.object(disk.Storage, "scoped_debit", lost):
            with self.assertRaisesRegex(core.Refused, "debit outcome"):
                sender.claim(request)
        self.assertIsNone(sender.claim(request))
        ctl.reconcile(meter)
        close = ctl.close(selected.proof.scope, meter)
        self.covered[close.scope] = (selected.admission.writer, selected.admission.invocation)
        charges = ctl.settle(close, meter)
        self.assertEqual(tuple(charge.request for charge in charges), (request,))
        before = self.images()
        self.assertEqual(ctl.settle(close, meter), charges)
        later = self.selected(101)
        self.assertEqual(self.request(later).allowance_keys, request.allowance_keys)
        self.protected = later
        self.assertEqual(owner.refresh_selection(meter), later)
        with self.assertRaisesRegex(core.Refused, "spent"):
            ctl.enroll(later, meter)
        self.assertEqual(self.images(), before)

    def test_settled_original_charge_denies_both_routes(self) -> None:
        # Fixed original run 300, tested d*40, and SHA-256 of PR 31 and head c*40.
        expected_keys = (
            "run:300",
            "subject:84ca3e53b674a22ab16c80dfff85fdcae108bb343dedfeeda7641cf6d0397590",
            "tested:" + "d" * 40,
        )
        ordinary = model.binding()
        retained = replace(
            model.binding(route=core.Route.RETAINED_ORIGINAL),
            live_base="a" * 40,
        )
        self.assertEqual(ordinary.original, retained.original)
        self.assertEqual(ordinary.original_run, retained.original_run)
        self.assertEqual(ordinary.original_attempt, retained.original_attempt)
        self.assertEqual(ordinary.allowance_keys, retained.allowance_keys)
        self.assertEqual(ordinary.allowance_keys, expected_keys)
        self.assertEqual(retained.allowance_keys, expected_keys)
        self.assertNotEqual(ordinary.live_base, retained.live_base)
        self.assertNotEqual(ordinary.digest, retained.digest)

        # The reverse order is a protected-ledger control with separately
        # qualified bindings. It does not model main moving back to P.
        for first_binding, later_binding in ((ordinary, retained), (retained, ordinary)):
            for paid in (False, True):
                with self.subTest(first=first_binding.route, later=later_binding.route, paid=paid):
                    self.setUp()  # Independent custody for each counterfactual.
                    owner = self.open()
                    ctl, meter = owner.controller, owner.meter(self.meter)
                    first = self.selected(100, binding=first_binding)
                    self.install(owner, first)
                    sender = self.host(owner, first, meter)
                    request = self.request(first)
                    self.assertEqual(request.allowance_keys, expected_keys)
                    charges: tuple[core.ChargeRecord, ...] = ()
                    if paid:
                        self.assertTrue(sender.observe_claim(request, meter))
                        ack = sender.claim(request)
                        assert ack is not None
                        self.assertEqual(ack.request, request)
                        live = sender.verify_claim(ack, ack.entry, "a" * 64)
                        assert live is not None
                        self.assertEqual(live.charge, ack.charge)
                        self.assertEqual(live.admission, first.admission)
                        charges = (ack.charge,)

                    close = ctl.close(first.proof.scope, meter)
                    self.covered[close.scope] = first.admission.writer, first.admission.invocation
                    self.assertEqual(ctl.settle(close, meter), charges)
                    # Verify the exact settlement entry, so the later refusal
                    # cannot be attributed to an outstanding first intent.
                    minimum = close.entry
                    if paid:
                        minimum = next_entry(
                            close.entry,
                            encode(
                                {
                                    "kind": "settle",
                                    "scope": asdict(close.scope),
                                    "close": asdict(close.entry),
                                }
                            ),
                        )
                    challenge = "b" * 64
                    self.assertEqual(
                        ctl.read_closed(close, minimum, challenge, meter),
                        core.VerifiedClosed(close, minimum, charges, True, challenge),
                    )

                    later = self.selected(101, binding=later_binding)
                    later_req = replace(self.request(later), nonce="e" * 64)
                    self.assertEqual(first.proof.cutover, later.proof.cutover)
                    self.assertEqual(first.admission.generation, later.admission.generation)
                    self.assertEqual(first.lineage, later.lineage)
                    self.assertEqual(request.allowance_keys, later_req.allowance_keys)
                    self.assertEqual(later_req.allowance_keys, expected_keys)
                    self.assertNotEqual(request.invocation, later_req.invocation)
                    self.protected = later
                    self.assertEqual(owner.refresh_selection(meter), later)
                    if paid:
                        before = self.images()
                        with self.assertRaisesRegex(
                            core.Refused,
                            "^scoped enrollment conflicts with an outstanding or spent allowance$",
                        ):
                            ctl.enroll(later, meter)
                        refused = ctl.route(later, self.limits)
                        with self.assertRaisesRegex(
                            core.Refused, "no current unspent scoped enrollment"
                        ):
                            refused.admit(later.proof, meter)
                        self.assertIsNone(refused.claim(later_req))
                        challenge = "c" * 64
                        self.assertEqual(
                            ctl.read_closed(close, minimum, challenge, meter),
                            core.VerifiedClosed(close, minimum, charges, True, challenge),
                        )
                        self.assertEqual(self.images(), before)
                    else:
                        ctl.enroll(later, meter)
                        allowed = self.host(owner, later, meter)
                        self.assertTrue(allowed.observe_claim(later_req, meter))
                        ack = allowed.claim(later_req)
                        assert ack is not None
                        self.assertEqual(ack.request, later_req)
                        verified = allowed.verify_claim(ack, minimum, "d" * 64)
                        assert verified is not None
                        self.assertEqual(verified.charge, ack.charge)

    def test_revocation_between_read_and_prepare_and_untrusted_subject(self) -> None:
        owner = self.open()
        ctl, meter = owner.controller, owner.meter(self.meter)
        selection = self.selected(100)
        before = self.images()
        with self.assertRaisesRegex(core.Refused, "selection"):
            ctl.enroll(selection, meter)
        self.protected = selection
        owner.refresh_selection(meter)
        changed = replace(selection.admission.binding, history_proof="d" * 64)
        with self.assertRaisesRegex(core.Refused, "selection"):
            ctl.enroll(
                replace(
                    selection,
                    proof=replace(selection.proof, binding=changed),
                    admission=replace(selection.admission, binding=changed),
                ),
                meter,
            )
        original = local._Custody.prepare

        def revoke(
            custody: local._Custody,
            intent: disk.CommitIntent,
            hop: RequestMeter,
            *,
            selection: scoped.Selection | None = None,
        ) -> bool:
            with ThreadPoolExecutor(max_workers=1) as pool:
                pool.submit(owner.revoke, self.selected(100).proof.scope, meter).result(timeout=2)
            return original(custody, intent, hop, selection=selection)

        with patch.object(local._Custody, "prepare", revoke):
            with self.assertRaisesRegex(core.Refused, "revoked"):
                ctl.enroll(selection, meter)
        with self.assertRaisesRegex(core.Refused, "current local selection"):
            owner.refresh_selection(meter)
        self.assertEqual(self.images(), before)

    def test_refresh_expiry_at_final_ordered_check_never_publishes(self) -> None:
        completed: list[scoped.Selection | None] = []

        def authenticate(meter: RequestMeter) -> scoped.Selection | None:
            selected = self.authenticate(meter)
            completed.append(selected)
            return selected

        self.ports = replace(self.ports, authenticate_selection=authenticate)
        owner = self.open()
        prior = self.selected(100)
        self.install(owner, prior)
        custody = getattr(owner.refresh_selection, "__self__", None)
        assert isinstance(custody, local._Custody)
        fresh = owner.meter(RequestMeter(self.charge, lambda: None, lambda _cost: None))
        self.assertEqual(custody.read_selection(fresh), prior)

        replacement = self.selected(101)
        self.protected = replacement
        completed.clear()
        before = self.images()
        before_hops = self.hops
        now = time.monotonic()
        checks_after_callback = 0

        def check() -> None:
            nonlocal checks_after_callback, now
            if completed:
                checks_after_callback += 1
                # Let the explicit post-callback check succeed. Expire only
                # the refresh window at the final check inside the lock.
                if checks_after_callback == 2:
                    now += self.bounds.selection_authority.seconds * 2

        expiring = RequestMeter(self.charge, check, lambda _cost: None)
        with (
            patch.object(time, "monotonic", side_effect=lambda: now),
            self.assertRaisesRegex(recovery.AccountingPreclaimDeferred, "ledger window expired"),
        ):
            owner.refresh_selection(expiring)
        self.assertEqual(completed, [replacement])
        self.assertEqual(checks_after_callback, 2)
        self.assertEqual(self.hops - before_hops, 1)
        self.assertLess(now, replacement.deadline)
        self.assertLess(now, self.end)
        self.assertIsNone(custody.read_selection(fresh))
        with self.assertRaisesRegex(core.Refused, "current protected scoped selection"):
            owner.controller.enroll(replacement, fresh)

        anchor = custody.read(fresh)
        body = encode({"kind": "admit", "admission": asdict(replacement.admission), "at": self.now})
        point = anchor.pin.minimum
        intent = disk.CommitIntent(point, body, next_entry(point, body))
        with self.assertRaisesRegex(core.Refused, "revoked or expired at preparation"):
            custody.prepare(intent, fresh, selection=replacement)
        self.assertEqual(custody.read(fresh), anchor)
        self.assertEqual(self.images(), before)

        self.assertEqual(owner.refresh_selection(fresh), replacement)
        self.assertEqual(custody.read_selection(fresh), replacement)
        self.assertEqual(owner.controller.enroll(replacement, fresh).sequence, point.sequence + 1)

    def test_protected_advance_refuses_before_both_ledger_commits(self) -> None:
        owner = self.open()
        selection = self.selected(100)
        self.protected = selection
        owner.refresh_selection(self.meter)
        original = local._Custody.prepare
        checked = []

        def early(
            custody: local._Custody,
            intent: disk.CommitIntent,
            hop: RequestMeter,
            *,
            selection: scoped.Selection | None = None,
        ) -> bool:
            prepared = original(custody, intent, hop, selection=selection)
            before = self.anchor.read_bytes()
            with self.assertRaisesRegex(core.Refused, "fresh matched ledger readback"):
                custody.advance(intent, owner.meter(self.meter))
            self.assertEqual(self.anchor.read_bytes(), before)
            checked.append(intent.entry)
            return prepared

        with patch.object(local._Custody, "prepare", early):
            entry = owner.controller.enroll(selection, owner.meter(self.meter))
        self.assertEqual(checked, [entry])

    def test_equal_prefix_rewind_and_reinitialization_do_not_rearm(self) -> None:
        owner = self.open()
        ctl, meter = owner.controller, owner.meter(self.meter)
        old = self.images()
        selection = self.selected(100)
        self.install(owner, selection)
        exact = self.images()
        with patch.object(local.os, "getpid", return_value=os.getpid() + 1):
            with self.assertRaisesRegex(core.Refused, "lifetime ended"):
                owner.refresh_selection(self.meter)
        with self.assertRaisesRegex(core.Refused, "fresh exclusive paths"):
            local.open_scoped_lifetime(
                self.place, self.anchor, self.end, self.ports, self.bounds, self.meter
            )
        relocated = replace(
            self.place,
            journal=self.place.journal.with_name("new-j"),
            witness=self.place.witness.with_name("new-w"),
        )
        new_anchor = self.anchor.with_name("new-a")
        allowed = replace(self.ports, authorize_new=lambda *_args: True)
        with self.assertRaisesRegex(core.Refused, "already issued"):
            local.open_scoped_lifetime(
                relocated, new_anchor, self.end, allowed, self.bounds, self.meter
            )
        unknown = replace(relocated, genesis=replace(relocated.genesis, lineage=uuid4().hex * 2))
        with self.assertRaisesRegex(core.Refused, "independent authorization"):
            local.open_scoped_lifetime(
                unknown, new_anchor, self.end, self.ports, self.bounds, self.meter
            )
        self.assertFalse(new_anchor.exists())
        self.assertEqual(self.images(), exact)

        for path, data in zip(
            (self.anchor, self.place.journal, self.place.witness), old, strict=True
        ):
            path.write_bytes(data)
        with self.assertRaisesRegex(core.Refused, "independently retained anchor"):
            ctl.close(selection.proof.scope, meter)
        self.assertEqual(self.images(), old)
        for path, data in zip(
            (self.anchor, self.place.journal, self.place.witness), exact, strict=True
        ):
            path.write_bytes(data)
        with self.assertRaisesRegex(core.Refused, "continuity is fenced"):
            ctl.close(selection.proof.scope, meter)
        self.assertEqual(self.images(), exact)
