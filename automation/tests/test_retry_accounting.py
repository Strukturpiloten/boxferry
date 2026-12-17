"""Offline local accounting controls. The ledger model is deliberately test-only."""

import unittest
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Event, Lock
from typing import Never
from unittest.mock import ANY, patch

from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as subject

NOW = datetime(2026, 12, 17, tzinfo=UTC)
SCOPE = subject.RunScope(
    "Strukturpiloten/boxferry", 11, core.WORKFLOW_PATH, 12, "a" * 40, "b" * 40, 100, 1
)
WRITER = subject.Writer(SCOPE, 200)
START = subject.Checkpoint(1, "1" * 64, "9" * 64)
APPROVED = NOW + timedelta(seconds=59)
LEASE = NOW + timedelta(seconds=61)
GENERATION = "7" * 64
LIMITS = subject.Limits(
    subject.Cost(25, 30),
    subject.Cost(21, 25),
    subject.Cost(16, 20),
    subject.Cost(5, 8),
    subject.Cost(1, 2),
)


def graph(pr: int = 31, source: str = "c", tested: str = "d", base: str = "e") -> subject.Graph:
    return subject.Graph.from_candidate(
        core.Candidate(
            base * 40,
            tested * 40,
            pr,
            source * 40,
            "renovate[bot]",
            "Bot",
            "pull_request",
        )
    )


def receipt(candidate: subject.Graph) -> subject.ReceiptBinding:
    report = {
        "status": "pass",
        "scope": "pull_request",
        "pull_request": candidate.pr,
        "source_head_sha": candidate.source,
        "candidate_sha": candidate.tested,
        "base_sha": candidate.base,
    }
    proof = core.VerifiedCandidateReceipt(
        report,
        400,
        1,
        NOW,
        401,
        (
            core.StatusIdentity(
                402, core.STATUS_CONTEXT, "success", None, "github-actions[bot]", NOW
            ),
        ),
        core.receipt_publisher_identity(
            {
                "id": 400,
                "run_attempt": 1,
                "referenced_workflows": [
                    {
                        "path": f"{core.SHARED_WORKFLOW_PATH}@{SCOPE.implementation}",
                        "sha": SCOPE.implementation,
                    }
                ],
            }
        ),
        (401, 200, "sha256:" + "8" * 64),
    )
    return subject.ReceiptBinding.from_receipt(candidate, SCOPE.implementation, proof, "8" * 64)


def binding(
    original: subject.Graph | None = None,
    *,
    run: int = 300,
    route: subject.Route = subject.Route.ORDINARY,
    live: subject.Graph | None = None,
) -> subject.Binding:
    original = graph() if original is None else original
    return subject.Binding(
        route,
        run,
        1,
        301,
        original,
        original.base if live is None else live.base,
        "main",
        live,
        (receipt(original),) if live is None else (receipt(original), receipt(live)),
        "1" * 64,
        "2" * 64,
        "3" * 64,
        "4" * 64,
        "5" * 64,
        None if route == subject.Route.ORDINARY else "6" * 64,
    )


class Transactions:
    """Fixture model of one repository order. No provider, storage or effect calls."""

    def __init__(self) -> None:
        self.lock = Lock()
        self.head = START
        self.aliases: set[tuple[tuple[int, str], str]] = set()
        self.charges: dict[tuple[subject.Writer, str, str], subject.ChargeRecord] = {}
        self.scopes = {SCOPE.slot: SCOPE}
        self.leaves: dict[tuple[int, int, int], tuple[subject.Writer, str, datetime]] = {}
        self.invocations: dict[str, subject.Writer] = {}
        self.closures: dict[tuple[int, int, int], subject.CloseRecord] = {}
        self.admissions: dict[tuple[subject.Writer, str, str], subject.Admission] = {}
        self.generation = GENERATION
        self.lost_close_reply = False
        self.claim_attempts = 0
        self.lost_reply = False
        self.before_claim: Callable[[], None] | None = None
        self.after_claim: Callable[[], None] | None = None
        self.now: Callable[[], datetime] = lambda: NOW

    def advance(self) -> subject.Checkpoint:
        sequence = self.head.sequence + 1
        self.head = subject.Checkpoint(sequence, f"{sequence:064x}", START.lineage)
        return self.head

    def admit(self, admission: subject.Admission) -> bool:
        with self.lock:
            scope, invocation = admission.writer.scope, admission.invocation
            leaf = admission.writer, invocation, admission.leaf_expires_at
            if (
                self.scopes.get(scope.slot) != scope
                or scope.slot in self.closures
                or self.leaves.get(scope.slot, leaf) != leaf
                or self.invocations.get(invocation, admission.writer) != admission.writer
                or admission.generation != self.generation
            ):
                return False
            self.leaves[scope.slot] = leaf
            self.invocations[invocation] = admission.writer
            self.admissions[admission.writer, invocation, admission.binding.digest] = admission
            return True

    def claim(self, request: subject.ClaimRequest) -> subject.ClaimAck | None:
        if self.before_claim is not None:
            self.before_claim()
        with self.lock:
            self.claim_attempts += 1
            scope = request.writer.scope
            namespace = scope.repository_id, scope.repository
            keys = {(namespace, key) for key in request.allowance_keys}
            identity = request.writer, request.invocation, request.nonce
            admission = self.admissions.get(
                (request.writer, request.invocation, request.binding_digest)
            )
            if (
                self.scopes.get(scope.slot) != scope
                or scope.slot in self.closures
                or self.aliases & keys
                or identity in self.charges
                or admission is None
                or request.generation != self.generation
                or not subject.matches_admission(request, admission)
                or self.now() >= min(request.deadline, admission.leaf_expires_at)
            ):
                return None
            self.aliases.update(keys)
            ack = subject.ClaimAck(request, self.advance())
            self.charges[identity] = ack.charge
        if self.after_claim is not None:
            self.after_claim()
        return None if self.lost_reply else ack

    def close_writer(self, scope: subject.RunScope) -> subject.CloseRecord | None:
        with self.lock:
            if self.scopes.get(scope.slot) != scope:
                return None
            if scope.slot in self.closures:
                return self.closures[scope.slot]
            close = self.closures[scope.slot] = subject.CloseRecord(scope, self.advance())
            return None if self.lost_close_reply else close


class IndependentModel:
    """Test witness. Real storage/readback isolation remains a deployment obligation."""

    def __init__(self, ledger: Transactions) -> None:
        self.ledger = ledger
        self.unreadable = False
        self.complete_senders = True
        self.rewrite: Callable[[subject.VerifiedClaim], subject.VerifiedClaim] | None = None

    def verify_claim(
        self, ack: subject.ClaimAck, minimum: subject.Checkpoint, challenge: str
    ) -> subject.VerifiedClaim | None:
        if (
            self.unreadable
            or not self.ledger.head.covers(minimum)
            or ack.charge not in self.ledger.charges.values()
        ):
            return None
        request = ack.request
        admission = self.ledger.admissions.get(
            (request.writer, request.invocation, request.binding_digest)
        )
        if admission is None or admission.generation != self.ledger.generation:
            return None
        proof = subject.VerifiedClaim(
            ack.charge,
            self.ledger.head,
            request.writer.scope.slot not in self.ledger.closures,
            admission,
            challenge,
        )
        return proof if self.rewrite is None else self.rewrite(proof)

    def verify_closed(
        self, close: subject.CloseRecord, minimum: subject.Checkpoint, challenge: str
    ) -> subject.VerifiedClosed | None:
        if (
            self.unreadable
            or not self.ledger.head.covers(minimum)
            or self.ledger.closures.get(close.scope.slot) != close
        ):
            return None
        return subject.VerifiedClosed(
            close,
            self.ledger.head,
            tuple(
                row
                for row in self.ledger.charges.values()
                if row.request.writer.scope == close.scope
            ),
            self.complete_senders,
            challenge,
        )


class AccountingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = Transactions()
        self.witness = IndependentModel(self.ledger)
        self.time = 0.0
        self.remaining = 100
        self.ledger.now = lambda: NOW + timedelta(seconds=self.time)
        self.budget = subject.Budget(
            60,
            lambda: self.time,
            lambda: NOW + timedelta(seconds=self.time),
            lambda: self.remaining,
        )

    def session(
        self,
        proof: subject.Binding,
        *,
        enabled: bool = True,
        checkpoint: subject.Checkpoint | None = START,
        limits: subject.Limits | None = LIMITS,
    ) -> subject.ClaimSession:
        admission = subject.Admission(WRITER, "a" * 64, proof, GENERATION, APPROVED, LEASE)
        self.assertTrue(self.ledger.admit(admission))
        return subject.ClaimSession(
            self.ledger,
            self.witness,
            admission,
            checkpoint,
            self.budget,
            limits,
            enabled=enabled,
        )

    def test_default_off_unknown_bound_or_checkpoint_does_not_charge(self) -> None:
        proof = binding()
        for live in (
            self.session(proof, enabled=False),
            self.session(proof, limits=None),
            self.session(proof, checkpoint=None),
        ):
            with self.assertRaises(subject.Refused):
                live.claim()
        self.remaining = 24
        with self.assertRaises(subject.Refused):
            self.session(proof).claim()
        self.assertEqual(self.ledger.claim_attempts, 0)

    def test_one_writer_can_consume_two_disjoint_claims_and_close_both(self) -> None:
        ordinary = binding()
        historical = binding(
            graph(32, "f", "1", "2"),
            run=302,
            route=subject.Route.RETAINED_GRAPH,
            live=graph(32, "f", "3", "4"),
        )
        for proof in (ordinary, historical):
            live = self.session(proof, checkpoint=self.ledger.head)
            live.claim()
            live.consume(lambda proof=proof: proof)
            with self.assertRaises(subject.Refused):
                live.consume(lambda proof=proof: proof)
        alias_conflict = binding(graph(32, "f", "5", "6"), run=303)
        with self.assertRaises(subject.Refused):
            self.session(alias_conflict, checkpoint=self.ledger.head).claim()
        self.assertEqual(len(self.ledger.charges), 2)
        close = self.ledger.close_writer(SCOPE)
        assert close is not None
        self.assertEqual(
            subject.closed_charges(self.witness, close, START), tuple(self.ledger.charges.values())
        )
        self.assertEqual(len(self.ledger.aliases), 7)

    def test_each_alias_excludes_both_routes_atomically(self) -> None:
        for changed in (
            binding(graph(44, "4", "5", "6"), route=subject.Route.RETAINED_ORIGINAL),
            binding(graph(44, "4", "d", "6"), run=302, route=subject.Route.RETAINED_ORIGINAL),
            binding(graph(31, "c", "5", "6"), run=302, route=subject.Route.RETAINED_ORIGINAL),
        ):
            with self.subTest(changed=changed):
                self.setUp()
                self.session(binding()).claim()
                original_keys = self.ledger.aliases.copy()
                with self.assertRaises(subject.Refused):
                    self.session(changed, checkpoint=self.ledger.head).claim()
                self.assertEqual(self.ledger.aliases, original_keys)
                self.assertEqual(len(self.ledger.charges), 1)

    def test_lost_reply_is_permanent_locally_and_separate_from_spend(self) -> None:
        proof = binding()
        live = self.session(proof)
        self.ledger.lost_reply = True
        with self.assertRaises(subject.Refused):
            live.claim()
        (charge,) = self.ledger.charges.values()
        with self.assertRaises(subject.Refused):
            live.consume(lambda proof=proof: proof)
        with self.assertRaises(subject.Refused):
            live.claim()
        with self.assertRaises(subject.Refused):
            self.session(proof).claim()
        self.ledger.lost_close_reply = True
        self.assertIsNone(self.ledger.close_writer(SCOPE))
        close = self.ledger.close_writer(SCOPE)
        assert close is not None
        self.assertEqual(self.ledger.head, close.entry)
        self.assertEqual(subject.closed_charges(self.witness, close, START), (charge,))
        self.assertEqual(len(self.ledger.charges), 1)

    def test_verified_close_wins_against_outstanding_claim(self) -> None:
        proof = binding()
        arrived, release = Event(), Event()

        def before_claim() -> None:
            arrived.set()
            if not release.wait(5):
                raise AssertionError("fixture failed to release claim")

        self.ledger.before_claim = before_claim
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(self.session(proof).claim)
            try:
                self.assertTrue(arrived.wait(5))
                close = self.ledger.close_writer(SCOPE)
                assert close is not None
                self.assertEqual(subject.closed_charges(self.witness, close, START), ())
                self.witness.unreadable = True
                self.assertIsNone(subject.closed_charges(self.witness, close, START))
            finally:
                release.set()
            with self.assertRaises(subject.Refused):
                result.result(5)
        self.assertEqual(self.ledger.aliases, set())
        self.assertEqual(self.ledger.charges, {})

    def test_cancellation_and_witness_loss_never_refund_or_arm(self) -> None:
        proof = binding()
        live = self.session(proof)
        self.witness.unreadable = True
        with self.assertRaises(subject.Refused):
            live.claim()
        self.witness.unreadable = False
        with self.assertRaises(subject.Refused):
            live.consume(lambda proof=proof: proof)
        second = binding(graph(44, "4", "5", "6"), run=302)
        live = self.session(second, checkpoint=self.ledger.head)
        live.claim()
        live.cancel()
        with self.assertRaises(subject.Refused):
            live.consume(lambda: second)
        self.assertEqual(len(self.ledger.charges), 2)

    def test_exceptions_and_simultaneous_consumption_cannot_reenter(self) -> None:
        proof = binding()
        live = self.session(proof)
        live.claim()
        arrived, release = Event(), Event()

        def failing_reproof() -> Never:
            arrived.set()
            if not release.wait(5):
                raise AssertionError("fixture failed to release reproof")
            raise RuntimeError("final proof was interrupted")

        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(live.consume, failing_reproof)
            try:
                self.assertTrue(arrived.wait(5))
                with self.assertRaises(subject.Refused):
                    live.consume(lambda proof=proof: proof)
            finally:
                release.set()
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                first.result(5)
        with self.assertRaises(subject.Refused):
            live.consume(lambda proof=proof: proof)
        self.assertEqual(len(self.ledger.charges), 1)

    def test_changed_binding_late_proof_or_writer_close_prevents_gate(self) -> None:
        for mode in ("binding", "deadline", "closed"):
            with self.subTest(mode=mode):
                self.setUp()
                proof = binding()
                live = self.session(proof)
                live.claim()

                def reprove(mode: str = mode, proof: subject.Binding = proof) -> subject.Binding:
                    if mode == "binding":
                        return replace(proof, protection_proof="d" * 64)
                    if mode == "deadline":
                        self.time = 58
                    else:
                        self.ledger.close_writer(SCOPE)
                    return proof

                with self.assertRaises(subject.Refused):
                    live.consume(reprove)
                with self.assertRaises(subject.Refused):
                    live.consume(lambda proof=proof: proof)
                self.assertEqual(len(self.ledger.charges), 1)

    def test_independent_conflicting_or_rewound_witness_never_arms(self) -> None:
        for change in (
            lambda proof: replace(proof, checkpoint=START),
            lambda proof: replace(proof, checkpoint=replace(proof.checkpoint, digest="9" * 64)),
            lambda proof: replace(
                proof,
                charge=replace(proof.charge, request=replace(proof.charge.request, nonce="b" * 64)),
            ),
        ):
            with self.subTest(change=change):
                self.setUp()
                proof = binding()
                live = self.session(proof)
                self.witness.rewrite = change
                with self.assertRaises(subject.Refused):
                    live.claim()
                self.witness.rewrite = None
                with self.assertRaises(subject.Refused):
                    live.consume(lambda proof=proof: proof)
                self.assertEqual(len(self.ledger.charges), 1)

    def test_zero_leaf_replacement_and_lost_close_reply(self) -> None:
        # The authenticated scope exists without any job or admission.
        self.assertEqual(self.ledger.admissions, {})
        self.ledger.lost_close_reply = True
        self.assertIsNone(self.ledger.close_writer(SCOPE))
        close = self.ledger.close_writer(SCOPE)
        assert close is not None
        self.assertEqual(close.entry, self.ledger.head)
        self.assertEqual(self.ledger.close_writer(SCOPE), close)
        self.witness.complete_senders = False
        self.assertIsNone(subject.closed_charges(self.witness, close, START))
        self.witness.complete_senders = True
        self.assertEqual(subject.closed_charges(self.witness, close, START), ())
        admission = subject.Admission(WRITER, "a" * 64, binding(), GENERATION, APPROVED, LEASE)
        self.assertFalse(self.ledger.admit(admission))
        self.assertEqual(self.ledger.charges, {})

    def test_transaction_rejects_stale_generation_and_unbound_leaf_or_alias(self) -> None:
        proof = binding()
        live = self.session(proof)
        self.ledger.generation = "5" * 64
        with self.assertRaises(subject.Refused):
            live.claim()
        self.assertEqual(self.ledger.aliases, set())
        admission = subject.Admission(
            WRITER, "a" * 64, proof, self.ledger.generation, APPROVED, LEASE
        )
        self.assertTrue(self.ledger.admit(admission))
        request = subject.ClaimRequest(
            WRITER,
            admission.invocation,
            "b" * 64,
            proof.digest,
            proof.allowance_keys,
            admission.deadline,
            admission.generation,
        )
        for alien in (
            replace(request, writer=replace(WRITER, job=999)),
            replace(request, invocation="c" * 64),
            replace(
                request, allowance_keys=tuple(sorted(("run:999", *request.allowance_keys[1:])))
            ),
        ):
            self.assertIsNone(self.ledger.claim(alien))
        self.assertEqual(self.ledger.aliases, set())
        self.assertIsNotNone(self.ledger.claim(request))
        self.assertIsNone(self.ledger.claim(request))

    def test_wrong_original_historical_reader_is_not_admitted(self) -> None:
        proof = binding(route=subject.Route.RETAINED_ORIGINAL)
        (existing,) = proof.receipts
        wrong = replace(proof, receipts=(replace(existing, reader="0" * 40),))
        with self.assertRaisesRegex(subject.Refused, "unadmitted original"):
            self.session(wrong)
        self.assertEqual(self.ledger.claim_attempts, 0)

    def test_ack_after_tail_capacity_is_gone_does_not_arm(self) -> None:
        proof = binding()
        live = self.session(proof)

        def delayed_store() -> None:
            self.time = 58

        self.ledger.after_claim = delayed_store
        with self.assertRaises(subject.Refused):
            live.claim()
        (charge,) = self.ledger.charges.values()
        self.assertEqual(self.ledger.claim_attempts, 1)
        with self.assertRaises(subject.Refused):
            live.consume(lambda: proof)
        close = self.ledger.close_writer(SCOPE)
        assert close is not None
        self.assertEqual(subject.closed_charges(self.witness, close, START), (charge,))

    def test_durable_record_cannot_be_substituted_for_live_ack_or_sent_by_new_process(self) -> None:
        proof = binding()
        live = self.session(proof)
        with patch.object(subject.os, "getpid", return_value=-1):
            with self.assertRaises(subject.Refused):
                live.claim()
        live.claim()
        with patch.object(subject.os, "getpid", return_value=-1):
            with self.assertRaises(subject.Refused):
                live.consume(lambda: proof)
        live.consume(lambda: proof)

        new = self.session(binding(graph(44, "4", "5", "6"), run=302), checkpoint=self.ledger.head)
        (record,) = self.ledger.charges.values()
        with patch.object(self.ledger, "claim", return_value=record):
            with self.assertRaisesRegex(subject.Refused, "committed-new"):
                new.claim()
        self.assertEqual(len(self.ledger.charges), 1)

    def test_numeric_slot_admits_only_one_immutable_scope_and_live_leaf(self) -> None:
        admitted = subject.Admission(WRITER, "a" * 64, binding(), GENERATION, APPROVED, LEASE)
        self.assertTrue(self.ledger.admit(admitted))
        changed = replace(SCOPE, caller_sha="f" * 40)
        other = replace(SCOPE, run=SCOPE.run + 1)
        self.ledger.scopes[other.slot] = other
        for rejected in (
            replace(admitted, writer=replace(WRITER, job=999)),
            replace(admitted, invocation="b" * 64),
            replace(admitted, writer=replace(WRITER, scope=changed)),
            replace(admitted, writer=replace(WRITER, scope=other)),
        ):
            self.assertFalse(self.ledger.admit(rejected))
        self.assertIsNone(self.ledger.close_writer(changed))
        self.assertTrue(
            self.ledger.admit(
                replace(admitted, writer=replace(WRITER, scope=other), invocation="b" * 64)
            )
        )

    def test_closed_read_refuses_ack_and_multiple_leaf_or_invocation_pairs(self) -> None:
        first, second = binding(), binding(graph(44, "4", "5", "6"), run=302)
        self.session(first).claim()
        self.session(second, checkpoint=self.ledger.head).claim()
        left, right = tuple(self.ledger.charges.values())
        close = self.ledger.close_writer(SCOPE)
        assert close is not None
        self.assertEqual(subject.closed_charges(self.witness, close, START), (left, right))

        for substitute in (
            subject.ClaimAck(right.request, right.entry),
            replace(right, request=replace(right.request, writer=replace(WRITER, job=999))),
            replace(right, request=replace(right.request, invocation="f" * 64)),
        ):

            def proof(
                _close: subject.CloseRecord,
                _minimum: subject.Checkpoint,
                challenge: str,
                altered: subject.ClaimAck | subject.ChargeRecord = substitute,
            ) -> subject.VerifiedClosed:
                exact = subject.VerifiedClosed(close, close.entry, (left, right), True, challenge)
                object.__setattr__(exact, "charges", (left, altered))
                return exact

            with patch.object(self.witness, "verify_closed", side_effect=proof):
                self.assertIsNone(subject.closed_charges(self.witness, close, START))

    def test_stale_open_reply_never_arms_after_close_or_generation_change(self) -> None:
        for reason in ("close", "generation"):
            with self.subTest(reason=reason):
                self.setUp()
                bound = binding()
                live = self.session(bound)
                cached: list[subject.VerifiedClaim] = []

                def remember(
                    proof: subject.VerifiedClaim,
                    proofs: list[subject.VerifiedClaim] = cached,
                ) -> subject.VerifiedClaim:
                    proofs.append(proof)
                    return proof

                self.witness.rewrite = remember
                live.claim()
                self.assertEqual(len(cached), 1)
                if reason == "close":
                    self.assertIsNotNone(self.ledger.close_writer(SCOPE))
                else:
                    self.ledger.generation = "5" * 64
                with patch.object(self.witness, "verify_claim", return_value=cached[0]):
                    with self.assertRaisesRegex(subject.Refused, "fresh proof"):
                        live.consume(lambda bound=bound: bound)
                self.assertEqual(len(self.ledger.charges), 1)

    def test_late_leaf_cannot_arm_even_with_larger_outer_budget(self) -> None:
        bound = binding()
        short_lease = NOW + timedelta(seconds=39)
        with self.assertRaisesRegex(subject.Refused, "exceeds the leaf lease"):
            subject.Admission(WRITER, "a" * 64, bound, GENERATION, APPROVED, short_lease)
        admitted = subject.Admission(WRITER, "a" * 64, bound, GENERATION, short_lease, short_lease)
        self.assertTrue(self.ledger.admit(admitted))
        live = subject.ClaimSession(
            self.ledger,
            self.witness,
            admitted,
            START,
            self.budget,
            LIMITS,
            enabled=True,
        )
        self.ledger.after_claim = lambda: setattr(self, "time", 39.0)
        with self.assertRaisesRegex(subject.Refused, "remaining path"):
            live.claim()
        with self.assertRaises(subject.Refused):
            live.consume(lambda: bound)
        self.assertEqual(len(self.ledger.charges), 1)

    def test_nonbinding_equality_wildcard_cannot_redeem_or_reuse_claim(self) -> None:
        bound = binding()
        live = self.session(bound)
        live.claim()
        original = tuple(self.ledger.charges.values())
        with self.assertRaisesRegex(subject.Refused, "binding changed"):
            live.consume(lambda: ANY)
        with self.assertRaisesRegex(subject.Refused, "unconsumed claim"):
            live.consume(lambda: bound)
        self.assertEqual(tuple(self.ledger.charges.values()), original)

    def test_stale_open_proof_with_nonstring_echo_is_refused_and_cannot_reuse(self) -> None:
        bound = binding()
        live = self.session(bound)
        cached: list[subject.VerifiedClaim] = []

        def capture(proof: subject.VerifiedClaim) -> subject.VerifiedClaim:
            cached.append(proof)
            return proof

        self.witness.rewrite = capture
        live.claim()
        close = self.ledger.close_writer(SCOPE)
        assert close is not None
        (stale,) = cached
        stale = replace(stale, challenge=ANY)
        with (
            patch.object(self.witness, "verify_claim", return_value=stale),
            self.assertRaisesRegex(subject.Refused, "fresh proof"),
        ):
            live.consume(lambda: bound)
        with self.assertRaisesRegex(subject.Refused, "unconsumed claim"):
            live.consume(lambda: bound)
        self.assertEqual(subject.closed_charges(self.witness, close, START), (stale.charge,))

    def test_closed_proof_rejects_nonstring_echo_and_allows_fresh_readback(self) -> None:
        live = self.session(binding())
        live.claim()
        close = self.ledger.close_writer(SCOPE)
        assert close is not None
        charges = tuple(self.ledger.charges.values())
        bogus = subject.VerifiedClosed(close, close.entry, charges, True, ANY)
        with patch.object(self.witness, "verify_closed", return_value=bogus):
            self.assertIsNone(subject.closed_charges(self.witness, close, START))
        self.assertEqual(subject.closed_charges(self.witness, close, START), charges)
