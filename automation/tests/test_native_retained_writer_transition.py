"""One-way staged retained policy against signed-tree and prefix wire fixtures."""

import json
import unittest
from dataclasses import replace
from datetime import datetime
from unittest.mock import patch

import test_native_writer_sources as ordinary_fixture
import test_retry_native_retained_policy as retained_fixture
import test_retry_prefix as prefix_fixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_accounting, retry_prefix
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_retained as retained_driver
from boxferry_ci import retry_native_retained_policy as retained
from boxferry_ci import retry_native_service as service

STAGED = policy._STAGED_RETAINED_POLICY_PATH
ACTIVE = retained.POLICY_PATH
DORMANT = "9" * 40
LANDING_PR = 406
G, MIDDLE, LATER, TIP, F = (
    retained_fixture.P,
    retained_fixture.MID,
    retained_fixture.J,
    retained_fixture.B,
    retained_fixture.W,
)


class StagedOrdinaryWriterTest(unittest.TestCase):
    def test_dormant_policy_keeps_the_ordinary_writer_and_request_price(self) -> None:
        case = ordinary_fixture.WriterSourceTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        approval = case.install_activation(retained=False)
        cases = (
            (ordinary_fixture.A, ordinary_fixture.PRE_ACTIVATION),
            (ordinary_fixture.TRANSIENT, ordinary_fixture.A),
            (ordinary_fixture.P, ordinary_fixture.TRANSIENT),
        )
        for sha, parent in cases:
            case.set_revision(
                sha,
                parent,
                [
                    *case.sample.tree["tree"],
                    {"path": STAGED, "mode": "100644", "type": "blob", "sha": "a" * 40},
                ],
            )
        prior = case.row(590, 100, ordinary_fixture.A, ordinary_fixture.MONDAY_ONE)
        case.pages([prior, case.live(ordinary_fixture.P, 101)])
        start = case.api.requests
        proof = case.visit(approval, expected_depth=3)
        self.assertEqual(len(proof), 64)
        self.assertEqual(case.api.requests - start, 16)
        self.assertEqual(case.observed_depths, [3])
        self.assertNotIn(f"git/blobs/{'a' * 40}", case.wire_calls)

        # A new current-base ordinary original at G still uses the stock
        # ordinary quote and does not read the retained merge-time proof.
        original = ordinary_fixture.P
        row = case.r[f"git/commits/{original}"]
        rows = case.r[f"git/trees/{row['tree']['sha']}?recursive=1"]["tree"]
        case.set_revision(
            original,
            ordinary_fixture.TRANSIENT,
            [*rows, {"path": ACTIVE, "mode": "100644", "type": "blob", "sha": "a" * 40}],
        )
        start = case.api.requests
        begin = len(case.wire_calls)
        case.visit(approval, expected_depth=3)
        self.assertEqual(case.api.requests - start, 16)
        self.assertNotIn(f"commits/{original}/pulls?per_page=100", case.wire_calls[begin:])


class RetainedWriterTransitionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.case = retained_fixture.RetainedPolicyTest()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.active = {**self.case.protected, STAGED: self.case.protected[ACTIVE]}
        self.dormant = {path: value for path, value in self.active.items() if path != ACTIVE}
        self.case.set_commit(DORMANT, F, self.dormant)
        self.case.set_commit(G, DORMANT, self.active)
        for sha, parent in ((MIDDLE, G), (LATER, MIDDLE), (TIP, LATER)):
            self.case.set_commit(sha, parent, self.active)
        path = f"contents/{policy._APPROVAL_PATH}?ref="
        self.case.provider.rows[path + DORMANT] = self.case.provider.rows[path + G]
        self.set_landing(retained_fixture.stamp(35))

    def set_landing(self, merged_at: str) -> None:
        landing = {
            "number": LANDING_PR,
            "state": "closed",
            "base": {"ref": "main", "repo": retained_fixture.REPO},
            "merge_commit_sha": G,
            "merged_at": merged_at,
        }
        self.case.provider.rows[f"commits/{G}/pulls?per_page=100"] = [landing]
        self.case.provider.rows[f"pulls/{LANDING_PR}"] = {**landing, "merged": True}

    def visit(
        self, bases: tuple[str, ...], *, depth: int | None = None
    ) -> tuple[tuple[str, ...], str]:
        approval = service._approval(self.case.api, bases[-1])
        selected = policy.read_native_policy(self.case.api, base=bases[0], approval=approval)
        return policy._writer_sources(self.case.api, selected, bases, (), depth)

    def test_later_retained_graph_uses_same_epoch_and_counts_pre_g_writer(self) -> None:
        # Keep a scheduled visit from the ordinary phase in the production census.
        earlier = {
            **self.case.writer,
            "id": 108,
            "head_sha": DORMANT,
            "created_at": retained_fixture.stamp(30),
            "status": "completed",
            "conclusion": "cancelled",
        }
        self.case.writer["run_number"] += 1
        self.case.provider.rows["writers"] = [self.case.writer, earlier, self.case.rehearsal]

        before = self.visit((DORMANT,), depth=1)
        after = self.visit((G, MIDDLE, LATER, TIP), depth=5)
        self.assertEqual(after[0], (DORMANT, G, MIDDLE, LATER, TIP))
        self.assertEqual(before[1], after[1])

        def epoch(sha: str) -> retry_prefix.Epoch:
            approval = service._approval(self.case.api, sha)
            selected = policy.read_native_policy(self.case.api, base=sha, approval=approval)
            assert selected.writer_source is not None
            return policy.require_epoch(
                selected,
                selected.writer_source[1],
                created_at=self.case.context.created_at,
                now=retained_fixture.FIXTURE_NOW,
            )

        self.assertEqual(epoch(DORMANT), epoch(G))
        begin = len(self.case.provider.reads)
        proof = self.case.acquire()
        reads = self.case.provider.reads[begin:]
        for path in (f"commits/{G}/pulls?per_page=100", f"pulls/{LANDING_PR}"):
            self.assertEqual(reads.count(path), 1)
        self.assertEqual(proof.epoch_digest, epoch(DORMANT).digest)
        self.assertEqual(proof.writer_depth, 5)
        self.assertEqual(proof.protected_bases, (G, MIDDLE, LATER, TIP))
        self.assertEqual(proof.retained_adoption, (G, core.utc(retained_fixture.stamp(35))))
        depth = retained_driver._ProtectedDepth.from_authority(proof)
        stock = retained_driver._ProtectedDepth.from_authority(
            replace(proof, retained_adoption=None)
        )
        assert depth is not None and stock is not None
        self.assertEqual(depth.additional_requests(), stock.additional_requests() + 2)

        # Stock requires 49 proof requests at this graph depth. Add two for
        # the extra writer depth and two for the exact provider landing.
        start = self.case.api.requests
        limit = start + core.RECEIPT_SERVICE_REQUESTS + 53
        self.case.api.request_limit = limit - 1
        with self.assertRaisesRegex(recovery.RecoveryRefused, "insufficient request headroom"):
            self.reprove(proof)
        self.assertEqual(self.case.api.requests, start)
        self.case.api.request_limit = limit
        begin = len(self.case.provider.reads)
        self.assertEqual(self.reprove(proof), proof)
        self.assertEqual(self.case.api.requests - start, 35)
        reads = self.case.provider.reads[begin:]
        for path in (f"commits/{G}/pulls?per_page=100", f"pulls/{LANDING_PR}"):
            self.assertEqual(reads.count(path), 1)

    def reprove(
        self, proof: retained_driver.RetainedAuthority
    ) -> retained_driver.RetainedAuthority:
        with (
            self.case.api.scheduled_work(),
            patch.object(retained, "datetime", wraps=datetime) as clock,
        ):
            clock.now.return_value = retained_fixture.FIXTURE_NOW
            return retained.acquire(
                self.case.api,
                self.case.context,
                self.case.graph,
                self.case.original,
                self.case.jobs,
                (retained_fixture.ORDINARY_PROTECTION, retained_fixture.RETAINED_PROTECTION),
                retained_fixture.CHALLENGE,
                self.case.api.deadline,
                expected_protected_bases=proof.protected_bases,
                expected_writer_depth=proof.writer_depth,
                expected_retained_adoption=proof.retained_adoption,
            )

    def test_merge_identity_time_and_priced_adoption_can_never_be_substituted(self) -> None:
        proof = self.case.acquire()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "does not match the priced proof"):
            self.reprove(replace(proof, retained_adoption=None))
        for merged_at, pattern in (
            (35, "landing time changed"),
            (36, "differs from its priced proof"),
            (40, "did not land before"),
            (19, "differs from its priced proof or epoch"),
        ):
            with self.subTest(merged_at=merged_at):
                self.set_landing(retained_fixture.stamp(merged_at))
                if merged_at == 35:
                    self.case.provider.rows[f"pulls/{LANDING_PR}"]["merged_at"] = (
                        retained_fixture.stamp(34)
                    )
                with self.assertRaisesRegex((policy.Refused, recovery.RecoveryRefused), pattern):
                    self.reprove(proof)
        self.set_landing(retained_fixture.stamp(35))
        self.case.provider.rows[f"pulls/{LANDING_PR}"]["merge_commit_sha"] = DORMANT
        with self.assertRaisesRegex(recovery.RecoveryRefused, "changed identity"):
            self.reprove(proof)

    def test_dormant_and_earlier_original_lack_retained_authority(self) -> None:
        for tip in (G, DORMANT):
            with (
                self.subTest(tip=tip),
                self.assertRaisesRegex(
                    recovery.RecoveryRefused, "protected policy, catalog, reader or authority root"
                ),
            ):
                candidate = DORMANT if tip == G else F
                retained._continuity(self.case.api, candidate, tip)
        with self.assertRaisesRegex(policy.Refused, "original graph crosses"):
            self.visit((DORMANT, G, MIDDLE, LATER, TIP))

    def test_retained_still_requires_visible_bypasses_and_approved_protection(self) -> None:
        self.case.provider.rows[retained_fixture.BYPASS_PATH] = {"id": 9}
        with self.assertRaisesRegex(recovery.RecoveryRefused, "bypass_actors not returned"):
            retained_fixture.protections(self.case.api)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "retained prospective authority"):
            self.case.acquire(protection="f" * 64)

    def test_staged_transition_refuses_tampering(self) -> None:
        wrong = ("100644", "blob", "a" * 40)
        mode = ("100755", "blob", self.active[ACTIVE][2])
        for name, sha, parent, controls, reason in (
            ("early active", DORMANT, F, self.active, "leaf absent"),
            ("late stage", DORMANT, F, self.case.protected, "controls changed"),
            ("changed stage", MIDDLE, G, self.active | {STAGED: wrong}, "controls changed"),
            ("removed stage", MIDDLE, G, self.case.protected, "controls changed"),
            ("wrong active", G, DORMANT, self.active | {ACTIVE: wrong}, "stage or was removed"),
            ("bad stage mode", DORMANT, F, self.dormant | {STAGED: mode}, "regular protected"),
            ("bad active mode", G, DORMANT, self.active | {ACTIVE: mode}, "regular protected"),
            ("removal", TIP, LATER, self.dormant, "stage or was removed"),
            ("remove and re-add", MIDDLE, G, self.dormant, "stage or was removed"),
            ("lost ancestry", G, "a" * 40, self.active, "metadata resource is absent"),
        ):
            with self.subTest(case=name):
                current_commit = self.case.provider.rows[f"git/commits/{sha}"]
                current_tree = self.case.provider.rows[
                    f"git/trees/{current_commit['tree']['sha']}?recursive=1"
                ]
                self.case.set_commit(sha, parent, controls)
                try:
                    with self.assertRaisesRegex((policy.Refused, core.MissingResource), reason):
                        self.visit((TIP,))
                finally:
                    self.case.provider.rows[f"git/commits/{sha}"] = current_commit
                    self.case.provider.rows[
                        f"git/trees/{current_commit['tree']['sha']}?recursive=1"
                    ] = current_tree

    def test_staged_file_on_f_and_changes_to_other_controls_refuse(self) -> None:
        case = self.case
        before = {
            path: value
            for path, value in self.dormant.items()
            if path not in {policy.PATH, policy._APPROVAL_PATH, policy._EPOCH_PATH}
        }
        case.set_commit(F, retained_fixture.A, before)
        with self.assertRaisesRegex(policy.Refused, "baseline already had"):
            self.visit((TIP,))
        case.set_commit(F, retained_fixture.A, {k: v for k, v in before.items() if k != STAGED})
        wrong = ("100644", "blob", "a" * 40)
        for path in (policy._EPOCH_PATH, policy._APPROVAL_PATH, recovery._NATIVE_OBSERVATION_PATH):
            with self.subTest(path=path):
                case.set_commit(G, DORMANT, self.active | {path: wrong})
                with self.assertRaisesRegex(policy.Refused, "controls changed"):
                    self.visit((TIP,))

    def test_unstaged_phase_keeps_exact_retained_control_equality(self) -> None:
        for sha, parent in ((G, DORMANT), (MIDDLE, G), (LATER, MIDDLE), (TIP, LATER)):
            self.case.set_commit(sha, parent, self.case.protected)
        self.case.set_commit(
            DORMANT,
            F,
            {k: v for k, v in self.case.protected.items() if k != ACTIVE},
        )
        with self.assertRaisesRegex(policy.Refused, "controls changed"):
            self.visit((TIP,))

    def test_old_ordinary_charge_survives_on_the_same_prefix_after_g(self) -> None:
        case = prefix_fixture.RetryPrefixTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        with patch.object(prefix_fixture, "HEAD", DORMANT):
            old, prior = case.subject(590, 701)
            self.assertTrue(json.loads(case.preparation(800, 1, old, prior))["charged"])
        case.wire.terminal(old.scope.run, "cancelled")
        with patch.object(prefix_fixture, "HEAD", G):
            new, independent = case.subject(591, 702)
            with self.assertRaisesRegex(retry_accounting.Refused, "prefix already charged"):
                retry_prefix.preflight(
                    case.api,
                    case.epoch,
                    new,
                    retry_prefix.Proposal.from_proof(prior),
                    deadline=case.deadline,
                )
            self.assertTrue(json.loads(case.preparation(801, 2, new, independent))["charged"])
            case.authorize(801, new, independent)
        self.assertFalse(case.wire.posts)
