"""Both protected writer walks carry the selected observation root without extra reads."""

from __future__ import annotations

import unittest
from copy import deepcopy

import test_native_writer_sources as fixture

from boxferry_ci import recovery
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_retained_policy as retained

ROOT = recovery._NATIVE_OBSERVATION_PATH
RESTORED = "c" * 40
CHANGED = "d" * 40


class ObservationContinuityControls(unittest.TestCase):
    def setUp(self) -> None:
        self.writer = fixture.WriterSourceTests()
        self.writer.setUp()
        self.addCleanup(self.writer.doCleanups)
        self.approval = self.writer.install_activation(retained=True)
        for sha, parent in (
            (fixture.A, fixture.PRE_ACTIVATION),
            (fixture.TRANSIENT, fixture.A),
            (fixture.P, fixture.TRANSIENT),
            (fixture.B, fixture.P),
        ):
            self.install(sha, parent, None)

    def install(self, sha: str, parent: str, root: str | None, *, regular: bool = True) -> None:
        rows = deepcopy(self.writer.sample.tree["tree"])
        rows.append(
            {"path": retained.POLICY_PATH, "mode": "100644", "type": "blob", "sha": "d" * 40}
        )
        if root is not None:
            rows.append(
                {
                    "path": ROOT,
                    "mode": "100644" if regular else "120000",
                    "type": "blob",
                    "sha": root,
                }
            )
        self.writer.set_revision(sha, parent, rows)

    def root_interval(self, root: str | None = RESTORED) -> None:
        for sha, parent in (
            (fixture.A, fixture.PRE_ACTIVATION),
            (fixture.TRANSIENT, fixture.A),
            (fixture.P, fixture.TRANSIENT),
            (fixture.B, fixture.P),
        ):
            self.install(sha, parent, root)

    def ordinary(self, root: str | None, *, base: str = fixture.P) -> tuple[tuple[str, ...], str]:
        api = self.writer.api
        protected = policy.read_native_policy(api, base=base, approval=self.approval)
        # The policy read supplied the signed original base. The other
        # first-parent rows must still come from the provider in this visit.
        return policy._writer_sources(api, protected, (base,), (), None, observation_blob=root)

    def moved(self, root: str | None, *, base: str = fixture.P) -> tuple[retained._Revision, ...]:
        chain = retained._continuity(self.writer.api, base, fixture.B)
        retained._require_observation_root(chain[-1], root)
        return chain

    def test_rooted_and_never_rooted_walks_charge_identically(self) -> None:
        self.root_interval(None)
        api = self.writer.api
        start = api.requests
        ordinary_absent, absent_key = self.ordinary(None)
        baseline_ordinary = api.requests - start
        start = api.requests
        retained_absent = self.moved(None)
        baseline_retained = api.requests - start

        self.root_interval()
        start = api.requests
        ordinary_present, present_key = self.ordinary(RESTORED)
        self.assertEqual(api.requests - start, baseline_ordinary)
        start = api.requests
        retained_present = self.moved(RESTORED)
        self.assertEqual(api.requests - start, baseline_retained)
        self.assertEqual((baseline_ordinary, baseline_retained), (9, 4))
        self.assertEqual(ordinary_absent, ordinary_present)
        self.assertNotEqual(absent_key, present_key)
        self.assertEqual(
            [row.sha for row in retained_absent], [row.sha for row in retained_present]
        )
        self.assertTrue(all(ROOT not in row.protected for row in retained_absent))
        self.assertTrue(all(row.protected[ROOT][2] == RESTORED for row in retained_present))

    def test_remove_reinsert_and_change_revert_refuse_in_both_walks(self) -> None:
        for root, regular, message in (
            (None, True, "changed"),
            (CHANGED, True, "changed"),
            (RESTORED, False, "regular"),
        ):
            with self.subTest(root=root, regular=regular):
                self.root_interval()
                self.install(fixture.TRANSIENT, fixture.A, root, regular=regular)
                with self.assertRaisesRegex(policy.Refused, message):
                    self.ordinary(RESTORED)
                with self.assertRaisesRegex(recovery.RecoveryRefused, message):
                    self.moved(RESTORED, base=fixture.A)

    def test_restored_selection_must_match_regular_git_tree_in_both_directions(self) -> None:
        for actual, expected in ((None, RESTORED), (RESTORED, None), (RESTORED, CHANGED)):
            with self.subTest(actual=actual, expected=expected):
                self.root_interval(actual)
                with self.assertRaisesRegex(policy.Refused, "differs from the restored"):
                    self.ordinary(expected)
                with self.assertRaisesRegex(recovery.RecoveryRefused, "differs from the restored"):
                    self.moved(expected)

    def test_missing_current_root_cannot_hide_earlier_active_root(self) -> None:
        self.root_interval()
        self.install(fixture.P, fixture.TRANSIENT, None)
        self.install(fixture.B, fixture.P, None)
        with self.assertRaisesRegex(policy.Refused, "changed at an intermediate revision"):
            self.ordinary(None)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "changed on first-parent history"):
            self.moved(None, base=fixture.A)

    def test_rehearsal_parent_must_be_unrooted(self) -> None:
        self.root_interval()
        route = f"git/commits/{fixture.PRE_ACTIVATION}"
        pointer = self.writer.r[route]["tree"]["sha"]
        tree = self.writer.r[f"git/trees/{pointer}?recursive=1"]
        tree["tree"].append({"path": ROOT, "type": "blob", "mode": "100644", "sha": RESTORED})
        for base in (fixture.P, fixture.B):
            with self.subTest(base=base):
                with self.assertRaisesRegex(policy.Refused, "baseline already had"):
                    self.ordinary(RESTORED, base=base)


if __name__ == "__main__":
    unittest.main()
