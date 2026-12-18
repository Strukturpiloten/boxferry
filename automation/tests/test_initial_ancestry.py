"""Initial-restore ancestry facts are affirmative, ordered and invocation-local."""

from __future__ import annotations

import io
import json
import unittest
from contextvars import Context, copy_context
from email.message import Message
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

import test_requested_callback_cost as callbacks
from test_live_queue_readiness import Clock

from boxferry_ci import eligibility as core

REPO = "Strukturpiloten/boxferry"
OLDER, CURRENT, OTHER = (digit * 40 for digit in "abc")


class InitialAncestryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = Clock()
        self.enterContext(patch.object(core, "time", self.clock))
        self.api = core.GitHub(REPO, "fixture-token")
        self.paths: list[str] = []
        self.replies: list[object] = []
        self.expire = False
        self.enterContext(patch.object(core, "build_opener", return_value=self))

    def open(self, request: Request, timeout: float) -> io.BytesIO:
        self.assertEqual(request.get_method(), "GET")
        prefix = f"https://api.github.com/repos/{REPO}/compare/"
        self.assertTrue(request.full_url.startswith(prefix))
        pair = request.full_url.removeprefix(prefix)
        self.paths.append(pair)
        if self.expire:
            self.clock.now += timeout
        reply = (
            self.replies.pop(0)
            if self.replies
            else {"status": "ahead", "merge_base_commit": {"sha": pair.split("...")[0]}}
        )
        if isinstance(reply, int):
            raise HTTPError(request.full_url, reply, "inert fixture failure", Message(), None)
        return io.BytesIO(json.dumps(reply).encode())

    def test_thirty_checks_are_one_debit_and_second_restore_starts_cold(self) -> None:
        for expected in (1, 2):
            with core._initial_ancestry_proofs(self.api):
                for _ in range(30):
                    self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
                self.assertEqual(self.api.requests, expected)
        self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
        self.assertEqual(self.paths, [f"{OLDER}...{CURRENT}"] * 3)
        self.assertIsNone(core._INITIAL_ANCESTRY.get())

    def test_validated_pairs_are_ordered_and_bound_to_one_client(self) -> None:
        foreign = core.GitHub(REPO, "other-fixture-token")
        with core._initial_ancestry_proofs(self.api):
            self.assertTrue(core.source_ancestor(self.api, OLDER, OLDER))
            self.assertFalse(core.source_ancestor(self.api, OLDER, "incomplete"))
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
            self.assertTrue(core.source_ancestor(self.api, OLDER, OTHER))
            self.assertTrue(core.source_ancestor(foreign, OLDER, CURRENT))
            self.replies = [{"status": "behind", "merge_base_commit": {"sha": OLDER}}] * 2
            for _ in range(2):
                self.assertFalse(core.source_ancestor(self.api, CURRENT, OLDER))
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
            self.assertTrue(core.source_ancestor(self.api, OLDER, OTHER))
        self.assertEqual(self.api.requests, 4)
        self.assertEqual(foreign.requests, 1)
        self.assertEqual(self.paths[-2:], [f"{CURRENT}...{OLDER}"] * 2)

    def test_negative_malformed_conflicting_and_failed_replies_stay_cold(self) -> None:
        self.replies = [
            503,
            [],
            {"status": "ahead"},
            {"status": "ahead", "merge_base_commit": {"sha": OTHER}},
            {"status": "behind", "merge_base_commit": {"sha": OLDER}},
        ]
        with core._initial_ancestry_proofs(self.api):
            with self.assertRaises(core.ServiceUnavailable):
                core.source_ancestor(self.api, OLDER, CURRENT)
            for _ in range(4):
                self.assertFalse(core.source_ancestor(self.api, OLDER, CURRENT))
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
        self.assertEqual(self.api.requests, 6)

    def test_late_reply_is_cold_and_an_expired_hit_uses_no_debit(self) -> None:
        with core._initial_ancestry_proofs(self.api):
            self.api.deadline = self.clock.now + 1
            self.expire = True
            with self.assertRaises(core.ProofDeadline):
                core.source_ancestor(self.api, OLDER, CURRENT)
            self.api.deadline += 10  # Separate fixture windows, not a production extension.
            self.expire = False
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
            self.clock.now = self.api.deadline
            with self.assertRaises(core.ProofDeadline):
                core.source_ancestor(self.api, OLDER, CURRENT)
        self.assertEqual(self.api.requests, 2)

    def test_capacity_is_thirty_and_exhausted_budget_still_blocks_new_routes(self) -> None:
        with core._initial_ancestry_proofs(self.api):
            for index in range(31):
                self.assertTrue(core.source_ancestor(self.api, f"{index:040x}", CURRENT))
            self.assertTrue(core.source_ancestor(self.api, f"{30:040x}", CURRENT))
            self.api.request_limit = self.api.requests
            self.assertTrue(core.source_ancestor(self.api, f"{0:040x}", CURRENT))
            with self.assertRaisesRegex(core.EligibilityError, "budget exhausted"):
                core.source_ancestor(self.api, f"{30:040x}", CURRENT)
        self.assertEqual(self.api.requests, 32)
        self.assertEqual(len(self.paths), 32)

    def test_inconsistent_status_is_refused_uncached_and_cannot_fill_scope(self) -> None:
        inconsistent = {"status": "identical", "merge_base_commit": {"sha": OLDER}}
        self.replies = [
            inconsistent,
            inconsistent,
            {"status": ["ahead"], "merge_base_commit": {"sha": OLDER}},
            {"status": {"ahead": True}, "merge_base_commit": {"sha": OLDER}},
        ]
        self.assertTrue(core.source_ancestor(self.api, OLDER, OLDER))
        self.assertFalse(core.source_ancestor(self.api, OLDER, CURRENT))
        with core._initial_ancestry_proofs(self.api):
            for _ in range(3):
                self.assertFalse(core.source_ancestor(self.api, OLDER, CURRENT))
            self.assertEqual(self.api.requests, 4)
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
        self.assertEqual(self.api.requests, 5)

    def test_exception_after_fill_leaves_next_scope_cold(self) -> None:
        original = RuntimeError("fixture failure after proof insertion")
        with self.assertRaises(RuntimeError) as caught, core._initial_ancestry_proofs(self.api):
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
            raise original
        self.assertIs(caught.exception, original)
        self.assertIsNone(core._INITIAL_ANCESTRY.get())
        with core._initial_ancestry_proofs(self.api):
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
        self.assertEqual(self.api.requests, 2)

    def test_copied_context_stays_cold_and_cannot_fill_owner_memo(self) -> None:
        self.replies = [
            {"status": "ahead", "merge_base_commit": {"sha": OLDER}},
            {"status": "ahead", "merge_base_commit": {"sha": OTHER}},
            {"status": "ahead", "merge_base_commit": {"sha": OLDER}},
            503,
            {"status": "ahead", "merge_base_commit": {"sha": OTHER}},
        ]
        with self.api.observation_budget(), core._initial_ancestry_proofs(self.api):
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
            copied = copy_context()
            self.assertFalse(
                copied.run(core.source_ancestor, self.api, OLDER, CURRENT),
                "copied context accepted the owner's positive without a fresh comparison",
            )
            self.assertEqual(self.api.requests, 2)
            self.assertTrue(copied.run(core.source_ancestor, self.api, OLDER, OTHER))
            with self.assertRaises(core.ServiceUnavailable):
                copied.run(core.source_ancestor, self.api, OLDER, OTHER)
            self.assertEqual(self.api.requests, 4)
            self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
            self.assertEqual(self.api.requests, 4)
            self.assertFalse(core.source_ancestor(self.api, OLDER, OTHER))
            self.assertEqual(self.api.requests, 5)
            self.assertEqual(self.replies, [])

    def test_copied_context_cannot_reuse_proof_under_restored_outer_deadline(self) -> None:
        interruption = RuntimeError("fixture failure after proof insertion")
        outer_deadline = self.api.deadline
        for fail in (False, True):
            with self.subTest(exception=fail):
                debits = self.api.requests
                copied: Context | None = None
                try:
                    with self.api.observation_budget(), core._initial_ancestry_proofs(self.api):
                        self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
                        copied = copy_context()
                        self.assertTrue(core.source_ancestor(self.api, OLDER, CURRENT))
                        self.assertEqual(self.api.requests, debits + 1)
                        self.clock.now = self.api.deadline
                        with self.assertRaises(core.ProofDeadline):
                            core.source_ancestor(self.api, OLDER, CURRENT)
                        self.assertEqual(self.api.requests, debits + 1)
                        if fail:
                            raise interruption
                except RuntimeError as error:
                    self.assertTrue(fail)
                    self.assertIs(error, interruption)
                else:
                    self.assertFalse(fail)
                assert copied is not None
                self.assertEqual(self.api.deadline, outer_deadline)
                self.assertLess(self.clock.now, outer_deadline)
                self.assertIsNone(core._INITIAL_ANCESTRY.get())
                self.replies = [503]
                with self.assertRaises(
                    core.ServiceUnavailable,
                    msg="copied context skipped a fresh 503 after scope exit",
                ):
                    copied.run(core.source_ancestor, self.api, OLDER, CURRENT)
                self.assertEqual(self.api.requests, debits + 2)
                self.assertEqual(self.replies, [])

    def test_warm_ancestry_cannot_replace_the_live_consumer_head_check(self) -> None:
        run = callbacks.run_metadata(10, OLDER)
        with (
            core._initial_ancestry_proofs(self.api),
            patch.object(
                self.api, "get", side_effect=[{"status": "ahead"}, {"status": "behind"}]
            ) as live_compare,
        ):
            self.assertTrue(
                core.trusted_run(self.api, run, CURRENT, "main", allow_ancestor_observations=True)
            )
            self.assertFalse(
                core.trusted_run(self.api, run, CURRENT, "main", allow_ancestor_observations=True)
            )
        self.assertEqual(self.api.requests, 1)
        self.assertEqual(live_compare.call_count, 2)
        live_compare.assert_called_with(f"compare/{run['head_sha']}...main")

    def test_malformed_comparison_keeps_observation_and_unresolved_actor(self) -> None:
        original = callbacks.Provider.__init__

        def malformed(
            provider: callbacks.Provider, clock: Clock, scope: str, *, refuse: bool
        ) -> None:
            original(provider, clock, scope, refuse=refuse)
            provider.responses[callbacks.COMPARE] = {
                "status": ["ahead"],
                "merge_base_commit": {"sha": callbacks.OLDER},
            }

        with patch.object(callbacks.Provider, "__init__", new=malformed):
            visit = callbacks.RequestedCallbackCostTests().visit("pull_request", measured=True)
        self.assertIsNone(visit.error)
        self.assertIsNotNone(visit.persisted)
        assert visit.state is not None and visit.persisted is not None
        self.assertEqual(json.loads(visit.persisted), visit.state)
        frontier: dict[str, Any] = visit.state["recovery_frontier"]
        self.assertIn(10, frontier["observation_gaps"])
        self.assertFalse(frontier["authority"])
        self.assertFalse(visit.state["reruns"])
        self.assertNotIn("f" * 64, visit.state["dependency_state"]["first_seen"])
