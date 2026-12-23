"""Offline controls for one inactive callback crossing protected adoption."""

from __future__ import annotations

import hashlib
import unittest
from copy import deepcopy
from datetime import timedelta
from typing import Any

import test_native_observation_continuation as fixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery


class StraddleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.f = fixture.ObservationContinuationTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        f = self.f
        f.change_current(32)
        self.adopted = fixture.HELD_AT + timedelta(hours=31)
        f.set_adoption(self.adopted)
        checkpoint = deepcopy(f.checkpoint)
        checkpoint["referenced_workflows"] = self.reference()
        state = f.old_state(checkpoint)
        state["implementation_revision"] = fixture.READER
        f.add(checkpoint, state)
        f.root["checkpoint"].update(
            reader=fixture.READER,
            archive=hashlib.sha256(f.wire.archives[checkpoint["id"] + 10000]).hexdigest(),
        )
        f.install_root()
        f.set_adoption(self.adopted)
        # Preserve the measured #1888 creation/landing/completion offsets:
        # 09:06:09 / 09:06:10 / 09:07:48 UTC. These are authored timing fixtures.
        self.row: dict[str, Any] = {
            **f.row(31),
            "event": "workflow_run",
            "referenced_workflows": self.reference(),
            "created_at": self.stamp(-1),
            "run_started_at": self.stamp(-1),
            "updated_at": self.stamp(98),
        }
        self.state = f.old_state(self.row)
        self.state["implementation_revision"] = fixture.READER
        self.publish()

    def reference(self) -> list[dict[str, str]]:
        return [{"path": f"{core.SHARED_WORKFLOW_PATH}@{fixture.READER}", "sha": fixture.READER}]

    def stamp(self, offset: float) -> str:
        return (self.adopted + timedelta(seconds=offset)).isoformat().replace("+00:00", "Z")

    def publish(self) -> None:
        self.f.add(self.row, self.state)

    def test_exact_1888_timing_restores_only_observations(self) -> None:
        result = self.f.restore()
        assert result.previous is not None
        self.assertEqual(result.previous["run_id"], self.row["id"])
        self.assertEqual(result.previous["dependency_state"], fixture.HELD["dependency_state"])
        self.assertEqual(
            result.frontier["observation_gaps"],
            fixture.HELD["recovery_frontier"]["observation_gaps"],
        )
        self.assertEqual(result.frontier["pending"], fixture.HELD["recovery_frontier"]["pending"])
        self.assertFalse(result.can_prepare or result.can_effect or result.frontier["authority"])
        self.assertFalse(self.f.wire.posts)
        self.assertEqual(self.f.wire.redirects, 2)
        print(f"one straddling callback paid {self.f.api.requests} requests, 2 archives")

    def test_receiving_run_can_have_queued_before_callback_closed(self) -> None:
        f = self.f
        f.current["created_at"] = self.stamp(50)
        f.wire.add(f.current)
        f.now = self.adopted + timedelta(seconds=120)
        result = f.restore()
        self.assertFalse(result.can_prepare or result.can_effect)

    def test_same_second_service_start_refuses(self) -> None:
        self.f.now = self.adopted + timedelta(seconds=98, microseconds=500000)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "chronology"):
            self.f.restore()

    def test_completion_at_adoption_refuses(self) -> None:
        self.row["updated_at"] = self.stamp(0)
        self.publish()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "transitional callback"):
            self.f.restore()

    def test_birth_at_adoption_refuses(self) -> None:
        self.row["created_at"] = self.row["run_started_at"] = self.stamp(0)
        self.state["observed_at"] = self.stamp(0)
        self.state["recovery_frontier"]["service_created_at"] = self.stamp(0)
        self.publish()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "transitional callback"):
            self.f.restore()

    def test_late_old_birth_refuses(self) -> None:
        self.row["created_at"] = self.stamp(1)
        self.publish()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "writer source is not protected"):
            self.f.restore()

    def test_crossing_schedule_refuses(self) -> None:
        self.row["event"] = "schedule"
        self.publish()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "transitional callback"):
            self.f.restore()

    def test_other_reader_refuses(self) -> None:
        self.row["referenced_workflows"] = [
            {
                "path": f"{core.SHARED_WORKFLOW_PATH}@{fixture.LEGACY_READER}",
                "sha": fixture.LEGACY_READER,
            }
        ]
        self.publish()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "writer source is not protected"):
            self.f.restore()

    def test_missing_publisher_clock_refuses(self) -> None:
        del self.row["run_started_at"]
        self.publish()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "transitional callback"):
            self.f.restore()

    def test_exact_attempt_changed_actor_refuses(self) -> None:
        key = f"actions/runs/{self.row['id']}/attempts/1"
        self.f.wire.responses[key] = {**self.row, "actor": {"id": 999}}
        with self.assertRaisesRegex(recovery.RecoveryRefused, "publisher changed"):
            self.f.restore()

    def test_exact_attempt_changed_completion_clock_refuses(self) -> None:
        key = f"actions/runs/{self.row['id']}/attempts/1"
        self.f.wire.responses[key] = {**self.row, "updated_at": self.stamp(99)}
        with self.assertRaisesRegex(recovery.RecoveryRefused, "exact successful attempt"):
            self.f.restore()

    def test_new_spend_refuses(self) -> None:
        self.state["reruns"]["7" * 40] = 1234
        self.publish()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "new authority or spend"):
            self.f.restore()

    def test_new_root_marker_refuses(self) -> None:
        self.state[core.NATIVE_OBSERVATION_ROOT] = self.f.marker()
        self.publish()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "new authority or spend"):
            self.f.restore()

    def test_authoritative_archive_refuses(self) -> None:
        self.state["recovery_frontier"]["authority"] = True
        self.publish()
        with self.assertRaises(core.EligibilityError):
            self.f.restore()

    def test_missing_live_original_archive_refuses(self) -> None:
        path = f"actions/runs/{self.row['id']}/artifacts?per_page=100"
        self.f.wire.responses[path]["artifacts"][0]["expired"] = True
        with self.assertRaises(core.EligibilityError):
            self.f.restore()

    def test_inactive_caller_control_refuses(self) -> None:
        path = "git/trees/" + "e" * 40 + "?recursive=1"
        self.f.wire.responses[path]["tree"].append(
            {
                "path": ".github/dependency-native-retained-policy.json",
                "type": "blob",
                "mode": "120000",
                "sha": "f" * 40,
            }
        )
        with self.assertRaisesRegex(recovery.RecoveryRefused, "activation root changed"):
            self.f.restore()

    def test_lost_age_refuses(self) -> None:
        self.state["dependency_state"]["first_seen"].pop(
            next(iter(self.state["dependency_state"]["first_seen"]))
        )
        self.publish()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "first-seen age"):
            self.f.restore()

    def test_lost_gap_refuses(self) -> None:
        self.state["recovery_frontier"]["observation_gaps"].pop()
        self.publish()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "writer custody"):
            self.f.restore()

    def test_overlap_with_reviewed_publisher_refuses(self) -> None:
        prior = deepcopy(self.f.wire.runs[self.f.checkpoint["id"]])
        prior["updated_at"] = self.stamp(-0.5)
        self.f.add(prior)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "not serialized"):
            self.f.restore()

    def deferred(self, observed: int) -> None:
        f = self.f
        f.change_current(33)
        row = {
            **f.row(32, active=True),
            "status": "completed",
            "conclusion": "success",
            "created_at": self.stamp(60),
            "updated_at": self.stamp(180),
        }
        state = f.old_state(row)
        state["implementation_revision"] = fixture.READER
        state["observed_at"] = self.stamp(observed)
        state[core.NATIVE_OBSERVATION_DEFERRED] = f.marker()
        f.add(row, state)

    def test_deferred_receiver_after_callback_restores(self) -> None:
        self.deferred(150)
        result = self.f.restore()
        assert result.previous is not None
        self.assertEqual(result.previous["run_id"], self.f.row(32)["id"])
        self.assertFalse(result.can_prepare or result.can_effect)
        print(f"straddle plus deferred observation paid {self.f.api.requests} requests, 3 archives")

    def test_deferred_receiver_before_callback_refuses(self) -> None:
        self.deferred(97)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "chronology"):
            self.f.restore()

    def test_deferred_receiver_same_second_refuses(self) -> None:
        self.deferred(98)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "chronology"):
            self.f.restore()

    def test_two_crossing_successes_refuse(self) -> None:
        f = self.f
        f.change_current(33)
        earlier = deepcopy(self.row)
        earlier["created_at"] = earlier["run_started_at"] = self.stamp(-2)
        earlier["updated_at"] = self.stamp(90)
        state = f.old_state(earlier)
        state["implementation_revision"] = fixture.READER
        f.add(earlier, state)
        second = {**self.row, "id": self.row["id"] + 1, "run_number": self.row["run_number"] + 1}
        state = f.old_state(second)
        state["implementation_revision"] = fixture.READER
        f.add(second, state)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "transitional callback"):
            f.restore()

    def test_old_source_cannot_follow_active_caller(self) -> None:
        f = self.f
        f.change_current(33)
        first = {
            **self.row,
            "head_sha": fixture.CALLER,
            "conclusion": "failure",
            "created_at": self.stamp(0),
        }
        f.add(first)
        second = {
            **self.row,
            "id": self.row["id"] + 1,
            "run_number": self.row["run_number"] + 1,
            "created_at": self.stamp(0),
        }
        f.add(second, {**self.state, "run_id": second["id"]})
        with self.assertRaisesRegex(recovery.RecoveryRefused, "moved backward"):
            f.restore()

    def test_all_eight_inactive_control_paths_refuse(self) -> None:
        tree = self.f.wire.responses["git/trees/" + "e" * 40 + "?recursive=1"]["tree"]
        for path in (
            fixture.ROOT,
            fixture.APPROVAL,
            fixture.EPOCH,
            "automation/data/retry-native-policy.json",
            ".github/dependency-eligibility-cutover.json",
            ".github/dependency-retry-accounting.json",
            ".github/dependency-native-retained-policy.json",
            ".github/dependency-native-retained-policy.staged.json",
        ):
            with self.subTest(path=path):
                tree.append({"path": path, "type": "blob", "mode": "100644", "sha": "f" * 40})
                try:
                    with self.assertRaisesRegex(
                        recovery.RecoveryRefused, "activation root changed"
                    ):
                        self.f.restore()
                finally:
                    tree.pop()

    def test_census_terminal_clock_conflict_refuses(self) -> None:
        exact = deepcopy(self.row)
        self.f.wire.responses[f"actions/runs/{self.row['id']}"] = exact
        self.f.wire.responses[f"actions/runs/{self.row['id']}/attempts/1"] = exact
        self.f.wire.runs[self.row["id"]] = {**self.row, "updated_at": self.stamp(99)}
        with self.assertRaisesRegex(recovery.RecoveryRefused, "transitional callback"):
            self.f.restore()

    def test_reviewed_checkpoint_still_must_complete_before_adoption(self) -> None:
        prior = deepcopy(self.f.wire.runs[self.f.checkpoint["id"]])
        prior["updated_at"] = self.stamp(1)
        self.f.add(prior)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "chronology"):
            self.f.restore()

    def test_four_successes_with_final_crossing_and_queued_receiver(self) -> None:
        self.f.doCleanups()
        f = fixture.ObservationContinuationTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        failed, _, queue = f.adoption_cadence()
        adopted = core.utc(f.wire.responses["pulls/803"]["merged_at"])
        queue = {
            **queue,
            "created_at": (adopted - timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
            "run_started_at": (adopted - timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
            "updated_at": (adopted + timedelta(seconds=98)).isoformat().replace("+00:00", "Z"),
        }
        state = f.old_state(queue)
        state["implementation_revision"] = fixture.READER
        f.add(queue, state)
        failed = {**failed, "head_sha": fixture.CALLER, "created_at": adopted.isoformat()}
        f.add(failed)
        f.now = adopted + timedelta(seconds=120)
        result = f.restore()
        assert result.previous is not None
        self.assertEqual(result.previous["run_id"], queue["id"])
        self.assertFalse(result.can_prepare or result.can_effect)
        self.assertIn(failed["id"], result.frontier["observation_gaps"])
        self.assertEqual(f.wire.redirects, 5)
        self.assertLessEqual(f.api.requests, 43)
        print(f"four-success crossing cadence paid {f.api.requests} requests, 5 archives")

    def test_inherited_spend_and_denials_survive_without_refund(self) -> None:
        f = self.f
        checkpoint = f.wire.runs[f.checkpoint["id"]]
        state = f.old_state(checkpoint)
        state["implementation_revision"] = fixture.READER
        state["reruns"]["7" * 40] = 1234
        subject = recovery.ordinary_subject(830, "8" * 40)
        state["ordinary_subjects"][subject] = 1234
        f.add(checkpoint, state)
        f.root["checkpoint"]["archive"] = hashlib.sha256(
            f.wire.archives[checkpoint["id"] + 10000]
        ).hexdigest()
        f.install_root()
        f.set_adoption(self.adopted)
        self.state["reruns"] = deepcopy(state["reruns"])
        self.state["ordinary_subjects"] = deepcopy(state["ordinary_subjects"])
        self.publish()
        result = f.restore()
        assert result.previous is not None
        self.assertEqual(result.previous["reruns"], state["reruns"])
        self.assertEqual(result.previous["ordinary_subjects"], state["ordinary_subjects"])
        self.assertEqual(result.frontier["pending"], state["recovery_frontier"]["pending"])
        self.assertFalse(result.can_prepare or result.can_effect)

    def test_missing_terminal_time_is_a_typed_refusal(self) -> None:
        # Remove it after fixture archive creation, which otherwise supplies
        # a default clock. Production must refuse the missing provider field.
        for path in (
            f"actions/runs/{self.row['id']}",
            f"actions/runs/{self.row['id']}/attempts/1",
        ):
            self.f.wire.responses[path].pop("updated_at", None)
        self.f.wire.runs[self.row["id"]].pop("updated_at", None)
        with self.assertRaises(core.EligibilityError):
            self.f.restore()

    def test_success_page_projected_clock_conflict_refuses(self) -> None:
        rows = [
            {"id": row["id"], "run_number": row["run_number"]}
            for row in self.f.wire.runs.values()
            if (row["status"], row["conclusion"]) == ("completed", "success")
        ]
        rows = sorted(rows, key=lambda row: row["run_number"], reverse=True)
        rows[0]["updated_at"] = self.stamp(99)
        path = (
            f"/repos/{fixture.REPO}/{recovery._NATIVE_OBSERVATION_RUNS}?per_page=30&status=success"
        )
        self.f.wire.responses[path] = {"total_count": len(rows), "workflow_runs": rows[:30]}
        with self.assertRaisesRegex(recovery.RecoveryRefused, "success listing changed"):
            self.f.restore()


if __name__ == "__main__":
    unittest.main()
