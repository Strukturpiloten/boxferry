"""Physical-request checks for the protected native observation continuation."""

from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timedelta
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.request import Request

from native_retry_fixtures import history_anchor, rehearsal_writer
from test_eligibility import scheduled_page_fixture
from test_retry_cutover import OBSERVATION_SKIPS, QUEUE_RUNS, CutoverAPI

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_selection

REPO = core.PRODUCER_REPOSITORY
REPO_ID = 1318220645
ROOT = "automation/data/retry-native-observations.json"
APPROVAL = "automation/data/retry-native-approval.json"
EPOCH = "automation/data/retry-prefix-epoch.json"
READER = "c" * 40
CALLER = "b" * 40
LEGACY_CALLER = "a" * 40
ANCHOR = history_anchor()
HELD = json.loads(ANCHOR)
LEGACY_READER = HELD["implementation_revision"]
HELD_AT = core.utc(HELD["observed_at"])


class ObservationWire(CutoverAPI):
    def open(self, request: Request, timeout: float) -> BytesIO:
        if request.selector in self.responses:
            value = self.responses[request.selector]
            if isinstance(value, list):
                return BytesIO(json.dumps(value).encode())
        return super().open(request, timeout)


class ObservationContinuationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = core.GitHub(REPO, "detached-native-observations")
        self.wire = ObservationWire()
        self.wire.repository = REPO
        self.wire.responses[""] = {"id": REPO_ID, "default_branch": "main"}
        self.wire.responses[f"git/commits/{READER}"] = {
            "sha": READER,
            "committer": {"date": HELD_AT.isoformat()},
        }
        self.enterContext(patch.object(core, "build_opener", return_value=self.wire))
        for caller in (CALLER, LEGACY_CALLER):
            self.wire.responses[f"compare/{caller}...main"] = {"status": "ahead"}
        self.wire.responses[f"compare/{LEGACY_READER}...{READER}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": LEGACY_READER},
        }
        for offset in range(1, 31):
            row = self.row(offset)
            state = self.old_state(row)
            self.add(row, state)
        self.checkpoint = self.row(30)
        self.current = self.row(31, active=True)
        self.wire.add(self.current)
        self.now = core.utc(self.current["created_at"]) + timedelta(minutes=3)
        self.root: dict[str, Any] = {
            "schema": "boxferry.native-observations.v1",
            "reader": READER,
            "approval": core._git_blob_id(b"{}"),
            "epoch": core._git_blob_id(b"{}"),
            "workflow": core._git_blob_id(b"name: Dependency eligibility service\n"),
            "custody": "1" * 64,
            "anchor": base64.b64encode(ANCHOR).decode(),
            "checkpoint": {
                "run": self.checkpoint["id"],
                "ordinal": self.checkpoint["run_number"],
                "caller": LEGACY_CALLER,
                "reader": LEGACY_READER,
                "archive": hashlib.sha256(
                    self.wire.archives[self.checkpoint["id"] + 10000]
                ).hexdigest(),
            },
        }
        self.install_root()

    def add(self, row: dict[str, Any], state: dict[str, Any] | None = None) -> None:
        self.wire.add(row, state)
        self.wire.responses[f"actions/runs/{row['id']}/attempts/1"] = self.wire.runs[row["id"]]

    def install_root(self) -> None:
        self.wire.files(
            CALLER,
            {
                ROOT: json.dumps(self.root).encode(),
                APPROVAL: b"{}",
                EPOCH: b"{}",
                core.WORKFLOW_PATH: b"name: Dependency eligibility service\n",
            },
        )
        tree = "d" * 40
        self.wire.responses[f"git/trees/{tree}?recursive=1"] = {
            **self.wire.responses[f"git/trees/{CALLER}?recursive=1"],
            "sha": tree,
            "truncated": False,
        }
        self.wire.responses[f"git/commits/{CALLER}"] = {
            "sha": CALLER,
            "tree": {"sha": tree},
            "parents": [{"sha": LEGACY_CALLER}],
            "verification": {"verified": True, "reason": "valid"},
            "committer": {"date": (HELD_AT + timedelta(hours=30, minutes=30)).isoformat()},
        }
        old_tree = "e" * 40
        self.wire.responses[f"git/trees/{old_tree}?recursive=1"] = {
            "sha": old_tree,
            "truncated": False,
            "tree": [
                {
                    "path": core.WORKFLOW_PATH,
                    "type": "blob",
                    "mode": "100644",
                    "sha": self.root["workflow"],
                }
            ],
        }
        self.wire.responses[f"git/commits/{LEGACY_CALLER}"] = {
            "sha": LEGACY_CALLER,
            "tree": {"sha": old_tree},
            "verification": {"verified": True, "reason": "valid"},
            "committer": {"date": HELD_AT.isoformat()},
        }
        self.set_adoption(HELD_AT + timedelta(hours=30, minutes=30))

    def row(self, offset: int, *, active: bool = False) -> dict[str, Any]:
        row = rehearsal_writer(
            run=HELD["run_id"] + offset,
            caller=CALLER if active else LEGACY_CALLER,
            reader=READER if active else LEGACY_READER,
            created=HELD_AT + timedelta(hours=offset),
            ordinal=1769 + offset,
        )
        return {
            **row,
            "status": "in_progress" if active else "completed",
            "conclusion": None if active else "success",
        }

    def old_state(self, row: dict[str, Any]) -> dict[str, Any]:
        state = deepcopy(HELD)
        state.update(run_id=row["id"], observed_at=row["created_at"], reports={})
        state["recovery_frontier"]["service_created_at"] = row["created_at"]
        return state

    def test_stock_full_success_page_cannot_close_carried_held_gaps(self) -> None:
        observations = core.ObservationHistory(prior_expected=True)
        with self.api.observation_budget(), core._initial_ancestry_proofs(self.api):
            previous = core.previous_state(self.api, READER, "main", self.now, history=observations)
        assert previous is not None
        self.assertEqual(len(previous["recovery_frontier"]["observation_gaps"]), 58)
        self.assertEqual(len(previous["recovery_frontier"]["pending"]), 7)
        self.assertTrue(observations.unidentified_gap)
        self.assertEqual(self.wire.redirects, 30)
        self.assertGreaterEqual(self.api.requests, 121)
        print(f"stock full-page restoration paid {self.api.requests}")

    def test_bounded_transition_from_exact_legacy_checkpoint(self) -> None:
        context = recovery.native_observation_context(
            self.api, self.current, READER, "main", self.now, core.ObservationHistory()
        )
        assert context is not None and context.previous is not None
        self.assertFalse(context.can_prepare or context.can_effect)
        self.assertEqual(context.previous["run_id"], self.checkpoint["id"])
        self.assertEqual(context.previous["dependency_state"], HELD["dependency_state"])
        self.assertEqual(len(context.frontier["observation_gaps"]), 58)
        self.assertEqual(len(context.frontier["pending"]), 7)
        self.assertEqual(self.wire.redirects, 1)
        print(f"bounded full-page restoration paid {self.api.requests}")

    def restore(self, history: core.ObservationHistory | None = None) -> recovery.ServiceContext:
        result = recovery.native_observation_context(
            self.api,
            self.current,
            READER,
            "main",
            self.now,
            core.ObservationHistory() if history is None else history,
        )
        assert result is not None
        return result

    def change_current(self, ordinal_offset: int) -> None:
        self.wire.runs.pop(self.current["id"], None)
        self.current = self.row(ordinal_offset, active=True)
        self.wire.add(self.current)
        self.now = core.utc(self.current["created_at"]) + timedelta(minutes=3)

    def set_adoption(self, when: datetime) -> None:
        self.wire.responses[f"git/commits/{CALLER}"]["committer"]["date"] = (
            when - timedelta(minutes=15)
        ).isoformat()
        pr = {
            "number": 803,
            "state": "closed",
            "merge_commit_sha": CALLER,
            "merged_at": when.isoformat(),
            "base": {"ref": "main", "repo": {"id": REPO_ID, "full_name": REPO}},
        }
        self.wire.responses[f"/repos/{REPO}/commits/{CALLER}/pulls?per_page=100"] = [pr]
        self.wire.responses["pulls/803"] = {**pr, "merged": True}

    def continued_state(self, row: dict[str, Any], marker: str) -> dict[str, Any]:
        state = self.old_state(row)
        state["implementation_revision"] = READER
        state[core.NATIVE_OBSERVATION_ROOT] = marker
        return state

    def marker(self) -> str:
        return hashlib.sha256(json.dumps(self.root).encode()).hexdigest()

    def test_bootstrap_reconciles_two_later_pre_root_receipts_and_cancelled_rehearsal(self) -> None:
        self.change_current(34)
        self.set_adoption(HELD_AT + timedelta(hours=33, minutes=30))
        first = {**self.row(31), "event": "workflow_run"}
        next_state = self.old_state(first)
        new_age, tested, source = "e" * 64, "1" * 40, "2" * 40
        next_state["dependency_state"]["first_seen"][new_age] = first["created_at"]
        next_state["reruns"][tested] = 123456
        subject = recovery.ordinary_subject(830, source)
        next_state["ordinary_subjects"][subject] = 123456
        self.add(first, next_state)
        second = {**self.row(32), "event": "workflow_run"}
        second_state = deepcopy(next_state)
        second_state.update(run_id=second["id"], observed_at=second["created_at"])
        second_state["recovery_frontier"]["service_created_at"] = second["created_at"]
        self.add(second, second_state)
        rehearsal = {**self.row(33), "conclusion": "cancelled"}
        self.add(rehearsal)

        result = self.restore()
        assert result.previous is not None
        self.assertEqual(result.previous["run_id"], second["id"])
        self.assertEqual(result.previous["dependency_state"], next_state["dependency_state"])
        self.assertEqual(result.previous["reruns"], {tested: 123456})
        self.assertEqual(result.previous["ordinary_subjects"], {subject: 123456})
        self.assertEqual(
            result.frontier["observation_gaps"],
            sorted([*HELD["recovery_frontier"]["observation_gaps"], rehearsal["id"]]),
        )
        self.assertEqual(result.frontier["pending"], HELD["recovery_frontier"]["pending"])
        self.assertEqual(self.wire.redirects, 3)
        print(f"bounded bootstrap with two pre-root receipts paid {self.api.requests}")

    def test_same_root_carries_locator_and_fences_missing_newer_success(self) -> None:
        self.change_current(33)
        prior: dict[str, Any] = {
            **self.row(31, active=True),
            "status": "completed",
            "conclusion": "success",
        }
        state = self.continued_state(prior, self.marker())
        locator = {
            "implementation": READER,
            "run": prior["id"] - 1,
            "attempt": 1,
            "pr": 11,
            "original": 881,
            "target": CALLER,
        }
        state[core.NATIVE_RETAINED_PREPARATION_LOCATOR] = locator
        self.add(prior, state)
        lost: dict[str, Any] = {
            **self.row(32, active=True),
            "status": "completed",
            "conclusion": "failure",
        }
        self.add(lost)
        history = core.ObservationHistory()
        result = self.restore(history)
        self.assertEqual(result.frontier["observation_gaps"][-1], lost["id"])
        self.assertEqual(history.native_retained_locator, locator)
        self.assertEqual(history.native_observation_root, self.marker())
        print(f"warm observation restore paid {self.api.requests}")
        lost["conclusion"] = "success"
        self.wire.runs[lost["id"]] = lost
        without_newer_success = self.wire.get(
            "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
        )
        without_newer_success["workflow_runs"] = [
            row for row in without_newer_success["workflow_runs"] if row["id"] != lost["id"]
        ]
        without_newer_success["total_count"] = len(without_newer_success["workflow_runs"])
        original = self.wire.get

        def omit(path: str) -> dict[str, Any]:
            if path.endswith("per_page=30&status=success"):
                return without_newer_success
            return original(path)

        with patch.object(self.wire, "get", side_effect=omit):
            with self.assertRaisesRegex(recovery.RecoveryRefused, "missed a newer success"):
                self.restore()

    def test_pre_root_source_and_archive_must_predate_adoption(self) -> None:
        self.set_adoption(HELD_AT + timedelta(hours=29))
        with self.assertRaisesRegex(recovery.RecoveryRefused, "unsupported attempt or chronology"):
            self.restore()
        self.set_adoption(HELD_AT + timedelta(hours=30, minutes=30))
        self.wire.responses["git/trees/" + "e" * 40 + "?recursive=1"]["tree"] = [
            {"path": ROOT, "type": "blob", "mode": "100644", "sha": "a" * 40},
        ]
        with self.assertRaisesRegex(recovery.RecoveryRefused, "activation root changed"):
            self.restore()

    def test_reopened_checkpoint_rejects_both_directions_of_age_change(self) -> None:
        for delta in (-1, 1):
            with self.subTest(delta=delta):
                state = self.old_state(self.checkpoint)
                ages = state["dependency_state"]["first_seen"]
                key = next(iter(ages))
                ages[key] = (core.utc(ages[key]) + timedelta(seconds=delta)).isoformat()
                self.add(self.checkpoint, state)
                self.root["checkpoint"]["archive"] = hashlib.sha256(
                    self.wire.archives[self.checkpoint["id"] + 10000]
                ).hexdigest()
                self.install_root()
                with self.assertRaisesRegex(recovery.RecoveryRefused, "earlier first-seen age"):
                    self.restore()

    def test_provider_owner_attempt_and_incomplete_interval_refuse(self) -> None:
        item = self.wire.responses[f"actions/runs/{self.checkpoint['id']}/artifacts?per_page=100"][
            "artifacts"
        ][0]
        item["workflow_run"]["head_sha"] = CALLER
        with self.assertRaisesRegex(recovery.RecoveryRefused, "different provider owner"):
            self.restore()
        item["workflow_run"]["head_sha"] = LEGACY_CALLER
        self.wire.extra_total = 1
        with self.assertRaisesRegex(recovery.RecoveryRefused, "incomplete writer interval"):
            self.restore()
        self.wire.extra_total = 0
        attempt = self.wire.responses[f"actions/runs/{self.checkpoint['id']}/attempts/1"]
        self.wire.responses[f"actions/runs/{self.checkpoint['id']}/attempts/1"] = {
            **attempt,
            "conclusion": "failure",
        }
        with self.assertRaisesRegex(recovery.RecoveryRefused, "exact successful attempt"):
            self.restore()

    def test_off_policy_inactive_and_bounded_transport(self) -> None:
        other = core.GitHub("Strukturpiloten/compose-lens", "detached-inactive")
        for api, row in ((other, self.current), (self.api, {**self.current, "run_attempt": 2})):
            self.assertIsNone(
                recovery.native_observation_context(
                    api, row, READER, "main", self.now, core.ObservationHistory()
                )
            )
            self.assertEqual(api.requests, 0)
        with patch.object(
            retry_selection, "source_policy", return_value=retry_selection.ProducerPolicy.LEGACY
        ):
            self.assertIsNone(
                recovery.native_observation_context(
                    self.api, self.current, READER, "main", self.now, core.ObservationHistory()
                )
            )
        self.assertEqual(self.api.requests, 0)
        tree = self.wire.responses["git/trees/" + "d" * 40 + "?recursive=1"]
        epoch = next(row for row in tree["tree"] if row["path"] == EPOCH)
        epoch["mode"] = "120000"
        with self.assertRaisesRegex(recovery.RecoveryRefused, "activation root changed"):
            self.restore()
        epoch["mode"] = "100644"
        self.api.request_limit = self.api.requests + 4
        with self.assertRaisesRegex(core.EligibilityError, "budget exhausted"):
            self.restore()

    def visit(self) -> dict[str, Any]:
        self.wire.responses[QUEUE_RUNS] = {"workflow_runs": []}
        opened = self.wire.open

        def open_request(request: Request, timeout: float) -> BytesIO:
            if request.selector == "/graphql":
                assert isinstance(request.data, bytes)
                data = json.loads(request.data)
                if data["query"] == core._SCHEDULED_OPEN_PR_QUERY:
                    return BytesIO(json.dumps(scheduled_page_fixture(REPO, data, [])).encode())
            return opened(request, timeout)

        with (
            tempfile.TemporaryDirectory() as output,
            patch.object(self.wire, "open", side_effect=open_request),
        ):
            return core.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=READER,
                run_id=self.current["id"],
                output=Path(output) / core.STATE_FILE,
                now=self.now,
            )

    def test_service_writes_marker_then_carries_interruption_after_root_removal(self) -> None:
        first = self.visit()
        self.assertEqual(first[core.NATIVE_OBSERVATION_ROOT], self.marker())
        self.assertEqual(
            first["recovery_frontier"]["observation_gaps"],
            HELD["recovery_frontier"]["observation_gaps"],
        )
        prior = {
            **self.current,
            "status": "completed",
            "conclusion": "success",
            "updated_at": (self.now + timedelta(seconds=1)).isoformat(),
        }
        self.change_current(32)
        self.add(prior, first)
        del self.wire.responses[f"contents/{ROOT}?ref={CALLER}"]
        result = self.visit()
        self.assertFalse(result["recovery_frontier"]["authority"])
        self.assertNotIn(core.NATIVE_OBSERVATION_ROOT, result)
        self.assertEqual(result[core.NATIVE_OBSERVATION_INTERRUPTED], self.marker())
        self.assertFalse(self.wire.posts)

    def test_queued_same_second_followup_carries_its_own_pending_pair(self) -> None:
        self.change_current(32)
        old = self.row(31, active=True)
        old.update(status="completed", conclusion="success", event="workflow_run")
        old["updated_at"] = (core.utc(old["created_at"]) + timedelta(seconds=5)).isoformat()
        state = self.continued_state(old, self.marker())
        state["observed_at"] = (core.utc(old["created_at"]) + timedelta(seconds=2)).isoformat()
        self.current["created_at"] = old["created_at"]
        self.wire.add(self.current)
        self.now = core.utc(old["created_at"]) + timedelta(seconds=8)
        pair = {"run_id": self.current["id"], "run_attempt": 1}
        state["recovery_frontier"]["pending"].append(pair)
        self.add(old, state)
        result = self.visit()
        self.assertIn(core.NATIVE_OBSERVATION_ROOT, result)
        self.assertIn(pair, result["recovery_frontier"]["pending"])
        writer = {**self.current, "status": "completed", "conclusion": "success"}
        writer["updated_at"] = (self.now + timedelta(seconds=1)).isoformat()
        self.change_current(33)
        self.add(writer, result)
        later = self.restore()
        self.assertIn(pair, later.frontier["pending"])

    def adoption_cadence(self) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        # Transplant the actual #803 capture from ordinals 1758-1763 after the
        # reviewed 1769 anchor. Preserve its UTC offsets and caller sides.
        midnight = HELD_AT + timedelta(hours=31)
        reference = [{"path": f"{core.SHARED_WORKFLOW_PATH}@{READER}", "sha": READER}]
        capture = json.loads(OBSERVATION_SKIPS.read_bytes())
        guarded_skip = capture["skips"][3]
        old_reader = guarded_skip["run"]["referenced_workflows"][0]["sha"]
        workflow = capture["callers"][old_reader].replace(old_reader, READER).encode()
        self.root["workflow"] = core._git_blob_id(workflow)
        self.wire.files(LEGACY_CALLER, {core.WORKFLOW_PATH: workflow})
        checkpoint: dict[str, Any] = {
            **self.checkpoint,
            "referenced_workflows": reference,
        }
        state = self.old_state(checkpoint)
        state["implementation_revision"] = READER
        self.add(checkpoint, state)
        self.root["checkpoint"].update(
            reader=READER,
            archive=hashlib.sha256(self.wire.archives[checkpoint["id"] + 10000]).hexdigest(),
        )
        self.install_root()
        current_tree = self.wire.responses["git/trees/" + "d" * 40 + "?recursive=1"]
        workflow_entry = next(
            row for row in current_tree["tree"] if row["path"] == core.WORKFLOW_PATH
        )
        workflow_entry["sha"] = self.root["workflow"]
        self.wire.files(
            CALLER, {ROOT: json.dumps(self.root).encode(), core.WORKFLOW_PATH: workflow}
        )
        merged_at = midnight + timedelta(hours=1, minutes=13, seconds=54)
        self.set_adoption(merged_at)
        self.wire.responses[f"git/commits/{CALLER}"]["committer"]["date"] = (
            midnight + timedelta(minutes=59, seconds=26)
        ).isoformat()
        descendant, tree = "f" * 40, "7" * 40
        self.wire.files(descendant, {ROOT: json.dumps(self.root).encode()})
        self.wire.responses[f"git/trees/{tree}?recursive=1"] = {**current_tree, "sha": tree}
        self.wire.responses[f"git/commits/{descendant}"] = {
            "sha": descendant,
            "parents": [{"sha": CALLER}],
            "tree": {"sha": tree},
            "verification": {"verified": True, "reason": "valid"},
            "committer": {"date": (merged_at + timedelta(seconds=20)).isoformat()},
        }
        self.wire.responses[f"compare/{descendant}...main"] = {"status": "ahead"}
        self.change_current(37)
        self.current.update(
            head_sha=descendant,
            created_at=(midnight + timedelta(hours=1, minutes=15, seconds=16)).isoformat(),
        )
        self.wire.add(self.current)
        self.now = core.utc(self.current["created_at"]) + timedelta(seconds=10)
        for offset, (event, opened, closed) in enumerate(
            (
                ("workflow_run", 33 * 60 + 17, 34 * 60 + 26),
                ("workflow_run", 46 * 60 + 23, 48 * 60 + 33),
                ("schedule", 55 * 60 + 29, 57 * 60 + 4),
                ("workflow_run", 59 * 60 + 47, 61 * 60 + 22),
            ),
            start=31,
        ):
            row = {
                **self.row(offset),
                "event": event,
                "referenced_workflows": reference,
                "created_at": (midnight + timedelta(seconds=opened)).isoformat(),
                "updated_at": (midnight + timedelta(seconds=closed)).isoformat(),
            }
            state = self.old_state(row)
            state["observed_at"] = (core.utc(row["updated_at"]) - timedelta(seconds=5)).isoformat()
            state["implementation_revision"] = READER
            self.add(row, state)
        failed = {
            **self.row(35),
            "event": "workflow_run",
            "referenced_workflows": reference,
            "created_at": (merged_at - timedelta(seconds=10)).isoformat(),
            "updated_at": (merged_at + timedelta(seconds=34)).isoformat(),
            "conclusion": "failure",
        }
        self.add(failed)
        skipped = {
            **self.row(36),
            "head_sha": CALLER,
            "event": "workflow_run",
            "referenced_workflows": reference,
            "created_at": (merged_at + timedelta(seconds=4)).isoformat(),
            "updated_at": (merged_at + timedelta(seconds=11)).isoformat(),
            "run_started_at": (merged_at + timedelta(seconds=4)).isoformat(),
            "conclusion": "skipped",
        }
        self.add(skipped)
        self.wire.responses["actions/workflows/dependency-eligibility.yml"] = capture[
            "registration"
        ]
        job = guarded_skip["jobs"]
        job["jobs"][0].update(run_id=skipped["id"], head_sha=CALLER)
        self.wire.responses[f"actions/runs/{skipped['id']}/attempts/1/jobs?per_page=100"] = job
        self.wire.responses[f"actions/runs/{skipped['id']}/artifacts?per_page=100"] = guarded_skip[
            "artifacts"
        ]
        return failed, skipped, self.wire.runs[self.row(34)["id"]]

    def test_adoption_allows_four_successes_with_a_schedule_and_failed_callback(self) -> None:
        failed, skipped, queue = self.adoption_cadence()
        result = self.restore()
        assert result.previous is not None
        self.assertEqual(result.previous["run_id"], queue["id"])
        self.assertIn(failed["id"], result.frontier["observation_gaps"])
        self.assertNotIn(skipped["id"], result.frontier["observation_gaps"])
        self.assertEqual(self.wire.redirects, 5)
        self.assertLess(self.api.requests, 60)
        print(f"bounded actual adoption cadence paid {self.api.requests}")

    def test_adoption_rejects_missing_extra_and_unknown_successes(self) -> None:
        failed, _, queue = self.adoption_cadence()
        self.wire.runs.pop(queue["id"])
        with self.assertRaisesRegex(recovery.RecoveryRefused, "incomplete writer interval"):
            self.restore()
        self.wire.runs[queue["id"]] = queue
        self.add({**failed, "conclusion": "success"})
        with self.assertRaisesRegex(recovery.RecoveryRefused, "success coverage exceeds"):
            self.restore()
        self.add({**failed, "head_sha": "8" * 40})
        with self.assertRaisesRegex(recovery.RecoveryRefused, "writer source is not protected"):
            self.restore()

    def test_adoption_rejects_wrong_landing_and_removed_reinserted_root(self) -> None:
        self.adoption_cadence()
        association = self.wire.responses[f"/repos/{REPO}/commits/{CALLER}/pulls?per_page=100"]
        exact = self.wire.responses["pulls/803"]
        self.wire.responses["pulls/803"] = {**exact, "merged": False}
        with self.assertRaisesRegex(recovery.RecoveryRefused, "not merged"):
            self.restore()
        self.wire.responses["pulls/803"] = {
            **exact,
            "merged_at": (core.utc(exact["merged_at"]) + timedelta(seconds=1)).isoformat(),
        }
        with self.assertRaisesRegex(recovery.RecoveryRefused, "landing time changed"):
            self.restore()
        self.wire.responses["pulls/803"] = exact
        self.wire.responses[f"/repos/{REPO}/commits/{CALLER}/pulls?per_page=100"] = association * 2
        with self.assertRaisesRegex(recovery.RecoveryRefused, "unique merged"):
            self.restore()
        self.wire.responses[f"/repos/{REPO}/commits/{CALLER}/pulls?per_page=100"] = association
        intro = self.wire.responses["git/trees/" + "d" * 40 + "?recursive=1"]
        intro["tree"] = [row for row in intro["tree"] if row["path"] != ROOT]
        with self.assertRaisesRegex(recovery.RecoveryRefused, "activation root changed"):
            self.restore()

    def test_deferred_same_root_success_can_rejoin_the_exact_cumulative_history(self) -> None:
        self.change_current(33)
        old = {**self.row(31, active=True), "status": "completed", "conclusion": "success"}
        prior = self.continued_state(old, self.marker())
        self.add(old, prior)
        fallback_row = {**self.row(32, active=True), "status": "completed", "conclusion": "success"}
        fallback = self.continued_state(fallback_row, self.marker())
        del fallback[core.NATIVE_OBSERVATION_ROOT]
        fallback["native_observation_deferred"] = self.marker()
        self.add(fallback_row, fallback)
        result = self.restore()
        assert result.previous is not None
        self.assertEqual(result.previous["run_id"], fallback_row["id"])

    def test_service_can_recover_after_a_transient_archive_read_failure(self) -> None:
        self.change_current(32)
        old: dict[str, Any] = {
            **self.row(31, active=True),
            "status": "completed",
            "conclusion": "success",
        }
        state = self.continued_state(old, self.marker())
        state["reruns"]["7" * 40] = 1234
        self.add(old, state)
        artifact = self.wire.artifact
        failed = False

        def transient(identifier: int) -> bytes:
            nonlocal failed
            if identifier == old["id"] + 10000 and not failed:
                failed = True
                raise core.ServiceUnavailable("synthetic one-time archive timeout")
            return artifact(identifier)

        with patch.object(self.wire, "artifact", side_effect=transient):
            fallback = self.visit()
        self.assertIn(core.NATIVE_OBSERVATION_DEFERRED, fallback)
        self.assertNotIn(core.NATIVE_OBSERVATION_ROOT, fallback)
        self.assertFalse(self.wire.posts)
        self.assertEqual(fallback["reruns"], state["reruns"])
        row = {
            **self.current,
            "status": "completed",
            "conclusion": "success",
            "updated_at": (self.now + timedelta(seconds=1)).isoformat(),
        }
        self.change_current(33)
        self.add(row, fallback)
        previous_requests = self.api.requests
        recovered = self.restore()
        assert recovered.previous is not None
        self.assertEqual(recovered.previous["reruns"], state["reruns"])
        self.assertEqual(recovered.previous["run_id"], row["id"])
        print(f"bounded deferred recovery paid {self.api.requests - previous_requests}")

    def test_deferred_recovery_rejects_lost_spend_unknown_completion_and_withdrawal(self) -> None:
        self.change_current(33)
        old = {**self.row(31, active=True), "status": "completed", "conclusion": "success"}
        rooted = self.continued_state(old, self.marker())
        rooted["reruns"]["6" * 40] = 1234
        self.add(old, rooted)
        row = {**self.row(32, active=True), "status": "completed", "conclusion": "success"}
        for label, change, error in (
            (core.NATIVE_OBSERVATION_DEFERRED, "lost-spend", "effect restriction"),
            (core.NATIVE_OBSERVATION_INTERRUPTED, "withdrawn", "no exact continuing checkpoint"),
            (core.NATIVE_OBSERVATION_DEFERRED, "changed", "exact successful attempt"),
        ):
            with self.subTest(change=change):
                fallback = self.old_state(row)
                fallback["implementation_revision"] = READER
                fallback[label] = self.marker()
                if change != "lost-spend":
                    fallback["reruns"] = rooted["reruns"]
                self.add(row, fallback)
                if change == "changed":
                    key = f"actions/runs/{row['id']}/attempts/1"
                    self.wire.responses[key] = {**self.wire.responses[key], "conclusion": "failure"}
                with self.assertRaisesRegex(recovery.RecoveryRefused, error):
                    self.restore()

    def test_missing_success_archive_cannot_recover_spend_by_silence(self) -> None:
        self.change_current(33)
        previous = {**self.row(31, active=True), "status": "completed", "conclusion": "success"}
        self.add(previous, self.continued_state(previous, self.marker()))
        newest = {**self.row(32, active=True), "status": "completed", "conclusion": "success"}
        self.add(newest, self.continued_state(newest, self.marker()))
        inventory = self.wire.responses[f"actions/runs/{newest['id']}/artifacts?per_page=100"]
        inventory["artifacts"][0]["expired"] = True
        with self.assertRaises(core.EligibilityError):
            self.restore()

    def test_first_bootstrap_can_recover_an_exact_deferred_success(self) -> None:
        self.change_current(32)
        row = {**self.row(31, active=True), "status": "completed", "conclusion": "success"}
        fallback = self.old_state(row)
        fallback["implementation_revision"] = READER
        fallback[core.NATIVE_OBSERVATION_DEFERRED] = self.marker()
        self.add(row, fallback)
        result = self.restore()
        assert result.previous is not None
        self.assertEqual(result.previous["run_id"], row["id"])
        self.assertEqual(result.previous["dependency_state"], HELD["dependency_state"])
        print(f"bounded first bootstrap recovery paid {self.api.requests}")

    def test_provider_completion_cannot_be_inferred_inside_the_same_second(self) -> None:
        self.change_current(32)
        row: dict[str, Any] = {
            **self.row(31, active=True),
            "status": "completed",
            "conclusion": "success",
        }
        created = core.utc(row["created_at"]).replace(microsecond=0)
        row["created_at"] = created.isoformat()
        observed = created + timedelta(seconds=10, microseconds=621003)
        completed = created + timedelta(seconds=78)
        row["updated_at"] = completed.isoformat()
        state = self.continued_state(row, self.marker())
        state["observed_at"] = observed.isoformat()
        state["recovery_frontier"]["pending"].append(
            {"run_id": self.current["id"], "run_attempt": 1}
        )
        self.add(row, state)
        self.current["created_at"] = (created + timedelta(seconds=2)).isoformat()
        self.wire.add(self.current)
        self.now = completed + timedelta(microseconds=100)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "unsupported attempt or chronology"):
            self.restore()
        self.now = created + timedelta(seconds=85, microseconds=82639)
        self.assertIn(
            {"run_id": self.current["id"], "run_attempt": 1},
            self.restore().frontier["pending"],
        )

    def test_receipt_remains_searchable_after_unrelated_completed_callback(self) -> None:
        self.change_current(33)
        tested = "9" * 40
        pass_row = {**self.row(31, active=True), "status": "completed", "conclusion": "success"}
        passed = self.continued_state(pass_row, self.marker())
        passed["reports"][tested] = {"candidate_sha": tested, "base_sha": CALLER, "status": "pass"}
        self.add(pass_row, passed)
        callback = {
            **self.row(32, active=True),
            "status": "completed",
            "conclusion": "success",
            "event": "workflow_run",
        }
        self.add(callback, self.continued_state(callback, self.marker()))
        result = self.restore()
        assert result.previous is not None
        self.assertEqual(result.previous["reports"], {})
        self.wire.responses[f"commits/{tested}/statuses?per_page=100"] = [
            {
                "context": core.STATUS_CONTEXT,
                "state": "success",
                "creator": {"login": "github-actions[bot]"},
                "target_url": f"https://github.com/{REPO}/actions/runs/{pass_row['id']}",
            }
        ]
        receipt = core.verified_candidate_receipt(
            self.api,
            tested,
            READER,
            "main",
            self.now,
            expected_base_sha=CALLER,
            require_exact_attempt=True,
            require_explicit_live_artifact=True,
        )
        assert receipt is not None
        self.assertEqual(receipt.run_id, pass_row["id"])
