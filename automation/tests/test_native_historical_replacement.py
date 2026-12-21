"""Private synthetic controls for historical replacement and checkpoint custody."""

from __future__ import annotations

import hashlib
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any
from unittest.mock import patch

import test_native_observation_continuation as obs
import test_native_writer_sources as fx
import test_retry_native_policy as fixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery
from boxferry_ci import retry_native_policy as policy


class HistoricalCheckpointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = obs.ObservationContinuationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root["checkpoint"]
        self.row = self.fixture.checkpoint
        completed = core.utc(self.row["updated_at"])
        self.root.update(
            attempt_digest=policy._rehearsal_attempt(self.row, self.fixture.api, obs.LEGACY_READER),
            observed_at=self.row["created_at"],
            acquired_at=policy._utc_key(completed + timedelta(seconds=2)),
            reviewed_at=policy._utc_key(completed + timedelta(seconds=3)),
        )
        self.fixture.install_root()

    def test_paid_restore_cannot_differ_from_approved_attempt(self) -> None:
        row = dict(self.row)
        row["updated_at"] = policy._utc_key(core.utc(row["updated_at"]) + timedelta(seconds=1))
        self.fixture.add(row)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "protected checkpoint publisher"):
            self.fixture.restore()

    def test_matching_paid_restore(self) -> None:
        result = self.fixture.restore()
        assert result.native_observation is not None
        checkpoint = result.native_observation.checkpoint
        assert checkpoint is not None
        self.assertEqual(checkpoint.attempt_digest, self.root["attempt_digest"])
        self.assertFalse(result.can_prepare or result.can_effect)

    def test_paid_exact_attempt_actor_cannot_differ_from_latest_and_approved(self) -> None:
        run = self.row["id"]
        self.fixture.wire.responses[f"actions/runs/{run}/attempts/1"] = self.row | {
            "triggering_actor": {"id": 67}
        }
        with self.assertRaisesRegex(recovery.RecoveryRefused, "protected checkpoint publisher"):
            self.fixture.restore()

    def test_strict_checkpoint_cold_and_warm_with_the_same_verified_marker(self) -> None:
        row = dict(self.row, run_started_at=self.row["created_at"])
        state = self.fixture.old_state(row)
        self.fixture.add(row, state)
        self.root["publisher_digest"] = policy._checkpoint_publisher(
            row, self.fixture.api, obs.LEGACY_READER
        )[1]
        self.fixture.install_root()
        rows = self.fixture.wire.responses
        tree_sha = rows[f"git/commits/{obs.CALLER}"]["tree"]["sha"]
        rows[f"git/trees/{tree_sha}?recursive=1"]["tree"].append(
            {
                "path": policy._STAGED_RETAINED_POLICY_PATH,
                "type": "blob",
                "mode": "100644",
                "sha": "0" * 40,
            }
        )
        before = self.fixture.api.requests
        cold = self.fixture.restore()
        self.assertEqual(self.fixture.api.requests - before, 16)
        assert cold.native_observation is not None
        self.assertFalse(cold.native_observation.retained_policy_present)
        self.assertEqual(self.fixture.wire.redirects, 1)
        self.fixture.change_current(32)
        active = self.fixture.row(31, active=True) | {
            "status": "completed",
            "conclusion": "success",
        }
        self.fixture.add(active, self.fixture.continued_state(active, self.fixture.marker()))
        before = self.fixture.api.requests
        warm = self.fixture.restore()
        self.assertEqual(self.fixture.api.requests - before, 11)
        self.assertEqual(self.fixture.wire.redirects, 2)
        assert warm.native_observation is not None
        self.assertFalse(warm.native_observation.retained_policy_present)
        self.assertEqual(cold.native_observation.checkpoint, warm.native_observation.checkpoint)
        self.root["publisher_digest"] = "f" * 64
        self.fixture.install_root()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "exact continuing checkpoint"):
            self.fixture.restore()

    def test_strict_root_refuses_paid_projection_drift_outside_attempt_digest(self) -> None:
        row = dict(self.row, run_started_at=self.row["created_at"])
        self.root["publisher_digest"] = policy._checkpoint_publisher(
            row, self.fixture.api, obs.LEGACY_READER
        )[1]
        self.fixture.install_root()
        self.fixture.add(
            row
            | {
                "run_started_at": policy._utc_key(
                    core.utc(row["run_started_at"]) + timedelta(seconds=1)
                )
            }
        )
        with self.assertRaisesRegex(recovery.RecoveryRefused, "protected checkpoint publisher"):
            self.fixture.restore()


class HistoricalReplacementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fx.WriterSourceTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.api = self.fixture.api
        self.record = self.fixture.sample.record
        self.anchor = self.fixture.anchor
        self.f = self.record["route_baseline"]
        self.reader = self.record["reader"]
        self.earlier = "8" * 40
        self.cancelled = "9" * 40
        self.old = "7" * 40
        start = core.utc(self.anchor["created_at"])
        self.enterContext(patch.object(policy, "_PREACTIVATION_CHECKPOINT_ORDINAL", 96))
        self.before = self.row(577, 97, self.earlier, self.old, start - timedelta(minutes=8))
        self.r = self.row(578, 98, self.cancelled, self.old, start - timedelta(minutes=5))
        self.r.update(event="workflow_run", conclusion="cancelled", pull_requests=[{"number": 123}])
        self.anchor.update(
            run_started_at=self.anchor["created_at"],
            conclusion="success",
            updated_at=self.stamp(start + timedelta(minutes=2)),
        )
        self.after = self.anchor
        self.epoch_start = core.utc(self.record["starts"])
        self.manifest = hashlib.sha256(
            b"synthetic independently reviewed compact inventory"
        ).hexdigest()
        self.denials = {"earlier": "1" * 64, "cancelled": "2" * 64, "current": "3" * 64}
        self.rtc = self.checkpoint(self.after)
        self.scope: dict[str, Any] = {
            "kind": "historical-pending-replacement-v1",
            "group": "dependency-eligibility-strukturpiloten/boxferry",
            "job": 732,
            "pending_at": self.stamp(start - timedelta(minutes=4)),
            "replaced_at": self.stamp(start - timedelta(minutes=2)),
            "terminal_read_at": self.stamp(start - timedelta(minutes=1)),
            "pending_evidence": "4" * 64,
            "replacement_evidence": "5" * 64,
            "before": self.schedule(self.before, 731),
            "after": self.schedule(self.after, 733),
            "scheduled_publisher": self.rtc.publisher_digest,
            "replacement": {
                "ordinal": 98,
                "run": self.r["id"],
                "suite": self.r["check_suite_id"],
                "actor": 31,
                "triggering_actor": 31,
                "pulls": [123],
                "created_at": self.r["created_at"],
                "updated_at": self.r["updated_at"],
                "terminal_evidence": "6" * 64,
            },
            "checkpoint": self.rtc.commitment,
            "source_chain": [
                self.source(self.earlier, "6" * 40, self.old, self.denials["earlier"]),
                self.source(self.cancelled, self.earlier, self.old, self.denials["cancelled"]),
                self.source(self.f, self.cancelled, self.reader, self.denials["current"]),
            ],
        }
        self.scope["source_chain"][-1]["caller_blob"] = self.record["consumer"]["blob"]
        self.pre = self.record["preactivation"]
        self.pre.update(
            attempt_digest=self.attempt(self.after),
            denial_evidence=self.denials["current"],
            bridge={
                "manifest_sha256": self.manifest,
                "sources": [
                    {
                        "caller": row["caller"],
                        "reader": row["reader"],
                        "denial_scope": policy._PREACTIVATION_DENY,
                        "denial_evidence": row["denial_evidence"],
                    }
                    for row in self.scope["source_chain"][:2]
                ],
                "rows": [self.edge(self.before, 0), self.edge(self.r, 1)],
            },
            callback=self.scope,
        )

    @staticmethod
    def stamp(value: datetime) -> str:
        return value.isoformat().replace("+00:00", "Z")

    def row(self, run: int, ordinal: int, caller: str, reader: str, at: datetime) -> dict[str, Any]:
        row = self.fixture.rehearsal_row(run, ordinal, "schedule", at, "success")
        row.update(
            head_sha=caller,
            run_started_at=row["created_at"],
            updated_at=self.stamp(at + timedelta(minutes=1)),
            referenced_workflows=[{"path": f"{core.SHARED_WORKFLOW_PATH}@{reader}", "sha": reader}],
        )
        return row

    @staticmethod
    def source(caller: str, parent: str, reader: str, denial: str) -> dict[str, str]:
        return {
            "caller": caller,
            "parent": parent,
            "tree": "1" * 40,
            "caller_blob": "2" * 40,
            "reader": reader,
            "reader_tree": "3" * 40,
            "verification": "4" * 64,
            "denial_evidence": denial,
        }

    def attempt(self, row: dict[str, Any]) -> str:
        return policy._rehearsal_attempt(row, self.api, row["referenced_workflows"][0]["sha"])

    def edge(self, row: dict[str, Any], index: int) -> list[Any]:
        return [row["id"], index, row["event"], row["created_at"], self.attempt(row)]

    def schedule(self, row: dict[str, Any], job: int) -> dict[str, Any]:
        created, updated = core.utc(row["created_at"]), core.utc(row["updated_at"])
        return {
            "run": row["id"],
            "ordinal": row["run_number"],
            "job": job,
            "suite": row["check_suite_id"],
            "actor": row["actor"]["id"],
            "triggering_actor": row["triggering_actor"]["id"],
            "created_at": row["created_at"],
            "executed_at": self.stamp(created + timedelta(seconds=1)),
            "completed_at": row["updated_at"],
            "terminal_read_at": self.stamp(updated + timedelta(seconds=1)),
            "evidence": "a" * 64,
        }

    def checkpoint(self, row: dict[str, Any]) -> recovery.NativeObservationCheckpoint:
        attempt, publisher = policy._checkpoint_publisher(row, self.api, self.reader)
        updated = core.utc(row["updated_at"])
        return recovery.NativeObservationCheckpoint(
            row["id"],
            row["run_number"],
            self.f,
            self.reader,
            attempt,
            core.utc(row["created_at"]) + timedelta(seconds=1),
            updated + timedelta(seconds=5),
            updated + timedelta(seconds=10),
            "b" * 64,
            publisher,
        )

    def bind(self) -> policy.PolicyApproval:
        scope = (
            "historical-pending-replacement-v1",
            1318220645,
            "renovate/cargo-lock-file-maintenance",
            406525455,
            ".github/workflows/dependency-eligibility.yml",
            self.f,
            self.reader,
            self.record["consumer"],
            self.record["starts"],
            {key: value for key, value in self.pre.items() if key != "callback"},
            {key: value for key, value in self.scope.items() if key != "scope"},
        )
        self.scope["scope"] = hashlib.sha256(fixture.encoded(scope)).hexdigest()
        return self.fixture.install_activation(retained=False)

    def visit(
        self,
        include: list[dict[str, Any]] | None = None,
        *,
        approval: policy.PolicyApproval | None = None,
        checkpoint: recovery.NativeObservationCheckpoint | None = None,
        slots: frozenset[str] = frozenset({"gap:578", "pending:578:1"}),
    ) -> str:
        if approval is None:
            approval = self.bind()
        include = [] if include is None else include
        self.fixture.pages([*include, self.fixture.live(fx.P, 100 + len(include))])
        selected = policy.read_native_policy(self.api, base=fx.P, approval=approval)
        _, digest = policy.read_provider_history(
            self.api,
            selected,
            self.fixture.sample.stock,
            self.fixture.sample.opening,
            current_run_id=fx.C,
            protected_bases=(fx.P,),
            original_failures=fx.FAILURES,
            recorded_slots=slots,
            observation_checkpoint=self.rtc if checkpoint is None else checkpoint,
        )
        return digest

    def test_two_historical_sources_live_checkpoint_and_inherited_slots_at_stock_price(
        self,
    ) -> None:
        before = self.api.requests
        checked = self.visit()
        self.assertEqual(self.api.requests - before, 16)
        self.assertEqual(self.visit(), checked)
        self.assertFalse(any("578" in call or "577" in call for call in self.fixture.wire_calls))
        with self.assertRaisesRegex(policy.Refused, "fresh unresolved slots"):
            self.visit(slots=frozenset({"pending:578:2"}))

    def test_ordinary_history_accepts_historical_witness_on_staged_inactive_writer(self) -> None:
        registration = self.bind()
        staged = policy._STAGED_RETAINED_POLICY_PATH
        object_id = core._git_blob_id(b"dormant retained policy fixture")
        for caller, parent in ((fx.A, self.f), (fx.TRANSIENT, fx.A), (fx.P, fx.TRANSIENT)):
            tree = self.fixture.r[f"git/commits/{caller}"]["tree"]["sha"]
            rows = self.fixture.r[f"git/trees/{tree}?recursive=1"]["tree"]
            self.fixture.set_revision(
                caller,
                parent,
                [*rows, {"path": staged, "type": "blob", "mode": "100644", "sha": object_id}],
            )

        before = self.api.requests
        self.assertEqual(len(self.visit(approval=registration)), 64)
        self.assertEqual(self.api.requests - before, 16)
        self.assertNotIn(f"git/blobs/{object_id}", self.fixture.wire_calls)
        with self.assertRaisesRegex(policy.Refused, "fresh unresolved slots"):
            self.visit(approval=registration, slots=frozenset({"pending:578:2"}))

    def test_distinct_later_same_caller_checkpoint(self) -> None:
        later = self.row(
            581, 100, self.f, self.reader, core.utc(self.after["updated_at"]) + timedelta(seconds=5)
        )
        rtc = self.checkpoint(later)
        checked = self.visit([later], checkpoint=rtc)
        self.assertEqual(self.visit([later], checkpoint=rtc), checked)
        with self.assertRaisesRegex(policy.Refused, "later rehearsal witness"):
            self.visit([later | {"head_sha": self.cancelled}], checkpoint=rtc)
        with self.assertRaisesRegex(policy.Refused, "live publisher"):
            self.visit(
                [
                    later
                    | {
                        "run_started_at": self.stamp(
                            core.utc(later["created_at"]) + timedelta(seconds=1)
                        )
                    }
                ],
                checkpoint=rtc,
            )

    def test_later_schedule_keeps_exact_registration_publisher_and_job(self) -> None:
        self.anchor["event"] = "workflow_run"
        with self.assertRaisesRegex(policy.Refused, "scheduled anchor"):
            self.visit()
        self.anchor["event"] = "schedule"
        self.anchor["run_started_at"] = self.anchor["updated_at"]
        with self.assertRaisesRegex(policy.Refused, "live publisher"):
            self.visit()
        self.anchor["run_started_at"] = self.anchor["created_at"]
        self.scope["after"]["job"] = self.scope["job"]
        with self.assertRaisesRegex(policy.Refused, "distinct exact live anchor"):
            self.visit()

    def test_bridge_role_and_terminal_bounds_refuse_with_model_approval(self) -> None:
        for path, key, wrong, message in (
            (self.scope["before"], "ordinal", 98, "ordered earlier schedule"),
            (self.scope["replacement"], "suite", 99, "cancelled attempt disagrees"),
            (
                self.scope["replacement"],
                "updated_at",
                self.scope["replaced_at"],
                "cancelled attempt disagrees",
            ),
            (self.scope, "terminal_read_at", self.r["created_at"], "terminal bounds"),
            (self.scope, "replaced_at", self.scope["after"]["executed_at"], "terminal bounds"),
            (self.scope["source_chain"][1], "parent", "4" * 40, "missing or repeated first parent"),
            (
                self.scope["source_chain"][0],
                "denial_evidence",
                "f" * 64,
                "exact independent source review",
            ),
            (self.scope["source_chain"][-1], "caller_blob", "f" * 40, "exact inactive caller"),
        ):
            with self.subTest(key=key):
                before = path[key]
                path[key] = wrong
                with self.assertRaisesRegex(policy.Refused, message):
                    self.visit()
                path[key] = before
        self.pre["bridge"]["rows"].pop()
        with self.assertRaisesRegex(policy.Refused, "bridge is incomplete"):
            self.visit()

    def test_stale_independent_approval_and_wrong_checkpoint_refuse(self) -> None:
        approval = self.bind()
        exact_record = deepcopy(self.record)
        self.scope["source_chain"][0]["verification"] = "f" * 64
        with self.assertRaisesRegex(policy.Refused, "independently approved scope"):
            self.bind()
            self.visit(approval=approval)
        self.record.clear()
        self.record.update(exact_record)
        self.pre, self.scope = (
            self.record["preactivation"],
            self.record["preactivation"]["callback"],
        )
        for rtc in (
            replace(self.rtc, publisher_digest=None),
            replace(self.rtc, caller=self.cancelled),
            replace(self.rtc, observed_at=core.utc(self.after["created_at"])),
        ):
            with self.subTest(rtc=rtc), self.assertRaises(policy.Refused):
                self.visit(checkpoint=rtc)
        self.record["consumer"]["first_ordinal"] = 1769 + 602
        with self.assertRaisesRegex(policy.Refused, "unbounded"):
            self.visit()

    def test_existing_byte_ceiling_refuses_before_parsing(self) -> None:
        self.assertRaisesRegex(
            policy.Refused, "record size", policy._decode, b" " * (policy.MAX_RECORD + 1)
        )

    def test_existing_same_caller_callback_keeps_cancelled_anchor_and_exact_roles(self) -> None:
        start = core.utc(self.anchor["created_at"])
        self.enterContext(patch.object(policy, "_PREACTIVATION_CHECKPOINT_ORDINAL", 97))
        before = self.row(577, 98, self.f, self.reader, start - timedelta(minutes=5))
        after = self.row(581, 100, self.f, self.reader, start + timedelta(minutes=3))
        self.anchor.update(event="workflow_run", conclusion="cancelled")
        self.rtc = replace(self.checkpoint(after), publisher_digest=None)
        self.pre.update(
            attempt_digest=self.attempt(self.anchor),
            bridge={
                "manifest_sha256": self.manifest,
                "sources": [
                    {
                        "caller": self.f,
                        "reader": self.reader,
                        "denial_scope": policy._PREACTIVATION_DENY,
                        "denial_evidence": self.denials["current"],
                    }
                ],
                "rows": [self.edge(before, 0)],
            },
            callback={
                "kind": "same-group-pending-replacement-v2",
                "group": "dependency-eligibility-strukturpiloten/boxferry",
                "job": 732,
                "pending_at": self.stamp(start + timedelta(seconds=2)),
                "replaced_at": self.stamp(start + timedelta(minutes=1)),
                "terminal_read_at": self.stamp(start + timedelta(minutes=3)),
                "pending_evidence": "4" * 64,
                "replacement_evidence": "5" * 64,
                "before": self.schedule(before, 731),
                "after": self.schedule(after, 733),
                "checkpoint": self.rtc.commitment,
            },
        )
        self.scope = self.pre["callback"]
        approval = self.fixture.install_activation(retained=False)
        self.visit([after], approval=approval, slots=frozenset({"gap:580"}))
        self.pre["bridge"]["rows"][0][4] = "f" * 64
        approval = self.fixture.install_activation(retained=False)
        with self.assertRaisesRegex(policy.Refused, "preceding schedule disagrees"):
            self.visit([after], approval=approval, slots=frozenset({"gap:580"}))
