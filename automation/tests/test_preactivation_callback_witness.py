"""Registered offline qualification of a callback and its one rooted checkpoint."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest
from datetime import timedelta
from typing import Any

import test_native_observation_continuation as restoration
import test_native_ordinary_pressure as ordinary
import test_native_retained_service as retained
from native_cross_route_fixture import approved_files, encode
from native_retry_fixtures import enroll_rehearsal

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_native_retained_policy
from boxferry_ci import retry_native_policy as policy

ROOT = ordinary.OBSERVATION_ROOT


def evidence(name: str) -> str:
    return hashlib.sha256(f"counterfactual {name}".encode()).hexdigest()


def wire_bytes(value: bytes) -> dict[str, Any]:
    return {
        "type": "file",
        "sha": core._git_blob_id(value),
        "size": len(value),
        "encoding": "base64",
        "content": base64.b64encode(value).decode(),
    }


def content(rows: dict[str, Any], path: str, base: str) -> dict[str, Any]:
    endpoint = rows.get(f"contents/{path}?ref={base}")
    if endpoint is None:
        tree = rows[f"git/trees/{base}?recursive=1"]["tree"]
        sha = next(row["sha"] for row in tree if row["path"] == path)
        endpoint = rows[f"git/blobs/{sha}"]
    return json.loads(base64.b64decode(endpoint["content"]))


def scheduled(row: dict[str, Any], *, job: int, elapsed: float) -> dict[str, Any]:
    ended = core.utc(row["updated_at"])
    return {
        "run": row["id"],
        "ordinal": row["run_number"],
        "job": job,
        "suite": row["check_suite_id"],
        "actor": row["actor"]["id"],
        "triggering_actor": row["triggering_actor"]["id"],
        "created_at": policy._utc_key(core.utc(row["created_at"])),
        "executed_at": policy._utc_key(core.utc(row["created_at"]) + timedelta(seconds=elapsed)),
        "completed_at": policy._utc_key(ended),
        "terminal_read_at": policy._utc_key(ended + timedelta(milliseconds=100)),
        "evidence": evidence("reviewed shared execution and source evidence"),
    }


def normalize(row: dict[str, Any]) -> dict[str, Any]:
    return {**row, **{k: policy._utc_key(core.utc(row[k])) for k in ("created_at", "updated_at")}}


def rebind(
    rows: dict[str, Any],
    base: str,
    anchor: dict[str, Any],
    publisher: dict[str, Any],
    archive: bytes,
    *,
    retained_mode: bool,
    mutate: str = "",
) -> str:
    common = content(rows, policy.PATH, base)
    epoch = common["epoch"]
    root = content(rows, ROOT, base)
    api = core.GitHub(policy.REPO, "offline-digest-only")
    reader = common["reader"]
    anchor = normalize(anchor)
    publisher = normalize(publisher)
    created = core.utc(anchor["created_at"])
    ended = core.utc(anchor["updated_at"])
    before = anchor | {
        "id": policy._PREACTIVATION_CHECKPOINT_RUN + 5,
        "run_number": anchor["run_number"] - 1,
        "check_suite_id": anchor["check_suite_id"] - 1,
        "event": "schedule",
        "conclusion": "success",
        "created_at": policy._utc_key(created - timedelta(seconds=15)),
        "updated_at": policy._utc_key(created - timedelta(seconds=2)),
        "pull_requests": [],
    }
    bridge = {
        "manifest_sha256": evidence("complete bridge"),
        "sources": [
            {
                "caller": common["route_baseline"],
                "reader": reader,
                "denial_scope": policy._PREACTIVATION_DENY,
                "denial_evidence": evidence("universal denial"),
            }
        ],
        "rows": [
            [
                before["id"],
                0,
                "schedule",
                before["created_at"],
                policy._rehearsal_attempt(before, api, reader),
            ]
        ],
    }
    enroll_rehearsal(common, anchor, bridge=bridge)
    pin = root["checkpoint"]
    state = core.decode_artifact(archive)
    assert state is not None
    assert pin["archive"] == hashlib.sha256(archive).hexdigest()
    pin.update(
        observed_at=policy._utc_key(core.utc(state["observed_at"])),
        acquired_at=policy._utc_key(
            core.utc(publisher["updated_at"]) + timedelta(milliseconds=500)
        ),
        reviewed_at=policy._utc_key(
            core.utc(publisher["updated_at"]) + timedelta(milliseconds=750)
        ),
        attempt_digest=policy._rehearsal_attempt(publisher, api, reader),
    )
    root["checkpoint"] = pin
    shared = evidence("reviewed shared execution and source evidence")
    callback = {
        "kind": policy._CALLBACK_KIND,
        "group": policy._CALLBACK_GROUP,
        "job": 21001,
        "pending_at": policy._utc_key(created + timedelta(seconds=1)),
        "replaced_at": policy._utc_key(ended - timedelta(milliseconds=250)),
        "terminal_read_at": policy._utc_key(ended + timedelta(milliseconds=100)),
        "pending_evidence": shared,
        "replacement_evidence": shared,
        "before": scheduled(before, job=21000, elapsed=2),
        "after": scheduled(publisher, job=1253, elapsed=0.25),
        "checkpoint": policy._digest((pin, root["custody"])),
    }
    if mutate == "job":
        callback["before"]["job"] = callback["job"]
    elif mutate == "earlier-completion":
        callback["before"]["completed_at"] = policy._utc_key(created - timedelta(seconds=1))
        callback["before"]["terminal_read_at"] = policy._utc_key(
            created - timedelta(milliseconds=500)
        )
    elif mutate == "evidence":
        callback["after"].pop("evidence")
    elif mutate == "state-clock":
        pin["observed_at"] = policy._utc_key(
            core.utc(pin["observed_at"]) + timedelta(milliseconds=250)
        )
        callback["checkpoint"] = policy._digest((pin, root["custody"]))
    elif mutate == "after-clock":
        callback["after"]["executed_at"] = policy._utc_key(ended - timedelta(seconds=1))
    elif mutate == "warm-state-clock":
        pin["observed_at"] = policy._utc_key(
            core.utc(publisher["updated_at"]) + timedelta(milliseconds=250)
        )
        callback["checkpoint"] = policy._digest((pin, root["custody"]))
    elif mutate == "review-before-evidence":
        pin["reviewed_at"] = policy._utc_key(core.utc(publisher["updated_at"]))
        callback["checkpoint"] = policy._digest((pin, root["custody"]))
    elif mutate == "custody":
        root["custody"] = evidence("another custody")
    elif mutate == "archive":
        pin["archive"] = evidence("different archive")
    common["preactivation"]["callback"] = callback
    other = content(rows, retry_native_retained_policy.POLICY_PATH, base) if retained_mode else None
    files = approved_files(
        common,
        epoch,
        ordinary_protection=common["protection"],
        retained_policy=other,
        retained_protection=None if other is None else other["protection"],
    )
    root["approval"] = core._git_blob_id(files[policy._APPROVAL_PATH])
    files[ROOT] = encode(root)
    base_tree = rows[f"git/trees/{base}?recursive=1"]["tree"]
    names = {path: wire_bytes(raw) for path, raw in files.items()}
    old_ids = {row["path"]: row["sha"] for row in base_tree if row["path"] in files}
    for path, row in list(rows.items()):
        if path.startswith("git/trees/") and isinstance(row, dict):
            for entry in row["tree"]:
                name = entry["path"]
                if name in old_ids and entry["sha"] == old_ids[name]:
                    entry["sha"] = names[name]["sha"]
        if path.startswith("contents/"):
            name = path.removeprefix("contents/").split("?ref=")[0]
            if name in names:
                rows[path] = names[name]
    for row in names.values():
        rows[f"git/blobs/{row['sha']}"] = row
    return hashlib.sha256(files[ROOT]).hexdigest()


def change_root(rows: dict[str, Any], head: str) -> None:
    signed = rows[f"git/commits/{head}"]["tree"]["sha"]
    tree = rows[f"git/trees/{signed}?recursive=1"]
    (entry,) = [row for row in tree["tree"] if row["path"] == ROOT]
    tree["tree"].remove(entry)


def registered_ordinary(
    case: ordinary.OrdinaryPressureTests, mutate: str = ""
) -> tuple[dict[str, Any], int]:
    case.prepare_pressure()
    case.install_observation_root()
    lane = case.lane
    anchor = lane.wire.runs[ordinary.scheduled.fixture.REHEARSAL]
    root = content(lane.rows, ROOT, ordinary.scheduled.BASE)
    run = root["checkpoint"]["run"]
    publisher = lane.wire.runs[run]
    for row in lane.wire.runs.values():
        row["run_number"] += 1
        exact = lane.rows[f"actions/runs/{row['id']}/attempts/1"]
        exact["run_number"] = row["run_number"]
    anchor["event"] = "workflow_run"
    publisher["event"] = "schedule"
    for row in (anchor, publisher):
        lane.rows[f"actions/runs/{row['id']}/attempts/1"]["event"] = row["event"]
    # Rebuild the protected root with the same archive and its new stock ordinal.
    root["checkpoint"]["ordinal"] = publisher["run_number"]
    lane.rows[f"contents/{ROOT}?ref={ordinary.scheduled.BASE}"] = wire_bytes(encode(root))
    # Keep the existing tree entry until rebind replaces the root and approval together.
    marker = rebind(
        lane.rows,
        ordinary.scheduled.BASE,
        anchor,
        publisher,
        lane.wire.archives[run + 10000],
        retained_mode=False,
        mutate=mutate,
    )
    case.continuation_state[core.NATIVE_OBSERVATION_ROOT] = marker
    case.publish_snapshot(ordinary.CONTINUING, case.continuation_state)
    if mutate == "attempt":
        anchor["run_attempt"] = 2
    elif mutate == "root":
        change_root(lane.rows, ordinary.LANDING)
    case.publish_writer_pages()
    return lane.visit(run_id=ordinary.CURRENT)


def registered_retained(case: retained.RetainedServiceTests, mutate: str = "") -> dict[str, Any]:
    case.prior_topic_charge()
    case.extend_host_writer_window()
    _, checkpoint = case.pin_pressure_observation()
    anchor = case.actors[retained.REHEARSAL]
    publisher = case.actors[checkpoint]
    case.first_active_ordinal += 1
    for row in case.actors.values():
        row["run_number"] += 1
        exact = case.rows.get(f"actions/runs/{row['id']}/attempts/1")
        if exact is not None:
            exact["run_number"] = row["run_number"]
    anchor["event"] = "workflow_run"
    publisher["event"] = "schedule"
    for row in (anchor, publisher):
        for suffix in ("", "/attempts/1"):
            case.rows[f"actions/runs/{row['id']}{suffix}"]["event"] = row["event"]
    case.completed[checkpoint].update(event="schedule", run_number=publisher["run_number"])
    root = content(case.rows, ROOT, retained.B)
    root["checkpoint"]["ordinal"] = publisher["run_number"]
    case.rows[f"contents/{ROOT}?ref={retained.B}"] = wire_bytes(encode(root))
    marker = rebind(
        case.rows,
        retained.B,
        anchor,
        publisher,
        case.provider.archives[checkpoint + 10000],
        retained_mode=True,
        mutate=mutate,
    )
    tree = case.rows[f"git/trees/{retained.B}?recursive=1"]["tree"]
    paths = {ROOT, policy.PATH, policy._APPROVAL_PATH, retry_native_retained_policy.POLICY_PATH}
    for entry in tree:
        if entry["path"] in paths:
            raw = base64.b64decode(case.rows[f"git/blobs/{entry['sha']}"]["content"])
            case.fixture.blob(raw)
            case.provider.blob_bodies[entry["sha"]] = raw
    if mutate == "attempt":
        anchor["run_attempt"] = 2
    elif mutate == "root":
        change_root(case.rows, retained.scheduler.P)
    case.install_full_success_window(observation_root=marker)
    if mutate:
        return case.invoke(retained.S)
    case.through_r()
    return case.invoke(retained.W)


class CallbackWitnessTests(unittest.TestCase):
    def test_registered_retained_reuses_the_restored_publisher(self) -> None:
        case = retained.RetainedServiceTests(
            "test_host_pressure_restored_two_slots_with_sticky_observations"
        )
        self.addCleanup(case.doCleanups)
        case.setUp()
        result = registered_retained(case)
        case.trace()
        self.assertEqual(case.effects, [case.birth.run], result["infrastructure_errors"])
        self.assertEqual(case.traces[retained.W]["quote"], 467)

    def test_registered_retained_rejects_another_reviewed_checkpoint(self) -> None:
        case = retained.RetainedServiceTests(
            "test_host_pressure_restored_two_slots_with_sticky_observations"
        )
        self.addCleanup(case.doCleanups)
        case.setUp()
        result = registered_retained(case, "custody")
        self.assertEqual(case.effects, [], result)
        self.assertTrue(
            any(
                "does not bind the authenticated observation checkpoint" in error
                for error in result["infrastructure_errors"]
            ),
            result["infrastructure_errors"],
        )

    def test_cold_restoration_checks_state_archive_and_review_before_adoption(self) -> None:
        for mutation in ("exact", "archive", "state-clock", "review-after-adoption"):
            with self.subTest(mutation=mutation):
                case = restoration.ObservationContinuationTests()
                try:
                    case.setUp()
                    pin = case.root["checkpoint"]
                    published = case.wire.runs[pin["run"]]
                    terminal = core.utc(published["updated_at"])
                    state = core.decode_artifact(case.wire.archives[pin["run"] + 10000])
                    assert state is not None
                    pin.update(
                        attempt_digest=policy._rehearsal_attempt(
                            normalize(published), case.api, pin["reader"]
                        ),
                        observed_at=policy._utc_key(core.utc(state["observed_at"])),
                        acquired_at=policy._utc_key(terminal + timedelta(minutes=1)),
                        reviewed_at=policy._utc_key(terminal + timedelta(minutes=2)),
                    )
                    if mutation == "state-clock":
                        pin["observed_at"] = policy._utc_key(
                            core.utc(pin["observed_at"]) + timedelta(seconds=1)
                        )
                    elif mutation == "archive":
                        pin["archive"] = evidence("different archive")
                    elif mutation == "review-after-adoption":
                        pin["reviewed_at"] = policy._utc_key(terminal + timedelta(hours=1))
                    case.install_root()
                    if mutation == "exact":
                        context = case.restore()
                        proof = recovery.native_observation_proof(
                            case.api, context, restoration.CALLER, restoration.READER
                        )
                        assert proof is not None and proof.checkpoint is not None
                        self.assertEqual(
                            proof.checkpoint.commitment, policy._digest((pin, case.root["custody"]))
                        )
                        self.assertEqual(case.wire.redirects, 1)
                    else:
                        with self.assertRaisesRegex(
                            (core.EligibilityError, recovery.RecoveryRefused),
                            "digest|custody chronology",
                        ):
                            case.restore()
                finally:
                    case.doCleanups()

    def test_registered_provider_and_approval_controls(self) -> None:
        for route in ("ordinary", "retained"):
            clock_control = (
                ("warm-state-clock", "unsupported state and custody")
                if route == "ordinary"
                else ("state-clock", "observation")
            )
            for mutation, message in (
                ("job", "jobs must be distinct"),
                ("earlier-completion", "preceding schedule disagrees"),
                ("evidence", "noncanonical policy row"),
                ("archive", "observation"),
                ("root", "changed"),
                clock_control,
                ("review-before-evidence", "authenticated observation checkpoint"),
                ("after-clock", "unsupported execution or terminal chronology"),
                ("attempt", "closed rehearsal source"),
            ):
                with self.subTest(route=route, mutation=mutation):
                    if route == "ordinary":
                        lane = ordinary.OrdinaryPressureTests()
                        try:
                            result, _ = registered_ordinary(lane, mutation)
                            self.assertEqual(
                                (lane.lane.dispatches, lane.lane.effects), (0, 0), result
                            )
                        finally:
                            lane.doCleanups()
                    else:
                        service = retained.RetainedServiceTests(
                            "test_host_pressure_restored_two_slots_with_sticky_observations"
                        )
                        try:
                            service.setUp()
                            result = registered_retained(service, mutation)
                            self.assertEqual(service.effects, [], result)
                        finally:
                            service.doCleanups()
                    self.assertTrue(
                        any(message in error for error in result["infrastructure_errors"]),
                        result["infrastructure_errors"],
                    )

    def test_registered_ordinary_reuses_the_restored_publisher(self) -> None:
        case = ordinary.OrdinaryPressureTests()
        self.addCleanup(case.doCleanups)
        result, paid = registered_ordinary(case)
        case.log_visit(result, paid)
        self.assertEqual(
            (case.lane.dispatches, case.lane.effects), (1, 1), result["infrastructure_errors"]
        )
        self.assertEqual(paid, 416)
        self.assertEqual(case.lane.quotes[0]["paid"] + case.lane.quotes[0]["reserve"], 422)

    def test_registered_ordinary_rejects_another_reviewed_checkpoint(self) -> None:
        case = ordinary.OrdinaryPressureTests()
        self.addCleanup(case.doCleanups)
        result, _ = registered_ordinary(case, "custody")
        self.assertEqual((case.lane.dispatches, case.lane.effects), (0, 0), result)
        self.assertTrue(
            any(
                "does not bind the authenticated observation checkpoint" in error
                for error in result["infrastructure_errors"]
            ),
            result["infrastructure_errors"],
        )


if __name__ == "__main__":
    unittest.main()
