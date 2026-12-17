"""One original/current recovery lifecycle through the actual serialized service."""

from __future__ import annotations

import hashlib
import json
import unittest
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import test_recovery as authored
import test_retry_cutover as cutover_fixture
from test_dependencies import cargo_metadata, cargo_record
from test_eligibility import install_ordinary_provider

from boxferry_ci import dependencies, queue_tree, recovery, retry_cutover, retry_evidence
from boxferry_ci import eligibility as core

P, B, H, OLD_MERGE, N, C = (
    authored.P,
    authored.B,
    authored.H,
    authored.OLD_MERGE,
    authored.N,
    authored.C,
)
NOW, REPOSITORY = authored.NOW, authored.REPOSITORY
OTHER_SOURCE = "7" * 40
OTHER_PR = "8" * 40
OTHER_QUEUE = "9" * 40
FRESH_QUEUE = "6" * 40
DISPATCH = ("actions/runs/50/rerun-failed-jobs", {})
LIBRARY_VERSION = "1.0.228"


class OriginalRecoveryFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lane = cutover_fixture.CutoverTests()
        self.lane.setUp()
        self.api = self.lane.api
        self.post = self.api.post
        self.queue_proofs: list[tuple[str, str, str, str]] = []
        self.wire_effects: list[tuple[str, dict[str, object]]] = []
        self.evaluations: list[tuple[str, str, bool, str]] = []
        self.ambiguous = False
        bindings = self.enterContext(ExitStack())
        bindings.enter_context(patch.object(self.api, "post", side_effect=self.inert_post))
        bindings.enter_context(
            patch.object(dependencies, "fetch_metadata", side_effect=self.registry)
        )
        bindings.enter_context(
            patch.object(queue_tree, "verify_queue_tree", side_effect=self.queue_transport)
        )

        # Serve the current fixture's actual canonical source closure from the
        # inert provider. The real closure reads and checks every blob.
        root = Path(__file__).resolve().parents[2]
        family = set(recovery.READER_CLOSURE) | retry_cutover.WRITER_FILES
        family.update(
            path.relative_to(root).as_posix()
            for path in (root / "automation/src/boxferry_ci").glob("*.py")
        )
        canonical = {path: (root / path).read_bytes() for path in family}
        prefix = "/repos/Strukturpiloten/boxferry/"
        self.api.files(C, canonical)
        self.api.responses[f"{prefix}git/trees/{C}?recursive=1"] = self.api.responses[
            f"git/trees/{C}?recursive=1"
        ]
        for path in canonical:
            route = f"contents/{path}?ref={C}"
            self.api.responses[prefix + route] = self.api.responses[route]

    def inert_post(self, path: str, data: dict[str, object]) -> object:
        if path.startswith("statuses/"):
            return self.post(path, data)
        self.assertEqual((path, data), DISPATCH)
        receipts: list[core.VerifiedCandidateReceipt] = []
        with (
            patch.object(core, "build_opener", return_value=self.api),
            patch.object(core, "datetime", wraps=datetime) as wall_clock,
        ):
            wall_clock.now.return_value = self.api.status_clock
            waited = core.wait_for_candidate(
                self.client(),
                OLD_MERGE,
                C,
                1,
                expected_base_sha=P,
                ordinary_context=core.ordinary_status_name(C, 17),
                observe=receipts.append,
            )
        self.assertEqual(
            (waited["candidate_sha"], waited["base_sha"], waited["status"]), (OLD_MERGE, P, "pass")
        )
        (receipt,) = receipts
        self.assertEqual((receipt.run_id, receipt.run_attempt), (2003, 1))
        self.assertEqual(receipt.report["evidence_kind"], recovery.HISTORICAL_REPORT)
        self.wire_effects.append((path, data))
        if self.ambiguous:
            raise core.EligibilityError("fixture response lost after original retry request")
        # No fake second workflow or attempt is created here.
        return None

    def registry(self, url: str, headers: object = None) -> bytes:
        self.assertEqual(url, f"https://crates.io/api/v1/crates/serde/{LIBRARY_VERSION}")
        self.assertIsNone(headers)
        return cargo_metadata("serde", LIBRARY_VERSION, NOW.isoformat())

    def queue_transport(
        self, repository: str, base: str, source: str, head: str, *, deadline: float
    ) -> None:
        # Only the Git acquisition boundary is modeled for queue proof.
        self.assertEqual(repository, REPOSITORY)
        self.assertEqual(base, B)
        self.assertEqual({OTHER_QUEUE: OTHER_SOURCE, FRESH_QUEUE: H}[head], source)
        parents = self.api.get(f"git/commits/{head}")["parents"]
        self.assertEqual([parent["sha"] for parent in parents], [base, source])
        self.assertGreater(deadline, 0)
        self.queue_proofs.append((repository, base, source, head))

    def configure(self, *, enabled: bool = True) -> None:
        if enabled:
            # Exercise the actual protected record, exact bootstrap archive,
            # and fresh contiguous writer interval, all with inert responses.
            self.lane.enable()
        original = authored.RecoveryTests()
        original.setUp()
        self.original = original.original
        self.original["created_at"] = NOW.isoformat()
        install_ordinary_provider(original.api, self.original, authored.HISTORICAL)
        original.api.responses["rules/branches/main?per_page=100&page=1"] = original.rules
        for key, value in original.api.responses.items():
            if key.startswith(("actions/", "check-runs/", "rulesets/", "rules/branches/")):
                self.api.responses[key] = value
        self.api.archives.update(original.api.archives)
        self.api.responses[f"compare/{P}...main"] = {"status": "ahead"}
        self.api.responses[f"compare/{P}...{B}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": P},
        }
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
            "workflow_runs": [self.original],
        }
        record_path = f"contents/{retry_cutover.PATH}?ref={B}"
        # This is the same normalized reviewed writer at P, OLD_MERGE, B and N. The
        # approval of the fixture's consumer CI catalog is constructed before
        # any protected recovery visit, just as in the authored cutover tests.
        locked = self.consumer_files(new=False)
        new = self.consumer_files(new=True)
        for head in (P, B):
            self.api.files(head, locked)
        for head in (OLD_MERGE, H, N, OTHER_PR, OTHER_QUEUE, FRESH_QUEUE):
            self.api.files(head, new)
        self.api.files("main", locked)
        if enabled:
            raw = core.file_bytes(self.api, retry_cutover.PATH, B)
            assert raw is not None
            record = json.loads(raw)
            normalized = retry_cutover.normalized_caller(self.lane.caller(C), C)
            catalog = retry_cutover.workflow_catalog(self.api, B, normalized)
            record["workflow_catalogs"].append(catalog)
            admitted = {**locked, retry_cutover.PATH: json.dumps(record).encode()}
            self.api.files(B, admitted)
            self.api.files(P, admitted)
        else:
            self.assertNotIn(record_path, self.api.responses)

        for base, source, head in (
            (P, H, OLD_MERGE),
            (B, H, N),
            (B, OTHER_SOURCE, OTHER_PR),
            (B, OTHER_SOURCE, OTHER_QUEUE),
            (B, H, FRESH_QUEUE),
        ):
            self.api.responses[f"git/commits/{head}"] = {
                "sha": head,
                "parents": [{"sha": base}, {"sha": source}],
            }
            for ancestor in (base, source):
                self.api.responses[f"compare/{ancestor}...{head}"] = {
                    "status": "ahead",
                    "merge_base_commit": {"sha": ancestor},
                }
            self.api.responses[f"compare/{base}...{head}?per_page=100"] = {
                "merge_base_commit": {"sha": base},
                "files": [{"filename": "Cargo.lock"}],
            }
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={OTHER_SOURCE}&per_page=20"] = {
            "workflow_runs": [],
        }
        pr = self.lane.seed_scheduled_pr()
        pr["merge_commit_sha"] = N
        self.primary = pr
        self.other = deepcopy(pr)
        self.other.update(number=18, user={"login": "fixture-user", "type": "User"})
        self.other["head"]["sha"] = OTHER_SOURCE
        self.other["merge_commit_sha"] = OTHER_PR
        self.api.responses["pulls/18"] = self.other
        self.api.responses[cutover_fixture.PR_LIST] = []
        self.install_original_waiting_report()
        if enabled:
            self.lane.visit(2)

    def consumer_files(self, *, new: bool) -> dict[str, bytes]:
        version = LIBRARY_VERSION if new else "1.0.219"
        return {
            ".github/workflows/ci.yml": authored.CALLER,
            core.WORKFLOW_PATH: self.lane.caller(C),
            ".github/automation.json": json.dumps(
                {
                    "schema": 1,
                    "interface": 1,
                    "repository": "Strukturpiloten/boxferry",
                    "revision": C,
                    "policy": "scripts/validation-policy.json",
                }
            ).encode(),
            "scripts/validation-policy.json": b'{"schema": 1}',
            "Cargo.toml": b'[workspace.dependencies]\nserde = "1.0"\n',
            "Cargo.lock": ("version = 4\n" + cargo_record("serde", version)).encode(),
        }

    def client(self) -> core.GitHub:
        return core.GitHub(REPOSITORY, "inert-fixture-token")

    def install_original_waiting_report(self) -> None:
        args = (self.client(), authored.HISTORICAL, {"schema_version": 1, "first_seen": {}})
        at_hold = NOW + timedelta(minutes=2)
        at_boundary = NOW + timedelta(hours=72)
        lock_route = f"contents/Cargo.lock?ref={OLD_MERGE}"
        locked = deepcopy(self.api.responses[lock_route])
        with patch.object(core, "build_opener", return_value=self.api):
            waiting = core.evaluate(*args, at_hold)
            just_before = core.evaluate(*args, at_boundary - timedelta(seconds=1), historical=True)
            mature = core.evaluate(*args, at_boundary, historical=True)
        self.assertTrue(retry_evidence.age_only(waiting, at_hold))
        self.assertEqual(core.utc(waiting["retry_at"]), at_boundary)
        self.assertEqual((just_before["status"], mature["status"]), ("waiting", "pass"))
        self.assertEqual(core.utc(just_before["retry_at"]), at_boundary)
        self.assertEqual(self.api.responses[lock_route], locked)
        self.assertEqual(
            [(row["name"], row["version"]) for row in mature["results"]],
            [("serde", LIBRARY_VERSION)],
        )
        state = waiting.pop("state")
        # Replace the authored provider helper's hold payload with the exact
        # report emitted by the policy evaluator above. Retain the original
        # attempt, waiter and Required CI provenance and bind the actual digest.
        run_id, artifact_id = 1000050, 2000050
        archive = core.decode_artifact(self.api.archives[artifact_id])
        archive.update(reports={OLD_MERGE: waiting}, dependency_state=state)
        raw = authored.archive(archive, core.STATE_FILE)
        self.api.archives[artifact_id] = raw
        (row,) = self.api.responses[f"actions/runs/{run_id}/artifacts?per_page=100"]["artifacts"]
        row.update(size_in_bytes=len(raw), digest=f"sha256:{hashlib.sha256(raw).hexdigest()}")
        jobs = self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"]
        (job,) = (job for job in jobs if job["name"] == retry_evidence.AGE_JOB)
        route = f"actions/jobs/{job['id']}/steps/12/logs"
        stamp, marker = self.api.responses[route].split(retry_evidence.HOLD_MARKER.encode(), 1)
        value = json.loads(marker)
        value["digest"] = retry_evidence.report_digest(waiting)
        self.api.responses[route] = (
            stamp + retry_evidence.HOLD_MARKER.encode() + json.dumps(value).encode() + b"\n"
        )
        with patch.object(core, "build_opener", return_value=self.api):
            retry_evidence.prove_age_failure(
                self.client(), self.original, authored.HISTORICAL, jobs, C
            )

    def visit_pr(self, sequence: int, pr: dict[str, Any]) -> dict[str, Any]:
        self.api.responses[cutover_fixture.PR_LIST] = [pr]
        self.api.responses[cutover_fixture.QUEUE_RUNS] = {"workflow_runs": []}
        self.api.queue_nodes = None
        return self.lane.visit(sequence, mature=True)

    def visit_queue(self, sequence: int, head: str, source: str, number: int) -> dict[str, Any]:
        self.api.responses[cutover_fixture.PR_LIST] = []
        self.api.responses[cutover_fixture.QUEUE_RUNS] = {
            "workflow_runs": [
                dict(
                    self.original,
                    id=60 + sequence,
                    event="merge_group",
                    head_sha=head,
                    pull_requests=[],
                    status="in_progress",
                    conclusion=None,
                )
            ],
        }
        self.api.queue_nodes = [
            {
                "baseCommit": {"oid": B},
                "headCommit": {"oid": head},
                "pullRequest": {"number": number, "headRefOid": source},
            }
        ]
        return self.lane.visit(sequence, mature=True)

    def read(
        self, head: str, base: str, *, queue: bool = False
    ) -> core.VerifiedCandidateReceipt | None:
        scope = core.ordinary_status_name(C, 17) if head in (OLD_MERGE, N) and not queue else None
        with patch.object(core, "build_opener", return_value=self.api):
            return core.verified_candidate_receipt(
                self.client(),
                head,
                C,
                "main",
                self.api.status_clock,
                expected_base_sha=base,
                require_explicit_live_artifact=True,
                require_exact_attempt=True,
                ordinary_context=scope,
                require_queue_scope=queue,
            )

    def interleave(self) -> None:
        prepared = self.visit_pr(3, self.primary)
        self.assertEqual(
            set(prepared["reports"]), {OLD_MERGE, N}, prepared["infrastructure_errors"]
        )
        (reservation,) = prepared["recoveries"].values()
        self.assertEqual(reservation["phase"], "prepared")
        self.assertEqual(self.wire_effects, [])
        self.assertEqual(set(self.visit_pr(4, self.other)["reports"]), {OTHER_PR})
        queue_only = self.visit_queue(5, OTHER_QUEUE, OTHER_SOURCE, 18)
        self.assertEqual(set(queue_only["reports"]), {OTHER_QUEUE})
        self.assertEqual(queue_only["recoveries"], prepared["recoveries"])
        self.assertEqual(self.wire_effects, [])
        for head, base in ((OLD_MERGE, P), (N, B)):
            receipt = self.read(head, base)
            self.assertIsNotNone(receipt)
            assert receipt is not None
            self.assertEqual((receipt.run_id, receipt.run_attempt), (2003, 1))
            self.assertEqual(receipt.report["status"], "pass")
            self.assertEqual(
                receipt.report.get("evidence_kind"),
                recovery.HISTORICAL_REPORT if head == OLD_MERGE else None,
            )

    def test_exact_original_and_current_recovery_survive_other_pr_and_queue(self) -> None:
        self.configure()
        self.interleave()
        read = core.evaluate

        def evaluate(
            api: core.GitHub,
            candidate: core.Candidate,
            state: dict[str, Any],
            now: datetime,
            *,
            historical: bool = False,
        ) -> dict[str, Any]:
            report = read(api, candidate, state, now, historical=historical)
            self.evaluations.append((candidate.head, candidate.base, historical, report["status"]))
            return report

        self.ambiguous = True
        with patch.object(core, "evaluate", side_effect=evaluate):
            recovered = self.visit_pr(6, self.primary)
        self.assertEqual(self.evaluations, [(N, B, False, "pass"), (OLD_MERGE, P, True, "pass")])
        self.assertEqual(self.wire_effects, [DISPATCH], recovered["infrastructure_errors"])
        (reservation,) = recovered["recoveries"].values()
        self.assertEqual(
            (reservation["phase"], reservation["effect_service_run"]), ("uncertain", 2006)
        )
        self.assertEqual(reservation["observed_attempt"], 1)
        self.assertEqual(self.visit_pr(7, self.primary)["recoveries"], recovered["recoveries"])
        self.assertEqual(self.wire_effects, [DISPATCH])

        self.assertIsNone(self.read(FRESH_QUEUE, B, queue=True))
        self.assertIsNone(self.read(OLD_MERGE, P, queue=True))
        fresh = self.visit_queue(8, FRESH_QUEUE, H, 17)
        self.assertEqual(set(fresh["reports"]), {FRESH_QUEUE})
        self.assertIn((REPOSITORY, B, H, FRESH_QUEUE), self.queue_proofs)
        receipt = self.read(FRESH_QUEUE, B, queue=True)
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertEqual((receipt.run_id, receipt.report["scope"]), (2008, "merge_group"))
        self.assertEqual(self.wire_effects, [DISPATCH])

    def refuse_recovery(self, fault: str) -> None:
        self.configure()
        self.interleave()
        path = f"commits/{OLD_MERGE}/statuses?per_page=100"
        if fault == "missing":
            self.api.responses[path] = []
        elif fault == "stale attempt":
            run = self.api.responses["actions/runs/50"]
            self.api.responses["actions/runs/50"] = {**run, "run_attempt": 2}
        elif fault == "superseding failure":
            self.api.post(
                f"statuses/{OLD_MERGE}",
                {
                    "context": core.ordinary_status_name(C, 17),
                    "state": "failure",
                    "target_url": f"https://github.com/{REPOSITORY}/actions/runs/2005",
                },
            )
        elif fault == "conflicting":
            self.api.responses[path].insert(
                0,
                {
                    **self.api.responses[path][0],
                    "state": "success",
                    "creator": {"login": "foreign"},
                },
            )
        elif fault == "wrong reader":
            run = self.api.responses["actions/runs/50"]
            run["referenced_workflows"] = [
                {"path": f"{recovery.READER_PATH}@{OTHER_SOURCE}", "sha": OTHER_SOURCE}
            ]
        elif fault == "other failure":
            jobs = self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"]
            (job,) = (job for job in jobs if job["name"] == "Rust quality")
            job["conclusion"] = "failure"
        elif fault == "missing age proof":
            jobs = self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"]
            (job,) = (job for job in jobs if job["name"] == retry_evidence.AGE_JOB)
            self.api.responses[f"actions/jobs/{job['id']}/steps/12/logs"] = (
                b"2026-11-04T12:03:00Z No trusted exact-candidate receipt was returned"
                b" before the wait timed out\n"
            )
        else:
            assert fault == "spent" and self.lane.previous is not None
            previous = deepcopy(self.lane.previous)
            previous["reruns"] = {N: 50}
            previous["ordinary_subjects"] = {recovery.ordinary_subject(17, H): 50}
            self.api.add(self.api.runs[2005], previous)
        result = self.visit_pr(6, self.primary)
        self.assertEqual(self.wire_effects, [], result["infrastructure_errors"])
        receipt = self.read(N, B)
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertEqual((receipt.run_id, receipt.report["status"]), (2003, "pass"))
        if fault == "spent":
            self.assertEqual(result["reruns"], {N: 50})

    def test_missing_completed_historical_status_defers_recovery(self) -> None:
        self.refuse_recovery("missing")

    def test_stale_original_attempt_cannot_use_retained_passes(self) -> None:
        self.refuse_recovery("stale attempt")

    def test_superseding_failure_cannot_reuse_completed_pass(self) -> None:
        self.refuse_recovery("superseding failure")

    def test_conflicting_status_identity_cannot_reuse_completed_pass(self) -> None:
        self.refuse_recovery("conflicting")

    def test_existing_ordinary_spend_blocks_retained_recovery(self) -> None:
        self.refuse_recovery("spent")

    def test_wrong_historical_reader_cannot_spend(self) -> None:
        self.refuse_recovery("wrong reader")

    def test_other_job_failure_cannot_spend(self) -> None:
        self.refuse_recovery("other failure")

    def test_timeout_without_exact_age_proof_cannot_spend(self) -> None:
        self.refuse_recovery("missing age proof")

    def test_missing_cutover_keeps_normal_publication_without_preparation(self) -> None:
        self.configure(enabled=False)
        result = self.visit_pr(1, self.primary)
        self.assertIn(N, result["reports"], result["infrastructure_errors"])
        self.assertNotIn(OLD_MERGE, result["reports"])
        self.assertFalse(result["recovery_frontier"]["authority"])
        self.assertTrue(result["recovery_frontier"]["observation_only"])
        self.assertEqual(result["recoveries"], {})
        self.assertEqual(self.wire_effects, [])
