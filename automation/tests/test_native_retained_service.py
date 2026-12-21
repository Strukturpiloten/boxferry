"""Registered scheduled retained-original service with a disconnected provider."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
from collections.abc import Callable
from contextlib import redirect_stdout
from copy import deepcopy
from datetime import UTC, datetime, timedelta, tzinfo
from io import BytesIO, StringIO
from pathlib import Path
from time import monotonic, sleep
from types import SimpleNamespace
from typing import Any, Self
from unittest.mock import patch
from urllib.parse import parse_qs, quote, urlsplit
from urllib.request import Request

import test_admission_job as admission
import test_native_retained_scheduler as scheduler
import test_retry_prefix as prefix_fixture
from native_cross_route_fixture import approved_files, protections
from native_retry_fixtures import history_anchor
from test_dependencies import cargo_metadata
from test_eligibility import scheduled_page_fixture

from boxferry_ci import (
    dependencies,
    eligibility_state,
    recovery,
    retry_evidence,
    retry_prepare,
    retry_routes,
    retry_selection,
)
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_retained as retained
from boxferry_ci import retry_native_retained_policy as retained_policy
from boxferry_ci import retry_native_service as engine
from boxferry_ci import retry_prefix as prefix
from boxferry_ci import retry_subject as subject

S, R, W = scheduler.S, scheduler.R, scheduler.W
CALLBACK_S, CALLBACK_R = scheduler.OTHER, scheduler.ANOTHER
B, C = scheduler.B, scheduler.C
P1, P2 = scheduler.P_RUN, scheduler.P_RUN + 1
DISJOINT = 9700
ORDINARY_PR, ORDINARY_RUN = 98, 9701
ORDINARY_SOURCE, ORDINARY_TESTED = "3" * 40, "5" * 40
SEED = 230
PRIOR = 236
REHEARSAL = 228
REHEARSAL_TIME = datetime(2026, 12, 20, 6, 18, tzinfo=UTC)
DECEMBER_ORIGINAL = datetime(2026, 12, 24, 12, tzinfo=UTC)
TOPIC_OLD_PR = 16
TOPIC_OLD_RUN = 9691
TOPIC_OLD_GROUP = 9692
TOPIC_OLD_BASE, TOPIC_OLD_HEAD, TOPIC_OLD_TESTED = ("a1" * 20, "a2" * 20, "a3" * 20)
# Retained hosted terminal CI listing, first provider page for the empty queue visit.
HOSTED_QUEUE_PAGE = (
    (50390540323, "9ef91565d8aa2777dc1a5fd8347d318e7bb90c53", "cancelled"),
    (50362634887, "5edf8dcf39275d0f3dfc49a4e9883bfb328d8e0d", "success"),
    (50341248196, "dc858ce851346053a2dacb24ae456f2a21b0f3f1", "success"),
    (50338545302, "4e86d58830dec3442f8a54bba0a4efa6556ab01b", "success"),
    (50320434254, "dbc974e7a3c2f952d9ef94a2091718e26072622e", "failure"),
    (50316142220, "8eef459c0a41bedbed3dacced8361b9a947cb6e0", "failure"),
    (50299788411, "4756a5f59d6f021b8561aaecd855b2ae3540e13b", "success"),
    (50296960416, "0e651aef839948175219384334d689b76f3cfa04", "success"),
    (50280127729, "a162593d5c0e77592c79773e0e9db033e6f10766", "success"),
    (50260489881, "d54084791181609523bfe5dbd45f037e1e5c744d", "success"),
    (50240005567, "876022a6ae5d81d7228fc94c6733f12ab4d7f01a", "success"),
    (50221682489, "56291d24d487aecb7dcbc09f0feef6bffe572221", "success"),
    (50188371446, "7a193a40e95e6307ebc823ea1245e4a09ad1f335", "success"),
    (50166404997, "7057b38937688242c69e525390c11acdfdfdb806", "success"),
    (50144144472, "99def5d887fe7675e8fbffa9152983550a1a1a3d", "success"),
    (50119795533, "bf165f697718e04fa29f161c8d8946d253a9101c", "success"),
    (50096865284, "806571a80a34671dd643205f78076e8bbb7aec3a", "success"),
    (50023473111, "e244ef71768399c96a40ba417551f1cba8fe2ab7", "success"),
    (50005256077, "85dd6ff7d1ae46ff002d16ffa7e689141df58218", "success"),
    (49991467628, "47b7f632606a0429841ed093001ea6883843c418", "success"),
)
PRESSURE_ORIGINAL = datetime(2026, 12, 28, 12, tzinfo=UTC)
PRESSURE_PRIOR_OPEN = datetime(2026, 12, 21, 9, tzinfo=UTC)
PRESSURE_BEFORE_PRIOR, PRESSURE_AFTER_PRIOR = 390, 135
EXTRA_PROTECTED_MAIN = "a6" * 20
STAGED_LANDING, STAGED_LANDING_TREE = "ae" * 20, "af" * 20
PRESSURE_RUN_START = 51_000_000_000
STOCK_METADATA = dependencies.fetch_metadata


class RetainedServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.paired = self._testMethodName.startswith("test_host_pressure_restored_")
        if self.paired:
            self.move_service_run_ids_after_held_anchor()
        fixture = scheduler.RetainedSchedulerTests()
        self.assertIs(
            retry_selection.source_policy(core.PRODUCER_REPOSITORY),
            retry_selection.ProducerPolicy.NATIVE_PREFIX,
        )
        self.addCleanup(fixture.doCleanups)
        # The inherited fixture dispatcher predates the shared timeline reader.
        self.enterContext(
            patch.object(policy, "_TIMELINE", core._NATIVE_TIMELINE_QUERY, create=True)
        )
        self.preactivation = hasattr(policy, "_PREACTIVATION_CHECKPOINT_CREATED")
        self.host_pressure = self._testMethodName.startswith("test_host_pressure_")
        self.original_created = PRESSURE_ORIGINAL if self.host_pressure else DECEMBER_ORIGINAL
        self.first_active_ordinal = scheduler.FIRST_ORDINAL
        if self.preactivation:
            source_fixture = scheduler.retained.fixture.fixture
            self.enterContext(patch.object(source_fixture, "CREATED", self.original_created))
            self.enterContext(
                patch.object(admission, "CREATED", policy._utc_key(self.original_created))
            )
            self.enterContext(
                patch.object(
                    admission, "END", policy._utc_key(self.original_created + timedelta(minutes=4))
                )
            )
        if self.preactivation:
            route = scheduler.retained.NativeRetainedTests
            redirect = route.redirect_original_logs

            new_prefix = self.original_created.date().isoformat().encode() + b"T"

            def december_redirect(case: scheduler.retained.NativeRetainedTests) -> None:
                for path, body in case.responses.items():
                    if path.endswith("/logs") and isinstance(body, bytes):
                        case.responses[path] = body.replace(b"2026-11-04T", new_prefix)
                redirect(case)

            self.enterContext(patch.object(route, "redirect_original_logs", december_redirect))
        fixture.setUp()
        self.fixture = fixture
        self.rows = fixture.rows
        self.provider = fixture.provider
        if self.preactivation:
            self.move_original_job_clocks_to_december()
        self.birth = fixture.birth
        self.actors: dict[int, dict[str, Any]] = {}
        self.completed: dict[int, dict[str, Any]] = {}
        self.traces: dict[int, dict[str, Any]] = {}
        self.clients: list[core.GitHub] = []
        self.preparations: list[dict[str, Any]] = []
        self.effects: list[int] = []
        self.statuses: list[tuple[int, str]] = []
        self.registry: list[str] = []
        self.ordinary_callback = False
        self.old_timeline: dict[str, Any] | None = None
        self.queue_visible = False
        self.overlap = False
        self.cancel = False
        self.ambiguous = False
        self.stale = False
        self.change_signed_tree = False
        self.expire_after_last_original = False
        self.cutoff_reached = False
        self.request_limit = 500
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now = fixture.now
        self.active = S
        self.enterContext(patch.object(engine, "_C_DISPATCHED", set()))
        self.install_sources()
        if hasattr(policy, "MAX_WRITER_BASES"):
            self.install_joined_policy()
        self.install_seed()
        self.install_transport()
        self.install_traces()

    def move_service_run_ids_after_held_anchor(self) -> None:
        start = PRESSURE_RUN_START + PRESSURE_BEFORE_PRIOR + PRESSURE_AFTER_PRIOR + 1
        scheduled = {"S": start, "R": start + 2, "W": start + 4}
        callbacks = {"CALLBACK_S": start + 1, "CALLBACK_R": start + 3}
        local = {
            **scheduled,
            **callbacks,
            "REHEARSAL": PRESSURE_RUN_START - 1,
            "SEED": PRESSURE_RUN_START + PRESSURE_BEFORE_PRIOR,
        }
        for module, values in (
            (sys.modules[__name__], local),
            (
                scheduler,
                {**scheduled, "OTHER": callbacks["CALLBACK_S"], "ANOTHER": callbacks["CALLBACK_R"]},
            ),
            (scheduler.retained.fixture, {**scheduled, "R2": start + 5}),
        ):
            for name, value in values.items():
                self.enterContext(patch.object(module, name, value))
        self.enterContext(patch.object(scheduler.retained, "ACTORS", tuple(scheduled.values())))
        self.enterContext(patch.object(scheduler.immutable, "W", W))

    def move_original_job_clocks_to_december(self) -> None:
        """Move the inherited November literal job/step clocks with the exact original."""

        def shift(value: object) -> object:
            if isinstance(value, str):
                return value.replace("2026-11-04T", self.original_created.date().isoformat() + "T")
            if isinstance(value, bytes):
                return value.replace(
                    b"2026-11-04T", self.original_created.date().isoformat().encode() + b"T"
                )
            if isinstance(value, list):
                return [shift(item) for item in value]
            if isinstance(value, dict):
                return {key: shift(item) for key, item in value.items()}
            return value

        for key in list(self.rows):
            if key.startswith(("actions/jobs/", "actions/runs/", "check-runs/", "check-suites/")):
                self.rows[key] = shift(self.rows[key])

    def install_sources(self) -> None:
        fixture = self.fixture
        files = (
            *recovery.SCOPED_READER_CLOSURE,
            *recovery._RETRY_PREFIX_READER_CLOSURE,
            "automation/src/boxferry_ci/retry_native_service.py",
            "automation/src/boxferry_ci/retry_native_retained.py",
            *retained._policy_paths(),
        )
        root = Path(core.__file__).resolve().parents[3]
        fixture.harness.add_files(
            fixture.case, C, {path: (root / path).read_bytes() for path in files}
        )
        self.rows[f"git/commits/{C}"] = {
            "sha": C,
            "committer": {"date": fixture.starts.isoformat()},
        }
        self.rows[f"actions/workflows/{policy.C}"] = {
            "id": policy.C,
            "name": scheduler.admission_job.LISTENER_NAME,
            "path": core.WORKFLOW_PATH,
            "state": "active",
        }
        with patch.object(core, "build_opener", return_value=fixture.provider):
            self.protection_digests = protections(core.GitHub(policy.REPO, "detached-fixture"))
        epoch_path = retry_prepare.EPOCH_PATH
        raw = self.rows[f"contents/{epoch_path}?ref={B}"]
        value = json.loads(base64.b64decode(raw["content"]))
        value["last_ordinal"] = 2
        value["opens_at"] = policy._utc_key(fixture.starts)
        data = scheduler.encode(value)
        fixture.blob(data)
        tracked = {epoch_path: data}
        renovate = ".github/renovate.json"
        if (root / renovate).is_file():
            tracked[renovate] = (root / renovate).read_bytes()
        for head, tree in ((scheduler.P, "6" * 40), (B, "8" * 40)):
            fixture.harness.add_files(fixture.case, head, tracked)
            self.rows[f"git/trees/{tree}?recursive=1"] = {
                **deepcopy(self.rows[f"git/trees/{head}?recursive=1"]),
                "sha": tree,
            }
        self.rows[f"actions/workflows/{scheduler.P_WORKFLOW}"] = {
            "id": scheduler.P_WORKFLOW,
            "path": retry_prepare.PREPARATION_PATH,
            "state": "active",
        }
        self.rows[f"actions/workflows/{scheduler.P_WORKFLOW}/runs?per_page=100"] = {
            "total_count": 0,
            "workflow_runs": [],
        }

    def install_joined_policy(self) -> None:
        """Bind the existing modeled policy to the joined writer and topic reader."""
        from boxferry_ci import retry_native_lineage as lineage

        fixture = self.fixture
        files = {}
        for path in (policy.PATH, retained_policy.POLICY_PATH):
            row = self.rows[f"contents/{path}?ref={scheduler.P}"]
            files[path] = json.loads(base64.b64decode(row["content"]))
        shared = files[policy.PATH]
        shared["starts"] = policy._utc_key(fixture.starts)
        legacy = policy._LEGACY_FAILED_JOB_READER
        shared["issuers"]["legacy"]["source"] = legacy
        for row in shared["history"].values():
            row["source"] = legacy
        fragment = {key: shared[key] for key in ("anchor", "history")}
        # This is the scheduler's already-modeled history and independent test
        # review, as in NativePolicyTests.bind. The real fragment is separate.
        self.enterContext(patch.object(policy, "HISTORY_FRAGMENT_SHA256", policy._digest(fragment)))
        config = scheduler.core._git_blob_id(
            (Path(core.__file__).resolve().parents[3] / lineage.CONFIG_PATH).read_bytes()
        )
        shared["topic_controls"] = {
            "configuration": config,
            "reviews": {
                "prior_lineage": shared["generation"],
                "pending_effects": shared["protection"],
                "renovate_writer": shared["source_inventory"],
            },
            "app": lineage.RENOVATE_APP,
            "actor": subject.NATIVE_RENOVATE_ID,
            "rebase_label": lineage.REBASE_LABEL_ID,
            "protocol": "cargo-openings-without-cross-pr-ref-effects-v1",
        }
        if self.preactivation:
            from native_retry_fixtures import enroll_rehearsal, rehearsal_writer

            observed = rehearsal_writer(
                run=REHEARSAL,
                caller=shared["route_baseline"],
                reader=shared["reader"],
                created=REHEARSAL_TIME,
            )
            enroll_rehearsal(shared, observed)
            self.first_active_ordinal = observed["run_number"] + 1
            self.actors[REHEARSAL] = observed
            self.rows[f"actions/runs/{REHEARSAL}"] = observed
            self.rows[f"actions/runs/{REHEARSAL}/attempts/1"] = deepcopy(observed)
        epoch_record = self.rows[f"contents/{retry_prepare.EPOCH_PATH}?ref={B}"]
        epoch = json.loads(base64.b64decode(epoch_record["content"]))
        protected = files[retained_policy.POLICY_PATH]
        protected["routing_since"] = shared["starts"]
        ordinary_protection, retained_protection = self.protection_digests
        records = approved_files(
            shared,
            epoch,
            ordinary_protection=ordinary_protection,
            retained_policy=protected,
            retained_protection=retained_protection,
        )
        for content in records.values():
            fixture.blob(content)
        for head in (scheduler.P, B):
            fixture.harness.add_files(fixture.case, head, records)
            oid = self.rows[f"git/commits/{head}"]["tree"]["sha"]
            commit_view = self.rows[f"git/trees/{head}?recursive=1"]
            commit_view["sha"] = oid
            self.rows[f"git/trees/{oid}?recursive=1"] = deepcopy(commit_view)
        parent = shared["route_baseline"]
        roots = policy._WRITER_ROOTS
        control_tree = self.rows[f"git/trees/{scheduler.P}?recursive=1"]
        pre_tree = "aa" * 20
        self.rows[f"git/commits/{parent}"] = {
            "sha": parent,
            "parents": [{"sha": "ab" * 20}],
            "tree": {"sha": pre_tree},
            "verification": {"verified": True, "reason": "valid"},
        }
        previous_tree = [row for row in control_tree["tree"] if row["path"] not in roots]
        if self.preactivation:
            from native_retry_fixtures import rehearsal_tree

            previous_tree = rehearsal_tree(control_tree["tree"])
        self.rows[f"git/trees/{pre_tree}?recursive=1"] = {
            **control_tree,
            "sha": pre_tree,
            "tree": previous_tree,
        }
        pull = deepcopy(self.rows[f"pulls/{self.birth.pr}"])
        pull.update(state="open", closed_at=None, merged_at=None, auto_merge=None)
        pull["base"]["sha"] = B
        pull["created_at"] = policy._utc_key(core.utc(pull["created_at"]))
        for key in ("head", "base"):
            pull[key]["repo"] = {"id": self.birth.repository_id, "full_name": self.birth.repository}
        self.rows[
            f"pulls?state=all&head={quote('Strukturpiloten:' + self.birth.ref, safe='')}"
            f"&per_page={lineage._TOPIC_PAGE}&page=1"
        ] = [pull]
        original = self.rows[f"actions/runs/{self.birth.run}"]
        original["created_at"] = policy._utc_key(core.utc(original["created_at"]))
        self.rows[f"actions/runs/{self.birth.run}/attempts/1"] = deepcopy(original)

    def install_seed(self) -> None:
        opened = self.fixture.starts + timedelta(seconds=2 if self.preactivation else -2)
        template = self.fixture.case.fixture.harness.actor(
            SEED,
            self.first_active_ordinal if self.preactivation else scheduler.FIRST_ORDINAL - 1,
            opened,
            B,
        )
        if self.preactivation:
            template["created_at"] = policy._utc_key(opened)
        self.actors[SEED] = template
        self.now = opened + timedelta(seconds=1)
        self.complete(
            SEED,
            {
                "schema": 1,
                "repository": core.PRODUCER_REPOSITORY,
                "workflow_path": core.WORKFLOW_PATH,
                "implementation_revision": C,
                "run_id": SEED,
                "run_attempt": 1,
                "observed_at": self.now.isoformat(),
                "dependency_state": {"schema_version": 1, "first_seen": {}},
                "recovery_frontier": {
                    "protocol": 1,
                    "authority": False,
                    "observation_only": True,
                    "service_created_at": opened.isoformat(),
                },
                "reruns": {},
                "recoveries": {},
                "ordinary_subjects": {},
                "reports": {},
            },
        )

    def install_ordinary_callback(self) -> None:
        pull = deepcopy(self.rows[f"pulls/{self.birth.pr}"])
        pull.update(
            number=ORDINARY_PR,
            merge_commit_sha=ORDINARY_TESTED,
            user={"login": "fixture-maintainer", "type": "User"},
        )
        pull["head"]["sha"] = ORDINARY_SOURCE
        self.rows[f"pulls/{ORDINARY_PR}"] = pull
        callback = deepcopy(self.rows[f"actions/runs/{self.birth.run}"])
        callback.update(
            id=ORDINARY_RUN,
            head_sha=ORDINARY_SOURCE,
            conclusion="success",
            pull_requests=[{"number": ORDINARY_PR}],
        )
        self.rows[f"actions/runs/{ORDINARY_RUN}"] = callback
        for parent in (B, ORDINARY_SOURCE):
            self.rows[f"compare/{parent}...{ORDINARY_TESTED}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": parent},
            }
        self.rows[f"compare/{B}...{ORDINARY_TESTED}?per_page=100"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": B},
            "files": [
                {"filename": "README.md", "status": "modified"},
            ],
        }
        self.rows[f"git/trees/{ORDINARY_TESTED}?recursive=1"] = deepcopy(
            self.rows[f"git/trees/{B}?recursive=1"]
        )
        for path, data in tuple(self.rows.items()):
            if path.startswith("contents/") and path.endswith(f"?ref={B}"):
                self.rows[path.removesuffix(B) + ORDINARY_TESTED] = deepcopy(data)
        self.rows[f"actions/runs/{ORDINARY_RUN}/artifacts?per_page=100"] = {
            "total_count": 0,
            "artifacts": [],
        }
        self.rows[f"commits/{ORDINARY_TESTED}/statuses?per_page=100"] = []
        self.rows[f"actions/workflows/ci.yml/runs?head_sha={ORDINARY_SOURCE}&per_page=20"] = {
            "total_count": 1,
            "workflow_runs": [callback],
        }
        self.ordinary_callback = True

    def install_transport(self) -> None:
        opener = self.provider.open

        def open_request(request: Request, timeout: float) -> object:
            suffix = request.selector.removeprefix(f"/repos/{core.PRODUCER_REPOSITORY}").lstrip("/")
            trace = self.traces[self.active]
            trace["wire"].append((request.get_method(), suffix))
            if request.selector == "/graphql":
                assert isinstance(request.data, bytes)
                data = json.loads(request.data)
                if data["query"] == core._SCHEDULED_OPEN_PR_QUERY:
                    prs = (
                        []
                        if self.active in (CALLBACK_S, CALLBACK_R)
                        else [self.rows[f"pulls/{self.birth.pr}"]]
                    )
                    if prs and self.host_pressure:
                        for number in (98, 99):
                            other = deepcopy(prs[0])
                            other.update(number=number, id=99000 + number)
                            other["head"]["sha"] = f"{number:040x}"
                            prs.append(other)
                        trace["open_pr_count"] = len(prs)
                    return BytesIO(
                        scheduler.encode(
                            scheduled_page_fixture(core.PRODUCER_REPOSITORY, data, prs)
                        )
                    )
                if data["query"] == core._NATIVE_TIMELINE_QUERY:
                    if data["variables"] == {"number": TOPIC_OLD_PR} and self.old_timeline:
                        return BytesIO(scheduler.encode(self.old_timeline))
                    self.assertEqual(data["variables"], {"number": self.birth.pr})
                    self.fixture.timeline_reads.append(self.active)
                    return BytesIO(scheduler.encode(self.fixture.timeline))
                if data["query"] == core._QUEUE_ENTRIES_QUERY:
                    trace["queue_membership_reads"] = trace.get("queue_membership_reads", 0) + 1
                    self.assertTrue(self.queue_visible or self.host_pressure)
                    return BytesIO(
                        scheduler.encode(
                            {
                                "data": {
                                    "repository": {
                                        "mergeQueue": {"entries": {"nodes": [], "totalCount": 0}}
                                    }
                                },
                            }
                        )
                    )
            if request.get_method() == "GET" and suffix.endswith("/pulls?per_page=100"):
                return BytesIO(scheduler.encode(self.rows[suffix]))
            if (
                request.get_method() == "GET"
                and suffix == "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"
            ):
                if self.host_pressure and self.active not in (CALLBACK_S, CALLBACK_R):
                    original = self.rows[f"actions/runs/{self.birth.run}"]
                    queue = [
                        {
                            **original,
                            "id": run,
                            "name": "CI",
                            "event": "merge_group",
                            "head_sha": head,
                            "status": "completed",
                            "conclusion": conclusion,
                        }
                        for run, head, conclusion in HOSTED_QUEUE_PAGE
                    ]
                    trace["terminal_queue_groups"] = len(queue)
                    return BytesIO(
                        scheduler.encode({"total_count": len(queue), "workflow_runs": queue})
                    )
                if self.queue_visible and self.active == S:
                    queue = dict(self.rows[f"actions/runs/{self.birth.run}"], event="merge_group")
                    return BytesIO(scheduler.encode({"total_count": 1, "workflow_runs": [queue]}))
                return BytesIO(b'{"total_count":0,"workflow_runs":[]}')
            if (
                self.stale
                and self.active == W
                and "final" in trace
                and suffix == f"actions/runs/{self.birth.run}"
            ):
                changed = dict(self.rows[suffix], run_attempt=2)
                return BytesIO(scheduler.encode(changed))
            if request.get_method() == "GET" and suffix.startswith(
                (
                    "actions/workflows/dependency-eligibility.yml/runs?",
                    f"actions/workflows/{policy.C}/runs?",
                )
            ):
                args = parse_qs(urlsplit(request.full_url).query)
                if args.get("status") == ["success"]:
                    rows = sorted(
                        self.completed.values(),
                        key=lambda row: core.utc(row["created_at"]),
                        reverse=True,
                    )
                else:
                    lower = core.utc(args["created"][0].removeprefix(">="))
                    rows = sorted(
                        (
                            row
                            for row in self.actors.values()
                            if core.utc(row["created_at"]) >= lower
                        ),
                        key=lambda row: row["run_number"],
                    )
                count = int(args["per_page"][0])
                page = int(args.get("page", ["1"])[0])
                offset = (page - 1) * count
                return BytesIO(
                    scheduler.encode(
                        {"total_count": len(rows), "workflow_runs": rows[offset : offset + count]}
                    )
                )
            if (
                self.expire_after_last_original
                and self.active == W
                and "final" in trace
                and request.get_method() == "GET"
                and suffix == f"actions/runs/{self.birth.run}"
            ):
                answer = opener(request, timeout)
                self.cutoff_reached = True
                return answer
            if request.get_method() == "POST" and suffix.endswith("/dispatches"):
                return self.dispatch(request)
            if request.get_method() == "POST" and suffix.endswith("/rerun-failed-jobs"):
                self.assertEqual(self.active, W)
                self.assertEqual(suffix, f"actions/runs/{self.birth.run}/rerun-failed-jobs")
                self.assertEqual(request.data, b"{}")
                self.effects.append(self.birth.run)
                return BytesIO(b"{}")
            if request.get_method() == "POST" and suffix.startswith("statuses/"):
                self.statuses.append((self.active, suffix))
            return opener(request, timeout)

        class Registry:
            def open(inner, request: Request, timeout: float) -> BytesIO:
                self.assertEqual(urlsplit(request.full_url).scheme, "https")
                self.assertEqual(request.full_url, "https://crates.io/api/v1/crates/serde/1.0.228")
                self.assertIsNone(request.get_header("Authorization"))
                self.registry.append(request.full_url)
                return BytesIO(
                    cargo_metadata(
                        "serde", "1.0.228", scheduler.retained.fixture.fixture.CREATED.isoformat()
                    )
                )

        def registry(url: str, headers: dict[str, str] | None = None) -> bytes:
            with patch("urllib.request.build_opener", return_value=Registry()):
                return STOCK_METADATA(url, headers)

        self.enterContext(patch.object(self.provider, "open", side_effect=open_request))
        self.enterContext(patch.object(core, "build_opener", return_value=self.provider))
        self.enterContext(patch.object(dependencies, "fetch_metadata", side_effect=registry))

    def install_traces(self) -> None:
        initialize = core.GitHub.__init__
        prepare_visit = retained.prepared_retained_visit
        preflight = prefix.preflight
        charge = engine.charge_and_retry
        dispatch = core.GitHub._dispatch_retry_preparation

        def init(api: core.GitHub, repository: str, token: str) -> None:
            initialize(api, repository, token)
            if token == "inert-scheduled-cli":
                api.request_limit = self.request_limit
                self.clients.append(api)

        def initial(
            api: core.GitHub,
            context: recovery.ServiceContext,
            number: int,
            implementation: str,
            now: datetime,
            dependency_state: dict[str, Any],
            *,
            caller: str,
            deadline: float,
            preparation_run: int | None = None,
            source_proof: recovery.NativeSourceProof | None = None,
        ) -> retained.Publication | retained.RetainedRetry | None:
            start = api.requests
            trace = self.traces[self.active]
            trace["initial_before"] = start
            try:
                return prepare_visit(
                    api,
                    context,
                    number,
                    implementation,
                    now,
                    dependency_state,
                    caller=caller,
                    deadline=deadline,
                    preparation_run=preparation_run,
                    source_proof=source_proof,
                )
            finally:
                trace["initial"] = api.requests - start

        def preflight_read(
            api: core.GitHub,
            epoch: prefix.Epoch,
            writer: ledger.Writer,
            proposal: prefix.Proposal,
            *,
            deadline: float,
        ) -> None:
            start = api.requests
            self.traces[self.active]["preflight_reserve"] = prefix.preflight_requests(epoch)
            try:
                preflight(api, epoch, writer, proposal, deadline=deadline)
            finally:
                self.traces[self.active]["preflight"] = api.requests - start

        def settle(
            api: core.GitHub,
            epoch: prefix.Epoch,
            initial: retry_routes.RouteProof,
            reprove: Callable[[], retry_routes.RouteProof],
            record_charge: Callable[[ledger.Binding], None],
            *,
            caller: str,
            deadline: float,
            authority_expires: datetime,
            reproof_cost: ledger.Cost,
            preparation_wait: ledger.Cost,
            authorize_seconds: float,
            cutoff_seconds: float,
            source_proof: recovery.NativeSourceProof | None = None,
        ) -> None:
            trace = self.traces[self.active]
            trace["before_charge"] = api.requests
            trace["final_reserve"] = reproof_cost.requests
            trace["final_reserve_seconds"] = reproof_cost.seconds
            trace["preparation_wait_seconds"] = preparation_wait.seconds
            trace["authorize_seconds"] = authorize_seconds
            trace["cutoff_seconds"] = cutoff_seconds
            trace["poll_reserve"] = preparation_wait.requests
            trace["quote"] = (
                api.requests
                + reproof_cost.requests
                + preparation_wait.requests
                + 2 * engine._CONSUMER_READS
                + prefix.preflight_requests(epoch)
                + (
                    2
                    if source_proof is not None
                    else recovery.RETRY_PREFIX_SOURCE_REQUESTS
                    + recovery.NATIVE_FINAL_SOURCE_REQUESTS
                )
                + 1
                + engine._AUTHORIZE_FIXED_READS
                + engine._AUTHORIZE_SLOT_READS * epoch.last_ordinal
                + engine._FINAL_EFFECT_REQUESTS
            )
            trace["aliases"] = list(initial.binding.allowance_keys)

            def final() -> retry_routes.RouteProof:
                start = api.requests
                clock = monotonic()
                if self.change_signed_tree:
                    self.rows[f"git/commits/{B}"]["tree"] = {"sha": "a5" * 20}
                try:
                    return reprove()
                finally:
                    trace["final"] = api.requests - start
                    trace["final_wall_seconds"] = monotonic() - clock

            charge(
                api,
                epoch,
                initial,
                final,
                record_charge,
                caller=caller,
                deadline=deadline,
                authority_expires=authority_expires,
                reproof_cost=reproof_cost,
                preparation_wait=preparation_wait,
                authorize_seconds=authorize_seconds,
                cutoff_seconds=cutoff_seconds,
                **({"source_proof": source_proof} if source_proof is not None else {}),
            )

        def dispatch_read(
            api: core.GitHub,
            proposal: bytes,
            *,
            caller: str,
            implementation: str,
            deadline: float,
            reserve_requests: int,
            source_proof: recovery.NativeSourceProof | None = None,
        ) -> int:
            self.traces[self.active]["dispatch_reserve"] = reserve_requests
            return dispatch(
                api,
                proposal,
                caller=caller,
                implementation=implementation,
                deadline=deadline,
                reserve_requests=reserve_requests,
                **({"source_proof": source_proof} if source_proof is not None else {}),
            )

        self.enterContext(patch.object(core.GitHub, "__init__", init))
        self.enterContext(patch.object(core.GitHub, "_dispatch_retry_preparation", dispatch_read))
        self.enterContext(patch.object(retained, "prepared_retained_visit", side_effect=initial))
        self.enterContext(patch.object(prefix, "preflight", side_effect=preflight_read))
        self.enterContext(patch.object(engine, "charge_and_retry", side_effect=settle))

    def register(self, run: int) -> str:
        fixture = self.fixture
        series = (S, CALLBACK_S, R, CALLBACK_R, PRIOR, W)
        if self.old_timeline:
            series = (SEED, S, CALLBACK_S, R, CALLBACK_R, W)
        elif self.preactivation:
            series = (SEED, *series)
        callback = run in (CALLBACK_S, CALLBACK_R)
        if callback:
            earlier = S if run == CALLBACK_S else R
            created = fixture.case.fixture.starts[earlier] + timedelta(minutes=10)
            current = deepcopy(self.actors[earlier])
            current.update(
                id=run,
                status="in_progress",
                conclusion=None,
                created_at=created.isoformat(),
                run_started_at=created.isoformat(),
                updated_at=created.isoformat(),
                check_suite_id=run + 1,
            )
            current["event"] = "workflow_run"
        else:
            current = deepcopy(self.rows[f"actions/runs/{run}"])
        pressure_rows = PRESSURE_BEFORE_PRIOR + PRESSURE_AFTER_PRIOR if self.host_pressure else 0
        current["run_number"] = self.first_active_ordinal + series.index(run) + pressure_rows
        current["created_at"] = policy._utc_key(core.utc(current["created_at"]))
        self.actors[run] = current
        self.rows[f"actions/runs/{run}"] = current
        self.rows[f"actions/runs/{run}/attempts/1"] = deepcopy(current)
        if not callback:
            self.bind_job(run)
        return current["event"]

    def invoke(self, run: int) -> dict[str, Any]:
        self.active = self.fixture.active = run
        event = self.register(run)
        client_start = len(self.clients)
        self.now = core.utc(self.actors[run]["created_at"]) + timedelta(seconds=1)
        self.provider.status_clock = self.now
        self.traces[run] = {"wire": []}
        now = self.now

        class Clock(datetime):
            @classmethod
            def now(cls, tz: tzinfo | None = None) -> Self:
                return cls.fromtimestamp(now.timestamp(), tz)

        began = monotonic()
        event_payload = {}
        if event == "workflow_run":
            identifier = (
                ORDINARY_RUN if self.ordinary_callback and run == CALLBACK_S else self.birth.run
            )
            event_payload = {"action": "completed", "workflow_run": {"id": identifier}}
        payload = self.directory / f"event-{run}.json"
        payload.write_bytes(scheduler.encode(event_payload))
        output = self.directory / f"output-{run}.json"
        stderr, stdout = StringIO(), StringIO()
        with (
            patch.dict(
                os.environ,
                {
                    "GH_TOKEN": "inert-scheduled-cli",
                    "GITHUB_ACTIONS": "true",
                    "GITHUB_EVENT_NAME": event,
                },
                clear=True,
            ),
            patch.object(core, "datetime", Clock),
            patch.object(eligibility_state, "datetime", Clock),
            patch.object(recovery, "datetime", Clock),
            patch.object(prefix, "datetime", Clock),
            patch.object(retry_prepare, "datetime", Clock),
            patch.object(retained, "datetime", Clock),
            patch.object(policy, "datetime", Clock),
            patch.object(retained_policy, "datetime", Clock),
            patch.object(retry_evidence, "datetime", Clock),
            patch.object(engine, "datetime", Clock),
            patch("sys.stderr", stderr),
            redirect_stdout(stdout),
        ):
            status = core.main(
                [
                    "service",
                    "--repository",
                    core.PRODUCER_REPOSITORY,
                    "--implementation-revision",
                    C,
                    "--event-name",
                    event,
                    "--event-path",
                    str(payload),
                    "--run-id",
                    str(run),
                    "--run-attempt",
                    "1",
                    "--output",
                    str(output),
                ]
            )
        trace = self.traces[run]
        trace["total"] = self.clients[client_start].requests
        trace["wall_seconds"] = monotonic() - began
        self.assertEqual(status, 0, stderr.getvalue())
        result = json.loads(output.read_bytes())
        trace["errors"] = result["infrastructure_errors"]
        trace["stdout"] = stdout.getvalue()
        self.assertEqual(result["run_id"], run)
        return result

    def complete(self, run: int, state: dict[str, Any]) -> None:
        current = self.actors[run]
        current.update(
            status="completed",
            conclusion="success",
            updated_at=(self.now + timedelta(seconds=1)).isoformat(),
        )
        self.provider.add(current, state)
        admission.complete_enrolled_publisher(self.provider, run)
        observed = self.rows[f"actions/runs/{run}"]
        self.completed[run] = observed
        if run in (S, R, W):
            self.fixture.case.publisher_job(run, completed=True)

    def bind_job(self, run: int) -> None:
        row = self.actors[run]
        rest, web = scheduler.REST, scheduler.WEB
        row.update(
            actor={"id": scheduler.P_ACTOR},
            triggering_actor={"id": scheduler.P_ACTOR},
            url=f"{rest}/actions/runs/{run}",
            html_url=f"{web}/actions/runs/{run}",
            workflow_url=f"{rest}/actions/workflows/{policy.C}",
            check_suite_url=f"{rest}/check-suites/{row['check_suite_id']}",
        )
        self.rows[f"actions/runs/{run}/attempts/1"] = deepcopy(row)
        self.fixture.case.publisher_job(run, completed=False)
        (job,) = self.rows[f"actions/runs/{run}/attempts/1/jobs?per_page=100"]["jobs"]
        job_id = job["id"]
        job.update(
            url=f"{rest}/actions/jobs/{job_id}",
            run_url=row["url"],
            html_url=f"{web}/actions/runs/{run}/job/{job_id}",
        )
        self.rows[f"actions/jobs/{job_id}"].update(job)
        self.rows[f"check-runs/{job_id}"].update(url=job["check_run_url"], html_url=job["html_url"])

    def emit_preparation(self, run: int, intent: bytes, *, at: datetime, caller: str = B) -> bytes:
        wire = prefix_fixture.Wire()
        now = at

        class Clock(datetime):
            @classmethod
            def now(cls, tz: tzinfo | None = None) -> Self:
                return cls.fromtimestamp(now.timestamp(), tz)

        with (
            patch.object(retry_prepare, "datetime", Clock),
            patch.object(prefix, "datetime", Clock),
        ):
            host = self.fixture.case.client()
            epoch = retry_prepare.load_epoch(host, caller, C)
            wire.epoch = epoch
            wire.now = at.replace(microsecond=0)
            ordinal = 1 if run == P1 else 2
            wire.registered(run, epoch.preparation, ordinal)
            row = wire.runs[run]
            repo = {"id": self.birth.repository_id, "full_name": self.birth.repository}
            row.update(
                head_sha=caller,
                repository=repo,
                head_repository=repo,
                actor={"id": epoch.dispatch_actor_id},
                triggering_actor={"id": epoch.dispatch_actor_id},
            )
            (job,) = wire.jobs[run]
            job["head_sha"] = caller
            self.rows[f"actions/runs/{run}"] = row
            self.rows[f"actions/runs/{run}/attempts/1"] = row
            self.rows[f"actions/runs/{run}/attempts/1/jobs?per_page=100"] = {
                "total_count": 1,
                "jobs": [job],
            }
            self.rows[f"actions/workflows/{scheduler.P_WORKFLOW}/runs?per_page=100"] = {
                "total_count": ordinal,
                "workflow_runs": [row] if ordinal == 1 else [row, self.rows[f"actions/runs/{P1}"]],
            }
            root = self.directory / f"p-{run}"
            root.mkdir()
            event = root / "event.json"
            actor = {"id": epoch.dispatch_actor_id, "login": "fixture-p[bot]", "type": "Bot"}
            event.write_bytes(
                scheduler.encode(
                    {
                        "ref": retry_prepare.REF,
                        "workflow": retry_prepare.PREPARATION_PATH,
                        "repository": {**repo, "default_branch": "main"},
                        "sender": actor,
                        "inputs": {"proposal": intent.decode()},
                    }
                )
            )
            env = {
                "GITHUB_REPOSITORY": self.birth.repository,
                "GITHUB_REPOSITORY_ID": str(repo["id"]),
                "GITHUB_SERVER_URL": "https://github.com",
                "GITHUB_API_URL": "https://api.github.com",
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REF": retry_prepare.REF,
                "GITHUB_REF_PROTECTED": "true",
                "GITHUB_WORKFLOW_REF": (
                    f"{self.birth.repository}/{retry_prepare.PREPARATION_PATH}@{retry_prepare.REF}"
                ),
                "GITHUB_WORKFLOW_SHA": caller,
                "GITHUB_SHA": caller,
                "GITHUB_ACTOR_ID": str(actor["id"]),
                "GITHUB_ACTOR": actor["login"],
                "GITHUB_TRIGGERING_ACTOR": actor["login"],
                "GITHUB_RUN_ID": str(run),
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_EVENT_PATH": str(event),
                "RUNNER_TEMP": str(root),
                "PREFIX_IMPLEMENTATION": C,
            }
            host_started = host.requests
            retry_prepare.run(host, env)
            self.traces[self.active].setdefault("producer", {})[run] = host.requests - host_started
        raw = (root / prefix.ARTIFACT_NAME / prefix.ARTIFACT_MEMBER).read_bytes()
        wire.publish(run, raw)
        artifact, content = wire.archives[run]
        artifact["expires_at"] = policy._utc_key(at + timedelta(days=14))
        artifact["workflow_run"].update(
            repository_id=repo["id"], head_repository_id=repo["id"], head_sha=caller
        )
        self.rows[f"actions/runs/{run}/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [artifact],
        }
        self.provider.archives[artifact["id"]] = content
        self.rows[f"check-runs/{job['id']}"] = {
            "id": job["id"],
            "name": job["name"],
            "head_sha": caller,
            "status": "completed",
            "conclusion": "success",
            "url": job["check_run_url"],
            "html_url": job["html_url"],
            "details_url": job["html_url"],
            "app": {"id": 15368, "slug": "github-actions"},
            "check_suite": {"id": row["check_suite_id"]},
        }
        prepared = json.loads(raw)
        self.assertTrue(prepared["charged"])
        self.assertEqual(prepared["slot"][:3], [run, ordinal, 1])
        self.preparations.append(prepared)
        return raw

    def prior_charge(self, state: dict[str, Any]) -> None:
        self.active = self.fixture.active = PRIOR
        now = self.fixture.case.fixture.starts[W] - timedelta(minutes=2)
        opened = now - timedelta(seconds=2)
        actor = self.fixture.case.fixture.harness.actor(
            PRIOR, self.first_active_ordinal + 4 + int(self.preactivation), opened, B
        )
        actor["created_at"] = policy._utc_key(opened)
        self.actors[PRIOR] = self.rows[f"actions/runs/{PRIOR}"] = actor
        self.bind_job(PRIOR)
        self.traces[PRIOR] = {"wire": []}
        if self.overlap:
            run = self.birth.run
            graph = ledger.Graph(self.birth.pr, self.birth.head, self.birth.tested, self.birth.base)
            route = ledger.Route.RETAINED_ORIGINAL
        else:
            run = DISJOINT
            graph = ledger.Graph(97, "1" * 40, "2" * 40, B)
            route = ledger.Route.ORDINARY
            original = deepcopy(self.rows[f"actions/runs/{self.birth.run}"])
            original.update(id=run, head_sha=graph.source)
            self.rows[f"actions/runs/{run}"] = self.rows[f"actions/runs/{run}/attempts/1"] = (
                original
            )
        scope = ledger.RunScope(
            self.birth.repository,
            self.birth.repository_id,
            core.WORKFLOW_PATH,
            policy.C,
            B,
            C,
            PRIOR,
            1,
        )
        writer = ledger.Writer(scope, PRIOR + 50000)
        evidence = "d" * 64
        proposal = prefix.Proposal(
            route,
            run,
            policy.CI,
            graph,
            B,
            None,
            (C,),
            evidence,
            evidence,
            evidence,
            evidence if self.overlap else None,
        )
        self.emit_preparation(P1, prefix.encode_intent(writer, proposal, evidence), at=now)
        carried = deepcopy(state)
        carried.update(run_id=PRIOR, observed_at=now.isoformat(), reports={})
        carried["recovery_frontier"]["service_created_at"] = opened.isoformat()
        carried["reruns"] = {} if self.overlap else {graph.tested: run}
        self.now = now
        self.complete(PRIOR, carried)

    def prior_topic_charge(self) -> None:
        """Charge the earlier modeled opening, then retain its exact merged lifecycle."""
        from boxferry_ci import retry_native_lineage as lineage
        from boxferry_ci.recovery import ordinary_subject

        opened = (
            PRESSURE_PRIOR_OPEN if self.host_pressure else self.fixture.opened - timedelta(hours=80)
        )
        charged = self.fixture.opened - timedelta(minutes=25)
        merged = self.fixture.opened - timedelta(minutes=10)
        self.fixture.starts = opened - timedelta(minutes=30)
        current_main = self.rows["branches/main"]
        epoch_path = retry_prepare.EPOCH_PATH
        raw = self.rows[f"contents/{epoch_path}?ref={B}"]
        epoch = json.loads(base64.b64decode(raw["content"]))
        epoch["opens_at"] = policy._utc_key(charged - timedelta(minutes=1))
        encoded = scheduler.encode(epoch)
        self.fixture.blob(encoded)
        # Reconstruct the same protected modeled record at every admitted base.
        for head in (scheduler.P, B):
            self.fixture.harness.add_files(self.fixture.case, head, {epoch_path: encoded})
        self.install_joined_policy()
        approval_parent = self.rows[f"git/commits/{scheduler.P}"]["parents"][0]["sha"]
        old_tree_id = "a4" * 20
        old_tree = deepcopy(self.rows[f"git/trees/{scheduler.P}?recursive=1"])
        self.rows[f"git/trees/{old_tree_id}?recursive=1"] = {**old_tree, "sha": old_tree_id}
        self.rows[f"git/commits/{TOPIC_OLD_BASE}"] = {
            "sha": TOPIC_OLD_BASE,
            "parents": [{"sha": approval_parent}],
            "tree": {"sha": old_tree_id},
            "verification": {"verified": True, "reason": "valid"},
        }
        self.rows[f"git/commits/{scheduler.P}"]["parents"] = [{"sha": TOPIC_OLD_BASE}]
        for path in (core.WORKFLOW_PATH, retry_prepare.PREPARATION_PATH, epoch_path):
            self.rows[f"contents/{path}?ref={TOPIC_OLD_BASE}"] = self.rows[
                f"contents/{path}?ref={B}"
            ]
        repo = {"id": self.birth.repository_id, "full_name": self.birth.repository}
        association_repo = {"id": repo["id"], "name": "boxferry", "url": scheduler.REST}
        original = deepcopy(self.rows[f"actions/runs/{self.birth.run}"])
        old_ref = self.birth.ref
        old_db = 9189
        original.update(
            id=TOPIC_OLD_RUN,
            head_sha=TOPIC_OLD_HEAD,
            head_branch=old_ref,
            created_at=policy._utc_key(opened + timedelta(seconds=1)),
            updated_at=policy._utc_key(charged - timedelta(seconds=1)),
            pull_requests=[
                {
                    "number": TOPIC_OLD_PR,
                    "id": old_db,
                    "head": {"ref": old_ref, "sha": TOPIC_OLD_HEAD, "repo": association_repo},
                    "base": {"ref": "main", "sha": TOPIC_OLD_BASE, "repo": association_repo},
                }
            ],
            referenced_workflows=[
                {
                    "path": (
                        f"{self.birth.repository}/.github/workflows/shared-dependency-wait.yml@{C}"
                    ),
                    "sha": C,
                }
            ],
        )
        self.rows[f"actions/runs/{TOPIC_OLD_RUN}"] = original
        self.rows[f"actions/runs/{TOPIC_OLD_RUN}/attempts/1"] = deepcopy(original)
        self.active = self.fixture.active = SEED
        c_created = charged - timedelta(seconds=2)
        earlier_count = PRESSURE_BEFORE_PRIOR if self.host_pressure else 0
        actor = self.fixture.case.fixture.harness.actor(
            SEED, self.first_active_ordinal + earlier_count, c_created, TOPIC_OLD_BASE
        )
        actor["created_at"] = policy._utc_key(c_created)
        self.actors[SEED] = self.rows[f"actions/runs/{SEED}"] = actor
        self.bind_job(SEED)
        self.traces[SEED] = {"wire": []}
        self.rows["branches/main"] = {**current_main, "commit": {"sha": TOPIC_OLD_BASE}}
        self.rows[f"compare/{TOPIC_OLD_BASE}...main"] = {"status": "identical"}
        scope = ledger.RunScope(
            self.birth.repository,
            self.birth.repository_id,
            core.WORKFLOW_PATH,
            policy.C,
            TOPIC_OLD_BASE,
            C,
            SEED,
            1,
        )
        graph = ledger.Graph(TOPIC_OLD_PR, TOPIC_OLD_HEAD, TOPIC_OLD_TESTED, TOPIC_OLD_BASE)
        proof = "d" * 64
        proposal = prefix.Proposal(
            ledger.Route.ORDINARY,
            TOPIC_OLD_RUN,
            policy.CI,
            graph,
            TOPIC_OLD_BASE,
            None,
            (C,),
            proof,
            proof,
            proof,
            None,
        )
        writer = ledger.Writer(scope, SEED + 50000)
        self.emit_preparation(
            P1, prefix.encode_intent(writer, proposal, proof), at=charged, caller=TOPIC_OLD_BASE
        )
        self.rows["branches/main"] = current_main
        self.rows[f"compare/{TOPIC_OLD_BASE}...main"] = {"status": "ahead"}
        state = core.decode_artifact(self.provider.archives[SEED + 10000])
        self.now = charged + timedelta(seconds=1)
        state.update(
            observed_at=self.now.isoformat(),
            reruns={TOPIC_OLD_TESTED: TOPIC_OLD_RUN},
            ordinary_subjects={ordinary_subject(TOPIC_OLD_PR, TOPIC_OLD_HEAD): TOPIC_OLD_RUN},
        )
        state["recovery_frontier"]["service_created_at"] = c_created.isoformat()
        self.complete(SEED, state)
        latest = {**original, "run_attempt": 2, "conclusion": "success"}
        self.rows[f"actions/runs/{TOPIC_OLD_RUN}"] = latest
        older = {
            "number": TOPIC_OLD_PR,
            "id": old_db,
            "node_id": "PR_fixture_previous",
            "state": "closed",
            "user": original["actor"],
            "head": {"ref": old_ref, "sha": TOPIC_OLD_HEAD, "repo": repo},
            "base": {"ref": "main", "sha": TOPIC_OLD_BASE, "repo": repo},
            "created_at": policy._utc_key(opened),
            "closed_at": policy._utc_key(merged),
            "merged_at": policy._utc_key(merged),
            "merge_commit_sha": scheduler.P,
            "auto_merge": None,
        }
        topic = (
            f"pulls?state=all&head={quote('Strukturpiloten:' + old_ref, safe='')}"
            f"&per_page={lineage._TOPIC_PAGE}&page=1"
        )
        self.rows[topic].append(older)
        self.rows[f"pulls/{TOPIC_OLD_PR}"] = older
        branch = f"gh-readonly-queue/main/pr-{TOPIC_OLD_PR}-{TOPIC_OLD_BASE}"
        old_group = {
            **original,
            "id": TOPIC_OLD_GROUP,
            "event": "merge_group",
            "head_branch": branch,
            "head_sha": scheduler.P,
            "conclusion": "success",
            "pull_requests": [],
            "created_at": policy._utc_key(charged + timedelta(minutes=1)),
        }
        self.rows[f"actions/runs?head_sha={TOPIC_OLD_HEAD}&per_page={lineage.MAX_LIST}"] = {
            "total_count": 1,
            "workflow_runs": [latest],
        }
        self.rows[f"actions/runs?head_sha={TOPIC_OLD_TESTED}&per_page={lineage.MAX_LIST}"] = {
            "total_count": 0,
            "workflow_runs": [],
        }
        self.rows[f"actions/runs?branch={quote(branch, safe='')}&per_page={lineage.MAX_LIST}"] = {
            "total_count": 1,
            "workflow_runs": [old_group],
        }
        self.rows[f"git/commits/{TOPIC_OLD_TESTED}"] = {
            "sha": TOPIC_OLD_TESTED,
            "parents": [{"sha": TOPIC_OLD_BASE}, {"sha": TOPIC_OLD_HEAD}],
        }
        old_timeline: dict[str, Any] = json.loads(scheduler.encode(self.fixture.timeline))
        pull = old_timeline["data"]["repository"]["pullRequest"]
        pull.update(
            number=TOPIC_OLD_PR,
            id=older["node_id"],
            state="MERGED",
            createdAt=older["created_at"],
            headRefOid=TOPIC_OLD_HEAD,
            baseRefOid=TOPIC_OLD_BASE,
        )
        pull["commits"]["nodes"][0]["commit"].update(
            oid=TOPIC_OLD_HEAD,
            parents={"totalCount": 1, "nodes": [{"oid": TOPIC_OLD_BASE}]},
        )
        events = [
            {"__typename": "PullRequestCommit", "commit": {"oid": TOPIC_OLD_HEAD}},
            *({"__typename": kind} for kind in lineage._EVENTS),
        ]
        pull["timelineItems"].update(nodes=events, totalCount=len(events))
        self.old_timeline = old_timeline

    def extend_host_writer_window(self) -> None:
        """Exercise six real metered writer pages and one additional signed compatible base."""
        current = self.rows[f"git/commits/{B}"]
        pointers = deepcopy(self.rows[f"git/trees/{current['tree']['sha']}?recursive=1"])
        intermediate_tree = "a7" * 20
        self.rows[f"git/trees/{intermediate_tree}?recursive=1"] = {
            **pointers,
            "sha": intermediate_tree,
        }
        self.rows[f"git/commits/{EXTRA_PROTECTED_MAIN}"] = {
            "sha": EXTRA_PROTECTED_MAIN,
            "parents": [{"sha": scheduler.P}],
            "tree": {"sha": intermediate_tree},
            "verification": {"verified": True, "reason": "valid"},
        }
        current["parents"] = [{"sha": EXTRA_PROTECTED_MAIN}]
        queue = f"gh-readonly-queue/main/pr-{self.birth.pr}-{EXTRA_PROTECTED_MAIN}"
        self.rows[f"actions/runs?branch={quote(queue, safe='')}&per_page={policy.MAX_LIST}"] = {
            "total_count": 0,
            "workflow_runs": [],
        }
        seed = self.actors[SEED]
        charged = core.utc(seed["created_at"])
        for start, end, size, offset, base in (
            (self.fixture.starts, charged, PRESSURE_BEFORE_PRIOR, 0, TOPIC_OLD_BASE),
            (
                charged,
                self.fixture.case.fixture.starts[S],
                PRESSURE_AFTER_PRIOR,
                PRESSURE_BEFORE_PRIOR + 1,
                EXTRA_PROTECTED_MAIN,
            ),
        ):
            step = (end - start) / (size + 1)
            for index in range(size):
                run = (PRESSURE_RUN_START if self.paired else 60000) + offset + index
                instant = start + step * (index + 1)
                self.actors[run] = {
                    **seed,
                    "id": run,
                    "run_number": self.first_active_ordinal + offset + index,
                    "created_at": policy._utc_key(instant),
                    "run_started_at": policy._utc_key(instant),
                    "updated_at": policy._utc_key(instant),
                    "head_sha": base,
                    "event": "workflow_run",
                    "status": "completed",
                    "conclusion": "skipped",
                    "pull_requests": [],
                }

    def install_full_success_window(self, *, observation_root: str | None = None) -> None:
        """Publish the real inherited gaps into 30 dated provider-shaped success archives."""
        held = json.loads(history_anchor())
        inherited = held["recovery_frontier"]
        selected = sorted(
            (
                row
                for row in self.actors.values()
                if row["event"] == "workflow_run" and row["conclusion"] == "skipped"
            ),
            key=lambda row: row["run_number"],
        )[-30:]
        self.assertEqual(len(selected), 30)
        previous_now = self.now
        current = core.decode_artifact(self.provider.archives[SEED + 10000])
        current["recovery_frontier"].update(
            observation_gaps=inherited["observation_gaps"],
            pending=inherited["pending"],
        )
        if observation_root is not None:
            current["dependency_state"]["first_seen"].update(held["dependency_state"]["first_seen"])
            current["recovery_frontier"]["legacy_fence"] = inherited["fence"]
            current[core.NATIVE_OBSERVATION_ROOT] = observation_root
        for row in selected:
            run = row["id"]
            when = core.utc(row["created_at"])
            self.now = when + timedelta(seconds=1)
            snapshot = deepcopy(current)
            snapshot.update(run_id=run, observed_at=self.now.isoformat())
            snapshot["recovery_frontier"]["service_created_at"] = when.isoformat()
            self.complete(run, snapshot)
        self.now = previous_now
        visits = () if observation_root is not None else (SEED, S, CALLBACK_S, R, CALLBACK_R)
        for run in visits:
            archived = core.decode_artifact(self.provider.archives[run + 10000])
            archived["recovery_frontier"].update(
                observation_gaps=inherited["observation_gaps"],
                pending=inherited["pending"],
            )
            previous_now = self.now
            self.now = core.utc(archived["observed_at"])
            self.complete(run, archived)
            self.now = previous_now

    def pin_pressure_observation(self) -> tuple[str, int]:
        """Publish the inactive observation before the existing modeled first debit."""
        if not self.preactivation:
            raise AssertionError("an exact inactive rehearsal parent is required")
        rehearsal = self.actors[REHEARSAL]
        prior_main = rehearsal["head_sha"]
        early = core.utc(rehearsal["updated_at"]) + timedelta(seconds=1)
        checkpoint_run = policy._PREACTIVATION_CHECKPOINT_RUN + 100
        self.first_active_ordinal += 1
        for row in self.actors.values():
            if row["run_number"] > rehearsal["run_number"]:
                row["run_number"] += 1
        checkpoint = {
            **rehearsal,
            "id": checkpoint_run,
            "check_suite_id": checkpoint_run + 1,
            "run_number": rehearsal["run_number"] + 1,
            "event": "workflow_run",
            "created_at": policy._utc_key(early),
            "run_started_at": policy._utc_key(early),
        }
        self.actors[checkpoint_run] = checkpoint
        held = json.loads(history_anchor())
        held.update(run_id=checkpoint_run, implementation_revision=C, reports={})
        held["recovery_frontier"]["service_created_at"] = early.isoformat()
        prior_now = self.now
        self.now = early + timedelta(seconds=1)
        held["observed_at"] = self.now.isoformat()
        self.complete(checkpoint_run, held)
        ended = policy._utc_key(core.utc(checkpoint["updated_at"]))
        checkpoint["updated_at"] = ended
        self.completed[checkpoint_run]["updated_at"] = ended
        self.rows[f"actions/runs/{checkpoint_run}/attempts/1"]["updated_at"] = ended
        self.now = prior_now
        archive = self.provider.archives[checkpoint_run + 10000]

        active = (TOPIC_OLD_BASE, scheduler.P, EXTRA_PROTECTED_MAIN, B)
        objects = {
            row["path"]: row["sha"] for row in self.rows[f"git/trees/{B}?recursive=1"]["tree"]
        }
        introduction = active[0]
        self.assertEqual(self.rows[f"git/commits/{introduction}"]["parents"], [{"sha": prior_main}])
        pin = {
            "run": checkpoint_run,
            "ordinal": checkpoint["run_number"],
            "caller": prior_main,
            "reader": C,
            "archive": hashlib.sha256(archive).hexdigest(),
        }
        raw = scheduler.encode(
            {
                "schema": "boxferry.native-observations.v1",
                "reader": C,
                "workflow": objects[core.WORKFLOW_PATH],
                "approval": objects[policy._APPROVAL_PATH],
                "epoch": objects[retry_prepare.EPOCH_PATH],
                "custody": policy._digest(("modeled inactive checkpoint custody", pin)),
                "anchor": base64.b64encode(history_anchor()).decode(),
                "checkpoint": pin,
            }
        )
        path = "automation/data/retry-native-observations.json"
        blob = core._git_blob_id(raw)
        self.fixture.blob(raw)
        for head in active:
            self.rows[f"compare/{head}...main"] = {"status": "ahead"}
            commit = self.rows[f"git/commits/{head}"]
            tree_ids = {head, commit["tree"]["sha"]}
            for tree_id in tree_ids:
                tree = self.rows.get(f"git/trees/{tree_id}?recursive=1")
                if tree is not None and not any(row["path"] == path for row in tree["tree"]):
                    tree["tree"].append(
                        {"path": path, "type": "blob", "mode": "100644", "sha": blob}
                    )
            self.rows[f"contents/{path}?ref={head}"] = {
                "type": "file",
                "encoding": "base64",
                "size": len(raw),
                "sha": blob,
                "content": base64.b64encode(raw).decode(),
            }
        self.rows[f"git/commits/{prior_main}"]["committer"] = {
            "date": rehearsal["created_at"],
        }
        merged = early + timedelta(seconds=3)
        self.assertLess(merged, self.fixture.starts)
        for index, head in enumerate(active):
            self.rows[f"git/commits/{head}"].setdefault(
                "committer", {"date": policy._utc_key(merged + timedelta(seconds=index))}
            )
        association = {
            "number": 803,
            "state": "closed",
            "merge_commit_sha": introduction,
            "merged_at": policy._utc_key(merged),
            "base": {"ref": "main", "repo": {"id": policy.REPO_ID, "full_name": policy.REPO}},
        }
        self.rows[f"commits/{introduction}/pulls?per_page=100"] = [association]
        self.rows["pulls/803"] = {**association, "merged": True}
        return hashlib.sha256(raw).hexdigest(), checkpoint_run

    def dispatch(self, request: Request) -> BytesIO:
        self.assertEqual(self.active, W)
        self.assertEqual(
            request.selector,
            f"/repos/{self.birth.repository}/actions/workflows/dependency-retry-prepare.yml/dispatches",
        )
        assert isinstance(request.data, bytes)
        intent = json.loads(request.data)["inputs"]["proposal"].encode()
        self.emit_preparation(P2, intent, at=self.now)
        if self.cancel:
            self.actors[W].update(status="completed", conclusion="cancelled")
            self.rows[f"actions/runs/{W}/attempts/1"] = deepcopy(self.actors[W])
        if self.ambiguous:
            raise TimeoutError("fixture lost accepted preparation reply")
        return scheduler.DispatchReply(
            scheduler.encode(
                {
                    "workflow_run_id": P2,
                    "run_url": f"{scheduler.REST}/actions/runs/{P2}",
                    "html_url": f"{scheduler.WEB}/actions/runs/{P2}",
                }
            )
        )

    def through_r(self) -> dict[str, Any]:
        state = self.invoke(S)
        self.assertIn(retained.prep.ARCHIVE_FIELD, state, state["infrastructure_errors"])
        observation = retained.prep.read_observation(state)
        self.assertIsNotNone(observation)
        self.assertEqual(list(state["reports"]), [])
        self.complete(S, state)
        marker = self.invoke(CALLBACK_S)
        self.assertEqual(marker[core.NATIVE_RETAINED_PREPARATION_LOCATOR]["run"], S)
        self.complete(CALLBACK_S, marker)
        state = self.invoke(R)
        self.assertIn(retained.prep.ARCHIVE_FIELD, state, state["infrastructure_errors"])
        self.assertEqual(
            state["reports"][self.birth.tested]["evidence_kind"], recovery.HISTORICAL_REPORT
        )
        self.assertEqual(self.statuses, [(R, f"statuses/{self.birth.tested}")])
        self.assertEqual(self.effects, [])
        self.complete(R, state)
        marker = self.invoke(CALLBACK_R)
        self.assertNotIn(retained.prep.ARCHIVE_FIELD, marker)
        self.complete(CALLBACK_R, marker)
        return marker

    def trace(self) -> None:
        for run, trace in self.traces.items():
            summary = {k: v for k, v in trace.items() if k not in {"wire", "stdout"}}
            print(json.dumps({"run": run, **summary}, sort_keys=True))

    def test_ordinary_only_refuses_moved_base_without_retained_probe(self) -> None:
        self.assertNotEqual(self.birth.base, B)
        caller_oid = self.rows[f"git/commits/{B}"]["tree"]["sha"]
        caller_tree = self.rows[f"git/trees/{caller_oid}?recursive=1"]["tree"]
        (policy_row,) = (row for row in caller_tree if row["path"] == retained_policy.POLICY_PATH)
        # A regular dormant file at the signed current caller grants no authority.
        policy_row["path"] = ".github/dependency-native-retained-policy.staged.json"
        self.rows[f"pulls/{self.birth.pr}"]["merge_commit_sha"] = self.birth.tested
        relationship = f"compare/{B}...{self.birth.tested}"
        self.rows[relationship] = {"status": "diverged"}

        with patch.object(recovery, "probe_retained", wraps=recovery.probe_retained) as probe:
            state = self.invoke(S)

        probe.assert_not_called()
        self.assertIn(("GET", relationship), self.traces[S]["wire"])
        self.assertTrue(
            any("merge candidate unavailable" in row for row in state["infrastructure_errors"])
        )
        self.assertFalse(state["scan_ordinary_next"])
        self.assertNotIn(retained.prep.ARCHIVE_FIELD, state)
        self.assertNotIn(self.birth.tested, state["reports"])
        self.assertNotIn(self.birth.tested, state["reruns"])
        self.assertEqual((self.preparations, self.effects), ([], []))

    def test_missing_discovery_ref_does_not_replace_enrolled_proof(self) -> None:
        self.assert_enrolled_with_discovery_ref(None)

    def test_printable_invalid_discovery_ref_does_not_replace_enrolled_proof(self) -> None:
        self.assert_enrolled_with_discovery_ref(" ")

    def assert_enrolled_with_discovery_ref(self, ref: str | None) -> None:
        build_page = scheduled_page_fixture

        def discovery_page(
            repository: str, data: dict[str, Any], rows: list[dict[str, Any]]
        ) -> dict[str, Any]:
            page = build_page(repository, data, rows)
            for edge in page["data"]["repository"]["pullRequests"]["edges"]:
                if ref is None:
                    edge["node"].pop("headRefName")
                else:
                    edge["node"]["headRefName"] = ref
            return page

        with patch(f"{__name__}.scheduled_page_fixture", side_effect=discovery_page):
            self.prior_charge(self.through_r())
            state = self.invoke(W)

        self.assertEqual(self.effects, [self.birth.run], state["infrastructure_errors"])
        self.assertEqual(len(self.preparations), 2)
        self.assertEqual(self.fixture.timeline_reads.count(W), 2)

    def test_scheduled_retained_successor_uses_registered_cli(self) -> None:
        anchor = json.loads(history_anchor())["recovery_frontier"]
        self.assertEqual((len(anchor["observation_gaps"]), len(anchor["pending"])), (58, 7))
        self.assertNotEqual(self.birth.base, B)
        self.assertEqual(self.rows["git/ref/heads/main"]["object"]["sha"], B)
        old_jobs = self.rows[f"actions/runs/{self.birth.run}/attempts/1/jobs?per_page=100"]
        self.assertEqual((old_jobs["total_count"], len(old_jobs["jobs"])), (32, 32))
        self.prior_charge(self.through_r())
        published = self.invoke(W)
        self.trace()
        self.assertEqual(self.effects, [self.birth.run], published["infrastructure_errors"])
        self.assertEqual(len(self.preparations), 2)
        prior, current = self.preparations
        self.assertTrue(set(prior["aliases"]).isdisjoint(current["aliases"]))
        self.assertEqual(current["aliases"], self.traces[W]["aliases"])
        self.assertEqual(
            published["reruns"], {"2" * 40: DISJOINT, self.birth.tested: self.birth.run}
        )
        self.assertEqual(self.traces[W]["preflight"], 11)
        self.assertEqual(self.traces[W]["preflight_reserve"], 11)
        self.assertEqual(self.fixture.timeline_reads.count(W), 2)
        self.assertLessEqual(self.traces[W]["quote"], 500 - core.RECEIPT_SERVICE_REQUESTS)
        self.assertLessEqual(self.traces[W]["total"], self.traces[W]["quote"])
        for run in (S, R, W):
            routes = self.traces[run]["wire"]
            queue = routes.index(
                ("GET", "actions/workflows/ci.yml/runs?event=merge_group&per_page=20")
            )
            first_graphql = routes.index(("POST", "graphql"))
            self.assertLess(queue, first_graphql)

    def test_scheduled_retained_accepted_preparation_reply_lost(self) -> None:
        self.prior_charge(self.through_r())
        self.ambiguous = True
        published = self.invoke(W)
        self.trace()
        self.assertEqual(len(self.preparations), 2)
        self.assertEqual(self.effects, [])
        self.assertIn(DISJOINT, published["reruns"].values())
        self.assertNotIn(self.birth.run, published["reruns"].values())
        self.assertNotIn("final", self.traces[W])

    def test_scheduled_retained_consumer_cancels_after_charge(self) -> None:
        self.prior_charge(self.through_r())
        self.cancel = True
        published = self.invoke(W)
        self.trace()
        self.assertEqual(len(self.preparations), 2)
        self.assertEqual(self.effects, [])
        self.assertIn(DISJOINT, published["reruns"].values())
        self.assertNotIn("final", self.traces[W])

    def test_scheduled_retained_occurrence_changes_at_last_read(self) -> None:
        self.prior_charge(self.through_r())
        self.stale = True
        published = self.invoke(W)
        self.trace()
        self.assertEqual(len(self.preparations), 2)
        self.assertEqual(self.effects, [])
        self.assertIn("final", self.traces[W])
        self.assertIn(self.birth.run, published["reruns"].values())
        self.assertTrue(
            any(
                "original failed PR attempt does not have exact identity" in error
                for error in published["infrastructure_errors"]
            )
        )

    def test_scheduled_retained_preflight_checks_prior_aliases(self) -> None:
        self.overlap = True
        self.prior_charge(self.through_r())
        published = self.invoke(W)
        self.trace()
        self.assertEqual(len(self.preparations), 1)
        self.assertEqual(self.effects, [])
        self.assertEqual(self.traces[W]["preflight"], 11)
        self.assertTrue(
            any("already charged or used" in error for error in published["infrastructure_errors"])
        )

    def test_scheduled_retained_refuses_short_budget_before_preflight(self) -> None:
        self.prior_charge(self.through_r())
        self.invoke(W)
        self.assertEqual(self.effects, [self.birth.run])
        quote = self.traces[W]["quote"]
        self.assertTrue(self.doCleanups())
        self.setUp()
        self.prior_charge(self.through_r())
        self.request_limit = quote + core.RECEIPT_SERVICE_REQUESTS - 1
        published = self.invoke(W)
        self.trace()
        self.assertEqual(len(self.preparations), 1)
        self.assertEqual(self.effects, [])
        self.assertNotIn("preflight", self.traces[W])
        self.assertEqual(
            self.traces[W]["quote"], self.request_limit - core.RECEIPT_SERVICE_REQUESTS + 1
        )
        self.assertTrue(any("headroom" in error for error in published["infrastructure_errors"]))

    def test_queue_discovery_precedes_retained_and_ordinary_callback_keeps_its_report(self) -> None:
        self.install_ordinary_callback()
        self.queue_visible = True
        staged = self.invoke(S)
        self.assertIn(retained.prep.ARCHIVE_FIELD, staged, staged["infrastructure_errors"])
        first = self.traces[S]["wire"]
        discovery = first.index(
            ("GET", "actions/workflows/ci.yml/runs?event=merge_group&per_page=20")
        )
        graphql = [i for i, request in enumerate(first) if request == ("POST", "graphql")]
        self.assertLess(discovery, graphql[0])
        self.assertEqual(graphql[1], graphql[0] + 1)
        self.complete(S, staged)
        ordinary = self.invoke(CALLBACK_S)
        self.assertIn(ORDINARY_TESTED, ordinary["reports"], ordinary["infrastructure_errors"])
        self.assertEqual(ordinary["reports"][ORDINARY_TESTED]["status"], "pass")
        self.assertNotIn(retained.prep.ARCHIVE_FIELD, ordinary)
        self.assertEqual(ordinary[core.NATIVE_RETAINED_PREPARATION_LOCATOR]["run"], S)
        self.assertEqual(self.effects, [])

    @unittest.skipUnless(hasattr(policy, "MAX_WRITER_BASES"), "joined writer source required")
    def test_scheduled_second_same_topic_after_protected_queue_merge(self) -> None:
        self.prior_topic_charge()
        self.through_r()
        result = self.invoke(W)
        self.trace()
        self.assertEqual(result["infrastructure_errors"], [])
        self.assertEqual(self.effects, [self.birth.run])
        self.assertEqual(len(self.preparations), 2)
        first, second = self.preparations
        self.assertTrue(set(first["aliases"]).isdisjoint(second["aliases"]))
        self.assertEqual(
            result["reruns"],
            {
                TOPIC_OLD_TESTED: TOPIC_OLD_RUN,
                self.birth.tested: self.birth.run,
            },
        )

    @unittest.skipUnless(hasattr(policy, "MAX_WRITER_BASES"), "joined writer source required")
    def test_scheduled_second_same_topic_refuses_one_request_short(self) -> None:
        self.prior_topic_charge()
        self.through_r()
        self.request_limit = 485
        result = self.invoke(W)
        self.trace()
        self.assertEqual(
            self.traces[W]["quote"], self.request_limit - core.RECEIPT_SERVICE_REQUESTS + 1
        )
        self.assertTrue(any("headroom" in error for error in result["infrastructure_errors"]))
        self.assertNotIn("preflight", self.traces[W])
        self.assertEqual(len(self.preparations), 1)
        self.assertEqual(self.effects, [])
        self.assertEqual(result["reruns"], {TOPIC_OLD_TESTED: TOPIC_OLD_RUN})

    @unittest.skipUnless(hasattr(policy, "MAX_WRITER_BASES"), "joined writer source required")
    def test_scheduled_second_same_topic_rechecks_signed_tree_after_debit(self) -> None:
        self.prior_topic_charge()
        self.through_r()
        self.change_signed_tree = True
        result = self.invoke(W)
        self.trace()
        self.assertTrue(
            any("signed tree pointer" in error for error in result["infrastructure_errors"])
        )
        self.assertEqual(len(self.preparations), 2)
        self.assertEqual(self.effects, [])
        self.assertEqual(
            result["reruns"],
            {
                TOPIC_OLD_TESTED: TOPIC_OLD_RUN,
                self.birth.tested: self.birth.run,
            },
        )

    @unittest.skipUnless(
        hasattr(policy, "_PREACTIVATION_CHECKPOINT_CREATED"), "joined preactivation floor required"
    )
    def test_registered_retained_refuses_a_missing_preactivation_rehearsal(self) -> None:
        self.prior_topic_charge()
        rehearsal = self.actors.pop(REHEARSAL)
        self.assertEqual(rehearsal["run_number"], 1770)
        self.assertEqual(rehearsal["created_at"], policy._utc_key(REHEARSAL_TIME))
        result = self.invoke(S)
        self.assertTrue(
            any(
                "preactivation" in error or "omits or duplicates a protected ordinal" in error
                for error in result["infrastructure_errors"]
            ),
            result["infrastructure_errors"],
        )
        self.assertNotIn(retained.prep.ARCHIVE_FIELD, result)
        self.assertEqual(len(self.preparations), 1)
        self.assertEqual(self.effects, [])

    @unittest.skipUnless(
        hasattr(policy, "_PREACTIVATION_CHECKPOINT_CREATED"), "joined preactivation floor required"
    )
    def test_registered_refuses_a_different_independent_approval_before_dispatch(self) -> None:
        approval = policy._APPROVAL_PATH
        enrolled = self.rows[f"contents/{approval}?ref={scheduler.P}"]
        other_history = json.loads(base64.b64decode(enrolled["content"]))
        other_history["record"] = "ee" * 32
        raw = scheduler.encode(other_history)
        self.fixture.blob(raw)
        for head, alternate_tree in ((scheduler.P, "ac" * 20), (B, "ad" * 20)):
            self.fixture.harness.add_files(self.fixture.case, head, {approval: raw})
            self.rows[f"git/commits/{head}"]["tree"] = {"sha": alternate_tree}
            same_tree = self.rows[f"git/trees/{head}?recursive=1"]
            same_tree["sha"] = alternate_tree
            self.rows[f"git/trees/{alternate_tree}?recursive=1"] = deepcopy(same_tree)
        state = self.invoke(S)
        self.assertTrue(
            any(
                "retained shared history differs from the independent native approval" in error
                for error in state["infrastructure_errors"]
            ),
            state["infrastructure_errors"],
        )
        self.assertNotIn(retained.prep.ARCHIVE_FIELD, state)
        self.assertNotIn("preflight", self.traces[S])
        self.assertEqual(self.preparations, [])
        self.assertEqual(self.effects, [])

    def test_host_pressure_stock_restore_preserves_the_prior_debit(self) -> None:
        self.prior_topic_charge()
        self.extend_host_writer_window()
        self.through_r()
        result = self.invoke(W)
        self.trace()
        wire = self.traces[W]["wire"]
        pages = [
            route for method, route in wire if method == "GET" and "&per_page=100&page=" in route
        ]
        self.assertIn("6", {parse_qs(urlsplit(route).query)["page"][0] for route in pages})
        self.assertEqual(self.traces[W]["terminal_queue_groups"], 20)
        self.assertEqual(self.traces[W]["queue_membership_reads"], 1)
        self.assertEqual(self.traces[W]["open_pr_count"], 3)
        self.assertTrue(any("headroom" in error for error in result["infrastructure_errors"]))
        self.assertEqual(self.effects, [])
        self.assertEqual(len(self.preparations), 1)
        self.assertEqual(self.traces[W]["quote"], 497)

    def test_host_pressure_full_stock_success_page_holds_all_gaps(self) -> None:
        self.prior_topic_charge()
        self.extend_host_writer_window()
        self.through_r()
        self.install_full_success_window()
        result = self.invoke(W)
        self.trace()
        self.assertEqual(self.effects, [])
        self.assertEqual(len(self.preparations), 1)
        self.assertEqual(result["reruns"], {TOPIC_OLD_TESTED: TOPIC_OLD_RUN})
        frontier = result["recovery_frontier"]
        self.assertTrue(
            frontier.get("observation_gaps") or frontier.get("observation_gap_overflow")
        )

    def restored_host_pressure(self) -> tuple[bytes, int]:
        self.assertTrue(self.paired)
        self.prior_topic_charge()
        self.extend_host_writer_window()
        marker, checkpoint = self.pin_pressure_observation()
        self.install_full_success_window(observation_root=marker)
        checkpoint_bytes = self.provider.archives[checkpoint + 10000]
        marker = self.through_r()
        self.assertEqual(self.provider.archives[checkpoint + 10000], checkpoint_bytes)
        root = marker[core.NATIVE_OBSERVATION_ROOT]
        for run in (S, CALLBACK_S, R, CALLBACK_R):
            state = core.decode_artifact(self.provider.archives[run + 10000])
            self.assertEqual(root, state[core.NATIVE_OBSERVATION_ROOT])
        return checkpoint_bytes, checkpoint

    def stage_retained_landing(self, *, change_landing_after_debit: bool) -> list[tuple[int, str]]:
        staged_path = policy._STAGED_RETAINED_POLICY_PATH
        active_path = policy._RETAINED_POLICY_PATH
        for head in (
            TOPIC_OLD_BASE,
            scheduler.P,
            EXTRA_PROTECTED_MAIN,
            B,
        ):
            commit = self.rows.get(f"git/commits/{head}")
            if commit is None:
                assert head == EXTRA_PROTECTED_MAIN
                continue
            for key in dict.fromkeys((head, commit["tree"]["sha"])):
                source = self.rows.get(f"git/trees/{key}?recursive=1")
                if source is None or any(row["path"] == staged_path for row in source["tree"]):
                    continue
                active = next(dict(row) for row in source["tree"] if row["path"] == active_path)
                source["tree"].append(dict(active, path=staged_path))
                if head == TOPIC_OLD_BASE:
                    source["tree"] = [row for row in source["tree"] if row["path"] != active_path]
        p = self.rows[f"git/commits/{scheduler.P}"]
        original_parent = p["parents"]
        assert original_parent == [{"sha": TOPIC_OLD_BASE}]
        tree = deepcopy(self.rows[f"git/trees/{p['tree']['sha']}?recursive=1"])
        tree["sha"] = STAGED_LANDING_TREE
        self.rows[f"git/trees/{STAGED_LANDING_TREE}?recursive=1"] = tree
        self.rows[f"git/commits/{STAGED_LANDING}"] = {
            **deepcopy(p),
            "sha": STAGED_LANDING,
            "tree": {"sha": STAGED_LANDING_TREE},
        }
        p["parents"] = [{"sha": STAGED_LANDING}]
        queue = (
            f"actions/runs?branch=gh-readonly-queue%2Fmain%2Fpr-{TOPIC_OLD_PR}-{STAGED_LANDING}"
            "&per_page=50"
        )
        old_queue = queue.replace(STAGED_LANDING, TOPIC_OLD_BASE)
        (old_group,) = self.rows[old_queue]["workflow_runs"]
        self.rows[queue] = {
            "total_count": 1,
            "workflow_runs": [
                dict(
                    old_group,
                    head_branch=f"gh-readonly-queue/main/pr-{TOPIC_OLD_PR}-{STAGED_LANDING}",
                )
            ],
        }
        older = self.rows[f"pulls/{TOPIC_OLD_PR}"]
        landed = policy._utc_key(core.utc(old_group["created_at"]) - timedelta(seconds=2))
        summary = {
            "number": 406,
            "state": "closed",
            "base": older["base"],
            "merge_commit_sha": STAGED_LANDING,
            "merged_at": landed,
        }

        # These are the only additional provider responses. The clock wrapper
        # removes the datetime subclass returned by the registered fixture clock.
        base_open = self.provider.open
        seen: list[tuple[int, str]] = []

        def routed(request: Request, timeout: float) -> BytesIO:
            if request.full_url == f"{scheduler.REST}/{queue}":
                self.traces[self.active]["wire"].append(("GET", queue))
                return scheduler.DispatchReply(scheduler.encode(self.rows[queue]))
            visible = summary
            if change_landing_after_debit and self.active == W and len(self.preparations) == 2:
                visible = {
                    **summary,
                    "merged_at": policy._utc_key(core.utc(landed) - timedelta(seconds=1)),
                }
            if request.full_url == f"{scheduler.REST}/commits/{STAGED_LANDING}/pulls?per_page=100":
                seen.append((self.active, "summary"))
                return scheduler.DispatchReply(scheduler.encode([visible]))
            if request.full_url == f"{scheduler.REST}/pulls/406":
                seen.append((self.active, "exact"))
                return scheduler.DispatchReply(scheduler.encode({**visible, "merged": True}))
            return base_open(request, timeout)

        self.enterContext(patch.object(self.provider, "open", side_effect=routed))
        merge_time = recovery._observation_merge_time

        def native_parsed_time(api: core.GitHub, head: str) -> datetime:
            adopted = merge_time(api, head)
            if head == STAGED_LANDING:
                return datetime.fromtimestamp(adopted.timestamp(), UTC)
            return adopted

        self.enterContext(
            patch.object(recovery, "_observation_merge_time", side_effect=native_parsed_time)
        )
        return seen

    def run_staged_retained(
        self, *, pressure: bool, change_landing_after_debit: bool = False
    ) -> list[tuple[int, str]]:
        self.prior_topic_charge()
        if pressure:
            self.extend_host_writer_window()
            marker, _ = self.pin_pressure_observation()
            self.install_full_success_window(observation_root=marker)
        seen = self.stage_retained_landing(change_landing_after_debit=change_landing_after_debit)
        self.through_r()
        return seen

    def assert_staged_retry(self, result: dict[str, Any], seen: list[tuple[int, str]]) -> None:
        scope = self.traces[W]
        self.assertEqual(self.effects, [self.birth.run])
        self.assertEqual(len(self.preparations), 2)
        self.assertEqual(
            result["reruns"],
            {
                TOPIC_OLD_TESTED: TOPIC_OLD_RUN,
                self.birth.tested: self.birth.run,
            },
        )
        self.assertLessEqual(scope["total"], scope["quote"])
        self.assertEqual(seen.count((W, "summary")), 2)
        self.assertEqual(seen.count((W, "exact")), 2)
        self.trace()

    def test_host_pressure_restored_staged_at_468(self) -> None:
        seen = self.run_staged_retained(pressure=True)
        result = self.invoke(W)
        self.assert_staged_retry(result, seen)
        self.assertEqual(self.traces[W]["quote"], 468)
        self.assertEqual(self.traces[W]["total"], 456)

    def test_staged_sparse(self) -> None:
        seen = self.run_staged_retained(pressure=False)
        closure = recovery.native_final_reader_closure
        authorize = prefix.authorize
        live_source: list[tuple[core.GitHub, str, str, recovery.NativeSourceProof]] = []

        def observe_closure(
            api: core.GitHub,
            implementation: str,
            caller: str,
            *,
            source_proof: recovery.NativeSourceProof,
        ) -> None:
            self.assertTrue(source_proof.covers(api, implementation, caller, ()))
            live_source.append((api, implementation, caller, source_proof))
            closure(api, implementation, caller, source_proof=source_proof)

        def observe_authorization(
            api: core.GitHub,
            epoch: prefix.Epoch,
            preparation_run: int,
            consumer: ledger.Writer,
            route: retry_routes.RouteProof,
            *,
            nonce: str,
            deadline: float,
        ) -> prefix.Permit:
            ((source_api, implementation, caller, proof),) = live_source
            self.assertIs(api, source_api)
            self.assertFalse(proof.covers(api, implementation, caller, ()))
            return authorize(
                api, epoch, preparation_run, consumer, route, nonce=nonce, deadline=deadline
            )

        with (
            patch.object(recovery, "native_final_reader_closure", side_effect=observe_closure),
            patch.object(prefix, "authorize", side_effect=observe_authorization),
        ):
            self.assert_staged_retry(self.invoke(W), seen)
        self.assertEqual(self.traces[W]["quote"], 455)
        self.assertEqual(self.traces[W]["total"], 438)

    def test_host_pressure_restored_staged_one_short(self) -> None:
        seen = self.run_staged_retained(pressure=True)
        self.request_limit = 467 + core.RECEIPT_SERVICE_REQUESTS
        state = self.invoke(W)
        trace = self.traces[W]
        self.assertEqual(trace["quote"], 468)
        self.assertNotIn("preflight", trace)
        self.assertEqual(self.effects, [])
        self.assertEqual(len(self.preparations), 1)
        self.assertEqual(state["reruns"], {TOPIC_OLD_TESTED: TOPIC_OLD_RUN})
        self.assertTrue(any("headroom" in x for x in state["infrastructure_errors"]))
        self.assertEqual(seen.count((W, "summary")), 1)
        self.assertEqual(seen.count((W, "exact")), 1)
        self.trace()

    def test_host_pressure_restored_staged_landing_drift_after_debit(self) -> None:
        seen = self.run_staged_retained(pressure=True, change_landing_after_debit=True)
        state = self.invoke(W)
        self.assertEqual(seen.count((W, "summary")), 2)
        self.assertEqual(seen.count((W, "exact")), 2)
        self.assertTrue(
            any(
                "adoption differs from its priced proof" in x
                for x in state["infrastructure_errors"]
            )
        )
        self.assertEqual(self.effects, [])
        self.assertEqual(len(self.preparations), 2)
        self.assertTrue(self.preparations[-1]["charged"])
        self.assertEqual(
            state["reruns"],
            {
                TOPIC_OLD_TESTED: TOPIC_OLD_RUN,
                self.birth.tested: self.birth.run,
            },
        )
        self.trace()

    def test_staged_source_proof_closed_before_dispatch_refuses(self) -> None:
        self.run_staged_retained(pressure=False)
        closure = recovery.retry_prefix_reader_closure

        def close_then_verify(
            api: core.GitHub,
            implementation: str,
            caller: str,
            *,
            source_proof: recovery.NativeSourceProof,
        ) -> None:
            source_proof.close()
            closure(api, implementation, caller, source_proof=source_proof)

        with patch.object(recovery, "retry_prefix_reader_closure", side_effect=close_then_verify):
            state = self.invoke(W)
        self.assertEqual(self.effects, [])
        self.assertEqual(len(self.preparations), 1)
        self.assertTrue(
            any("escaped its verified source" in x for x in state["infrastructure_errors"])
        )
        self.trace()

    def test_host_pressure_restored_two_slots_with_sticky_observations(self) -> None:
        checkpoint_bytes, checkpoint = self.restored_host_pressure()
        result = self.invoke(W)
        self.assertEqual(self.provider.archives[checkpoint + 10000], checkpoint_bytes)
        self.trace()
        trace = self.traces[W]
        self.assertEqual(trace["queue_membership_reads"], 1)
        self.assertEqual(trace["terminal_queue_groups"], 20)
        self.assertLessEqual(trace["quote"], 500 - core.RECEIPT_SERVICE_REQUESTS)
        self.assertEqual(
            result["reruns"], {TOPIC_OLD_TESTED: TOPIC_OLD_RUN, self.birth.tested: self.birth.run}
        )
        self.assertEqual(self.effects, [self.birth.run])
        self.assertEqual(len(self.preparations), 2)
        self.assertIn(core.NATIVE_OBSERVATION_ROOT, result)
        inherited = json.loads(history_anchor())["recovery_frontier"]
        frontier = result["recovery_frontier"]
        self.assertEqual(set(frontier["observation_gaps"]), set(inherited["observation_gaps"]))
        self.assertCountEqual(frontier["pending"], inherited["pending"])
        self.assertFalse(any("refused" in error for error in result["infrastructure_errors"]))
        self.assertEqual(trace["quote"], 467)

    def test_host_pressure_restored_one_request_short_does_not_dispatch(self) -> None:
        self.restored_host_pressure()
        self.request_limit = 467 + core.RECEIPT_SERVICE_REQUESTS - 1
        result = self.invoke(W)
        self.trace()
        self.assertEqual(self.traces[W]["quote"], 467)
        self.assertEqual(result["reruns"], {TOPIC_OLD_TESTED: TOPIC_OLD_RUN})
        self.assertTrue(any("headroom" in error for error in result["infrastructure_errors"]))
        self.assertEqual(len(self.preparations), 1)
        self.assertEqual(self.effects, [])

    def test_host_pressure_restored_cutoff_after_last_original_preserves_debits(self) -> None:
        self.restored_host_pressure()
        self.expire_after_last_original = True
        clock = SimpleNamespace(
            monotonic=lambda: monotonic() + (500.0 if self.cutoff_reached else 0.0),
            sleep=sleep,
        )
        with patch.object(engine, "time", clock), patch.object(core, "time", clock):
            result = self.invoke(W)
        self.trace()
        self.assertTrue(self.cutoff_reached)
        self.assertEqual(len(self.preparations), 2)
        self.assertEqual(self.effects, [])
        self.assertEqual(
            result["reruns"], {TOPIC_OLD_TESTED: TOPIC_OLD_RUN, self.birth.tested: self.birth.run}
        )

    def test_host_pressure_restored_changed_pointer_preserves_debits(self) -> None:
        self.restored_host_pressure()
        self.change_signed_tree = True
        result = self.invoke(W)
        self.trace()
        self.assertEqual(len(self.preparations), 2)
        self.assertEqual(self.effects, [])
        self.assertEqual(
            result["reruns"], {TOPIC_OLD_TESTED: TOPIC_OLD_RUN, self.birth.tested: self.birth.run}
        )
        self.assertTrue(any("retained" in error for error in result["infrastructure_errors"]))
