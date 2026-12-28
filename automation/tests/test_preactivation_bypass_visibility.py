"""Offline stock-C protection visibility at the end of a fenced visit."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import UTC, datetime, timedelta
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request

import test_native_ordinary_scheduler as scheduled
from native_retry_fixtures import preparation_workflow, rehearsal_writer
from test_eligibility import scheduled_page_fixture
from test_retry_cutover import QUEUE_RUNS, CutoverAPI

from boxferry_ci import admission, admission_job, recovery
from boxferry_ci import eligibility as core

REPO = core.PRODUCER_REPOSITORY
REPO_ID = 1318220645
CALLER = "b" * 40
READER = "c" * 40
TREE = "d" * 40
EPOCH = "automation/data/retry-prefix-epoch.json"
APPROVAL = "automation/data/retry-native-approval.json"
RULES = "rules/branches/main?per_page=100&page=1"
ORG, REPOSITORY = 17023551, 26438060
NOW = datetime(2026, 12, 21, 14, tzinfo=UTC)
HEADLINE = "Dependency eligibility preactivation bypass visibility: "


def ruleset(identifier: int) -> str:
    return f"rulesets/{identifier}?includes_parents=true"


class PreactivationVisibilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = core.GitHub(REPO, "detached-c-token")
        self.wire = CutoverAPI()
        self.wire.repository = REPO
        self.wire.responses[""] = {"full_name": REPO, "id": REPO_ID, "default_branch": "main"}
        self.wire.responses[f"compare/{CALLER}...main"] = {"status": "identical"}
        self.wire.responses[f"git/commits/{READER}"] = {
            "sha": READER,
            "committer": {"date": (NOW - timedelta(days=1)).isoformat()},
        }
        self.wire.responses[f"git/commits/{CALLER}"] = {
            "sha": CALLER,
            "tree": {"sha": TREE},
            "verification": {"verified": True, "reason": "valid"},
            "committer": {"date": (NOW - timedelta(days=1)).isoformat()},
        }
        self.wire.responses["branches/main"] = {
            "name": "main",
            "commit": {"sha": CALLER},
            "protected": True,
        }
        self.wire.responses[QUEUE_RUNS] = {"workflow_runs": []}
        self.row = rehearsal_writer(run=50590257001, caller=CALLER, reader=READER, created=NOW)
        self.row.update(status="in_progress", conclusion=None)
        self.wire.add(self.row)
        root = Path(__file__).resolve().parents[2]
        leaf = core.SHARED_WORKFLOW_PATH.removeprefix(REPO + "/")
        pin, _ = admission.parse_manifest((root / admission.MANIFEST_PATH).read_bytes())
        caller = (root / core.WORKFLOW_PATH).read_bytes()
        caller_lines = [line.split(b" #", 1)[0] for line in caller.splitlines()]
        self.assertIn(f"    uses: {core.SHARED_WORKFLOW_PATH}@{pin}".encode(), caller_lines)
        self.assertIn(f"      automation-sha: {pin}".encode(), caller_lines)
        pinned = pin.encode()
        self.assertEqual(caller.count(pinned), 2)
        self.sources = {
            core.WORKFLOW_PATH: caller.replace(pinned, READER.encode()),
            leaf: (root / leaf).read_bytes(),
            admission_job.PREPARATION_WORKFLOW: preparation_workflow(READER),
        }
        self.install_sources()
        organization = {
            "ruleset_id": ORG,
            "ruleset_source_type": "Organization",
            "ruleset_source": "Strukturpiloten",
        }
        repository = {
            "ruleset_id": REPOSITORY,
            "ruleset_source_type": "Repository",
            "ruleset_source": REPO,
        }
        self.wire.responses[RULES] = [
            {
                **organization,
                "type": "required_status_checks",
                "parameters": {
                    "required_status_checks": [{"context": "Required CI", "integration_id": 15368}]
                },
            },
            {
                **repository,
                "type": "merge_queue",
                "parameters": {
                    "grouping_strategy": "ALLGREEN",
                    "max_entries_to_build": 1,
                    "max_entries_to_merge": 1,
                },
            },
        ]
        for identifier, kind, source in (
            (ORG, "Organization", "Strukturpiloten"),
            (REPOSITORY, "Repository", REPO),
        ):
            self.wire.responses[ruleset(identifier)] = {
                "id": identifier,
                "target": "branch",
                "enforcement": "active",
                "source_type": kind,
                "source": source,
                "name": "UNTRUSTED-PROVIDER-TEXT",
                "bypass_actors": [
                    {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"},
                    {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"},
                ],
            }
        self.paths: list[str] = []
        self.stderr = StringIO()
        self.output = Path(self.enterContext(tempfile.TemporaryDirectory())) / core.STATE_FILE
        self.enterContext(redirect_stderr(self.stderr))
        self.enterContext(patch.object(core, "build_opener", return_value=self.wire))
        self.open = self.wire.open
        self.enterContext(patch.object(self.wire, "open", side_effect=self.open_response))

    def install_sources(self) -> None:
        self.wire.files(CALLER, self.sources)
        self.wire.responses[f"git/trees/{TREE}?recursive=1"] = {
            **self.wire.responses[f"git/trees/{CALLER}?recursive=1"],
            "sha": TREE,
        }

    def open_response(self, request: Request, timeout: float) -> BytesIO:
        suffix = request.selector.removeprefix(f"/repos/{REPO}").lstrip("/")
        self.paths.append(suffix)
        if suffix in (RULES, ruleset(ORG), ruleset(REPOSITORY)):
            self.assertTrue(self.output.is_file() or getattr(self, "direct", False))
        if request.selector == "/graphql":
            assert isinstance(request.data, bytes)
            data = json.loads(request.data)
            if data["query"] == core._SCHEDULED_OPEN_PR_QUERY:
                return BytesIO(json.dumps(scheduled_page_fixture(REPO, data, [])).encode())
        return self.open(request, timeout)

    def visit(self) -> dict:
        return core.service(
            self.api,
            event_name="schedule",
            event={},
            implementation=READER,
            run_id=self.row["id"],
            run_attempt=1,
            output=self.output,
            now=NOW,
        )

    def diagnostic(self) -> dict:
        self.direct = True
        core._observe_preactivation_bypasses(self.api, self.row, READER)
        return self.result()

    def result(self) -> dict:
        messages = [
            line.removeprefix(HEADLINE)
            for line in self.stderr.getvalue().splitlines()
            if line.startswith(HEADLINE)
        ]
        self.assertEqual(len(messages), 1)
        self.assertNotIn("UNTRUSTED-PROVIDER-TEXT", messages[0])
        return json.loads(messages[0])

    def test_idle_qualified_schedule_emits_after_archive_and_keeps_regular_state(self) -> None:
        state = self.visit()
        output = self.output.read_bytes()
        result = self.result()
        self.assertEqual(json.loads(output), state)
        self.assertEqual(state["reports"], {})
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertEqual(self.wire.posts, [])
        self.assertEqual(result["caller"], CALLER)
        self.assertEqual(result["reader"], READER)
        self.assertEqual(result["run"], self.row["id"])
        self.assertEqual(result["attempt"], 1)
        self.assertEqual(result["workflow"], 406525455)
        self.assertEqual(result["rules"], "stable")
        self.assertTrue(result["qualified"])
        actors = [["OrganizationAdmin", None, "always"], ["RepositoryRole", 5, "always"]]
        digest = hashlib.sha256(json.dumps(actors, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(
            [
                (r["id"], r["status"], r["actor_count"], r["actors_sha256"])
                for r in result["rulesets"]
            ],
            [(ORG, "visible", 2, digest), (REPOSITORY, "visible", 2, digest)],
        )
        self.assertFalse(any("retry-prefix-epoch.json" in path for path in self.paths))
        self.assertEqual(self.paths[-4:], [RULES, ruleset(ORG), ruleset(REPOSITORY), RULES])
        total = self.api.requests
        with patch.object(core, "_observe_preactivation_bypasses"):
            self.api = core.GitHub(REPO, "detached-c-token")
            self.assertEqual(self.visit(), state)
        self.assertEqual(self.output.read_bytes(), output)
        self.assertEqual(total - self.api.requests, 8)
        print(f"fenced stock schedule paid {self.api.requests} + 8 diagnostic reads")

    def test_omission_does_not_hide_the_other_ruleset_or_clear_stock_denial(self) -> None:
        del self.wire.responses[ruleset(ORG)]["bypass_actors"]
        result = self.diagnostic()
        self.assertEqual([r["status"] for r in result["rulesets"]], ["omitted", "visible"])
        self.assertFalse(result["qualified"])
        self.assertEqual(self.api.requests, 8)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "bypass_actors not returned"):
            recovery.protection(self.api, "main")
        self.assertEqual(self.paths[-2:], [RULES, ruleset(ORG)])

    def test_invalid_detail_is_sanitized_and_the_other_detail_is_still_paid(self) -> None:
        self.wire.responses[ruleset(ORG)]["bypass_actors"] = [
            {"actor_type": "INJECT-PROVIDER-DETAIL", "actor_id": 41, "bypass_mode": "always"}
        ]
        result = self.diagnostic()
        self.assertFalse(result["qualified"])
        self.assertEqual([r["status"] for r in result["rulesets"]], ["unavailable", "visible"])
        self.assertNotIn("INJECT-PROVIDER-DETAIL", self.stderr.getvalue())
        self.assertEqual(self.paths[-4:], [RULES, ruleset(ORG), ruleset(REPOSITORY), RULES])

    def test_rules_change_during_detail_reads_is_inconclusive(self) -> None:
        original = self.wire.items
        read = 0

        def changed(path: str) -> list:
            nonlocal read
            rows = original(path)
            if path == RULES:
                read += 1
                if read == 2:
                    rows[0]["parameters"]["required_status_checks"][0]["integration_id"] = None
            return rows

        with patch.object(self.wire, "items", side_effect=changed):
            result = self.diagnostic()
        self.assertEqual(result["rules"], "changed")
        self.assertFalse(result["qualified"])

    def test_unrelated_or_active_source_never_spends_on_protection_details(self) -> None:
        def paths() -> tuple[list[str], str]:
            self.stderr.truncate(0)
            self.stderr.seek(0)
            self.paths.clear()
            core._observe_preactivation_bypasses(self.api, self.row, READER)
            return self.paths, self.stderr.getvalue()

        for addition in (
            {EPOCH: b"malformed but tracked"},
            {APPROVAL: b"{}"},
            {"automation/data/retry-native-policy.json": b"{}"},
            {},
        ):
            with self.subTest(addition=addition):
                baseline = self.sources.copy()
                self.sources.update(addition)
                if not addition:
                    self.sources.pop(admission_job.PREPARATION_WORKFLOW)
                self.install_sources()
                queried, output = paths()
                self.assertEqual(
                    queried, [f"git/commits/{CALLER}", f"git/trees/{TREE}?recursive=1"]
                )
                self.assertEqual(output, "")
                self.sources = baseline

    def test_unexpected_effective_source_cannot_select_either_detail(self) -> None:
        self.wire.responses[RULES][0]["ruleset_source"] = "FOREIGN-SOURCE-DO-NOT-PRINT"
        result = self.diagnostic()
        self.assertEqual(result["rules"], "unverified")
        self.assertEqual([row["status"] for row in result["rulesets"]], ["not-read", "not-read"])
        self.assertFalse(result["qualified"])
        self.assertEqual(self.api.requests, 5)
        self.assertNotIn("FOREIGN-SOURCE-DO-NOT-PRINT", self.stderr.getvalue())
        self.assertNotIn(ruleset(ORG), self.paths)
        self.assertNotIn(ruleset(REPOSITORY), self.paths)

    def test_late_signed_reply_cannot_spend_the_reserved_work(self) -> None:
        # Adding ten seconds at this clock origin rounds up past the duration.
        self.assert_signed_reply_stops(started=250.00000000000009, elapsed=11)

    def test_signed_reply_at_deadline_cannot_spend_the_reserved_work(self) -> None:
        self.assert_signed_reply_stops(started=250.0, elapsed=10)

    def assert_signed_reply_stops(self, *, started: float, elapsed: int) -> None:
        original = self.open
        sampled = started
        self.api.deadline = deadline = started + 50
        self.api.request_limit = budget = 40

        def slow(request: Request, timeout: float) -> BytesIO:
            nonlocal sampled
            self.assertEqual(timeout, 10)
            self.assertEqual(self.api.request_limit, 8)
            self.assertLessEqual(self.api.deadline, deadline - 40)
            sampled += elapsed
            return original(request, timeout)

        self.open = slow
        with patch.object(core.time, "monotonic", side_effect=lambda: sampled):
            core._observe_preactivation_bypasses(self.api, self.row, READER)
            self.assertEqual(self.api._timeout(), core.MAX_API_SOCKET_SECONDS)
        self.assertEqual(self.paths, [f"git/commits/{CALLER}"])
        self.assertEqual(self.api.requests, 1)
        self.assertEqual((self.api.request_limit, self.api.deadline), (budget, deadline))
        self.assertEqual(self.stderr.getvalue(), "")

    def test_bad_origin_or_headroom_pays_nothing(self) -> None:
        for changes in (
            {"run_attempt": 2},
            {"event": "workflow_run"},
            {"conclusion": "cancelled"},
            {"workflow_id": 406525456},
            {"referenced_workflows": self.row["referenced_workflows"] * 2},
            {"head_repository": {"id": 1318220646, "full_name": REPO}},
        ):
            with self.subTest(changes=changes):
                core._observe_preactivation_bypasses(self.api, {**self.row, **changes}, READER)
        foreign = core.GitHub("Strukturpiloten/compose-lens", "foreign-probe-control")
        core._observe_preactivation_bypasses(foreign, self.row, READER)
        self.assertEqual(foreign.requests, 0)
        self.api.request_limit = 39
        core._observe_preactivation_bypasses(self.api, self.row, READER)
        self.api.request_limit = 500
        self.api.deadline = core.time.monotonic() + 49
        core._observe_preactivation_bypasses(self.api, self.row, READER)
        self.assertEqual(self.paths, [])
        self.assertEqual(self.stderr.getvalue(), "")

    def test_unsigned_wrong_head_truncated_or_unreviewed_preparation_never_reads_rules(
        self,
    ) -> None:
        self.direct = True
        commit = self.wire.responses[f"git/commits/{CALLER}"]
        branch = self.wire.responses["branches/main"]
        commit["verification"]["verified"] = False
        core._observe_preactivation_bypasses(self.api, self.row, READER)
        commit["verification"]["verified"] = True
        branch["commit"]["sha"] = TREE
        core._observe_preactivation_bypasses(self.api, self.row, READER)
        branch["commit"]["sha"] = CALLER
        self.wire.responses[f"git/trees/{TREE}?recursive=1"]["truncated"] = True
        core._observe_preactivation_bypasses(self.api, self.row, READER)
        self.sources[admission_job.PREPARATION_WORKFLOW] += b"\n# unrecognized"
        self.install_sources()
        core._observe_preactivation_bypasses(self.api, self.row, READER)
        self.assertNotIn(RULES, self.paths)
        self.assertEqual(self.stderr.getvalue(), "")

    def test_stock_unrelated_pr_keeps_pass_status_and_never_looks_up_optional_epoch(self) -> None:
        visits = []
        for enabled in (False, True):
            fixture = scheduled.NativeOrdinarySchedulerTests()
            fixture.setUp()
            try:
                fixture.case.stock.provider.pr["head"]["ref"] = "renovate/unrelated-lock"
                probe = core._observe_preactivation_bypasses if enabled else lambda *_: None
                with (
                    patch.object(
                        core, "_native_epoch_source", wraps=core._native_epoch_source
                    ) as lookup,
                    patch.object(core, "_observe_preactivation_bypasses", side_effect=probe),
                ):
                    state, _ = fixture.visit()
                lookup.assert_not_called()
                self.assertEqual(state["reports"][scheduled.TESTED]["status"], "pass")
                self.assertNotIn(HEADLINE, self.stderr.getvalue())
                self.assertEqual((fixture.dispatches, fixture.effects), (0, 0))
                visits.append((state, [call for call in fixture.trace if "/statuses/" in call[1]]))
            finally:
                fixture.doCleanups()
        self.assertEqual(visits[0], visits[1])
