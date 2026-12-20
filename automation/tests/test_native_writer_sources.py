"""Cross-opening writer census and stable retained history on the stock meter."""

from __future__ import annotations

import hashlib
import io
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email.message import Message
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request

import test_retry_native_policy as fixture
import test_retry_prefix as prefix_fixture
from native_retry_fixtures import enroll_rehearsal, rehearsal_tree, rehearsal_writer

from boxferry_ci import admission, admission_job, retry_routes
from boxferry_ci import eligibility as core
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_prefix as prefix
from boxferry_ci import retry_subject as subject

A, B, TRANSIENT, PRE_ACTIVATION = (digit * 40 for digit in "1234")
P, C = fixture.BASE, fixture.WRITER
MONDAY_ONE = datetime(2026, 12, 21, 1, tzinfo=UTC)
MONDAY_TWO = MONDAY_ONE + timedelta(days=7)
MATURE = MONDAY_TWO + timedelta(hours=72)
FAILURES = frozenset({subject.WAITER, subject.GATE})
ANCHOR_RUN, BRIDGE_RUN, FIRST_ORDINAL = 580, 579, 99
ANCHOR_CREATED = MONDAY_ONE - timedelta(hours=3)


class WriterSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = sample = fixture.NativePolicyTests()
        sample.setUp()
        self.addCleanup(sample.doCleanups)
        self.r = sample.r
        start = MONDAY_ONE - timedelta(hours=2)
        sample.record.update(
            starts=policy._utc_key(start),
            expires=policy._utc_key(MATURE + timedelta(days=2)),
            route_baseline=PRE_ACTIVATION,
        )
        sample.opening = replace(sample.opening, opened_at=MONDAY_TWO)
        sample.pr["createdAt"] = policy._utc_key(MONDAY_TWO)
        sample.original["created_at"] = policy._utc_key(MONDAY_TWO + timedelta(minutes=5))
        self.wire_calls: list[str] = []
        self.observed_depths: list[int] = []
        self.api = core.GitHub(policy.REPO, "disconnected-fixture")
        self.enterContext(self.api.scheduled_work())
        self.enterContext(patch.object(core, "build_opener", return_value=self))
        self.enterContext(patch.object(policy, "_PREACTIVATION_CHECKPOINT_ORDINAL", 97))
        sample.record["consumer"]["first_ordinal"] = FIRST_ORDINAL
        self.anchor = rehearsal_writer(
            run=ANCHOR_RUN,
            caller=PRE_ACTIVATION,
            reader=fixture.READER,
            created=ANCHOR_CREATED,
            ordinal=FIRST_ORDINAL,
        )
        self.bridge_source = {
            "caller": "e" * 40,
            "reader": "d" * 40,
            "denial_scope": policy._PREACTIVATION_DENY,
            "denial_evidence": "b" * 64,
        }
        self.bridge = [
            BRIDGE_RUN,
            0,
            "workflow_run",
            policy._utc_key(ANCHOR_CREATED - timedelta(hours=1)),
            "a" * 64,
        ]
        enroll_rehearsal(
            sample.record,
            self.anchor,
            bridge={
                "sources": [self.bridge_source],
                "manifest_sha256": "d" * 64,
                "rows": [self.bridge],
            },
        )
        since = quote(">=" + policy._utc_key(ANCHOR_CREATED), safe="")
        self.rows_path = (
            f"actions/workflows/{policy.C}/runs?created={since}&per_page={policy.WRITER_PAGE}&page="
        )

    def open(self, request: Request, timeout: float) -> io.BytesIO:
        self.assertGreater(timeout, 0)
        prefix = f"https://api.github.com/repos/{policy.REPO}/"
        if request.full_url == "https://api.github.com/graphql":
            self.assertEqual(request.get_method(), "POST")
            assert isinstance(request.data, bytes)
            self.assertEqual(
                json.loads(request.data),
                {"query": core._NATIVE_TIMELINE_QUERY, "variables": {"number": fixture.PR}},
            )
            suffix = "/graphql"
        else:
            self.assertEqual(request.get_method(), "GET")
            self.assertTrue(request.full_url.startswith(prefix))
            suffix = request.full_url.removeprefix(prefix)
        self.wire_calls.append(suffix)
        if suffix not in self.r:
            raise HTTPError(request.full_url, 404, "unobserved fixture", Message(), None)
        return io.BytesIO(fixture.encoded(self.r[suffix]))

    def install_activation(self, *, retained: bool) -> policy.PolicyApproval:
        sample = self.sample
        approval = sample.bind()
        tree = sample.tree["tree"]
        self.set_revision(PRE_ACTIVATION, "e" * 40, rehearsal_tree(tree))
        self.set_revision(A, PRE_ACTIVATION, tree)
        self.set_revision(TRANSIENT, A, tree)
        self.set_revision(P, TRANSIENT, tree)
        self.set_revision(B, P, tree)
        target = B if retained else P
        self.r["/graphql"]["data"]["repository"]["ref"]["target"]["oid"] = target
        sample.pr["baseRefOid"] = target
        sample.topic["base"]["sha"] = target
        sample.topic["created_at"] = policy._utc_key(MONDAY_TWO)
        self.r["git/ref/heads/main"] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": target},
        }
        for base in (P, B):
            ref = quote(f"gh-readonly-queue/main/pr-{fixture.PR}-{base}", safe="")
            sample.set_runs(f"actions/runs?branch={ref}&per_page={policy.MAX_LIST}")
        return approval

    def set_revision(self, sha: str, parent: str, rows: list[dict]) -> None:
        tree = core._git_blob_id(sha.encode())
        self.r[f"git/commits/{sha}"] = {
            "sha": sha,
            "parents": [{"sha": parent}],
            "tree": {"sha": tree},
            "verification": {"verified": True, "reason": "valid"},
        }
        self.r[f"git/trees/{tree}?recursive=1"] = {
            "sha": tree,
            "truncated": False,
            "tree": deepcopy(rows),
        }

    def row(
        self,
        run: int,
        ordinal: int,
        base: str,
        created: datetime,
        *,
        event: str = "schedule",
        status: str = "completed",
        conclusion: str | None = "success",
    ) -> dict:
        return {
            **self.sample.current,
            "id": run,
            "run_number": ordinal,
            "head_sha": base,
            "event": event,
            "status": status,
            "conclusion": conclusion,
            "created_at": policy._utc_key(created),
        }

    def rehearsal_row(
        self, run: int, ordinal: int, event: str, created: datetime, conclusion: str
    ) -> dict:
        repo = {"id": policy.REPO_ID, "full_name": policy.REPO}
        return self.row(
            run, ordinal, PRE_ACTIVATION, created, event=event, conclusion=conclusion
        ) | {
            "name": admission_job.LISTENER_NAME,
            "repository": repo,
            "head_repository": repo,
            "actor": {"id": 31},
            "triggering_actor": {"id": 31},
            "check_suite_id": run + 100,
            "updated_at": policy._utc_key(created + timedelta(minutes=10)),
            "pull_requests": [] if event == "schedule" else [{"number": 806}],
        }

    def pages(self, rows: list[dict], *, include_anchor: bool = True) -> None:
        if include_anchor:
            rows = [self.anchor, *rows]
        latest = rows[::-1]
        for offset in range(0, len(rows), policy.WRITER_PAGE):
            self.r[self.rows_path + str(offset // policy.WRITER_PAGE + 1)] = {
                "workflow_runs": latest[offset : offset + policy.WRITER_PAGE],
                "total_count": len(latest),
            }

    def live(self, base: str, ordinal: int, at: datetime = MATURE) -> dict:
        return self.row(C, ordinal, base, at, status="in_progress", conclusion=None)

    def visit(
        self,
        approval: policy.PolicyApproval,
        *,
        retained: bool = False,
        slots: frozenset[str] = frozenset(),
        reuse_graph: bool = True,
        expected_depth: int | None = None,
    ) -> str:
        selected = policy.read_native_policy(self.api, base=P, approval=approval)
        bases = (P, B) if retained else (P,)
        paid = ()
        if retained and reuse_graph:
            commit = self.api.get(f"git/commits/{B}")
            paid = ((commit, self.api.get(f"git/trees/{commit['tree']['sha']}?recursive=1")),)
        aliases, identity = policy.read_provider_history(
            self.api,
            selected,
            self.sample.stock,
            self.sample.opening,
            current_run_id=C,
            protected_bases=bases,
            original_attempt_digest=retry_routes.attempt_digest(self.sample.original),
            recorded_slots=slots,
            original_failures=FAILURES,
            paid_writer_revisions=paid,
            expected_writer_depth=expected_depth,
            attest_writer_depth=self.observed_depths.append,
        )
        self.assertIn(subject.Alias(subject.AliasKind.TESTED, fixture.TESTED), aliases)
        self.assertNotIn(subject.Alias(subject.AliasKind.TESTED, A), aliases)
        return identity

    def test_cross_monday_ordinary_then_retained_with_disjoint_and_cancelled_slots(self) -> None:
        earlier = self.row(590, 100, A, MONDAY_ONE + timedelta(hours=73))
        unrelated = self.row(
            591, 101, TRANSIENT, MONDAY_TWO + timedelta(hours=48), event="workflow_run"
        )
        approval = self.install_activation(retained=False)
        self.pages([earlier, unrelated, self.live(P, 102)])
        start = self.api.requests
        ordinary = self.visit(approval)
        self.assertEqual(self.api.requests - start, 16)
        self.assertEqual(self.observed_depths[-1], 3)

        approval = self.install_activation(retained=True)
        s_time = MATURE - timedelta(hours=2)
        self.pages([earlier, unrelated, self.live(B, 102, s_time)])
        s_identity = self.visit(approval, retained=True)
        self.assertNotEqual(ordinary, s_identity)

        s_done = self.row(592, 102, B, s_time)
        callback = self.row(593, 103, B, MATURE, event="workflow_run", conclusion="cancelled")
        r_time = MATURE + timedelta(minutes=30)
        self.pages([earlier, unrelated, s_done, callback, self.live(B, 104, r_time)])
        self.assertEqual(
            s_identity,
            self.visit(approval, retained=True, slots=frozenset({"pending:593:1"})),
        )
        r_done = self.row(594, 104, B, r_time)
        self.pages(
            [
                earlier,
                unrelated,
                s_done,
                callback,
                r_done,
                self.live(
                    B,
                    105,
                    MATURE + timedelta(hours=1),
                ),
            ]
        )
        before = self.api.requests
        self.assertEqual(s_identity, self.visit(approval, retained=True, expected_depth=4))
        self.assertEqual(self.api.requests - before, 19)
        self.assertEqual(self.observed_depths[-1], 4)
        with self.assertRaisesRegex(policy.Refused, "exact interval bound"):
            self.visit(approval, retained=True, expected_depth=3)
        with self.assertRaisesRegex(policy.Refused, "depth changed"):
            self.visit(approval, retained=True, expected_depth=5)
        self.assertEqual(s_identity, self.visit(approval, retained=True))

    def test_one_pending_callback_is_paid_on_each_fresh_pass(self) -> None:
        approval = self.install_activation(retained=True)
        earlier = self.row(590, 100, A, MONDAY_ONE)
        active = self.live(B, 101)
        self.pages([earlier, active])
        initial = self.visit(approval, retained=True)
        callback = self.row(
            593, 102, B, MATURE, event="workflow_run", status="queued", conclusion=None
        )
        rest = f"https://api.github.com/repos/{policy.REPO}"
        callback.update(
            name=admission_job.LISTENER_NAME,
            repository={"id": policy.REPO_ID, "full_name": policy.REPO},
            head_repository={"id": policy.REPO_ID, "full_name": policy.REPO},
            check_suite_id=501,
            pull_requests=[],
            actor={"id": 31},
            triggering_actor={"id": 31},
            url=f"{rest}/actions/runs/593",
            html_url=f"https://github.com/{policy.REPO}/actions/runs/593",
            workflow_url=f"{rest}/actions/workflows/{policy.C}",
            check_suite_url=f"{rest}/check-suites/501",
        )
        self.pages([earlier, active, callback])
        endpoint = "actions/runs/593/attempts/1"
        self.r[endpoint] = dict(callback, status="pending")
        for _ in range(2):
            before = self.api.requests
            self.assertEqual(
                initial,
                self.visit(approval, retained=True, slots=frozenset({"pending:593:1"})),
            )
            self.assertEqual(self.api.requests - before, 20)
        self.assertEqual(self.wire_calls.count(endpoint), 2)
        self.r[endpoint]["triggering_actor"] = {"id": 32}
        with self.assertRaisesRegex(policy.Refused, "exact pending callback attempt changed"):
            self.visit(approval, retained=True, slots=frozenset({"pending:593:1"}))

    def test_observed_cancellation_and_activation_callbacks_preserve_all_slots(self) -> None:
        approval = self.install_activation(retained=False)
        callbacks = [
            self.rehearsal_row(
                581, 100, "workflow_run", ANCHOR_CREATED + timedelta(hours=1), "success"
            ),
            self.rehearsal_row(
                582, 101, "workflow_run", ANCHOR_CREATED + timedelta(hours=2), "cancelled"
            ),
        ]
        self.pages([*callbacks, self.live(P, 102)])
        covered = frozenset(
            {
                f"gap:{ANCHOR_RUN}",
                f"pending:{ANCHOR_RUN}:1",
                f"unattributed:{FIRST_ORDINAL}",
                f"gap:{BRIDGE_RUN}",
                "pending:581:1",
                "gap:582",
            }
        )
        start = self.api.requests
        identity = self.visit(approval, slots=covered)
        self.assertEqual(self.api.requests - start, 16)
        self.assertEqual(self.visit(approval, expected_depth=3, slots=covered), identity)
        # Another legitimate callback can precede a later active writer without
        # changing the protected anchor or requiring a predicted active ordinal.
        third = self.rehearsal_row(
            583, 102, "workflow_run", ANCHOR_CREATED + timedelta(hours=3), "success"
        )
        self.pages([*callbacks, third, self.live(P, 103)])
        self.assertEqual(self.visit(approval, slots=covered | {"gap:583"}), identity)

    def test_missing_mutated_and_ambiguous_rehearsal_refuse(self) -> None:
        approval = self.install_activation(retained=False)
        self.pages([self.live(P, 100)], include_anchor=False)
        with self.assertRaisesRegex(policy.Refused, "omits or duplicates"):
            self.visit(approval)
        for change in (
            {"run_attempt": 2},
            {"actor": {"id": 32}},
            {"created_at": policy._utc_key(ANCHOR_CREATED + timedelta(seconds=1))},
        ):
            self.pages([{**self.anchor, **change}, self.live(P, 100)], include_anchor=False)
            with self.subTest(change=change), self.assertRaisesRegex(policy.Refused, "rehearsal"):
                self.visit(approval)
        callback = self.rehearsal_row(
            581, 100, "workflow_run", ANCHOR_CREATED + timedelta(hours=1), "success"
        )
        for change, message in (
            ({"status": "in_progress", "conclusion": None}, "closed rehearsal"),
            ({"pull_requests": [{"number": fixture.PR}]}, "intersects"),
            ({"referenced_workflows": callback["referenced_workflows"] * 2}, "closed rehearsal"),
            ({"head_sha": "f" * 40}, "writer rollback"),
            ({"id": BRIDGE_RUN}, "repeats"),
        ):
            self.pages([{**callback, **change}, self.live(P, 101)])
            with self.subTest(change=change), self.assertRaisesRegex(policy.Refused, message):
                self.visit(approval)

    def test_unsettled_or_unapproved_bridge_and_record_refuse(self) -> None:
        preactivation = self.sample.record["preactivation"]
        for field, value, message in (
            ("bridge", [], "noncanonical policy row"),
            ("denial_scope", "preparation-only", "scope"),
            ("denial_evidence", None, "digest"),
        ):
            before = preactivation[field]
            preactivation[field] = value
            approval = self.install_activation(retained=False)
            self.pages([self.live(P, 100)])
            with self.subTest(field=field), self.assertRaisesRegex(policy.Refused, message):
                self.visit(approval)
            preactivation[field] = before
        with self.assertRaisesRegex(policy.Refused, "unknown or out-of-order"):
            self.bridge[1] = 1
            approval = self.install_activation(retained=False)
            self.visit(approval)
        self.bridge[1] = 0
        approval = self.install_activation(retained=False)
        with self.assertRaisesRegex(policy.Refused, "approval of the exact source record"):
            self.visit(replace(approval, record_sha256=None))
        self.sample.record.pop("preactivation")
        approval = self.install_activation(retained=False)
        with self.assertRaisesRegex(policy.Refused, "protected preactivation census is missing"):
            self.visit(approval)

    def test_direct_checkpoint_successor_and_preactivation_opening_refusal(self) -> None:
        self.enterContext(patch.object(policy, "_PREACTIVATION_CHECKPOINT_ORDINAL", 1769))
        first = 1770
        self.sample.record["consumer"]["first_ordinal"] = first
        self.anchor["run_number"] = first
        record = self.sample.record["preactivation"]
        record["attempt_digest"] = policy._rehearsal_attempt(self.anchor, self.api, fixture.READER)
        record["bridge"] = []
        approval = self.install_activation(retained=False)
        callback = self.rehearsal_row(581, first + 1, "workflow_run", ANCHOR_CREATED, "success")
        self.pages([callback, self.live(P, first + 2)])
        before = self.api.requests
        self.visit(approval, slots=frozenset({"gap:581", "unattributed:1770"}))
        self.assertEqual(self.api.requests - before, 16)
        self.sample.opening = replace(self.sample.opening, opened_at=ANCHOR_CREATED)
        with self.assertRaisesRegex(policy.Refused, "scope must precede the exact opening"):
            self.visit(approval)

    def test_rehearsal_parent_requires_same_caller_and_manifest(self) -> None:
        approval = self.install_activation(retained=False)
        self.pages([self.live(P, 100)])
        tree = self.sample.tree["tree"]
        for path in (core.WORKFLOW_PATH, admission.MANIFEST_PATH):
            changed = [dict(row) for row in tree if row["path"] not in policy._WRITER_ROOTS]
            next(row for row in changed if row["path"] == path)["sha"] = "b" * 40
            self.set_revision(PRE_ACTIVATION, "e" * 40, changed)
            with (
                self.subTest(path=path),
                self.assertRaisesRegex(policy.Refused, "rehearsal registered caller"),
            ):
                self.visit(approval)

    def test_exact_same_second_bridge_overlap_uses_the_paid_writer_page(self) -> None:
        older = self.rehearsal_row(BRIDGE_RUN, 98, "workflow_run", ANCHOR_CREATED, "success")
        reader = self.bridge_source["reader"]
        older["head_sha"] = self.bridge_source["caller"]
        older["referenced_workflows"] = [
            {"path": f"{core.SHARED_WORKFLOW_PATH}@{reader}", "sha": reader}
        ]
        self.bridge[3] = policy._utc_key(ANCHOR_CREATED)
        self.bridge[4] = policy._rehearsal_attempt(older, self.api, reader)
        approval = self.install_activation(retained=False)
        callback = self.rehearsal_row(581, 100, "workflow_run", ANCHOR_CREATED, "success")
        current = self.live(P, 101)
        self.pages([older, self.anchor, callback, current], include_anchor=False)
        before = self.api.requests
        exact = self.visit(approval, slots=frozenset({f"gap:{BRIDGE_RUN}", "gap:581"}))
        self.assertEqual(self.api.requests - before, 16)
        self.assertEqual(self.visit(approval), exact)
        self.pages([callback, current])
        with self.assertRaisesRegex(policy.Refused, "omits or duplicates"):
            self.visit(approval)
        self.pages(
            [older | {"actor": {"id": 32}}, self.anchor, callback, current], include_anchor=False
        )
        with self.assertRaisesRegex(policy.Refused, "same-second bridge"):
            self.visit(approval)

    def test_compact_600_row_bridge_keeps_earliest_and_latest_slot(self) -> None:
        count = policy._MAX_PREACTIVATION_BRIDGE
        first = 1769 + count + 1
        self.enterContext(patch.object(policy, "_PREACTIVATION_CHECKPOINT_ORDINAL", 1769))
        self.sample.record["consumer"]["first_ordinal"] = first
        self.anchor["run_number"] = first
        record = self.sample.record["preactivation"]
        record["attempt_digest"] = policy._rehearsal_attempt(self.anchor, self.api, fixture.READER)
        record["bridge"]["rows"] = [
            [
                50590256600 + index,
                0,
                "workflow_run",
                policy._utc_key(ANCHOR_CREATED - timedelta(seconds=count - index)),
                hashlib.sha256(f"offline bridge observation {index}".encode()).hexdigest(),
            ]
            for index in range(count)
        ]
        approval = self.install_activation(retained=False)
        self.pages([self.live(P, first + 1)])
        slots = frozenset({"gap:50590256600", f"pending:{50590256600 + count - 1}:1"})
        before = self.api.requests
        self.visit(approval, slots=slots)
        self.assertEqual(self.api.requests - before, 16)
        with self.assertRaisesRegex(policy.Refused, "fresh unresolved slots"):
            self.visit(approval, slots=slots | {"pending:50590256600:2"})
        record["bridge"]["rows"][200:201] = []
        approval = self.install_activation(retained=False)
        with self.assertRaisesRegex(policy.Refused, "protected bridge is incomplete"):
            self.visit(approval)

    def test_prefix_replay_carries_prior_debit_through_distinct_writer_sources(self) -> None:
        # Keep the existing epoch lifetime unchanged. Exercise the actual P
        # prefix in its own short clock window with the same A and W sources.
        case = prefix_fixture.RetryPrefixTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        with patch.object(prefix_fixture, "HEAD", A):
            old, prior = case.subject(590, 701)
            archive = case.preparation(800, 1, old, prior)
        self.assertTrue(json.loads(archive)["charged"])
        case.wire.terminal(old.scope.run, "cancelled")
        with patch.object(prefix_fixture, "HEAD", B):
            new, independent = case.subject(C, 702)
            attempts = prefix.preflight_requests(case.epoch)
            self.assertGreater(attempts, 1)
            prefix.preflight(
                case.api,
                case.epoch,
                new,
                prefix.Proposal.from_proof(independent),
                deadline=case.deadline,
            )
            with self.assertRaisesRegex(prefix.accounting.Refused, "prefix already charged"):
                prefix.preflight(
                    case.api,
                    case.epoch,
                    new,
                    prefix.Proposal.from_proof(prior),
                    deadline=case.deadline,
                )
            next_archive = case.preparation(801, 2, new, independent)
            self.assertTrue(json.loads(next_archive)["charged"])
            case.authorize(801, new, independent)
        self.assertFalse(case.wire.posts)

    def test_999_rows_positive_and_saturated_or_missing_page_refuses(self) -> None:
        approval = self.install_activation(retained=False)
        rows = [
            self.row(800 + n, 100 + n, A, MONDAY_ONE + timedelta(minutes=n * 12))
            for n in range(997)
        ]
        rows.append(self.live(P, 1097))
        self.pages(rows)
        before = self.api.requests
        self.visit(approval)
        self.assertEqual(self.api.requests - before, 25)
        page = self.r[self.rows_path + "10"]
        missing = page["workflow_runs"].pop()
        with self.assertRaisesRegex(policy.Refused, "shifted during pagination"):
            self.visit(approval)
        page["workflow_runs"].append(missing)
        self.r[self.rows_path + "1"]["total_count"] = 1000
        with self.assertRaisesRegex(policy.Refused, "exact interval bound"):
            self.visit(approval)

    def test_changed_then_restored_controllers_and_second_parent_refuse(self) -> None:
        approval = self.install_activation(retained=False)
        self.pages([self.row(590, 100, A, MONDAY_ONE), self.live(P, 101)])
        self.visit(approval)
        for path in (
            policy._APPROVAL_PATH,
            policy._EPOCH_PATH,
            ".github/renovate.json",
            core.WORKFLOW_PATH,
            admission.MANIFEST_PATH,
        ):
            odd = deepcopy(self.sample.tree["tree"])
            for entry in odd:
                if entry["path"] == path:
                    entry["sha"] = "b" * 40
            self.set_revision(TRANSIENT, A, odd)
            with self.subTest(path=path), self.assertRaisesRegex(policy.Refused, "intermediate"):
                self.visit(approval)
        self.set_revision(TRANSIENT, A, self.sample.tree["tree"])
        self.set_revision(P, "a" * 39 + "1", self.sample.tree["tree"])
        self.r[f"git/commits/{P}"]["parents"].append({"sha": TRANSIENT})
        with self.assertRaises(core.MissingResource):
            self.visit(approval)

    def test_old_active_unknown_rollback_and_unjoined_scope_refuse(self) -> None:
        approval = self.install_activation(retained=False)
        first = self.row(590, 100, A, MONDAY_ONE)
        for label, earlier, message in (
            ("active", {**first, "status": "in_progress", "conclusion": None}, "unsettled"),
            ("unknown", {**first, "head_sha": "9" * 40}, "writer rollback"),
            ("unclassified", {**first, "conclusion": "neutral"}, "unsettled"),
            ("changed_reader", {**first, "referenced_workflows": []}, "writer rollback"),
            (
                "overlap",
                {**first, "pull_requests": [{"number": fixture.PR}]},
                "intersecting PR association",
            ),
        ):
            with self.subTest(label=label), self.assertRaisesRegex(policy.Refused, message):
                self.pages([earlier, self.live(P, 101)])
                self.visit(approval)
        second = self.row(591, 101, A, MONDAY_TWO)
        self.pages([{**first, "head_sha": TRANSIENT}, second, self.live(P, 102)])
        with self.assertRaisesRegex(policy.Refused, "writer rollback"):
            self.visit(approval)
        self.pages([first, self.live(P, 101)])
        with self.assertRaisesRegex(policy.Refused, "fresh unresolved slots"):
            self.visit(approval, slots=frozenset({"pending:999:1"}))

    def test_fresh_main_read_and_independent_queue_still_gate_the_binding(self) -> None:
        approval = self.install_activation(retained=True)
        self.pages([self.row(590, 100, A, MONDAY_ONE), self.live(B, 101)])
        self.visit(approval, retained=True)
        main = self.r["git/ref/heads/main"]["object"]
        main["sha"] = P
        with self.assertRaisesRegex(policy.Refused, "main moved during writer-source"):
            self.visit(approval, retained=True)
        main["sha"] = B
        ref = quote(f"gh-readonly-queue/main/pr-{fixture.PR}-{B}", safe="")
        self.sample.set_runs(
            f"actions/runs?branch={ref}&per_page={policy.MAX_LIST}",
            self.row(591, 101, B, MATURE),
        )
        with self.assertRaisesRegex(policy.Refused, "selectable queue"):
            self.visit(approval, retained=True)

    def test_already_activated_predecessor_cannot_restart_a_prefix(self) -> None:
        approval = self.install_activation(retained=False)
        self.pages([self.row(590, 100, A, MONDAY_ONE), self.live(P, 101)])
        self.set_revision(PRE_ACTIVATION, "e" * 40, self.sample.tree["tree"])
        with self.assertRaisesRegex(policy.Refused, "baseline already had"):
            self.visit(approval)
