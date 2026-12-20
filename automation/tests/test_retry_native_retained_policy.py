"""Read-only retained provider boundary, including protected history and redirects."""

import base64
import hashlib
import io
import json
import unittest
from datetime import UTC, datetime, timedelta
from email.message import Message
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlsplit
from urllib.request import Request

from native_cross_route_fixture import protections
from native_retry_fixtures import enroll_rehearsal, history_anchor, rehearsal_writer

from boxferry_ci import admission_job, fresh_retry, recovery, retry_native_policy, retry_routes
from boxferry_ci import eligibility as core
from boxferry_ci import retry_native_retained_policy as retained
from boxferry_ci import retry_native_service as service
from boxferry_ci import retry_subject as subject

P, MID, J, B, H, TESTED, A, W = (f"{digit}" * 40 for digit in "12345678")
PROTECTION, GENERATION, LINEAGE, EVIDENCE, INVENTORY, CHALLENGE = (digit * 64 for digit in "123456")
RUN, JOB, PR, DATABASE_PR = 101, 105, 407, 701
REPO = {"id": subject.NATIVE_REPOSITORY_ID, "full_name": subject.REPOSITORY}
ACTOR = {"id": subject.NATIVE_RENOVATE_ID, "login": "renovate[bot]", "type": "Bot"}
START = datetime(2026, 12, 20, 10, tzinfo=UTC)
FIXTURE_NOW = START + timedelta(minutes=5)
REHEARSAL_ORDINAL = 1770
APPROVAL_SCHEMA = "boxferry.native-retry-approval.v1"
RULES = [
    {
        "type": "merge_queue",
        "ruleset_id": 9,
        "parameters": {
            "max_entries_to_build": 1,
            "max_entries_to_merge": 1,
            "grouping_strategy": "ALLGREEN",
        },
    },
    {
        "type": "required_status_checks",
        "ruleset_id": 9,
        "parameters": {"required_status_checks": [{"context": "Required CI"}]},
    },
]
RULES_PATH = "rules/branches/main?per_page=100&page=1"
BYPASS_PATH = "rulesets/9?includes_parents=true"
ORDINARY_PROTECTION = retry_routes._digest((RULES, "any-app"))
RETAINED_PROTECTION = retry_routes._digest({"required_ci_binding": "any-app", "bypass_actors": []})
CONFIG = "e" * 40
CHAIN = ((P, W), (MID, P), (J, MID), (B, J))

NATIVE_LOG = "https://downloads.example.invalid/native-opening"
PREPARE = retry_native_policy.PREPARE
APPROVAL = "automation/data/retry-native-approval.json"
PREFIX_EPOCH = "automation/data/retry-prefix-epoch.json"


def encode(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode()


def stamp(seconds: int) -> str:
    return (START + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


class Provider:
    def __init__(self) -> None:
        self.rows: dict[str, Any] = {}
        self.reads: list[str] = []

    def open(self, request: Request, *, timeout: float) -> io.BytesIO:
        assert timeout > 0
        url = request.full_url
        prefix = f"https://api.github.com/repos/{subject.REPOSITORY}/"
        if url == NATIVE_LOG:
            assert request.get_method() == "GET" and request.get_header("Authorization") is None
            path = url
        elif url == "https://api.github.com/graphql":
            assert request.get_method() == "POST"
            assert isinstance(request.data, bytes)
            assert json.loads(request.data) == {
                "query": core._NATIVE_TIMELINE_QUERY,
                "variables": {"number": PR},
            }
            path = "graphql"
        else:
            assert request.get_method() == "GET" and url.startswith(prefix)
            assert request.get_header("Authorization") == "Bearer fixture"
            path = url.removeprefix(prefix)
        self.reads.append(path)
        if path.startswith("actions/workflows/406525455/runs?") and "writers" in self.rows:
            params = parse_qs(urlsplit(url).query)
            assert params.get("created") == [">=" + stamp(-60)]
            page = int(params.get("page", ["1"])[0])
            rows = self.rows["writers"]
            response = {
                "total_count": len(rows),
                "workflow_runs": rows[(page - 1) * 100 : page * 100],
            }
        elif path not in self.rows:
            raise HTTPError(url, 404, "absent", Message(), None)
        else:
            response = self.rows[path]
        if response == "redirect":
            headers = Message()
            headers["Location"] = NATIVE_LOG
            raise HTTPError(url, 302, "redirect", headers, None)
        return io.BytesIO(response if isinstance(response, bytes) else encode(response))

    def blob(self, content: bytes) -> str:
        oid = core._git_blob_id(content)
        self.rows[f"git/blobs/{oid}"] = {
            "sha": oid,
            "size": len(content),
            "encoding": "base64",
            "content": b64(content),
        }
        return oid

    def ref(self, branch: str, tip: str) -> None:
        self.rows[f"git/ref/heads/{branch}"] = {
            "ref": f"refs/heads/{branch}",
            "object": {"sha": tip, "type": "commit"},
        }


class RetainedPolicyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = Provider()
        opener = patch.object(core, "build_opener", return_value=self.provider)
        opener.start()
        self.addCleanup(opener.stop)
        self.api = core.GitHub(subject.REPOSITORY, "fixture")
        self.provider.rows[RULES_PATH] = RULES
        self.provider.rows[BYPASS_PATH] = {"id": 9, "bypass_actors": []}
        self.candidate = core.Candidate(P, TESTED, PR, H, "renovate[bot]", "Bot", "pull_request")
        self.graph = recovery.RetainedBinding(
            self.candidate,
            B,
            retry_routes._digest(
                ("main", TESTED, H, "renovate[bot]", "Bot"),
                "Lock file maintenance",
                subject.NATIVE_LOCKFILE_REF,
            ),
        )
        self.context = recovery.ServiceContext(
            {
                "recovery_frontier": {"pending": [], "observation_gaps": []},
                "reruns": {},
                "recoveries": {},
                "ordinary_subjects": {},
            },
            {"observation_only": True},
            START + timedelta(seconds=240),
            109,
            1,
            False,
            False,
        )
        self.birth = subject.Subject(
            subject.REPOSITORY,
            subject.NATIVE_REPOSITORY_ID,
            PR,
            "PR_native",
            subject.NATIVE_LOCKFILE_REF,
            H,
            P,
            TESTED,
            RUN,
            1,
        )
        self.original = {
            "id": RUN,
            "workflow_id": subject.NATIVE_CI_ID,
            "check_suite_id": 191,
            "run_attempt": 1,
            "event": "pull_request",
            "name": "CI",
            "path": admission_job.CALLER,
            "status": "completed",
            "conclusion": "failure",
            "head_sha": H,
            "head_branch": self.birth.ref,
            "actor": ACTOR,
            "repository": REPO,
            "head_repository": REPO,
            "pull_requests": [
                {"number": PR, "base": {"sha": P, "repo": REPO}, "head": {"sha": H, "repo": REPO}}
            ],
            "created_at": stamp(41),
            "updated_at": stamp(180),
            "referenced_workflows": [{"path": f"{recovery.READER_PATH}@{A}", "sha": A}],
        }
        self.jobs = [
            {
                "id": JOB,
                "name": admission_job.NATIVE_PLAN_JOB,
                "run_id": RUN,
                "run_attempt": 1,
                "check_run_url": f"https://api.github.com/repos/{subject.REPOSITORY}/check-runs/{JOB}",
                "status": "completed",
                "conclusion": "success",
                "steps": [
                    {
                        "name": subject.NATIVE_OPENING_STEP,
                        "number": 2,
                        "status": "completed",
                        "conclusion": "success",
                    }
                ],
            }
        ]
        self.jobs.extend(
            {"name": name, "conclusion": "failure"} for name in (subject.WAITER, subject.GATE)
        )
        self.rehearsal = rehearsal_writer(
            run=107, caller=W, reader=A, created=START - timedelta(minutes=1)
        )
        self.base_source()
        self.provider_history()

    def base_source(self) -> None:
        provider = self.provider
        provider.ref("main", B)
        self.pull = {
            "number": PR,
            "state": "open",
            "id": DATABASE_PR,
            "node_id": self.birth.node,
            "created_at": stamp(40),
            "title": "Lock file maintenance",
            "draft": False,
            "merge_commit_sha": TESTED,
            "mergeable": True,
            "auto_merge": None,
            "closed_at": None,
            "merged_at": None,
            "user": ACTOR,
            "base": {"ref": "main", "sha": B, "repo": REPO},
            "head": {"ref": self.birth.ref, "sha": H, "repo": REPO},
        }
        provider.rows[f"pulls/{PR}"] = self.pull
        topic = quote(f"Strukturpiloten:{self.birth.ref}", safe="")
        provider.rows[f"pulls?state=all&head={topic}&per_page=3&page=1"] = [self.pull]
        provider.rows[f"git/commits/{TESTED}"] = {
            "sha": TESTED,
            "parents": [{"sha": P}, {"sha": H}],
        }
        provider.rows[f"compare/{P}...{H}"] = {
            "base_commit": {"sha": P},
            "status": "ahead",
            "files": [{"filename": "Cargo.lock", "status": "modified"}],
        }
        provider.rows[f"actions/jobs/{JOB}/steps/2/logs"] = "redirect"
        provider.rows[NATIVE_LOG] = (
            stamp(42).encode()
            + b" "
            + subject.NATIVE_EVENT_MARKER
            + encode(
                [
                    subject.NATIVE_REPOSITORY_ID,
                    subject.NATIVE_RENOVATE_ID,
                    DATABASE_PR,
                    PR,
                    self.birth.node,
                    H,
                    P,
                    stamp(40),
                    RUN,
                    TESTED,
                    EVIDENCE,
                ]
            )
            + b"\n"
        )
        manifest = provider.blob(
            encode(
                {
                    "schema": 1,
                    "interface": 1,
                    "repository": subject.REPOSITORY,
                    "revision": A,
                    "policy": admission_job.POLICY,
                }
            )
        )
        entry = ("100644", "blob", A)
        catalog = {item: entry for item in (admission_job.CALLER, core.WORKFLOW_PATH, PREPARE)}
        self.source_inventory = retry_native_policy._digest(dict.fromkeys(catalog, A))
        self.epoch_row: dict[str, Any] = {
            "schema": "boxferry.retry-prefix-epoch.v1",
            "repository_id": REPO["id"],
            "implementation": A,
            "preparation": {
                "workflow_id": 1212,
                "path": PREPARE,
                "blob": A,
                "job": "Dependency retry preparation",
            },
            "consumer": {
                "workflow_id": 406525455,
                "path": core.WORKFLOW_PATH,
                "blob": A,
                "job": fresh_retry.LISTENER_JOB,
            },
            "dispatch_actor_id": 211,
            "opens_at": stamp(20),
            "expires_at": stamp(3600),
            "last_ordinal": 12,
        }
        shared = self.shared_record()
        self.shared_sha = hashlib.sha256(shared).hexdigest()
        self.policy_oid = provider.blob(
            encode(
                {
                    "version": 1,
                    "route": "retained-original",
                    "repository_id": REPO["id"],
                    "ci": subject.NATIVE_CI_ID,
                    "sender": retained._SENDER,
                    "reader": A,
                    "catalog": retry_routes._digest(catalog),
                    "protection": RETAINED_PROTECTION,
                    "routing_since": stamp(20),
                    "generation": GENERATION,
                    "cutover": self.shared_sha,
                    "lineage": LINEAGE,
                    "shared_history": {
                        "owner_evidence": self.owner_evidence,
                        "source_inventory": self.source_inventory,
                        "record": self.shared_sha,
                    },
                }
            )
        )
        self.approval = {
            "schema": APPROVAL_SCHEMA,
            "owner_evidence": self.owner_evidence,
            "source_inventory": self.source_inventory,
            "record": self.shared_sha,
        }
        self.protected = {
            **catalog,
            recovery.MANIFEST_PATH: ("100644", "blob", manifest),
            retry_native_policy.PATH: ("100644", "blob", provider.blob(shared)),
            retained.POLICY_PATH: ("100644", "blob", self.policy_oid),
            admission_job.POLICY: entry,
            ".github/renovate.json": ("100644", "blob", CONFIG),
            APPROVAL: ("100644", "blob", provider.blob(encode(self.approval))),
            PREFIX_EPOCH: ("100644", "blob", provider.blob(encode(self.epoch_row))),
        }
        self.set_approval(encode(self.approval))
        unactivated = {
            path: entry
            for path, entry in self.protected.items()
            if path not in {retained.POLICY_PATH, retry_native_policy.PATH, APPROVAL, PREFIX_EPOCH}
        }
        self.set_commit(W, A, unactivated)

    def set_approval(
        self, raw: bytes, *, mode: str = "100644", commits: tuple[str, ...] = (P, MID, J, B)
    ) -> str:
        oid = self.provider.blob(raw)
        paths = {**self.protected, APPROVAL: (mode, "blob", oid)}
        for sha, parent in CHAIN:
            if sha in commits:
                self.set_commit(sha, parent, paths)
                self.provider.rows[f"contents/{APPROVAL}?ref={sha}"] = {
                    "type": "file",
                    "size": len(raw),
                    "encoding": "base64",
                    "content": b64(raw),
                    "sha": oid,
                }
        return oid

    def shared_record(self) -> bytes:
        raw = history_anchor()
        frontier = json.loads(raw)["recovery_frontier"]
        slots = {f"gap:{run}" for run in frontier["observation_gaps"]}
        slots.update(f"pending:{row['run_id']}:{row['run_attempt']}" for row in frontier["pending"])
        slots.update(f"unattributed:{slot}" for slot in retry_native_policy.UNATTRIBUTED)
        issuers = {
            "service": {
                "principal": 1,
                "source": A,
                "selector": "scheduled-c",
                "callers": [],
                "workflow": 406525455,
                "enforcement": INVENTORY,
                "aliases": [],
            },
            "legacy": {
                "principal": 2,
                "source": retry_native_policy._LEGACY_FAILED_JOB_READER,
                "selector": "legacy-failed-job",
                "callers": [W],
                "workflow": 406525455,
                "enforcement": INVENTORY,
                "aliases": [],
            },
        }
        history = {
            slot: {
                "issuer": "legacy",
                "source": retry_native_policy._LEGACY_FAILED_JOB_READER,
                "caller": W,
                "workflow": 406525455,
                "run": int(slot.split(":")[1]),
                "attempt": int(slot.split(":")[2]) if slot.startswith("pending:") else 1,
                "evidence": EVIDENCE,
                "outcome": "unresolved",
                "aliases": [],
            }
            for slot in slots
        }
        row = {
            "schema": "boxferry.native-retry-policy.v1",
            "repository_id": REPO["id"],
            "topic": self.birth.ref,
            "reader": A,
            "generation": GENERATION,
            "route_baseline": W,
            "starts": stamp(10),
            "expires": stamp(600),
            "epoch": self.epoch_row,
            "protection": ORDINARY_PROTECTION,
            "caller_digest": admission_job.CALLER_SHA256,
            "source_inventory": self.source_inventory,
            "issuers": issuers,
            "consumer": {
                "workflow": 406525455,
                "path": core.WORKFLOW_PATH,
                "blob": A,
                "job": fresh_retry.LISTENER_JOB,
                "first_ordinal": REHEARSAL_ORDINAL,
                "protocol": "opaque-prefix-only-scheduled-v1",
            },
            "preparation": {
                "workflow": self.epoch_row["preparation"]["workflow_id"],
                "path": PREPARE,
                "blob": A,
                "job": "Dependency retry preparation",
            },
            "history": history,
            "anchor": b64(raw),
            "topic_controls": {
                "configuration": CONFIG,
                "protocol": "cargo-openings-without-cross-pr-ref-effects-v1",
                "app": 2740,
                "actor": subject.NATIVE_RENOVATE_ID,
                "rebase_label": 12956174600,
                "reviews": {
                    "prior_lineage": EVIDENCE,
                    "pending_effects": PROTECTION,
                    "renovate_writer": GENERATION,
                },
            },
        }
        enroll_rehearsal(row, self.rehearsal)
        self.enterContext(
            patch.object(
                retry_native_policy,
                "HISTORY_FRAGMENT_SHA256",
                retry_native_policy._digest({"anchor": row["anchor"], "history": history}),
            )
        )
        self.owner_evidence = retry_native_policy._digest(row)
        return encode({**row, "owner_evidence": self.owner_evidence})

    def set_commit(
        self,
        sha: str,
        parent: str,
        paths: dict[str, tuple[str, str, str]],
    ) -> None:
        tree = core._git_blob_id(encode((sha, sorted(paths.items()))))
        self.provider.rows[f"git/commits/{sha}"] = {
            "sha": sha,
            "tree": {"sha": tree},
            "parents": [{"sha": parent}],
            "verification": {"verified": True, "reason": "valid"},
        }
        self.provider.rows[f"git/trees/{tree}?recursive=1"] = {
            "sha": tree,
            "truncated": False,
            "tree": [
                {"path": path, "mode": mode, "type": kind, "sha": oid}
                for path, (mode, kind, oid) in paths.items()
            ],
        }

    def provider_history(self) -> None:
        self.pr_timeline: dict[str, Any] = {
            "id": self.birth.node,
            "databaseId": DATABASE_PR,
            "number": PR,
            "state": "OPEN",
            "headRefName": self.birth.ref,
            "headRefOid": H,
            "baseRefName": "main",
            "baseRefOid": B,
            "isCrossRepository": False,
            "createdAt": stamp(40),
            "mergeQueueEntry": None,
            "commits": {
                "totalCount": 1,
                "pageInfo": {"hasNextPage": False},
                "nodes": [
                    {"commit": {"oid": H, "parents": {"totalCount": 1, "nodes": [{"oid": P}]}}},
                ],
            },
            "timelineItems": {
                "nodes": [],
                "totalCount": 0,
                "pageInfo": {"hasNextPage": False, "hasPreviousPage": False},
            },
        }
        self.provider.rows["graphql"] = {
            "data": {
                "repository": {
                    "nameWithOwner": subject.REPOSITORY,
                    "databaseId": REPO["id"],
                    "ref": {"target": {"oid": B}},
                    "pullRequest": self.pr_timeline,
                }
            }
        }
        self.provider.rows[f"actions/runs?head_sha={H}&per_page={retry_native_policy.MAX_LIST}"] = {
            "total_count": 1,
            "workflow_runs": [self.original],
        }
        self.provider.rows[
            f"actions/runs?head_sha={TESTED}&per_page={retry_native_policy.MAX_LIST}"
        ] = {
            "total_count": 0,
            "workflow_runs": [],
        }
        for sha in (P, MID, J, B):
            self.provider.rows[
                f"actions/runs?branch=gh-readonly-queue%2Fmain%2Fpr-{PR}-{sha}"
                f"&per_page={retry_native_policy.MAX_LIST}"
            ] = {"total_count": 0, "workflow_runs": []}
        self.writer: dict[str, Any] = {
            "id": self.context.run_id,
            "run_number": REHEARSAL_ORDINAL + 1,
            "workflow_id": 406525455,
            "run_attempt": 1,
            "event": "schedule",
            "status": "in_progress",
            "conclusion": None,
            "head_sha": B,
            "repository": REPO,
            "head_repository": REPO,
            "head_branch": "main",
            "path": core.WORKFLOW_PATH,
            "created_at": stamp(240),
            "run_started_at": stamp(241),
            "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{A}", "sha": A}],
        }
        self.provider.rows["writers"] = [self.writer, self.rehearsal]

    def acquire(
        self,
        *,
        protection: str = RETAINED_PROTECTION,
        ordinary: str = ORDINARY_PROTECTION,
        priced: bool = False,
        now: datetime = FIXTURE_NOW,
    ) -> retained.RetainedAuthority:
        with self.api.scheduled_work(), patch.object(retained, "datetime", wraps=datetime) as clock:
            clock.now.return_value = now
            return retained.acquire(
                self.api,
                self.context,
                self.graph,
                self.original,
                self.jobs,
                (ordinary, protection),
                CHALLENGE,
                self.api.deadline,
                expected_protected_bases=(P, MID, J, B) if priced else None,
                expected_writer_depth=4 if priced else None,
            )

    def test_unchanged_shared_approval_and_independent_live_protection_views(self) -> None:
        approval = service._approval(self.api, B)
        self.assertIsNotNone(approval)
        protected = retry_native_policy.read_native_policy(self.api, base=P, approval=approval)
        tree = self.provider.rows[f"git/commits/{P}"]["tree"]["sha"]
        source = self.provider.rows[f"git/trees/{tree}?recursive=1"]
        epoch = retry_native_policy.require_epoch(
            protected, source, created_at=self.context.created_at, now=FIXTURE_NOW
        )
        self.assertEqual(protected.opening.protection, ORDINARY_PROTECTION)
        start = self.api.requests
        ordinary, retained_protection = protections(self.api)
        self.assertEqual(self.api.requests - start, 3)
        self.assertEqual(
            (ordinary, retained_protection), (ORDINARY_PROTECTION, RETAINED_PROTECTION)
        )
        self.assertNotEqual(ordinary, retained_protection)
        selected = self.acquire(ordinary=ordinary, protection=retained_protection)
        self.assertEqual(
            (selected.cutover, selected.epoch_digest), (protected.record, epoch.digest)
        )
        self.assertEqual(self.acquire(priced=True), selected)
        self.provider.rows[RULES_PATH] = [
            *RULES,
            {"type": "required_linear_history", "ruleset_id": 9},
        ]
        other_rules, same_bypass = protections(self.api)
        self.assertEqual(same_bypass, retained_protection)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "generation and accounting root"):
            self.acquire(ordinary=other_rules, protection=same_bypass)
        self.provider.rows[RULES_PATH] = RULES
        self.provider.rows[BYPASS_PATH]["bypass_actors"] = [
            {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"}
        ]
        same_rules, changed_bypass = protections(self.api)
        self.assertEqual(same_rules, ordinary)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "prospective authority differs"):
            self.acquire(ordinary=same_rules, protection=changed_bypass)
        del self.provider.rows[BYPASS_PATH]["bypass_actors"]
        with self.assertRaisesRegex(recovery.RecoveryRefused, "bypass proof unavailable"):
            protections(self.api)

    def test_owner_expiry_is_exclusive(self) -> None:
        expiry = START + timedelta(seconds=600)
        self.assertEqual(self.acquire(now=expiry - timedelta(microseconds=1)).birth, self.birth)
        with self.assertRaisesRegex(subject.Refused, "window"):
            self.acquire(now=expiry)

    def test_continuous_substituted_epoch_refuses_both_proof_phases(self) -> None:
        self.acquire()
        for change in (
            {"dispatch_actor_id": 212},
            {"last_ordinal": 11},
            {"expires_at": stamp(3500)},
            {"opens_at": stamp(19)},
            {"implementation": H},
            {"consumer": {**self.epoch_row["consumer"], "job": "Another C"}},
            {"preparation": {**self.epoch_row["preparation"], "job": "Another P"}},
            {"preparation": {**self.epoch_row["preparation"], "workflow_id": 1213}},
            {"preparation": {**self.epoch_row["preparation"], "blob": H}},
        ):
            paths = {
                **self.protected,
                PREFIX_EPOCH: (
                    "100644",
                    "blob",
                    self.provider.blob(encode(self.epoch_row | change)),
                ),
            }
            for sha, parent in CHAIN:
                self.set_commit(sha, parent, paths)
            for priced in (False, True):
                with (
                    self.subTest(change=change, priced=priced),
                    self.assertRaisesRegex(subject.Refused, "independently approved native epoch"),
                ):
                    self.acquire(priced=priced)

    def test_registered_preparation_id_must_also_match_common_policy(self) -> None:
        self.epoch_row["preparation"]["workflow_id"] += 1
        self.base_source()
        # Re-select a different P in the independently approved shared policy, while
        # leaving the actual epoch and provider inventory on the old P.
        oid = self.protected[retry_native_policy.PATH][2]

        def get_raw(object_id: str) -> dict[str, Any]:
            return json.loads(
                base64.b64decode(self.provider.rows[f"git/blobs/{object_id}"]["content"])
            )

        shared = get_raw(oid)
        shared["preparation"]["workflow"] -= 1
        shared.pop("owner_evidence")
        owner = shared["owner_evidence"] = retry_native_policy._digest(shared)
        raw = encode(shared)
        digest = hashlib.sha256(raw).hexdigest()
        leaf = get_raw(self.policy_oid)
        leaf["cutover"] = digest
        anchor = leaf["shared_history"]
        anchor.update(owner_evidence=owner, record=digest)
        paths = {
            **self.protected,
            retry_native_policy.PATH: ("100644", "blob", self.provider.blob(raw)),
            retained.POLICY_PATH: ("100644", "blob", self.provider.blob(encode(leaf))),
            APPROVAL: (
                "100644",
                "blob",
                self.provider.blob(encode({**anchor, "schema": APPROVAL_SCHEMA})),
            ),
        }
        for sha, parent in CHAIN:
            self.set_commit(sha, parent, paths)
        with self.assertRaisesRegex(subject.Refused, "different C/P registrations"):
            self.acquire()
        with self.assertRaisesRegex(subject.Refused, "different C/P registrations"):
            self.acquire(priced=True)

    def test_exact_provider_proof_and_fresh_reads(self) -> None:
        first = self.acquire()
        self.assertEqual(first.birth, self.birth)
        self.assertEqual(first.target, B)
        self.assertEqual(first.alternate_tested, ())
        self.assertEqual(first.protected_bases, (P, MID, J, B))
        self.assertEqual(first.writer_depth, 4)
        self.assertEqual(self.api.requests, 31)
        self.assertEqual(self.api.requests, len(self.provider.reads))
        for path in (APPROVAL, PREFIX_EPOCH):
            self.assertNotIn(f"git/blobs/{self.protected[path][2]}", self.provider.reads)
        self.assertEqual(first, self.acquire(priced=True))
        self.assertEqual(self.api.requests, 2 * 31)
        self.assertEqual(self.provider.reads[:31], self.provider.reads[31:])

    def test_exact_canonical_approval_matches_the_ordinary_reader(self) -> None:
        expected = retry_native_policy.PolicyApproval(
            self.owner_evidence, self.source_inventory, self.shared_sha
        )
        for raw in (
            encode(self.approval),
            (json.dumps(self.approval, sort_keys=True, indent=2) + "\n").encode(),
        ):
            with self.subTest(raw=raw):
                oid = self.set_approval(raw)
                before = self.api.requests
                self.assertEqual(service._approval(self.api, B), expected)
                self.assertEqual(self.api.requests - before, 3)
                begin = len(self.provider.reads)
                before = self.api.requests
                self.acquire()
                self.assertEqual(self.api.requests - before, 31)
                self.assertNotIn(f"git/blobs/{oid}", self.provider.reads[begin:])
                self.assertFalse(
                    any(
                        path.startswith(f"contents/{APPROVAL}")
                        for path in self.provider.reads[begin:]
                    )
                )

    def test_consistently_wrong_or_malformed_approval_refuses_both_phases(self) -> None:
        self.acquire()
        invalid = {
            "owner": encode({**self.approval, "owner_evidence": "f" * 64}),
            "source": encode({**self.approval, "source_inventory": "f" * 64}),
            "record": encode({**self.approval, "record": "f" * 64}),
            "schema": encode({**self.approval, "schema": "boxferry.native-retry-approval.v2"}),
            "extra": encode({**self.approval, "extra": True}),
            "malformed": b"{",
            "duplicate": encode(self.approval)[:-1] + b',"record":"bad"}',
        }
        for kind, raw in invalid.items():
            oid = self.set_approval(raw)
            for priced in (False, True):
                with self.subTest(kind=kind, priced=priced):
                    before = len(self.provider.reads)
                    with self.assertRaisesRegex(
                        recovery.RecoveryRefused, "independent native approval"
                    ):
                        self.acquire(priced=priced)
                    self.assertNotIn(f"git/blobs/{oid}", self.provider.reads[before:])
                    self.assertFalse(
                        any("/steps/" in path for path in self.provider.reads[before:])
                    )

    def test_maximum_pagination_and_request_cap(self) -> None:
        self.assertEqual(retained.MAX_REQUESTS, 67)
        first_ordinal = self.writer["run_number"]
        prior_writers = [
            {
                **self.writer,
                "id": 1000 + offset,
                "run_number": first_ordinal + offset,
                "head_sha": P,
                "status": "completed",
                "conclusion": "success",
            }
            for offset in range(997)
        ]
        self.writer["run_number"] += len(prior_writers)
        self.provider.rows["writers"] = [self.writer, *reversed(prior_writers), self.rehearsal]
        first = self.acquire()
        self.assertEqual(self.api.requests, 40)
        census = [path for path in self.provider.reads if path.startswith("actions/workflows/")]
        self.assertEqual(len(census), 10)
        before = self.api.requests
        limit = before + core.RECEIPT_SERVICE_REQUESTS + 49
        self.api.request_limit = limit - 1
        with self.assertRaisesRegex(recovery.RecoveryRefused, "insufficient request headroom"):
            self.acquire(priced=True)
        self.assertEqual(self.api.requests, before)
        self.api.request_limit = limit
        self.assertEqual(self.acquire(priced=True), first)
        self.assertEqual(self.api.requests - before, 40)
        self.api.request_limit = self.api.requests + core.RECEIPT_SERVICE_REQUESTS + 67
        self.provider.rows["writers"].append(
            {
                **prior_writers[-1],
                "id": 2999,
                "run_number": self.writer["run_number"] + 1,
            }
        )
        with self.assertRaisesRegex(subject.Refused, "exceeds the exact interval bound"):
            self.acquire()

    def test_paid_original_identity_and_incomplete_writer_inventory_refuse(self) -> None:
        rows = self.provider.rows[
            f"actions/runs?head_sha={H}&per_page={retry_native_policy.MAX_LIST}"
        ]
        rows["workflow_runs"] = [{**self.original, "check_suite_id": 999}]
        with self.assertRaisesRegex(subject.Refused, "paid exact attempt"):
            self.acquire()
        rows["workflow_runs"] = [self.original]
        self.writer["run_number"] += 1
        with self.assertRaisesRegex(subject.Refused, "ordinal"):
            self.acquire()

    def test_same_base_and_wrong_effective_protection_refuse(self) -> None:
        with self.assertRaisesRegex(recovery.RecoveryRefused, "prospective authority differs"):
            self.acquire(protection="a" * 64)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "generation and accounting root"):
            self.acquire(ordinary="a" * 64)
        self.graph = recovery.RetainedBinding(self.candidate, P, self.graph.identity)
        self.provider.ref("main", P)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "requires a moved base"):
            self.acquire()

    def test_changed_intermediate_policy_catalog_or_reader_refuses(self) -> None:
        for path in (
            retained.POLICY_PATH,
            admission_job.CALLER,
            recovery.MANIFEST_PATH,
            retry_native_policy.PATH,
            admission_job.POLICY,
        ):
            with self.subTest(path=path):
                self.set_commit(MID, P, {**self.protected, path: ("100644", "blob", "e" * 40)})
                with self.assertRaisesRegex(recovery.RecoveryRefused, "changed on first-parent"):
                    self.acquire()

    def test_well_formed_approval_on_all_but_one_commit_refuses(self) -> None:
        wrong = encode({**self.approval, "record": "f" * 64})
        self.set_approval(wrong, commits=(MID,))
        with self.assertRaisesRegex(recovery.RecoveryRefused, "changed on first-parent"):
            self.acquire()
        self.set_approval(encode(self.approval))
        self.acquire()

    def test_consistently_nonregular_approval_refuses(self) -> None:
        self.set_approval(encode(self.approval), mode="120000")
        with self.assertRaisesRegex(recovery.RecoveryRefused, "not a regular tracked file"):
            self.acquire()

    def test_changed_and_restored_authority_roots_refuse(self) -> None:
        for path in (APPROVAL, PREFIX_EPOCH):
            with self.subTest(path=path):
                # The opening at P and the latest target at B still match exactly.
                changed = dict(self.protected)
                changed[path] = ("100644", "blob", self.provider.blob(encode({"changed": path})))
                self.set_commit(MID, P, changed)
                try:
                    with self.assertRaisesRegex(
                        recovery.RecoveryRefused, "changed on first-parent"
                    ):
                        self.acquire()
                finally:
                    self.set_commit(MID, P, self.protected)

    def test_either_authority_root_must_exist_at_opening_and_each_revision(self) -> None:
        for path in (APPROVAL, PREFIX_EPOCH):
            for at, parent in ((P, W), (MID, P), (B, J)):
                with self.subTest(path=path, revision=at):
                    missing = {
                        name: entry for name, entry in self.protected.items() if name != path
                    }
                    self.set_commit(at, parent, missing)
                    try:
                        with self.assertRaisesRegex(
                            recovery.RecoveryRefused, "authority root is missing"
                        ):
                            self.acquire()
                    finally:
                        self.set_commit(at, parent, self.protected)

    def test_authority_root_must_remain_a_regular_tracked_file(self) -> None:
        for path in (APPROVAL, PREFIX_EPOCH):
            with self.subTest(path=path):
                changed = {**self.protected, path: ("120000", "blob", self.protected[path][2])}
                self.set_commit(MID, P, changed)
                try:
                    with self.assertRaisesRegex(
                        recovery.RecoveryRefused, "not a regular tracked file"
                    ):
                        self.acquire()
                finally:
                    self.set_commit(MID, P, self.protected)

    def test_changed_pr_and_missing_protected_history_refuse(self) -> None:
        self.pull["id"] = DATABASE_PR + 1
        with self.assertRaisesRegex(recovery.RecoveryRefused, "database identity"):
            self.acquire()
        self.pull["id"] = DATABASE_PR
        self.set_commit(J, "f" * 40, self.protected)
        with self.assertRaises(core.MissingResource):
            self.acquire()

    def test_unknown_queue_lifecycle_and_missing_provider_history_refuse(self) -> None:
        self.pr_timeline["mergeQueueEntry"] = {"id": "ENTRY_WITHOUT_RUN"}
        with self.assertRaisesRegex(subject.Refused, "queue"):
            self.acquire()
        self.pr_timeline["mergeQueueEntry"] = None
        self.pr_timeline["timelineItems"]["nodes"] = [{"__typename": "AddedToMergeQueueEvent"}]
        self.pr_timeline["timelineItems"]["totalCount"] = 1
        with self.assertRaisesRegex(subject.Refused, "timeline"):
            self.acquire()
        del self.provider.rows["graphql"]
        with self.assertRaises(core.MissingResource):
            self.acquire()

    def test_unknown_slot_and_current_shared_spend_refuse(self) -> None:
        self.context.frontier["observation_gaps"] = [992]
        with self.assertRaisesRegex(subject.Refused, "missing from the protected source"):
            self.acquire()
        self.context.frontier["observation_gaps"] = []
        assert self.context.previous is not None
        self.context.previous["reruns"][TESTED] = 514
        with self.assertRaisesRegex(recovery.RecoveryRefused, "historical spend"):
            self.acquire()

    def test_alternate_ordinary_and_queue_associations_refuse(self) -> None:
        ordinary = self.provider.rows[
            f"actions/runs?head_sha={H}&per_page={retry_native_policy.MAX_LIST}"
        ]
        other = {**self.original, "id": 973}
        ordinary["workflow_runs"].append(other)
        ordinary["total_count"] = 2
        with self.assertRaisesRegex(subject.Refused, "alternate"):
            self.acquire()
        ordinary["workflow_runs"].pop()
        ordinary["total_count"] = 1
        queue = self.provider.rows[
            f"actions/runs?branch=gh-readonly-queue%2Fmain%2Fpr-{PR}-{MID}"
            f"&per_page={retry_native_policy.MAX_LIST}"
        ]
        queue.update(total_count=1, workflow_runs=[other])
        with self.assertRaisesRegex(subject.Refused, "queue"):
            self.acquire()

    def test_wrong_parents_and_non_cargo_only_refuse(self) -> None:
        self.provider.rows[f"git/commits/{TESTED}"]["parents"].reverse()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "direct parents"):
            self.acquire()
        self.provider.rows[f"git/commits/{TESTED}"]["parents"].reverse()
        self.provider.rows[f"compare/{P}...{H}"]["files"].append({"filename": "Cargo.toml"})
        with self.assertRaisesRegex(recovery.RecoveryRefused, "Cargo.lock-only"):
            self.acquire()


if __name__ == "__main__":
    unittest.main()
