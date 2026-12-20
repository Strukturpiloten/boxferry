"""Process-local service wiring for one independently protected original."""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar, Token
from dataclasses import asdict, dataclass, field
from datetime import datetime
from hashlib import sha256
from hmac import compare_digest, digest
from secrets import token_bytes
from threading import Lock
from typing import TYPE_CHECKING, Any

from . import admission_job, fresh_binding, recovery, retry_evidence, retry_routes
from . import eligibility as core
from . import retry_accounting as ledger
from . import retry_subject as subject
from . import retry_subject_selection as selection

if TYPE_CHECKING:
    from .retry_ledger_scoped_bridge import LocalExecution
    from .scoped_preparation import PreparationAuthority


@dataclass(frozen=True)
class RetainedObservation:
    authority: PreparationAuthority
    preparation: ledger.RunScope
    before_claim: ledger.Cost
    cold_read_cost: ledger.Cost | None = None


@dataclass(frozen=True)
class ScopedRetry:
    birth: subject.Subject
    selection: selection.ScopedSubjectSelection
    retained: RetainedObservation | None = None

    @property
    def has_retained_observation(self) -> bool:
        return type(self.retained) is RetainedObservation

    def stock_ordinary_visit(
        self,
        api: core.GitHub,
        context: recovery.ServiceContext,
        original: core.Candidate,
        receipt: core.VerifiedCandidateReceipt,
        implementation: str,
        branch: str,
    ) -> AbstractContextManager[None]:
        return _stock_ordinary_visit(api, self, context, original, receipt, implementation, branch)

    def dispatch(
        self,
        api: core.GitHub,
        context: recovery.ServiceContext,
        original: core.Candidate,
        receipt: core.VerifiedCandidateReceipt,
        implementation: str,
        branch: str,
        record_spend: Callable[[], None],
    ) -> None:
        dispatch(api, self, context, original, receipt, implementation, branch, record_spend)

    def dispatch_retained(
        self,
        api: core.GitHub,
        context: recovery.ServiceContext,
        implementation: str,
        now: datetime,
        state: dict[str, Any],
        record_spend: Callable[[], None],
    ) -> dict[str, Any]:
        return dispatch_retained(api, self, context, implementation, now, state, record_spend)


def _require(test: object, reason: str) -> None:
    if not test:
        raise recovery.RecoveryRefused(reason)


def _subject(
    api: core.GitHub,
    scoped: ScopedRetry,
    original: core.Candidate,
    branch: str,
) -> None:
    birth = scoped.birth
    _require(
        api.repository == birth.repository
        and branch == "main"
        and original
        == core.Candidate(
            birth.base,
            birth.tested,
            birth.pr,
            birth.head,
            "renovate[bot]",
            "Bot",
            "pull_request",
        ),
        "selected retry has another original graph or role",
    )
    pr = api.get(f"pulls/{birth.pr}")
    _require(
        pr.get("node_id") == birth.node and pr.get("head", {}).get("ref") == birth.ref,
        "selected PR node or original ref changed",
    )


def _run_scope(
    api: core.GitHub,
    run: dict[str, Any],
    birth: subject.Subject,
) -> ledger.RunScope:
    _require(api.repository == birth.repository, "selected writer repository or branch changed")
    return _run_scope_for_repository(api, run, birth.repository_id)


def _run_scope_for_repository(
    api: core.GitHub,
    run: dict[str, Any],
    repository_id: int,
) -> ledger.RunScope:
    repo = run.get("repository")
    if not isinstance(repo, dict):
        raise recovery.RecoveryRefused("selected writer lacks numeric repository identity")
    _require(
        repo.get("full_name") == api.repository
        and type(repo.get("id")) is int
        and repo["id"] == repository_id
        and run.get("head_branch") == "main",
        "selected writer repository or branch changed",
    )
    path, workflow, head, identifier, attempt = (
        run.get(key) for key in ("path", "workflow_id", "head_sha", "id", "run_attempt")
    )
    if (
        not isinstance(path, str)
        or not isinstance(head, str)
        or type(workflow) is not int
        or type(identifier) is not int
        or type(attempt) is not int
    ):
        raise recovery.RecoveryRefused("selected writer run identifiers are incomplete")
    return ledger.RunScope(
        api.repository,
        repo["id"],
        path,
        workflow,
        head,
        core.revision(core.service_revision(run)),
        identifier,
        attempt,
    )


def _receipt(
    api: core.GitHub,
    original: core.Candidate,
    receipt: core.VerifiedCandidateReceipt,
    *,
    reader: str,
    repository_id: int,
    earliest_publication: datetime,
    writer_run: int,
    writer_created_at: datetime,
    verify_body: bool = False,
) -> ledger.ReceiptBinding:
    report = receipt.report
    publisher = receipt.publisher_identity
    _require(
        publisher is not None
        and len(publisher) == 12
        and recovery.report_matches(report, original)
        and core.admission_report_context(report)
        == core.admission_status_name(reader, "pull_request", original.number)
        and "ordinary_receipt_context" not in report
        and "fresh_binding" not in report
        and "evidence_kind" not in report
        and not report.get("protected_queue_required"),
        "selected completed receipt belongs to a different role",
    )
    assert publisher is not None
    opened, completed = core.utc(publisher[7]), core.utc(publisher[8])
    metadata = receipt.enrolled_metadata
    _require(
        earliest_publication <= opened <= completed < writer_created_at
        and type(publisher[11]) is int
        and publisher[11] == repository_id
        and publisher[10] == api.repository
        and metadata is not None
        and receipt.run_id < writer_run,
        "selected receipt or preparation has contradictory publisher chronology",
    )
    artifact = receipt.artifact_identity
    digest_value = artifact[2] if artifact is not None and len(artifact) == 3 else None
    if (
        not isinstance(digest_value, str)
        or not digest_value.startswith("sha256:")
        or not subject._sha(digest_value[7:], 64)
    ):
        raise recovery.RecoveryRefused(
            "selected receipt lacks the live authenticated archive digest"
        )
    assert metadata is not None
    exact_publisher, exact_archive = metadata
    assert isinstance(exact_archive, tuple)
    timeline = tuple(value for value in exact_archive[3:] if isinstance(value, datetime))
    _require(len(timeline) == 4, "selected archive lacks exact timing evidence")
    context = core.admission_status_name(reader, "pull_request", original.number)
    status = next((row for row in receipt.status_page or () if row.context == context), None)
    _require(
        status is not None
        and core.status_names_pass(api, status, context, receipt.run_id)
        and timeline[0] <= status.created_at.replace(microsecond=0) <= completed,
        "selected status chronology disagrees with the completed publisher",
    )
    with api.receipt_budget():
        if verify_body:
            _require(
                publisher[4] == original.base and publisher[9] == reader,
                "selected receipt publisher differs from the exact base and reader",
            )
            state = core.validate_state(
                core.run_artifact(
                    api,
                    receipt.run_id,
                    require_explicit_live_artifact=True,
                    expected_digest=digest_value[7:],
                ),
                repository=api.repository,
                run_id=receipt.run_id,
                implementation=reader,
                now=writer_created_at,
            )
            _require(
                state["run_attempt"] == receipt.run_attempt
                and core.utc(state["observed_at"]) == receipt.observed_at
                and state["reports"].get(original.head) == report,
                "selected receipt body differs from its authenticated archive",
            )
        _require(core.live_candidate_receipts(api, receipt), "selected completed receipt moved")
    return ledger.ReceiptBinding.from_receipt(
        ledger.Graph.from_candidate(original),
        reader,
        receipt,
        retry_routes._digest(
            publisher,
            artifact,
            exact_publisher,
            tuple(value.isoformat() for value in timeline),
            [
                (r.identifier, r.context, r.state, r.target, r.creator, r.created_at.isoformat())
                for r in receipt.status_page or ()
            ],
        ),
    )


def _live_writer(
    api: core.GitHub,
    context: recovery.ServiceContext,
    repository_id: int,
    implementation: str,
    branch: str,
) -> tuple[ledger.RunScope, dict[str, Any]]:
    actor = api.get(f"actions/runs/{context.run_id}")
    writer = _run_scope_for_repository(api, actor, repository_id)
    exact = api.get(f"actions/runs/{writer.run}/attempts/{writer.attempt}")
    admission_job.check_receipt_registration(api)
    for details in (actor, exact):
        admission_job.check_receipt_publisher_origin(api, details)
    _require(
        writer.run == context.run_id
        and writer.attempt == context.attempt == 1
        and all(
            key in exact and key in actor and exact[key] == actor[key]
            for key in admission_job.PUBLISHER_FIELDS
        )
        and actor.get("status") == "in_progress"
        and "conclusion" in actor
        and actor["conclusion"] is None
        and fresh_binding.provider_second(actor.get("created_at")) == context.created_at
        and core.trusted_run(api, actor, implementation, branch, require_success=False),
        "selected live writer chronology changed",
    )
    return writer, actor


def _writer(
    api: core.GitHub,
    scoped: ScopedRetry,
    context: recovery.ServiceContext,
    grant: selection.ScopedSubjectGrant,
    run: dict[str, Any],
    implementation: str,
    branch: str,
) -> ledger.RunScope:
    _require(api.repository == scoped.birth.repository, "selected writer repository changed")
    writer, _ = _live_writer(api, context, scoped.birth.repository_id, implementation, branch)
    _require(
        writer == grant.writer.scope
        and context.created_at == grant.writer_created_at
        and fresh_binding.provider_second(run.get("created_at"))
        == grant.original_created_at
        <= context.created_at,
        "selected original or live writer chronology changed",
    )
    return writer


def _jobs(api: core.GitHub, grant: selection.ScopedSubjectGrant, run: dict[str, Any]) -> None:
    listing = api.get(f"actions/runs/{run['id']}/attempts/1/jobs?per_page=100")
    jobs = listing.get("jobs")
    _require(
        isinstance(jobs, list)
        and type(listing.get("total_count")) is int
        and listing["total_count"] == len(jobs) < 100
        and all(isinstance(item, dict) for item in jobs)
        and all(
            sum(
                entry.get("name") == expected.name
                and type(entry.get("id")) is int
                and entry["id"] == expected.job_id
                and entry.get("conclusion") == expected.conclusion
                and entry.get("check_run_url")
                == f"https://api.github.com/repos/{api.repository}/check-runs/{expected.check_id}"
                for entry in jobs
            )
            == 1
            for expected in (grant.birth.waiter, grant.birth.gate)
        ),
        "scoped waiter or Required CI does not bind the authenticated original job",
    )


def _ordinary_protection(
    api: core.GitHub, original: core.Candidate, branch: str
) -> tuple[list[dict[str, Any]], str]:
    _require(
        core.pr_candidate(api, original.number, expected_target=branch) == original,
        "selected ordinary graph changed",
    )
    return recovery.active_queue_protection(api, branch)


def _ordinary_hint(
    api: core.GitHub, run: dict[str, Any], original: core.Candidate
) -> dict[str, Any] | None:
    hint = recovery.hint_artifact(api, run)
    if hint is None:
        return None
    exact_hint = recovery.candidate_hint(api, run, original, artifact=hint)
    _require(
        (exact_hint["candidate_sha"], exact_hint["base_sha"]) == (original.head, original.base),
        "selected original attempt hint names another graph",
    )
    return exact_hint


def _ordinary_policy(
    api: core.GitHub,
    original: core.Candidate,
    implementation: str,
    tree: dict[str, str] | None = None,
) -> tuple[str, str, bytes]:
    policy = recovery.authority(
        api, original.base, recovery.inventory(api, original.base) if tree is None else tree
    )
    _require(policy[0] == implementation, "selected original reader policy changed")
    return policy


@dataclass(frozen=True, slots=True)
class OrdinaryEvidence:
    """Provider facts for admission and reproof, without an effect capability."""

    original: core.Candidate
    run: dict[str, Any]
    jobs: list[dict[str, Any]]
    original_created_at: datetime
    waited_until: datetime
    mature_at: datetime
    original_attempt_digest: str
    jobs_digest: str
    receipt: ledger.ReceiptBinding
    writer: ledger.RunScope
    writer_job: int
    writer_created_at: datetime
    graph_digest: str
    policy_digest: str
    protection_digest: str
    hint_digest: str | None
    repository_id: int
    pr_id: int
    pr_node: str
    source_ref: str

    @property
    def original_run(self) -> int:
        return self.run["id"]

    @property
    def original_workflow_id(self) -> int:
        return self.run["workflow_id"]


def _native_pr(
    api: core.GitHub, original: core.Candidate, repository_id: int
) -> tuple[int, str, str]:
    pr = api.get(f"pulls/{original.number}")
    _require(
        core.pr_identity(pr, api.repository, original.number, expected_target="main")
        == ("main", original.head, original.source_head, original.actor_login, original.actor_type)
        and pr.get("draft") is False
        and type(pr.get("id")) is int
        and pr["id"] > 0
        and isinstance(pr.get("node_id"), str)
        and bool(pr["node_id"])
        and isinstance(pr["head"].get("ref"), str)
        and bool(pr["head"]["ref"])
        and type(pr["user"].get("id")) is int
        and pr["user"]["id"] == 29139614
        and pr["base"].get("sha") == original.base
        and all(
            isinstance(repo := pr[key].get("repo"), dict)
            and type(repo.get("id")) is int
            and repo["id"] == repository_id
            and repo.get("full_name") == api.repository
            for key in ("base", "head")
        ),
        "original does not have the same-repository native Renovate PR identity",
    )
    return pr["id"], pr["node_id"], pr["head"]["ref"]


def _native_cargo_graph(api: core.GitHub, original: core.Candidate) -> tuple[dict[str, str], str]:
    base, head, tested = original.base, original.source_head, original.head
    recovery.ordered_merge(api, tested, base, head)
    comparison = api.get(f"compare/{base}...{head}")
    files = comparison.get("files")
    _require(
        comparison.get("status") == "ahead"
        and isinstance(merge_base := comparison.get("merge_base_commit"), dict)
        and merge_base.get("sha") == base
        and isinstance(base_commit := comparison.get("base_commit"), dict)
        and base_commit.get("sha") == base
        and isinstance(files, list)
        and len(files) == 1
        and isinstance(files[0], dict)
        and files[0].get("filename") == "Cargo.lock",
        "original native source is not a same-base Cargo.lock-only update",
    )
    modes: dict[str, dict[str, str]] = {sha: {} for sha in (base, head, tested)}
    trees = {sha: recovery.inventory(api, sha, modes=modes[sha]) for sha in modes}
    recovery.ordinary_native_changes(api, comparison, original, base, trees, modes)
    _require(
        all(mode.get("Cargo.lock") == "100644" for mode in modes.values())
        and trees[base]["Cargo.lock"] != trees[head]["Cargo.lock"]
        and trees[head]["Cargo.lock"] == trees[tested].get("Cargo.lock")
        and core.changed_paths(api, original) == ["Cargo.lock"]
        and modes[base] == modes[tested]
        and {path for path in trees[base] if trees[base][path] != trees[tested][path]}
        == {"Cargo.lock"},
        "original tested graph is not the regular Cargo.lock-only update",
    )
    _require(
        modes[base].get(core.WORKFLOW_PATH) == "100644",
        "protected listener caller is not a regular file",
    )
    return trees[base], trees[base][core.WORKFLOW_PATH]


def _earliest_original(
    api: core.GitHub, original: core.Candidate, repository_id: int, workflow_id: int, ref: str
) -> dict[str, Any]:
    source = core.revision(original.source_head)
    page = api.get(
        f"actions/workflows/{workflow_id}/runs?head_sha={source}&event=pull_request&per_page=20"
    )
    rows = page.get("workflow_runs")
    if (
        not isinstance(rows, list)
        or type(page.get("total_count")) is not int
        or not 1 <= page["total_count"] == len(rows) < 20
    ):
        raise recovery.RecoveryRefused("original CI registration census is incomplete")
    for run in rows:
        _require(
            isinstance(run, dict)
            and core.candidate_run(api, run, source)
            and run.get("event") == "pull_request"
            and type(run.get("workflow_id")) is int
            and run["workflow_id"] == workflow_id
            and type(run.get("run_number")) is int
            and run["run_number"] > 0
            and type(run.get("id")) is int
            and run["id"] > 0
            and run.get("head_branch") == ref
            and all(
                type(run[key].get("id")) is int and run[key]["id"] == repository_id
                for key in ("repository", "head_repository")
            )
            and isinstance(prs := run.get("pull_requests"), list)
            and len(prs) == 1
            and isinstance(prs[0], dict)
            and type(prs[0].get("number")) is int
            and prs[0]["number"] == original.number,
            "original CI census has ambiguous event, registration or PR associations",
        )
    ordered = sorted(rows, key=lambda run: run["run_number"])
    chronology = [fresh_binding.provider_second(run.get("created_at")) for run in ordered]
    _require(
        chronology == sorted(chronology)
        and all(len({run[key] for run in rows}) == len(rows) for key in ("run_number", "id")),
        "original CI census has contradictory sequence or chronology",
    )
    return ordered[0]


def _native_ordinary_reader_blobs(
    api: core.GitHub, original: core.Candidate, implementation: str, deadline: float
) -> None:
    """Authenticate the fixed reader closure once in this proof's empty digest scope."""
    objects = api._ordinary_objects
    digests = api._retained_reader_digests
    _require(
        objects is not None
        and objects.selected_original == original
        and api._scheduled_work is not None
        and digests is not None
        and not digests,
        "ordinary reader batch requires the exact fresh native proof scope",
    )
    assert objects is not None and digests is not None
    tree = core.immutable_tree(api, implementation, fresh=True)
    modes: dict[str, str] = {}
    files = recovery._inventory_from_tree(tree, modes)
    paths = recovery.READER_CLOSURE
    _require(
        all(
            (api.repository, revision) in objects.trees
            for revision in (original.base, original.source_head, original.head, implementation)
        )
        and len(set(paths)) == len(paths)
        and all(modes.get(path) == "100644" for path in paths),
        "ordinary reader batch lacks complete bounded regular tree inventories",
    )
    entries = {path: (modes[path], files[path]) for path in paths}
    bodies = core._read_native_immutable_blobs(api, implementation, entries, deadline=deadline)
    _require(
        bodies.keys() == entries.keys(),
        "ordinary reader batch differs from the protected closure",
    )
    # The stock reader_closure still matches local executing bytes and reader
    # contract 2 against these digests and the same exact tree. Neither the
    # bodies nor the tree are transferred to the final pass.
    digests.update(
        ((api.repository, implementation, path, mode, oid), sha256(bodies[path]).digest())
        for path, (mode, oid) in entries.items()
    )


def authenticate_ordinary(
    api: core.GitHub,
    context: recovery.ServiceContext,
    original: core.Candidate,
    receipt: core.VerifiedCandidateReceipt,
    implementation: str,
    branch: str,
    *,
    batch_reader: bool = False,
) -> OrdinaryEvidence:
    """Read the exact native same-base evidence inside the caller's paid proof window."""
    from . import retry_cutover

    _require(
        api.repository == admission_job.REPOSITORY
        and branch == "main"
        and not context.can_effect
        and not context.can_prepare
        and context.retry_accounting is None
        and type(context.run_id) is int
        and context.run_id > 0
        and type(context.attempt) is int
        and context.attempt == 1
        and type(original.number) is int
        and original.number > 0
        and (original.scope, original.actor_login, original.actor_type)
        == ("pull_request", "renovate[bot]", "Bot"),
        "native ordinary evidence requires the fenced first BoxFerry PR listener invocation",
    )
    api.check_scheduled_work()
    repository_id, workflow_id = fresh_binding.repository_identity(api)
    pr_id, pr_node, source_ref = _native_pr(api, original, repository_id)
    protection = _ordinary_protection(api, original, branch)
    tree, caller_blob = _native_cargo_graph(api, original)
    writer, actor = _live_writer(api, context, repository_id, implementation, branch)
    _require(
        actor["event"] == "schedule"
        and writer.caller_sha == original.base
        and len(actor["referenced_workflows"]) == 1,
        "native ordinary evidence requires the exact protected scheduled writer",
    )
    caller = recovery.required_file(api, core.WORKFLOW_PATH, writer.caller_sha, tree)
    retry_cutover.normalized_caller(caller, implementation)
    jobs = fresh_binding.exact_attempt_jobs(api, writer.run, writer.attempt)
    _require(len(jobs) == 1, "scheduled writer has no unique effect job")
    writer_job = fresh_binding.job_provider(
        api,
        actor,
        name=fresh_binding.LISTENER_JOB,
        jobs=jobs,
        active_states=frozenset({"in_progress"}),
    )
    earliest = _earliest_original(api, original, repository_id, workflow_id, source_ref)
    if batch_reader:
        _native_ordinary_reader_blobs(api, original, implementation, api.deadline)
    failure = retry_evidence.boxferry_age_failure(
        api,
        original,
        earliest["id"],
        implementation,
        require_all_checks=True,
        require_native_caller=True,
    )
    run = failure.run
    _require(
        all(
            run.get(key) == earliest.get(key)
            for key in ("id", "run_number", "workflow_id", "head_branch", "created_at")
        )
        and fresh_binding.provider_second(run["created_at"])
        <= failure.waited_until
        <= fresh_binding.provider_second(run["updated_at"])
        < context.created_at
        and receipt.observed_at is not None
        and failure.mature_at <= receipt.observed_at,
        "ordinary original or its matured receipt has contradictory chronology",
    )
    hint = _ordinary_hint(api, run, original)
    receipt_binding = _receipt(
        api,
        original,
        receipt,
        reader=implementation,
        repository_id=repository_id,
        earliest_publication=failure.waited_until,
        writer_run=writer.run,
        writer_created_at=context.created_at,
        verify_body=True,
    )
    policy = _ordinary_policy(api, original, implementation, tree)
    _require(
        _native_pr(api, original, repository_id) == (pr_id, pr_node, source_ref)
        and _earliest_original(api, original, repository_id, workflow_id, source_ref) == earliest
        and api.get(f"actions/runs/{run['id']}") == run
        and api.get(f"actions/runs/{writer.run}") == actor
        and core.target_revision(api, branch) == original.base,
        "ordinary protected source, original census, PR or scheduled writer changed",
    )
    api.check_scheduled_work()
    api.check_deadline()
    return OrdinaryEvidence(
        original=original,
        run=run,
        jobs=failure.jobs,
        original_created_at=fresh_binding.provider_second(run["created_at"]),
        waited_until=failure.waited_until,
        mature_at=failure.mature_at,
        original_attempt_digest=retry_routes.attempt_digest(run),
        jobs_digest=retry_routes._digest(failure.jobs),
        receipt=receipt_binding,
        writer=writer,
        writer_job=writer_job["id"],
        writer_created_at=context.created_at,
        graph_digest=retry_routes._digest(asdict(original), None, original.base),
        policy_digest=retry_routes._digest(policy[0], policy[1], policy[2].hex(), caller_blob),
        protection_digest=retry_routes._digest(protection),
        hint_digest=retry_routes._digest(hint) if hint is not None else None,
        repository_id=repository_id,
        pr_id=pr_id,
        pr_node=pr_node,
        source_ref=source_ref,
    )


@dataclass(frozen=True, slots=True)
class _OrdinaryProof:
    api: core.GitHub
    scoped: ScopedRetry
    context: recovery.ServiceContext
    original: core.Candidate
    receipt: core.VerifiedCandidateReceipt
    implementation: str
    branch: str
    grant: selection.ScopedSubjectGrant

    def __call__(self) -> retry_routes.RouteProof:
        api, scoped, context = self.api, self.scoped, self.context
        original, receipt = self.original, self.receipt
        implementation, branch, grant = self.implementation, self.branch, self.grant
        target = original.base
        route = ledger.Route.ORDINARY
        _subject(api, scoped, original, branch)
        protection = _ordinary_protection(api, original, branch)
        run = retry_evidence.prove_boxferry_age_failure(
            api, original, scoped.birth.run, implementation
        )
        _ordinary_hint(api, run, original)
        writer = _writer(api, scoped, context, grant, run, implementation, branch)
        _jobs(api, grant, run)
        receipt_binding = _receipt(
            api,
            original,
            receipt,
            reader=grant.original_reader,
            repository_id=grant.birth.subject.repository_id,
            earliest_publication=grant.original_created_at,
            writer_run=writer.run,
            writer_created_at=grant.writer_created_at,
        )
        original_digest = retry_routes.attempt_digest(run)
        policy = _ordinary_policy(api, original, implementation)
        return retry_routes.RouteProof(
            writer,
            ledger.Binding(
                route,
                run["id"],
                run["run_attempt"],
                run["workflow_id"],
                ledger.Graph.from_candidate(original),
                target,
                branch,
                None,
                (receipt_binding,),
                original_digest,
                retry_routes._digest(asdict(original), None, target),
                retry_routes._digest(policy[0], policy[1], policy[2].hex()),
                retry_routes._digest(protection),
                grant.history_proof,
                None,
            ),
            grant.authority_record,
            original_digest,
        )


_CREDENTIAL_KEY = token_bytes(32)


def _credential_digest(token: str) -> bytes:
    return digest(_CREDENTIAL_KEY, token.encode(), "sha256")


@dataclass(slots=True)
class _StockOrdinaryVisit:
    api: core.GitHub
    scoped: ScopedRetry
    receiver: recovery.ServiceContext
    original: core.Candidate
    receipt: core.VerifiedCandidateReceipt
    implementation: str
    branch: str
    owner: tuple[int, int, object | None]
    objects: core._OrdinaryObjects
    deadline: float
    credential_digest: bytes = field(repr=False)
    execution: LocalExecution | None = None
    approved: bool = False
    refused: bool = False
    send_committed: bool = False
    send_lock: Lock = field(default_factory=Lock, repr=False)
    token: Token[_StockOrdinaryVisit | None] | None = None
    proof: _OrdinaryProof | None = None
    initial: retry_routes.RouteProof | None = None
    digests: dict[tuple[str, str, str, str, str], bytes] | None = None
    sealed: tuple[tuple[tuple[str, str, str, str, str], bytes], ...] = ()

    def refuse_transport(self) -> None:
        with self.send_lock:
            self.refused = True
            final = self.api._ordinary_final
            if final is not None:
                final.failed = True

    def require_send_window(self, window: core._RetryPostWindow) -> None:
        try:
            self.require_current()
            proof = self.initial
            route = (
                f"/repos/{self.api.repository}/actions/runs/{self.scoped.birth.run}"
                "/rerun-failed-jobs"
            )
            _require(
                self.approved
                and self.execution is not None
                and proof is not None
                and proof.binding.original_run == self.scoped.birth.run
                and core._RETAINED_RETRY_WINDOW.get() is window
                and window.client is self.api
                and window.path == route,
                "bounded ordinary transport requires its exact precharged original",
            )
        except (core.EligibilityError, recovery.RecoveryRefused):
            self.refuse_transport()
            raise

    def commit_send(self, window: core._RetryPostWindow) -> float:
        self.require_send_window(window)
        proof, execution = self.initial, self.execution
        assert proof is not None and execution is not None
        # The checks and clock sample below are local. Owner I/O and network
        # are outside the lock and the stock cutoff cannot be consumed twice.
        with self.send_lock:
            try:
                _require(
                    not self.refused and not self.send_committed,
                    "bounded ordinary transport refused before send commitment",
                )
                _require(
                    execution.consumed_stock_cutoff(
                        window, proof, self.receiver, self.objects.blob_batches
                    ),
                    "bounded ordinary send lacks the consumed protected cutoff",
                )
                timeout = self.api._retry_post_timeout(window)
            except (core.EligibilityError, recovery.RecoveryRefused):
                self.refused = True
                raise
            self.send_committed = True
            return timeout

    def require_current(self) -> None:
        batches = self.objects.blob_batches
        try:
            self._require_current()
        except BaseException:
            if batches is not None:
                batches.invalidate()
            raise

    def _require_current(self) -> None:
        from .retry_ledger_scoped_bridge import _visit_owner

        batches = self.objects.blob_batches
        if batches is not None:
            batches.require_scope(self.api)
        token = self.token
        _require(
            token is not None and _STOCK_ORDINARY.get() is self and self.owner == _visit_owner(),
            "bounded ordinary proof is outside its original stock visit",
        )
        assert token is not None
        try:
            _STOCK_ORDINARY.reset(token)
        except ValueError as error:
            raise recovery.RecoveryRefused("bounded ordinary visit cannot be copied") from error
        self.token = _STOCK_ORDINARY.set(self)
        _require(
            not self.refused
            and self.api.repository == core.PRODUCER_REPOSITORY
            and compare_digest(_credential_digest(self.api.token), self.credential_digest)
            and self.api.deadline <= self.deadline
            and self.api._ordinary_stock is self
            and self.api._ordinary_objects is self.objects
            and self.api._retained_objects is None
            and self.objects.selected_original == self.original
            and self.objects.verified_scoped_reader == self.implementation,
            "bounded ordinary source or graph changed",
        )
        self.api.check_deadline()

    def bind(self, proof: _OrdinaryProof, initial: retry_routes.RouteProof) -> None:
        self.require_current()
        _require(
            self.proof is None
            and type(proof) is _OrdinaryProof
            and proof.api is self.api
            and proof.scoped is self.scoped
            and proof.context is self.receiver
            and proof.original is self.original
            and proof.receipt is self.receipt
            and proof.implementation == self.implementation
            and proof.branch == self.branch
            and proof.grant.route is ledger.Route.ORDINARY
            and type(initial) is retry_routes.RouteProof
            and initial.binding.original == ledger.Graph.from_candidate(self.original),
            "bounded ordinary stock proof differs from its selected receiver",
        )
        self.proof, self.initial = proof, initial
        self.require_reader()

    def seal_reader(self, digests: dict[tuple[str, str, str, str, str], bytes]) -> None:
        self.require_current()
        _require(
            self.digests is None
            and self.api._retained_reader_digests is digests
            and len(digests) == len(recovery.READER_CLOSURE),
            "bounded ordinary common reader cannot be refilled",
        )
        self.digests = digests
        self.sealed = tuple(sorted(digests.items()))

    def require_reader(self) -> None:
        self.require_current()
        _require(
            self.digests is not None
            and self.api._retained_reader_digests is self.digests
            and self.digests == dict(self.sealed),
            "bounded ordinary common reader changed",
        )


_STOCK_ORDINARY: ContextVar[_StockOrdinaryVisit | None] = ContextVar(
    "stock_ordinary_visit", default=None
)


def _live_stock_visit(api: core.GitHub) -> _StockOrdinaryVisit | None:
    visit = _STOCK_ORDINARY.get()
    return visit if visit is not None and api._ordinary_stock is visit else None


@contextmanager
def _stock_ordinary_visit(
    api: core.GitHub,
    scoped: ScopedRetry,
    context: recovery.ServiceContext,
    candidate: core.Candidate,
    receipt: core.VerifiedCandidateReceipt,
    implementation: str,
    branch: str,
) -> Generator[None]:
    from .retry_ledger_scoped_bridge import _visit_owner

    bridge = (
        scoped.selection._bridge
        if type(scoped.selection) is selection.ScopedSubjectSelection
        else None
    )
    objects = api._ordinary_objects
    bounded = (
        bridge is not None
        and bridge.bounded_ordinary
        and objects is not None
        and type(api) is core.GitHub
        and api.repository == core.PRODUCER_REPOSITORY
        and scoped.retained is None
        and candidate == objects.selected_original
        and branch == "main"
    )
    active = core._ORDINARY_BLOB_VISIT.get()
    batches = None if objects is None else objects.blob_batches
    if active is not None or batches is not None:
        if not bounded or active is not batches:
            if active is not None:
                active.invalidate()
            if batches is not None:
                batches.invalidate()
            raise recovery.RecoveryRefused("immutable blob visit cannot downgrade ordinary proof")
        assert batches is not None
        batches.require_consumer(api)
    if not bounded:
        yield
        return
    assert objects is not None and bridge is not None
    previous = _STOCK_ORDINARY.get()
    _require(
        (previous is None or previous.token is None) and api._ordinary_stock is None,
        "bounded ordinary stock visit cannot be nested",
    )
    if batches is not None:
        from .retry_selection import require_subject_settlement

        _require(not batches.failed, "ordinary immutable blob acquisition failed")
        # Settle the live receiver before reading the final positive working set.
        appointed = bridge._appointed
        assert appointed is not None
        scope = appointed.execution.scope
        require_subject_settlement(context, scope.boundary, scope.proposer.scope)
        core._prefetch_ordinary_blobs(
            api,
            {(implementation, path) for path in recovery.READER_CLOSURE}
            | {
                (candidate.head, recovery.MANIFEST_PATH),
                (candidate.head, admission_job.POLICY),
            },
        )
    visit = _StockOrdinaryVisit(
        api,
        scoped,
        context,
        candidate,
        receipt,
        implementation,
        branch,
        _visit_owner(),
        objects,
        api.deadline,
        _credential_digest(api.token),
    )
    visit.token = _STOCK_ORDINARY.set(visit)
    api._ordinary_stock = visit
    try:
        with core._exclusive_stock_transport(visit):
            try:
                visit.execution = bridge.require_ordinary_transport(
                    api, context, scoped.selection._controller, implementation
                )
            except ledger.Refused as error:
                raise recovery.RecoveryRefused(str(error)) from error
            visit.require_current()
            visit.approved = True
            yield
    finally:
        api._ordinary_stock = None
        token, visit.token = visit.token, None
        assert token is not None
        _STOCK_ORDINARY.reset(token)


def dispatch(
    api: core.GitHub,
    scoped: ScopedRetry,
    context: recovery.ServiceContext,
    original: core.Candidate,
    receipt: core.VerifiedCandidateReceipt,
    implementation: str,
    branch: str,
    record_spend: Callable[[], None],
) -> None:
    """Consume only the independently protected exact subject on its original route."""
    try:
        batches = core._ORDINARY_BLOB_VISIT.get()
        if batches is not None:
            batches.require_consumer(api)
            if _live_stock_visit(api) is None:
                batches.invalidate()
                raise recovery.RecoveryRefused("immutable blob visit lacks stock ordinary proof")
        _require(
            not context.can_effect and not context.can_prepare and context.retry_accounting is None,
            "scoped selection cannot coexist with generic authority",
        )
        _subject(api, scoped, original, branch)
        route = ledger.Route.ORDINARY
        target = original.base
        grant = scoped.selection.issue_for_route(
            scoped.birth,
            route,
            target,
            retry_routes.request_meter(api),
            context=context,
        )

        prove = _OrdinaryProof(
            api, scoped, context, original, receipt, implementation, branch, grant
        )

        with reader_scope(api):
            with retry_routes.scoped_proof_window(api, selection.live_deadline(grant)):
                initial = prove()
            visit = _live_stock_visit(api)
            if visit is not None:
                visit.bind(prove, initial)
            # Final reproof always pays for both immutable ancestry reads again.
            if api._ordinary_objects is not None:
                api._ordinary_objects.ancestry = None
            scoped.selection.dispatch(
                grant,
                api,
                initial,
                prove,
                record_spend,
                record_spend,
                context=context,
            )
    except (subject.Refused, ledger.Refused) as error:
        raise recovery.RecoveryRefused(str(error)) from error


def dispatch_retained(
    api: core.GitHub,
    scoped: ScopedRetry,
    context: recovery.ServiceContext,
    implementation: str,
    now: datetime,
    state: dict[str, Any],
    record_spend: Callable[[], None],
) -> dict[str, Any]:
    from .scoped_preparation import WriterEvidence, verify_historical

    choice = scoped.retained
    if type(choice) is not RetainedObservation:
        raise recovery.RecoveryRefused("retained scoped dispatch requires typed S/R evidence")
    _require(
        type(choice.before_claim) is ledger.Cost
        and choice.before_claim.requests == 195
        and choice.before_claim.seconds >= selection.RETAINED_LIMITS.before_claim.seconds,
        "retained scoped route lacks the qualified request quote",
    )
    cold_enabled = (
        type(choice.cold_read_cost) is ledger.Cost and choice.cold_read_cost.requests == 1
    )
    if cold_enabled and (
        api._scoped_reader_revision is None or api._scoped_reader_revision != implementation
    ):
        raise recovery.RecoveryRefused("cold retained source has not been verified")
    birth = scoped.birth
    original = core.Candidate(
        birth.base, birth.tested, birth.pr, birth.head, "renovate[bot]", "Bot", "pull_request"
    )
    try:
        _subject(api, scoped, original, "main")
        target = core.target_revision(api, "main")
        scoped.selection.prepare_retained_successor(api, context, target)
        grant = scoped.selection.issue_for_route(
            birth,
            ledger.Route.RETAINED_ORIGINAL,
            target,
            retry_routes.request_meter(api),
            context=context,
        )
        deadline = selection.live_deadline(grant)
        expected = grant.preparation
        assert expected is not None
        _require(
            choice.preparation == expected.publisher, "protected preparation publisher changed"
        )
    except (subject.Refused, ledger.Refused) as error:
        raise recovery.RecoveryRefused(str(error)) from error
    latest = state

    def route_proof(evidence: WriterEvidence) -> retry_routes.RouteProof:
        commitment = evidence.commitment
        binding = commitment.historical.observation.binding
        retained = evidence.retained
        original_run = evidence.original_run
        observer = context.claim_observer
        _require(
            observer is not None
            and evidence.writer == grant.writer.scope
            and context.created_at == grant.writer_created_at
            and fresh_binding.provider_second(original_run.get("created_at"))
            == grant.original_created_at
            and retained.historical == original
            and retained.target == target
            and retained.identity == binding.pr_identity
            and binding.birth == birth
            and binding.record == grant.authority_record
            and binding.cutover == observer.cutover
            and binding.generation == grant.birth.generation
            and binding.lineage == grant.lineage
            and binding.protection == grant.protection_proof
            and commitment.preparation.observation.publisher == expected.publisher
            and commitment.preparation.archive_digest == expected.archive
            and commitment.preparation.observation.observed_at == expected.prepared_at
            and commitment.preparation.completed == expected.publisher_completed_at
            and type(expected.preparation_entry) is ledger.Checkpoint
            and commitment.preparation_entry == expected.preparation_entry
            and commitment.digest == expected.prepared
            and binding.original_attempt == retry_routes.attempt_digest(original_run),
            "scoped retained proof disagrees with the exact protected preparation or writer",
        )
        modes: dict[str, str] = {}
        tree = recovery.inventory(api, original.base, modes=modes)
        policy = recovery.authority(api, original.base, tree, modes=modes)
        _require(policy[0] == implementation, "selected retained reader policy changed")
        _jobs(api, grant, original_run)
        graph = ledger.Graph.from_candidate(original)
        return retry_routes.RouteProof(
            evidence.writer,
            ledger.Binding(
                ledger.Route.RETAINED_ORIGINAL,
                original_run["id"],
                original_run["run_attempt"],
                original_run["workflow_id"],
                graph,
                target,
                "main",
                None,
                (
                    ledger.ReceiptBinding.from_receipt(
                        graph, grant.original_reader, evidence.receipt, commitment.digest
                    ),
                ),
                binding.original_attempt,
                binding.pr_identity,
                retry_routes._digest(policy[0], policy[1], policy[2].hex()),
                binding.protection,
                grant.history_proof,
                commitment.digest,
            ),
            grant.authority_record,
            binding.original_attempt,
            retained_archive_expires_at=evidence.historical_archive_expires_at,
        )

    try:
        with reader_scope(api), core.historical_snapshots(api, original) as snapshots:

            def prove(prior: WriterEvidence | None) -> WriterEvidence:
                nonlocal latest
                evidence = verify_historical(
                    api,
                    choice.authority,
                    birth,
                    context,
                    implementation,
                    now,
                    choice.preparation,
                    None,
                    dependency_state=latest,
                    prior=prior,
                    snapshots=snapshots,
                )
                latest = evidence.dependency_state
                return evidence

            cold = None
            if cold_enabled:
                from .retained_quote import ColdProof

                cold = ColdProof(api, original, target)
            with (
                retry_routes.scoped_proof_window(api, deadline),
                cold.tracking() if cold is not None else nullcontext(),
            ):
                initial_evidence = prove(None)
                initial = route_proof(initial_evidence)
                if cold is not None and not cold.bind(snapshots, initial, grant, initial_evidence):
                    cold = None

            def final() -> retry_routes.RouteProof:
                core._refresh_retained_immutable_inventory(api)
                return route_proof(prove(initial_evidence))

            scoped.selection.dispatch(
                grant,
                api,
                initial,
                final,
                record_spend,
                record_spend,
                context=context,
                retained_evidence=initial_evidence,
                retained_cost=choice.before_claim,
                cold_proof=cold,
            )
    except (recovery.RecoveryProofDeferred, recovery.RecoveryRefusedAfterObservation):
        raise
    except (
        recovery.AccountingPreclaimDeferred,
        core.ScheduledBudgetDeferred,
        *core.PROOF_TIMEOUTS,
    ) as error:
        raise recovery.RecoveryProofDeferred(str(error), latest) from error
    except (
        core.EligibilityError,
        subject.Refused,
        recovery.RecoveryRefused,
        ledger.Refused,
    ) as error:
        raise recovery.RecoveryRefusedAfterObservation(str(error), latest) from error
    return latest


@contextmanager
def reader_scope(api: core.GitHub) -> Generator[None]:
    """Reuse only positively authenticated immutable reader bytes within this visit."""
    previous = api._retained_reader_digests
    previous_content = api._retained_content
    api._retained_reader_digests = {}
    api._retained_content = {}
    try:
        yield
    finally:
        api._retained_reader_digests = previous
        api._retained_content = previous_content
