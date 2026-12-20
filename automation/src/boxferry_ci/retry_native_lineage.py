"""Read-only topic ancestry for the finite two-opening native Cargo trial."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote

from . import eligibility as core
from . import retry_routes
from . import retry_subject as subject
from .recovery import ordinary_subject

CONFIG_PATH = ".github/renovate.json"
RENOVATE_APP = 2740
REBASE_LABEL_ID = 12956174600
MAX_LIST = 50
MAX_REQUESTS = 9
_TOPIC_PAGE = 3
_EVENTS = ("AddedToMergeQueueEvent", "MergedEvent", "RemovedFromMergeQueueEvent")
_WAITER = f"{subject.REPOSITORY}/.github/workflows/shared-dependency-wait.yml"


class Refused(subject.Refused):
    """The provider and protected topic lifetime could not be joined."""


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise Refused(reason)


@dataclass(frozen=True, slots=True)
class TopicControls:
    """Pre-opening owner-controlled source scope, never read from a PR or log."""

    configuration: str
    prior_lineage: str
    pending_effects: str
    renovate_writer: str

    @classmethod
    def from_record(cls, row: object, configuration: str | None) -> TopicControls:
        if not isinstance(row, dict):
            raise Refused("protected topic control record is absent")
        fields: dict[str, Any] = row
        _require(
            set(fields) == {"configuration", "reviews", "app", "actor", "rebase_label", "protocol"}
            and fields["protocol"] == "cargo-openings-without-cross-pr-ref-effects-v1"
            and type(fields["app"]) is int
            and fields["app"] == RENOVATE_APP
            and type(fields["actor"]) is int
            and fields["actor"] == subject.NATIVE_RENOVATE_ID
            and type(fields["rebase_label"]) is int
            and fields["rebase_label"] == REBASE_LABEL_ID
            and fields["configuration"] == configuration
            and subject._sha(configuration),
            "protected topic control, configured Renovate source or actor is missing",
        )
        assert configuration is not None
        reviews = fields["reviews"]
        _require(
            type(reviews) is dict
            and set(reviews) == {"prior_lineage", "pending_effects", "renovate_writer"}
            and all(subject._sha(value, 64) for value in reviews.values()),
            "protected topic requires distinct baseline, pending operations and Renovate evidence",
        )
        return cls(
            configuration,
            reviews["prior_lineage"],
            reviews["pending_effects"],
            reviews["renovate_writer"],
        )


def _time(value: object) -> datetime:
    _require(type(value) is str and value.endswith("Z"), "noncanonical topic provider time")
    assert isinstance(value, str)
    return core.utc(value)


def _utc_key(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _repo(row: object) -> bool:
    return (
        isinstance(row, dict)
        and type(row.get("id")) is int
        and row["id"] == subject.NATIVE_REPOSITORY_ID
        and row.get("full_name") == subject.REPOSITORY
    )


def _ref(row: object, *, full: bool) -> tuple[str, str]:
    _require(type(row) is dict, "topic ref identity missing")
    assert isinstance(row, dict)
    repo, name, sha = row.get("repo"), row.get("ref"), row.get("sha")
    identity = (
        _repo(repo)
        if full
        else (
            isinstance(repo, dict)
            and type(repo.get("id")) is int
            and repo["id"] == subject.NATIVE_REPOSITORY_ID
            and repo.get("url") == f"https://api.github.com/repos/{subject.REPOSITORY}"
        )
    )
    _require(identity and type(name) is str and subject._sha(sha), "foreign or invalid topic ref")
    assert isinstance(name, str) and isinstance(sha, str)
    return name, sha


@dataclass(frozen=True, slots=True)
class _Pull:
    number: int
    database: int
    node: str
    head: str
    base: str
    opened: datetime
    state: str
    closed: datetime | None
    landed: str | None

    @staticmethod
    def read(row: dict[str, Any]) -> _Pull:
        user, state = row.get("user"), row.get("state")
        number, database, node = row.get("number"), row.get("id"), row.get("node_id")
        _require(
            subject._id(number)
            and subject._id(database)
            and type(node) is str
            and bool(node)
            and state in ("open", "closed")
            and isinstance(user, dict)
            and type(user.get("id")) is int
            and user["id"] == subject.NATIVE_RENOVATE_ID
            and (user.get("login"), user.get("type")) == ("renovate[bot]", "Bot")
            and "auto_merge" in row
            and row["auto_merge"] is None,
            "topic pull is foreign, unproved, automated for merge or not owned by Renovate",
        )
        assert isinstance(number, int) and isinstance(database, int) and isinstance(node, str)
        source_ref, head = _ref(row.get("head"), full=True)
        base_ref, base = _ref(row.get("base"), full=True)
        _require(
            (source_ref, base_ref) == (subject.NATIVE_LOCKFILE_REF, "main")
            and "merged_at" in row
            and "closed_at" in row,
            "topic pull is outside the protected same-repository head and target",
        )
        opened = _time(row.get("created_at"))
        if state == "closed":
            landed = row.get("merge_commit_sha")
            closed = _time(row.get("closed_at"))
            _require(
                opened < closed == _time(row.get("merged_at")) and subject._sha(landed),
                "previous topic pull is not a terminal protected merge",
            )
            return _Pull(number, database, node, head, base, opened, state, closed, landed)
        _require(
            row["closed_at"] is None and row["merged_at"] is None,
            "selected topic pull changed lifecycle",
        )
        return _Pull(number, database, node, head, base, opened, "open", None, None)


def timeline_payload(api: core.GitHub, number: int) -> dict[str, Any]:
    with core._native_timeline_scope(api, number, api.deadline):
        raw = api.request(
            "POST",
            "/graphql",
            {"query": core._NATIVE_TIMELINE_QUERY, "variables": {"number": number}},
        )
    _require(type(raw) is dict and not raw.get("errors"), "exact topic timeline unavailable")
    assert isinstance(raw, dict)
    repo = raw.get("data", {}).get("repository")
    _require(
        type(repo) is dict
        and type(repo.get("databaseId")) is int
        and (repo["databaseId"], repo.get("nameWithOwner"))
        == (subject.NATIVE_REPOSITORY_ID, subject.REPOSITORY),
        "exact topic timeline came from another repository",
    )
    assert isinstance(repo, dict)
    return repo


def _closed_timeline(api: core.GitHub, prior: _Pull, live_base: str) -> tuple[str, ...]:
    repo = timeline_payload(api, prior.number)
    pr = repo.get("pullRequest")
    _require(
        repo.get("ref", {}).get("target", {}).get("oid") == live_base
        and type(pr) is dict
        and (
            pr.get("number"),
            pr.get("id"),
            pr.get("createdAt"),
            pr.get("headRefName"),
            pr.get("headRefOid"),
            pr.get("baseRefName"),
            pr.get("baseRefOid"),
            pr.get("state"),
        )
        == (
            prior.number,
            prior.node,
            _utc_key(prior.opened),
            subject.NATIVE_LOCKFILE_REF,
            prior.head,
            "main",
            prior.base,
            "MERGED",
        )
        and pr.get("isCrossRepository") is False
        and "mergeQueueEntry" in pr
        and pr["mergeQueueEntry"] is None,
        "previous topic timeline does not confirm the same terminal pull and empty membership",
    )
    assert isinstance(pr, dict)
    commits, timeline = pr.get("commits"), pr.get("timelineItems")
    _require(
        type(commits) is dict
        and commits.get("totalCount") == 1
        and commits.get("pageInfo", {}).get("hasNextPage") is False
        and commits.get("nodes")
        == [
            {
                "commit": {
                    "oid": prior.head,
                    "parents": {
                        "totalCount": 1,
                        "nodes": [{"oid": prior.base}],
                    },
                }
            }
        ]
        and type(timeline) is dict,
        "previous topic branch has a changed or unproved immutable opening",
    )
    assert isinstance(timeline, dict)
    page, nodes = timeline.get("pageInfo"), timeline.get("nodes")
    _require(
        type(page) is dict
        and page.get("hasNextPage") is False
        and page.get("hasPreviousPage") is False
        and type(nodes) is list
        and type(timeline.get("totalCount")) is int
        and len(nodes) == timeline["totalCount"] < 100
        and all(type(node) is dict for node in nodes),
        "previous topic lifecycle is beyond its complete bounded page",
    )
    assert isinstance(nodes, list)
    commits_seen = 0
    events: list[str] = []
    deleted = False
    for node in nodes:
        kind = node.get("__typename")
        if kind == "PullRequestCommit":
            commits_seen += 1
            _require(
                commits_seen == 1 and not events and node.get("commit") == {"oid": prior.head},
                "previous topic history contains an additional or late branch commit",
            )
        elif kind in _EVENTS:
            events.append(kind)
        elif kind == "HeadRefDeletedEvent":
            _require(
                not deleted and "MergedEvent" in events,
                "previous ref deletion preceded terminal merge or repeated",
            )
            deleted = True
        else:
            _require(
                kind in {"CrossReferencedEvent"},
                "previous topic history includes a mutable, reopened or unknown event",
            )
    _require(
        tuple(events) == _EVENTS,
        "previous topic lacks one complete protected enqueue, merge and removal",
    )
    return (*events, "HeadRefDeletedEvent") if deleted else tuple(events)


def _runs(api: core.GitHub, selector: str) -> list[dict[str, Any]]:
    page = api.get(f"actions/runs?{selector}&per_page={MAX_LIST}")
    total, rows = page.get("total_count"), page.get("workflow_runs")
    _require(
        type(rows) is list
        and type(total) is int
        and len(rows) == total < MAX_LIST
        and all(type(row) is dict for row in rows),
        "prior topic workflow association listing is incomplete",
    )
    assert isinstance(rows, list)
    return rows


def _run(
    row: dict[str, Any],
    *,
    number: int,
    kind: str,
    branch: str,
    head: str,
    attempt: int,
    conclusion: str,
    reader: str,
) -> datetime:
    refs = row.get("referenced_workflows")
    _require(
        _repo(row.get("repository"))
        and _repo(row.get("head_repository"))
        and type(row.get("id")) is int
        and type(row.get("workflow_id")) is int
        and type(row.get("run_attempt")) is int
        and subject._id(row.get("check_suite_id"))
        and (
            row["id"],
            row["workflow_id"],
            row.get("path"),
            row.get("event"),
            row.get("head_branch"),
            row.get("head_sha"),
            row["run_attempt"],
            row.get("status"),
            row.get("conclusion"),
        )
        == (
            number,
            subject.NATIVE_CI_ID,
            subject.CI_PATH,
            kind,
            branch,
            head,
            attempt,
            "completed",
            conclusion,
        )
        and type(refs) is list
        and all(type(ref) is dict and type(ref.get("path")) is str for ref in refs)
        and [(ref["path"], ref.get("sha")) for ref in refs if ref["path"].startswith(f"{_WAITER}@")]
        == [(f"{_WAITER}@{reader}", reader)],
        "prior topic CI has another provider scope, attempt, result or reader",
    )
    return _time(row.get("created_at"))


def _association(run: dict[str, Any], prior: _Pull) -> None:
    rows = run.get("pull_requests")
    _require(
        type(rows) is list
        and len(rows) == 1
        and type(rows[0]) is dict
        and type(rows[0].get("number")) is int
        and type(rows[0].get("id")) is int
        and (rows[0]["number"], rows[0]["id"]) == (prior.number, prior.database)
        and _ref(rows[0].get("head"), full=False) == (subject.NATIVE_LOCKFILE_REF, prior.head)
        and _ref(rows[0].get("base"), full=False) == ("main", prior.base),
        "prior original CI has no unique exact pull association",
    )


def _spent_original(
    checkpoint: dict[str, Any] | None,
    prior: _Pull,
    reader: str,
) -> tuple[int, str]:
    # The caller supplies only the stock authenticated inherited checkpoint,
    # never the current writer's mirror. The P prefix remains the durable debit.
    _require(
        type(checkpoint) is dict, "previous topic lacks the authenticated prior spend checkpoint"
    )
    assert checkpoint is not None
    subjects, reruns = checkpoint.get("ordinary_subjects"), checkpoint.get("reruns")
    value = checkpoint.get("observed_at")
    try:
        observed = core.utc(value)
    except core.EligibilityError as error:
        raise Refused("prior topic spend ledger has a malformed stock timestamp") from error
    _require(
        value in (observed.isoformat(), _utc_key(observed)),
        "prior topic spend ledger timestamp is not canonical UTC",
    )
    _require(
        subject._id(checkpoint.get("run_id"))
        and type(checkpoint.get("run_attempt")) is int
        and checkpoint["run_attempt"] == 1
        and checkpoint.get("repository") == subject.REPOSITORY
        and checkpoint.get("implementation_revision") == reader
        and prior.opened <= observed
        and type(subjects) is dict
        and len(subjects) <= 4096
        and type(reruns) is dict
        and len(reruns) <= 4096,
        "prior topic spend ledger is incomplete or over capacity",
    )
    assert isinstance(subjects, dict) and isinstance(reruns, dict)
    original = subjects.get(ordinary_subject(prior.number, prior.head))
    tested = [sha for sha, run in reruns.items() if type(run) is int and run == original]
    _require(
        subject._id(original) and len(tested) == 1 and subject._sha(tested[0]),
        "previous topic lacks one exact charged original and tested graph",
    )
    assert isinstance(original, int)
    return original, tested[0]


def _prior(
    api: core.GitHub,
    prior: _Pull,
    s: subject.Subject,
    opening: subject.NativeOpening,
    live_base: str,
    checkpoint: dict[str, Any] | None,
) -> tuple[object, ...]:
    _require(
        prior.state == "closed"
        and prior.closed is not None
        and prior.landed is not None
        and prior.closed < opening.opened_at
        and prior.number < s.pr
        and prior.database != opening.pr_id
        and prior.node != opening.node,
        "previous topic pull stayed active, reopened, or overlaps the new numeric opening",
    )
    assert prior.landed is not None and prior.closed is not None
    _require(
        _Pull.read(api.get(f"pulls/{prior.number}")) == prior,
        "previous topic pull changed between bounded list and exact detail",
    )
    events = _closed_timeline(api, prior, live_base)
    original, tested = _spent_original(checkpoint, prior, opening.reader)
    _require(
        original != s.run and {prior.head, tested, prior.landed}.isdisjoint({s.head, s.tested}),
        "previous topic already includes the selected source, tested or original identity",
    )
    old_source = _runs(api, f"head_sha={prior.head}")
    _require(len(old_source) == 1, "previous topic has alternate source-wide CI")
    latest = old_source[0]
    exact = api.get(f"actions/runs/{original}/attempts/1")
    created = _run(
        exact,
        number=original,
        kind="pull_request",
        branch=subject.NATIVE_LOCKFILE_REF,
        head=prior.head,
        attempt=1,
        conclusion="failure",
        reader=opening.reader,
    )
    _require(
        prior.opened <= created < prior.closed
        and _run(
            latest,
            number=original,
            kind="pull_request",
            branch=subject.NATIVE_LOCKFILE_REF,
            head=prior.head,
            attempt=2,
            conclusion="success",
            reader=opening.reader,
        )
        == created
        and latest["check_suite_id"] == exact["check_suite_id"],
        "previous topic lacks the exact original followed by one successful retry",
    )
    _association(exact, prior)
    _association(latest, prior)
    _require(
        not _runs(api, f"head_sha={tested}"), "previous topic has an alternate tested association"
    )
    graph = api.get(f"git/commits/{tested}")
    _require(
        graph.get("sha") == tested
        and type(graph.get("parents")) is list
        and [row.get("sha") for row in graph["parents"] if type(row) is dict]
        == [prior.base, prior.head]
        and len(graph["parents"]) == 2,
        "previous tested graph differs from its ordered original parents",
    )
    landing = api.get(f"git/commits/{prior.landed}")
    verification, parents = landing.get("verification"), landing.get("parents")
    _require(
        landing.get("sha") == prior.landed
        and type(verification) is dict
        and verification.get("verified") is True
        and verification.get("reason") == "valid"
        and type(parents) is list
        and len(parents) == 1
        and type(parents[0]) is dict
        and subject._sha(parents[0].get("sha")),
        "previous topic lacks its signed single-parent queue landing",
    )
    assert isinstance(parents, list)
    queue = f"gh-readonly-queue/main/pr-{prior.number}-{parents[0]['sha']}"
    groups = _runs(api, f"branch={quote(queue, safe='')}")
    _require(
        len(groups) == 1
        and subject._id(groups[0].get("id"))
        and groups[0].get("pull_requests") == [],
        "previous topic has an alternate or unproved queue association",
    )
    group = groups[0]
    _require(
        group["id"] != s.run
        and group["id"] != original
        and created
        < _run(
            group,
            number=group["id"],
            kind="merge_group",
            branch=queue,
            head=prior.landed,
            attempt=1,
            conclusion="success",
            reader=opening.reader,
        )
        <= prior.closed,
        "previous queue group does not bind the same terminal merge",
    )
    return (
        prior.number,
        prior.database,
        prior.node,
        prior.head,
        prior.base,
        _utc_key(prior.opened),
        _utc_key(prior.closed),
        original,
        tested,
        retry_routes.attempt_digest(exact),
        prior.landed,
        queue,
        f"refs/heads/{queue}",
        group["id"],
        events,
    )


def read_topic_lineage(
    api: core.GitHub,
    controls: TopicControls | None,
    s: subject.Subject,
    opening: subject.NativeOpening,
    *,
    routing_since: datetime,
    live_base: str,
    checkpoint: dict[str, Any] | None,
    retained_pr_base: str | None = None,
) -> str:
    """Acquire one first-use row or one prior exact terminal incarnation."""
    _require(
        type(controls) is TopicControls
        and api.repository == s.repository == subject.REPOSITORY
        and s.repository_id == opening.repository_id == subject.NATIVE_REPOSITORY_ID
        and s.ref == subject.NATIVE_LOCKFILE_REF
        and opening.actor_id == subject.NATIVE_RENOVATE_ID
        and subject._sha(live_base)
        and routing_since < opening.opened_at,
        "no independent pre-opening topic, ref and automation control",
    )
    assert controls is not None
    owner = subject.REPOSITORY.split("/", 1)[0]
    head = quote(f"{owner}:{subject.NATIVE_LOCKFILE_REF}", safe="")
    page = api.items(f"pulls?state=all&head={head}&per_page={_TOPIC_PAGE}&page=1")
    _require(0 < len(page) < _TOPIC_PAGE, "topic pull history is empty or beyond its finite bound")
    pulls = sorted((_Pull.read(row) for row in page), key=lambda row: row.number)
    _require(
        all(routing_since < row.opened for row in pulls)
        and all(
            len({getattr(row, field) for row in pulls}) == len(pulls)
            for field in ("number", "database", "node", "head")
        ),
        "topic pull history contains a duplicate or pre-control incarnation",
    )
    current = pulls[-1]
    _require(
        (
            current.number,
            current.database,
            current.node,
            current.head,
            current.base,
            current.opened,
            current.state,
        )
        == (
            s.pr,
            opening.pr_id,
            s.node,
            s.head,
            live_base if retained_pr_base is None else retained_pr_base,
            opening.opened_at,
            "open",
        ),
        "all-state topic inventory does not select the same exact new opening",
    )
    previous = _prior(api, pulls[0], s, opening, live_base, checkpoint) if len(pulls) == 2 else ()
    return retry_routes._digest(
        (
            "boxferry:native-topic-lineage:v1",
            controls.configuration,
            controls.prior_lineage,
            controls.pending_effects,
            controls.renovate_writer,
            _utc_key(routing_since),
            s.ref,
            f"refs/heads/{s.ref}",
            current.number,
            current.database,
            current.node,
            current.head,
            _utc_key(current.opened),
            previous,
        )
    )
