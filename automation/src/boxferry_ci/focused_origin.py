"""Bind BoxFerry's credential-free focused CI to the hosted PR event."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING

from boxferry_ci.contracts import BoundedJSONDecoder, ContractError, object_value
from boxferry_ci.fresh_binding import IDENTITIES

if TYPE_CHECKING:
    from boxferry_ci.planner import Comparison

REPOSITORY = "Strukturpiloten/boxferry"
REPOSITORY_ID = IDENTITIES[REPOSITORY][0]
MAX_EVENT_BYTES = 4 * 1024 * 1024


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ContractError("duplicate focused event field")
    return result


def _canonical_repository(value: object) -> bool:
    repository = object_value(value, "focused event repository")
    return type(repository.get("id")) is int and (
        repository.get("full_name"),
        repository.get("id"),
    ) == (REPOSITORY, REPOSITORY_ID)


def _source_branch(
    pr: dict[str, object], number: object, base_sha: str, source_sha: str
) -> str | None:
    base = object_value(pr.get("base"), "focused PR base")
    head = object_value(pr.get("head"), "focused PR head")
    repository = object_value(head.get("repo"), "focused PR source repository")
    branch, name, repo_id = head.get("ref"), repository.get("full_name"), repository.get("id")
    if (
        type(number) is not int
        or not 0 < number < 2**31
        or type(pr.get("number")) is not int
        or pr["number"] != number
        or pr.get("state") != "open"
        or (base.get("ref"), base.get("sha")) != ("main", base_sha)
        or not _canonical_repository(base.get("repo"))
        or head.get("sha") != source_sha
        or not isinstance(branch, str)
        or not re.fullmatch(r"[^\s\x00-\x1f\x7f]{1,1024}", branch)
        or branch.lower().startswith(("release-plz-", "gh-readonly-queue/"))
        or not isinstance(name, str)
        or not re.fullmatch(r"[\w.-]+/[\w.-]+", name)
        or type(repo_id) is not int
        or repo_id <= 0
    ):
        return None
    return branch


def ordinary_origin(comparison: Comparison) -> bool:
    if (
        comparison.event != "pull_request"
        or os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("GITHUB_EVENT_NAME") != comparison.event
        or os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
        or os.environ.get("GITHUB_SHA") != comparison.tested_sha
        or os.environ.get("BOXFERRY_CI_API_PURPOSE") != "development"
    ):
        return False
    try:
        with Path(os.environ["GITHUB_EVENT_PATH"]).open("rb") as stream:
            raw = stream.read(MAX_EVENT_BYTES + 1)
        if len(raw) > MAX_EVENT_BYTES:
            return False
        payload = object_value(
            json.loads(raw, cls=BoundedJSONDecoder, object_pairs_hook=_unique), "focused event"
        )
        if not _canonical_repository(payload.get("repository")):
            return False
        if payload.get("action") not in (
            "opened",
            "reopened",
            "synchronize",
        ):
            return False
        number = payload.get("number")
        pr = object_value(payload.get("pull_request"), "focused pull request")
        source = _source_branch(pr, number, comparison.base_sha, comparison.head_sha)
        return (
            source is not None
            and (os.environ.get("GITHUB_BASE_REF"), os.environ.get("GITHUB_HEAD_REF"))
            == ("main", source)
            and os.environ.get("GITHUB_REF") == f"refs/pull/{number}/merge"
        )
    except (OSError, KeyError, ValueError, RecursionError):
        return False
