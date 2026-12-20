"""Provider snapshot replay for a new process running the stock CI waiter."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, tzinfo
from io import BytesIO
from pathlib import Path
from typing import Any, Self
from unittest.mock import patch
from urllib.request import Request

from test_retry_cutover import CutoverAPI

from boxferry_ci import admission_job
from boxferry_ci import eligibility as core

ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Graph:
    run: int
    number: int
    base: str
    tested: str
    source: str
    reader: str
    role: str = "pull_request"

    def event(self) -> dict[str, Any]:
        if self.role == "merge_group":
            return {
                "merge_group": {
                    "base_ref": "refs/heads/main",
                    "base_sha": self.base,
                    "head_sha": self.tested,
                    "head_ref": (f"refs/heads/gh-readonly-queue/main/pr-{self.number}-{self.base}"),
                },
            }
        return {
            "pull_request": {
                "number": self.number,
                "base": {"ref": "main", "sha": self.base},
                "head": {"sha": self.source},
            }
        }

    @property
    def status_path(self) -> str:
        return f"commits/{self.tested}/statuses?per_page=100"


def waiter(
    directory: Path,
    provider: CutoverAPI,
    graph: Graph,
    now: datetime,
    *,
    attempt: int = 2,
    event: dict[str, Any] | None = None,
) -> tuple[int, str, list[str]]:
    event_file = directory / "event.json"
    event_file.write_text(json.dumps(graph.event() if event is None else event))
    replay = directory / "provider.json"
    replay.write_text(
        json.dumps(
            {
                "responses": {
                    key: row
                    for key, row in provider.responses.items()
                    if not isinstance(row, bytes)
                },
                "blobs": {
                    key: base64.b64encode(raw).decode() for key, raw in provider.blob_bodies.items()
                },
                "archives": {
                    key: base64.b64encode(raw).decode() for key, raw in provider.archives.items()
                },
                "queue": provider.queue_nodes,
                "now": now.isoformat(),
            }
        )
    )
    summary = directory / "waiter-summary.md"
    summary.unlink(missing_ok=True)
    trace = directory / "requests.json"
    trace.unlink(missing_ok=True)
    completed = subprocess.run(
        (
            sys.executable,
            str(Path(__file__).resolve()),
            str(replay),
            str(trace),
            "wait",
            "--repository",
            provider.repository,
            "--implementation-revision",
            graph.reader,
            "--candidate-sha",
            graph.tested,
            "--expected-base-sha",
            graph.base,
            "--summary",
            str(summary),
        ),
        cwd=directory,
        env={
            "PYTHONPATH": str(ROOT / "automation/src"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "GH_TOKEN": "fixture",
            "GITHUB_ACTIONS": "true",
            "GITHUB_REPOSITORY": provider.repository,
            "GITHUB_EVENT_NAME": graph.role,
            "GITHUB_EVENT_PATH": str(event_file),
            "GITHUB_SHA": graph.tested,
            "GITHUB_RUN_ID": str(graph.run),
            "GITHUB_RUN_ATTEMPT": str(attempt),
        },
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if completed.returncode not in (0, 1, 2) or not trace.is_file():
        raise AssertionError(f"fresh waiter process failed: {completed.stdout}{completed.stderr}")
    return (
        completed.returncode,
        completed.stdout + completed.stderr,
        json.loads(trace.read_text()),
    )


def fresh_process() -> int:
    replay, trace, *argv = sys.argv[1:]
    saved = json.loads(Path(replay).read_text())
    provider = CutoverAPI()
    provider.repository = admission_job.REPOSITORY
    provider.responses = saved["responses"]
    provider.blob_bodies = {key: base64.b64decode(raw) for key, raw in saved["blobs"].items()}
    provider.archives = {int(key): base64.b64decode(raw) for key, raw in saved["archives"].items()}
    provider.queue_nodes = saved["queue"]
    reads: list[str] = []
    elapsed = 0.0
    start = datetime.fromisoformat(saved["now"])

    class Wall(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> Self:
            return cls.fromtimestamp((start + timedelta(seconds=elapsed)).timestamp(), tz)

    def sleep(seconds: float) -> None:
        nonlocal elapsed
        elapsed += seconds

    class Transport:
        @staticmethod
        def open(request: Request, timeout: float) -> BytesIO:
            method = request.get_method()
            assert method == "GET" or (method == "POST" and request.selector == "/graphql")
            reads.append(request.selector)
            return provider.open(request, timeout)

    try:
        with (
            patch.object(core, "build_opener", return_value=Transport()),
            patch.object(core, "datetime", Wall),
            patch.object(core, "time", monotonic=lambda: elapsed, sleep=sleep),
        ):
            return core.main(argv)
    finally:
        Path(trace).write_text(json.dumps(reads))


if __name__ == "__main__":
    sys.exit(fresh_process())
