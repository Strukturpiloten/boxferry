"""Exact-base receipts and immutable reader capability negotiation."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request

from boxferry_ci import eligibility as subject

ROOT = Path(__file__).resolve().parents[2]
BASE, HEAD, AUTHORITY = (character * 40 for character in "abc")


class QueueReceiptTimeline:
    """Model the late #772 publisher through the real bounded read-only client."""

    repository = "Strukturpiloten/boxferry"
    base = "3dfd46227d7b1bbaef260a35506e52cb6060f1ef"
    tested = "65a06824147b1dc015a56e9e128cdd888bec197b"
    authority = "d5be62e0844595ad1fd78dfcd8f671ce5197a6f5"
    run = 49766145666
    artifact = 16983552405
    origin = f"/repos/{repository}"
    download = "https://receipt.invalid/queue.zip"

    def __init__(
        self,
        *,
        completes_at: int | None = 102,
        status_visible: bool = True,
        wrong_base: bool = False,
        download_seconds: int = 2,
    ) -> None:
        self.completes_at = completes_at
        self.status_visible = status_visible
        self.download_seconds = download_seconds
        self.elapsed = 0.0
        self.enrollment_reads: list[float] = []
        self.polls: list[float] = []
        self.publisher_reads: list[bool] = []
        self.downloads: list[tuple[float, float]] = []
        payload = {
            "schema": 1,
            "repository": self.repository,
            "workflow_path": subject.WORKFLOW_PATH,
            "implementation_revision": self.authority,
            "run_id": self.run,
            "run_attempt": 1,
            "observed_at": "2026-12-16T09:39:14.279548Z",
            "dependency_state": {"schema_version": 1, "first_seen": {}},
            "reruns": {},
            "reports": {
                self.tested: {
                    "candidate_sha": self.tested,
                    "base_sha": BASE if wrong_base else self.base,
                    "scope": "merge_group",
                    "status": "pass",
                    "results": [],
                }
            },
        }
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(subject.STATE_FILE, json.dumps(payload))
        self.archive = buffer.getvalue()

    def monotonic(self) -> float:
        return self.elapsed

    def sleep(self, seconds: float) -> None:
        self.elapsed += seconds

    def open(self, request: Request, timeout: float) -> io.BytesIO:
        assert request.get_method() == "GET"
        started = self.elapsed
        if request.full_url == self.download:
            assert request.get_header("Authorization") is None
            self.downloads.append((started, timeout))
            # Keep late buffered bytes visible to the client's post-read cutoff.
            self.elapsed += self.download_seconds
            return io.BytesIO(self.archive)

        assert request.host == "api.github.com"
        self.elapsed += 1
        resource = request.selector.removeprefix(self.origin)
        value: object
        if resource == f"/contents/.github/workflows/ci.yml?ref={self.base}":
            self.enrollment_reads.append(started)
            raise HTTPError(request.full_url, 404, "fixture legacy caller", Message(), None)
        if resource == "":
            value = {"default_branch": "main"}
        elif resource == f"/commits/{self.tested}/statuses?per_page=100":
            self.polls.append(started)
            # The success pointer becomes visible before its publisher can serve a receipt.
            value = (
                [
                    {
                        "context": subject.STATUS_CONTEXT,
                        "state": "success",
                        "creator": {"login": "github-actions[bot]"},
                        "target_url": f"https://github.com/{self.repository}/actions/runs/"
                        f"{self.run}",
                    }
                ]
                if self.status_visible
                else []
            )
        elif resource == f"/actions/runs/{self.run}":
            complete = self.completes_at is not None and started >= self.completes_at
            self.publisher_reads.append(complete)
            value = {
                "id": self.run,
                "run_attempt": 1,
                "event": "workflow_run",
                "path": subject.WORKFLOW_PATH,
                "repository": {"full_name": self.repository},
                "head_branch": "main",
                "head_sha": self.base,
                "status": "completed" if complete else "in_progress",
                "conclusion": "success" if complete else None,
                "referenced_workflows": [
                    {
                        "path": f"{subject.SHARED_WORKFLOW_PATH}@{self.authority}",
                        "sha": self.authority,
                    }
                ],
            }
        elif resource == f"/compare/{self.base}...main":
            value = {"status": "identical"}
        elif resource == f"/actions/runs/{self.run}/artifacts?per_page=100":
            assert self.publisher_reads[-1]
            value = {
                "total_count": 1,
                "artifacts": [
                    {
                        "id": self.artifact,
                        "name": subject.ARTIFACT_NAME,
                        "expired": False,
                        "size_in_bytes": len(self.archive),
                    }
                ],
            }
        elif resource == f"/actions/artifacts/{self.artifact}/zip":
            headers = Message()
            headers["Location"] = self.download
            raise HTTPError(request.full_url, 302, "artifact redirect", headers, None)
        else:
            raise AssertionError(f"unexpected receipt request: {resource}")
        return io.BytesIO(json.dumps(value).encode())

    def run_reader(self, *options: str, hosted: bool = True) -> tuple[int, str]:
        output = io.StringIO()
        environment = {"GH_TOKEN": "fixture", "GITHUB_EVENT_NAME": "merge_group"}
        if hosted:
            environment["GITHUB_ACTIONS"] = "true"
        with (
            patch.object(subject, "time", self),
            patch.object(subject, "build_opener", return_value=self),
            patch.object(subject, "datetime", wraps=datetime) as wall_clock,
            patch.dict(os.environ, environment, clear=True),
            redirect_stdout(output),
        ):
            wall_clock.now.return_value = datetime(2026, 12, 16, 10, tzinfo=UTC)
            status = subject.main(
                [
                    "wait",
                    "--repository",
                    self.repository,
                    "--candidate-sha",
                    self.tested,
                    "--implementation-revision",
                    self.authority,
                    "--expected-base-sha",
                    self.base,
                    *options,
                ]
            )
        assert self.enrollment_reads == ([0.0] if hosted else [])
        return status, output.getvalue()


class QueueReceiptTimingTests(unittest.TestCase):
    def test_completed_publisher_at_102_seconds_passes_inside_queue_window(self) -> None:
        timeline = QueueReceiptTimeline()
        status, output = timeline.run_reader()
        self.assertEqual(status, 0, output)
        # The exact protected-base probe consumes one second of the same window.
        self.assertEqual(timeline.polls, list(range(2, 107, 13)))
        self.assertIn(False, timeline.publisher_reads[:-1])
        self.assertTrue(timeline.publisher_reads[-1])
        self.assertEqual(timeline.downloads, [(111, 5)])
        self.assertEqual(timeline.elapsed, 113)

    def test_missing_late_wrong_or_unready_receipt_still_waits(self) -> None:
        for case, timeline, fetched in (
            ("missing", QueueReceiptTimeline(status_visible=False), False),
            ("publisher late", QueueReceiptTimeline(completes_at=121), False),
            ("wrong base", QueueReceiptTimeline(wrong_base=True), True),
            ("publisher unready", QueueReceiptTimeline(completes_at=None), False),
            ("verification over budget", QueueReceiptTimeline(download_seconds=6), True),
        ):
            with self.subTest(case=case):
                status, output = timeline.run_reader()
                self.assertEqual(status, 1, output)
                self.assertIn("No trusted exact-candidate receipt", output)
                self.assertEqual(bool(timeline.downloads), fetched)
                self.assertEqual(timeline.elapsed, 120)

    def test_cli_default_and_explicit_shorter_wait_are_unchanged(self) -> None:
        # test_ordinary_receipt_wait covers the hosted PR default and override
        # through a PR event and an ordinary receipt.
        for hosted, options, timeout in (
            (False, (), 90),
            (True, ("--timeout", "90"), 90),
            (True, ("--timeout", "35"), 35),
        ):
            with self.subTest(hosted=hosted, options=options):
                timeline = QueueReceiptTimeline()
                status, output = timeline.run_reader(*options, hosted=hosted)
                self.assertEqual(status, 1, output)
                self.assertIn("No trusted exact-candidate receipt", output)
                self.assertEqual(timeline.elapsed, timeout)
                self.assertEqual(timeline.downloads, [])

    def test_exact_archive_buffered_after_outer_deadline_is_refused(self) -> None:
        timeline = QueueReceiptTimeline(download_seconds=11)
        status, output = timeline.run_reader()
        self.assertEqual(status, 1, output)
        self.assertEqual(timeline.downloads, [(111, 5)])
        self.assertEqual(timeline.elapsed, 122)


class ReaderContractTests(unittest.TestCase):
    def test_legacy_source_and_supported_static_markers(self) -> None:
        self.assertEqual(subject.reader_contract(b"def wait(): pass\n"), 1)
        for declaration in (
            b"ADMISSION_READER_CONTRACT = 2\n",
            b"ADMISSION_READER_CONTRACT: int = 2\n",
        ):
            with self.subTest(declaration=declaration):
                self.assertEqual(subject.reader_contract(declaration), 2)

    def test_unknown_dynamic_nested_and_duplicate_markers_fail_closed(self) -> None:
        for declaration in (
            b"ADMISSION_READER_CONTRACT = 1\n",
            b"ADMISSION_READER_CONTRACT = 3\n",
            b"ADMISSION_READER_CONTRACT = True\n",
            b"ADMISSION_READER_CONTRACT = int('2')\n",
            b"ADMISSION_READER_CONTRACT = 2\nADMISSION_READER_CONTRACT = 2\n",
            b"if True:\n    ADMISSION_READER_CONTRACT = 2\n",
            b"ADMISSION_READER_CONTRACT = (\n",
        ):
            with self.subTest(declaration=declaration), self.assertRaises(subject.EligibilityError):
                subject.reader_contract(declaration)
        with self.assertRaises(subject.EligibilityError):
            subject.reader_contract(b"#" * (subject.MAX_FILE_BYTES + 1))

    def test_cache_reuses_exact_bytes_but_rejects_changed_or_oversized_source(self) -> None:
        cache = subject._cached_reader_contract
        cache.cache_clear()
        self.addCleanup(cache.cache_clear)
        source = b"ADMISSION_READER_CONTRACT = 2  # cache regression\n"
        with patch.object(subject.ast, "parse", wraps=subject.ast.parse) as parse:
            self.assertEqual(subject.reader_contract(source), 2)
            self.assertEqual(subject.reader_contract(bytes(bytearray(source))), 2)
            parse.assert_called_once_with(source)

            for changed, reason in (
                (source.replace(b"= 2", b"= 3"), "unknown or malformed capability"),
                (source.replace(b"= 2", b"= ("), "capability source is malformed"),
            ):
                for _ in range(2):
                    with self.assertRaisesRegex(subject.EligibilityError, reason):
                        subject.reader_contract(changed)
            self.assertEqual(parse.call_count, 5)

            with (
                patch.object(subject, "MAX_FILE_BYTES", len(source) - 1),
                self.assertRaisesRegex(subject.EligibilityError, "exceeds its byte bound"),
            ):
                subject.reader_contract(source)
            self.assertEqual(parse.call_count, 5)

            second_source = source + b"# second source\n"
            self.assertEqual(subject.reader_contract(second_source), 2)
            self.assertEqual(subject.reader_contract(source + b"# third source\n"), 2)
            self.assertEqual(cache.cache_info().currsize, 2)
            parse.reset_mock()
            self.assertEqual(subject.reader_contract(second_source), 2)
            parse.assert_not_called()
            self.assertEqual(subject.reader_contract(source), 2)
            parse.assert_called_once_with(source)

    def test_bytes_subclass_uses_the_original_parser(self) -> None:
        class UncacheableBytes(bytes):
            def __hash__(self) -> int:
                raise AssertionError("bytes subclasses are not cache keys")

        self.addCleanup(subject._cached_reader_contract.cache_clear)
        source = b"ADMISSION_READER_CONTRACT = 2  # subclass regression\n"
        self.assertEqual(subject.reader_contract(source), 2)
        with patch.object(subject.ast, "parse", wraps=subject.ast.parse) as parse:
            subclass = UncacheableBytes(source)
            self.assertEqual(subject.reader_contract(subclass), 2)
            parse.assert_called_once_with(subclass)

    def test_receipt_requires_exact_tested_base(self) -> None:
        api = Mock(spec=subject.GitHub)
        api.repository = "Strukturpiloten/boxferry"
        api.get.return_value = {
            "id": 10,
            "repository": {"full_name": api.repository},
            "status": "completed",
            "conclusion": "success",
        }
        api.items.return_value = [
            {
                "context": subject.STATUS_CONTEXT,
                "state": "success",
                "creator": {"login": "github-actions[bot]"},
                "target_url": "https://github.com/Strukturpiloten/boxferry/actions/runs/10",
            }
        ]
        report = {"status": "pass", "candidate_sha": HEAD, "base_sha": BASE}
        payload = {"reports": {HEAD: report}, "observed_at": datetime.now(UTC).isoformat()}
        with (
            patch.object(subject, "trusted_run", return_value=True),
            patch.object(subject, "run_artifact", return_value={}),
            patch.object(subject, "validate_state", return_value=payload),
        ):
            self.assertEqual(
                subject.candidate_receipt(
                    api, HEAD, AUTHORITY, "main", datetime.now(UTC), expected_base_sha=BASE
                ),
                report,
            )
            for base in (None, "d" * 40):
                with self.subTest(base=base):
                    if base is None:
                        report.pop("base_sha", None)
                    else:
                        report["base_sha"] = base
                    self.assertIsNone(
                        subject.candidate_receipt(
                            api, HEAD, AUTHORITY, "main", datetime.now(UTC), expected_base_sha=BASE
                        )
                    )

    def test_preinstall_workflow_probe_reads_held_reader_in_clean_foreign_process(self) -> None:
        workflow = (ROOT / ".github/workflows/shared-dependency-wait.yml").read_text()
        start = workflow.index(
            "          set -euo pipefail",
            workflow.index("- name: Detect the immutable admission reader capability"),
        )
        end = workflow.index("      - name:", start)
        script = "\n".join(line[10:] for line in workflow[start:end].splitlines())
        current = ROOT / "automation/src/boxferry_ci"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            isolated = root / "python"
            subprocess.run(
                ["/usr/bin/python3", "-m", "venv", "--without-pip", str(isolated)],
                check=True,
                capture_output=True,
                timeout=20,
            )
            version = subprocess.run(
                [str(isolated / "bin/python3"), "--version"],
                check=True,
                capture_output=True,
                text=True,
                timeout=20,
            )
            print(
                f"reader-contract pre-install interpreter: {version.stdout.strip()}",
                file=sys.stderr,
            )
            workspace = root / "workspace"
            workspace.mkdir()
            foreign = root / "foreign-cwd"
            foreign.mkdir()
            proposed = workspace / "_proposed_automation/automation/src/boxferry_ci"
            shutil.copytree(current, proposed, ignore=shutil.ignore_patterns("__pycache__"))
            for path in (foreign, root / "inherited"):
                package = path / "boxferry_ci"
                package.mkdir(parents=True)
                (package / "__init__.py").write_text(
                    "raise AssertionError('shadow package loaded')\n"
                )
            (root / "inherited/sitecustomize.py").write_text(
                "raise SystemExit('inherited Python path reached startup')\n"
            )
            held = foreign / "_automation/automation/src/boxferry_ci/eligibility.py"
            held.parent.mkdir(parents=True)
            output = root / "github-output"
            environment = {
                **os.environ,
                "PATH": str(isolated / "bin") + os.pathsep + os.environ["PATH"],
                "PYTHONPATH": str(root / "inherited"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "GITHUB_WORKSPACE": str(workspace),
                "GITHUB_OUTPUT": str(output),
            }
            for name, content, contract in (
                ("legacy", b"raise AssertionError('held reader must not execute')\n", "1"),
                ("current", (current / "eligibility.py").read_bytes(), "2"),
                ("malformed", b"ADMISSION_READER_CONTRACT = (\n", None),
                ("unknown", b"ADMISSION_READER_CONTRACT = 3\n", None),
                (
                    "duplicate",
                    b"ADMISSION_READER_CONTRACT = 2\nADMISSION_READER_CONTRACT = 2\n",
                    None,
                ),
            ):
                with self.subTest(reader=name):
                    held.write_bytes(content)
                    output.unlink(missing_ok=True)
                    result = subprocess.run(
                        ["bash", "-c", script],
                        cwd=foreign,
                        env=environment,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=20,
                    )
                    self.assertEqual(result.returncode, 0 if contract else 2, result.stderr)
                    self.assertEqual(result.stdout, "")
                    if contract:
                        self.assertEqual(output.read_text(), f"contract={contract}\n")
                        self.assertEqual(result.stderr, "")
                    else:
                        self.assertFalse(output.exists())

    def test_waiter_preserves_legacy_argv_and_passes_trusted_base_only_to_contract_two(
        self,
    ) -> None:
        workflow = (ROOT / ".github/workflows/shared-dependency-wait.yml").read_text()
        start = workflow.index(
            "          set -euo pipefail",
            workflow.index("- name: Read the exact candidate receipt"),
        )
        end = workflow.index("      - name:", start)
        script = "\n".join(line[10:] for line in workflow[start:end].splitlines())
        with tempfile.TemporaryDirectory() as temporary:
            uv = Path(temporary) / "uv"
            uv.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$CAPTURE"\n')
            uv.chmod(0o755)
            capture = Path(temporary) / "argv"
            environment = {
                **os.environ,
                "PATH": f"{temporary}:{os.environ['PATH']}",
                "CAPTURE": str(capture),
                "CANDIDATE_SHA": HEAD,
                "ADMISSION_SHA": AUTHORITY,
                "EXPECTED_BASE_SHA": BASE,
                "GITHUB_REPOSITORY": "Strukturpiloten/boxferry",
                "GITHUB_STEP_SUMMARY": "summary",
            }
            expected = [
                "run",
                "--locked",
                "--project",
                "_automation/automation",
                "python",
                "-m",
                "boxferry_ci.eligibility",
                "wait",
                "--repository",
                "Strukturpiloten/boxferry",
                "--candidate-sha",
                HEAD,
                "--implementation-revision",
                AUTHORITY,
            ]
            for contract in ("1", "2"):
                with self.subTest(contract=contract):
                    subprocess.run(
                        ["bash", "-c", script],
                        check=True,
                        env={**environment, "READER_CONTRACT": contract},
                    )
                    extra = [] if contract == "1" else ["--expected-base-sha", BASE]
                    self.assertEqual(
                        capture.read_text().splitlines(),
                        expected + extra + ["--summary", "summary"],
                    )
            capture.unlink()
            result = subprocess.run(
                ["bash", "-c", script],
                check=False,
                env={**environment, "READER_CONTRACT": "3"},
                capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(capture.exists())

    def test_fresh_module_cli_dispatch_reaches_actionable_missing_label_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "sitecustomize.py").write_text(
                "from datetime import UTC, datetime\n"
                "from boxferry_ci import eligibility as core, recovery\n"
                "class API(core.GitHub):\n"
                "    def get(self, path):\n"
                "        raise core.MissingResource('missing label')\n"
                "def exercise(api, **options):\n"
                "    try:\n"
                "        recovery.label_unused(api, 17, datetime.now(UTC), source_head='a'*40, "
                "since='2026-11-01T00:00:00Z')\n"
                "    except recovery.RecoveryRefused as error:\n"
                "        raise core.EligibilityError(str(error)) from error\n"
                "core.GitHub = API\n"
                "core.service = exercise\n"
            )
            event = root / "event.json"
            event.write_text("{}")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "boxferry_ci.eligibility",
                    "service",
                    "--repository",
                    "Strukturpiloten/compose-lens",
                    "--implementation-revision",
                    AUTHORITY,
                    "--event-name",
                    "schedule",
                    "--event-path",
                    str(event),
                    "--run-id",
                    "100",
                    "--run-attempt",
                    "1",
                    "--output",
                    str(root / "state"),
                ],
                env={
                    **os.environ,
                    "GH_TOKEN": "test-token",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONPATH": os.pathsep.join((temporary, str(ROOT / "automation/src"))),
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("provision the fixed repository rebase label", result.stdout)
            self.assertNotIn("Traceback", result.stderr)

    def test_real_reader_receipts_need_no_service_only_queue_module(self) -> None:
        # Exercise capability detection, artifact decoding/provenance and exact
        # base receipts through the real CLI while the service helper is absent.
        repository = "Strukturpiloten/boxferry"
        fixture = {
            "get": {
                "": {"default_branch": "main"},
                "actions/runs/10": {
                    "id": 10,
                    "run_attempt": 1,
                    "repository": {"full_name": repository},
                    "event": "schedule",
                    "path": subject.WORKFLOW_PATH,
                    "head_branch": "main",
                    "head_sha": BASE,
                    "status": "completed",
                    "conclusion": "success",
                    "referenced_workflows": [
                        {
                            "path": f"{subject.SHARED_WORKFLOW_PATH}@{AUTHORITY}",
                            "sha": AUTHORITY,
                        }
                    ],
                },
                f"compare/{BASE}...main": {"status": "ahead"},
                "actions/runs/10/artifacts?per_page=100": {
                    "total_count": 1,
                    "artifacts": [
                        {
                            "id": 1,
                            "name": subject.ARTIFACT_NAME,
                            "size_in_bytes": 2048,
                            "expired": False,
                        }
                    ],
                },
            },
            "statuses": [
                {
                    "context": subject.STATUS_CONTEXT,
                    "state": "success",
                    "creator": {"login": "github-actions[bot]"},
                    "target_url": f"https://github.com/{repository}/actions/runs/10",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            event_path = root / "pull-request.json"
            event_path.write_text(
                json.dumps({"pull_request": {"number": 17, "base": {"sha": BASE}}})
            )
            fixture_path = root / "fixture.json"
            fixture_path.write_text(json.dumps(fixture))
            archive_path = root / "state.zip"
            (root / "sitecustomize.py").write_text(
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "sys.modules['boxferry_ci.queue_tree'] = None\n"
                "from boxferry_ci import eligibility as core\n"
                "fixture = json.loads(Path(os.environ['READER_FIXTURE']).read_text())\n"
                "class API(core.GitHub):\n"
                " def get(self, path):\n"
                f"  if path == 'contents/.github/dependency-eligibility-cutover.json?ref={BASE}':\n"
                "   raise core.MissingResource('fixture no activation record')\n"
                f"  if path == 'contents/.github/workflows/ci.yml?ref={BASE}':\n"
                "   raise core.MissingResource('fixture legacy caller')\n"
                "  return fixture['get'][path]\n"
                " def items(self, path):\n"
                f"  assert path == 'commits/{HEAD}/statuses?per_page=100'\n"
                "  return fixture['statuses']\n"
                " def artifact(self, identifier):\n"
                "  assert identifier == 1\n"
                "  return Path(os.environ['READER_ARCHIVE']).read_bytes()\n"
                " def request(self, *args, **kwargs):\n"
                "  raise AssertionError('unexpected network or effect')\n"
                "core.GitHub = API\n"
            )
            environment = {
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_EVENT_PATH": str(event_path),
                "GITHUB_REPOSITORY": repository,
                "GITHUB_SHA": HEAD,
                "GITHUB_RUN_ATTEMPT": "1",
                "GH_TOKEN": "test-token",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": os.pathsep.join((temporary, str(ROOT / "automation/src"))),
                "READER_FIXTURE": str(fixture_path),
                "READER_ARCHIVE": str(archive_path),
            }
            capability = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "boxferry_ci.eligibility",
                    "reader-contract",
                    "--module-path",
                    str(ROOT / "automation/src/boxferry_ci/eligibility.py"),
                ],
                env=environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(capability.returncode, 0, capability.stdout + capability.stderr)
            self.assertEqual(capability.stdout.strip(), "2")
            command = [
                sys.executable,
                "-m",
                "boxferry_ci.eligibility",
                "wait",
                "--repository",
                repository,
                "--implementation-revision",
                AUTHORITY,
                "--candidate-sha",
                HEAD,
                "--expected-base-sha",
                BASE,
                "--timeout",
                "1",
            ]

            def read(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    command, env=env, capture_output=True, text=True, check=False, timeout=20
                )

            for receipt_base, exit_code, status in ((BASE, 0, "pass"), ("d" * 40, 1, "waiting")):
                payload = {
                    "schema": 1,
                    "repository": repository,
                    "run_id": 10,
                    "run_attempt": 1,
                    "workflow_path": subject.WORKFLOW_PATH,
                    "implementation_revision": AUTHORITY,
                    "observed_at": "2026-11-01T00:00:00Z",
                    "dependency_state": {"schema_version": 1, "first_seen": {}},
                    "reruns": {},
                    "reports": {
                        HEAD: {
                            "status": "pass",
                            "candidate_sha": HEAD,
                            "base_sha": receipt_base,
                        }
                    },
                }
                raw = io.BytesIO()
                with zipfile.ZipFile(raw, "w") as archive:
                    archive.writestr(subject.STATE_FILE, json.dumps(payload))
                archive_path.write_bytes(raw.getvalue())
                result = read(environment)
                with self.subTest(receipt_base=receipt_base):
                    self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
                    self.assertIn(status, result.stdout)
                    self.assertNotIn("Traceback", result.stderr)

            for conflicting in (
                {"GITHUB_SHA": "d" * 40},
                {"GITHUB_REPOSITORY": "Strukturpiloten/compose-lens"},
            ):
                with self.subTest(conflicting=conflicting):
                    result = read(environment | conflicting)
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn("does not match the hosted PR candidate", result.stdout)

            event_path.write_text(
                json.dumps({"pull_request": {"number": 17, "base": {"sha": "d" * 40}}})
            )
            result = read(environment)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("event has another PR or base", result.stdout)

    def test_leftover_artifact_from_earlier_service_attempt_is_not_a_current_receipt(self) -> None:
        api = Mock(spec=subject.GitHub)
        api.repository = "Strukturpiloten/boxferry"
        api.items.return_value = [
            {
                "context": subject.STATUS_CONTEXT,
                "state": "success",
                "creator": {"login": "github-actions[bot]"},
                "target_url": "https://github.com/Strukturpiloten/boxferry/actions/runs/10",
            }
        ]
        api.get.return_value = {"run_attempt": 2}
        report = {"status": "pass", "candidate_sha": HEAD, "base_sha": BASE}
        with (
            patch.object(subject, "trusted_run", return_value=True),
            patch.object(subject, "run_artifact", return_value={}),
            patch.object(
                subject,
                "validate_state",
                return_value={
                    "run_attempt": 1,
                    "reports": {HEAD: report},
                },
            ),
        ):
            self.assertIsNone(
                subject.candidate_receipt(
                    api,
                    HEAD,
                    AUTHORITY,
                    "main",
                    datetime.now(UTC),
                    expected_base_sha=BASE,
                )
            )
