"""Bounded recovery of an unchanged Renovate head across target-base movement.

Artifacts locate historical objects; they never establish the tested GitHub SHA.
Only the original immutable reader can approve that SHA. A failed or ambiguous
external effect consumes the reservation rather than creating an hourly retry.
"""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import os
import re
import sys
import tempfile
import time
import tomllib
import zipfile
import zlib
from collections.abc import Iterable
from contextlib import suppress
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import datetime
from hmac import compare_digest
from pathlib import Path
from threading import get_ident
from types import ModuleType
from typing import TYPE_CHECKING, Any, Never, cast
from urllib.parse import quote
from weakref import ref

from . import eligibility as core
from .admission import MANIFEST_PATH, parse_manifest
from .eligibility_state import HISTORICAL_REPORT as HISTORICAL_REPORT
from .eligibility_state import MAX_PENDING, bound_accounting_pending, validate_state

if TYPE_CHECKING:
    from .retry_accounting import Writer
    from .retry_native_retained import Acquire, Evidence
    from .retry_prefix import Epoch
    from .retry_routes import RequiredAccounting
    from .retry_selection import _ClaimObserver

HINT_FILE = "dependency-candidate-hint.json"
HINT_LIMIT = 16 * 1024
_HINT_DECODE_ERRORS: tuple[type[Exception], ...] = (
    EOFError,
    UnicodeDecodeError,
    json.JSONDecodeError,
    OSError,
    RuntimeError,
    lzma.LZMAError,
    zipfile.BadZipFile,
    zlib.error,
)
if sys.version_info >= (3, 14):
    try:
        from compression.zstd import ZstdError
    except ImportError:
        pass  # An unavailable ZIP decoder raises RuntimeError instead.
    else:
        _HINT_DECODE_ERRORS += (ZstdError,)

REBASE_LABEL = "rebase"
ACTIONS_APP = 15368
READER_PATH = "Strukturpiloten/boxferry/.github/workflows/shared-dependency-wait.yml"
READER_CLOSURE = (
    ".github/workflows/shared-dependency-wait.yml",
    ".github/actions/shared-python/action.yml",
    "automation/src/boxferry_ci/__init__.py",
    "automation/src/boxferry_ci/admission.py",
    "automation/src/boxferry_ci/admission_job.py",
    "automation/src/boxferry_ci/bootstrap.py",
    "automation/src/boxferry_ci/caller_transition.py",
    "automation/src/boxferry_ci/cargo_tools.py",
    "automation/src/boxferry_ci/contracts.py",
    "automation/src/boxferry_ci/dependencies.py",
    "automation/src/boxferry_ci/dependency_snapshots.py",
    "automation/src/boxferry_ci/eligibility.py",
    "automation/src/boxferry_ci/eligibility_state.py",
    "automation/src/boxferry_ci/fresh_binding.py",
    "automation/src/boxferry_ci/git_source.py",
    "automation/src/boxferry_ci/operational.py",
    "automation/src/boxferry_ci/private_api_delta.py",
    "automation/src/boxferry_ci/queue_tree.py",
    "automation/src/boxferry_ci/retry_accounting.py",
    "automation/src/boxferry_ci/retry_cutover.py",
    "automation/src/boxferry_ci/retry_evidence.py",
    "automation/src/boxferry_ci/retry_routes.py",
    "automation/src/boxferry_ci/retry_selection.py",
    "automation/src/boxferry_ci/recovery.py",
    "automation/src/boxferry_ci/runner.py",
    "automation/pyproject.toml",
    "automation/uv.lock",
    "automation/uv-artifacts.json",
)


# Additional dependencies of the opt-in scoped sender. The shared admission
# reader and generic recovery never load this closure.
SCOPED_READER_CLOSURE = (
    "automation/src/boxferry_ci/retained_quote.py",
    "automation/src/boxferry_ci/retry_ledger.py",
    "automation/src/boxferry_ci/retry_ledger_local_custody.py",
    "automation/src/boxferry_ci/retry_ledger_records.py",
    "automation/src/boxferry_ci/retry_ledger_scoped.py",
    "automation/src/boxferry_ci/retry_ledger_scoped_bridge.py",
    "automation/src/boxferry_ci/retry_ledger_sqlite.py",
    "automation/src/boxferry_ci/retry_subject.py",
    "automation/src/boxferry_ci/retry_subject_selection.py",
    "automation/src/boxferry_ci/scoped_preparation.py",
    "automation/src/boxferry_ci/scoped_retry.py",
)

# Reviewed complete Docker aggregate with two exact runner spellings.
_DOCKER_REQUIRED_GATE = (
    "  check-gate:\n"
    "    name: Required CI\n"
    "    if: always() && !(github.event_name == 'workflow_dispatch' &&"
    " github.ref == 'refs/heads/main')\n"
    "    needs:\n"
    "      [\n"
    "        validation-plan,\n"
    "        rust,\n"
    "        msrv,\n"
    "        dependencies,\n"
    "        api,\n"
    "        documentation,\n"
    "        lockfile-release-age,\n"
    "        native-conformance,\n"
    "      ]\n"
    "    runs-on: ubuntu-24.04\n"
    "    timeout-minutes: 5\n"
    "    outputs:\n"
    "      candidate_sha: ${{ github.sha }}\n"
    "    steps:\n"
    "      - name: Check out immutable shared automation\n"
    "        uses: __CHECKOUT_PIN__\n"
    "        with:\n"
    "          repository: Strukturpiloten/boxferry\n"
    "          # renovate: datasource=github-digest depName=Strukturpi"
    "loten/boxferry currentValue=automation-v1\n"
    "          ref: __ADMISSION_SHA__\n"
    "          path: _automation\n"
    "          persist-credentials: false\n"
    "      - name: Bind exact candidate and trusted policy\n"
    "        id: source\n"
    "        uses: ./_automation/.github/actions/shared-source\n"
    "        with:\n"
    "          candidate-sha: ${{ github.sha }}\n"
    "          automation-sha: __ADMISSION_SHA__\n"
    "          policy-sha: ${{ github.event.pull_request.base.sha || g"
    "ithub.event.merge_group.base_sha || github.sha }}\n"
    "          config-path: scripts/validation-policy.json\n"
    "      - name: Install locked shared Python tooling\n"
    "        uses: ./_automation/.github/actions/shared-python\n"
    "      - name: Require selected jobs and only intentional skips\n"
    "        id: offline\n"
    "        env:\n"
    "          EVENT_NAME: ${{ github.event_name }}\n"
    "          BASE_SHA: ${{ github.event.pull_request.base.sha || git"
    "hub.event.merge_group.base_sha || github.sha }}\n"
    "          HEAD_SHA: ${{ github.event.pull_request.head.sha || git"
    "hub.event.merge_group.head_sha || github.sha }}\n"
    "          POLICY_SHA: ${{ github.event.pull_request.base.sha || g"
    "ithub.event.merge_group.base_sha || github.sha }}\n"
    "          AUTOMATION_SHA: __ADMISSION_SHA__\n"
    "          POLICY_CONFIG: ${{ steps.source.outputs.config }}\n"
    "          PLAN_JSON: ${{ needs.validation-plan.outputs.plan }}\n"
    "          NEEDS_JSON: ${{ toJSON(needs) }}\n"
    "        run: |\n"
    "          NEEDS_JSON=\"$(python3 -c 'import json, os; needs = json"
    '.loads(os.environ["NEEDS_JSON"]); needs.pop("native-conformance")'
    "; print(json.dumps(needs))')\"\n"
    "          uv run --locked --project _automation/automation python"
    " -m boxferry_ci gate \\\n"
    '            --repository-root source --config "${POLICY_CONFIG}" '
    "\\\n"
    '            --event "${EVENT_NAME}" --base-sha "${BASE_SHA}" --he'
    'ad-sha "${HEAD_SHA}" \\\n'
    '            --tested-sha "${GITHUB_SHA}" --policy-sha "${POLICY_S'
    'HA}" \\\n'
    '            --automation-sha "${AUTOMATION_SHA}" \\\n'
    '            --plan-json "${PLAN_JSON}" --needs-json "${NEEDS_JSON'
    '}"\n'
    "      - name: Fail on skipped, cancelled, or failed validation\n"
    "        env:\n"
    "          EVENT_NAME: ${{ github.event_name }}\n"
    "          EVENT_REF: ${{ github.ref }}\n"
    "          SCAFFOLD_RESULT: ${{ steps.offline.outcome }}\n"
    "          NATIVE_RESULT: ${{ needs.native-conformance.result }}\n"
    "        run: |\n"
    '          test "$SCAFFOLD_RESULT" = success\n'
    '          if [[ "$EVENT_NAME" == pull_request || "$EVENT_NAME" =='
    " merge_group ]]; then\n"
    '            test "$NATIVE_RESULT" = skipped\n'
    "            echo 'PR and queue validation is offline-only; native"
    " Engine evidence is not claimed'\n"
    '          elif [[ "$EVENT_NAME" == push && "$EVENT_REF" == refs/h'
    "eads/main ]]; then\n"
    '            test "$NATIVE_RESULT" = success\n'
    "          else\n"
    "            echo 'unexpected validation event; native evidence is"
    " required' >&2\n"
    "            exit 1\n"
    "          fi\n"
)


class RecoveryRefused(ValueError):
    """Missing proof keeps the ordinary candidate policy in force."""


class AccountingPreclaimDeferred(RecoveryRefused):
    """The selected route deferred before there was any ledger claim."""


class AccountingAdmissionIncomplete(AccountingPreclaimDeferred):
    """The admission callback completed without supplying an admission."""

    def __init__(self) -> None:
        super().__init__("independent retry admission did not complete")


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RecoveryRefused("candidate hint repeats a JSON key")
        result[key] = value
    return result


def hint_artifact(api: core.GitHub, run: dict[str, Any]) -> dict[str, Any] | None:
    """Distinguish complete absence from every malformed or conflicting present hint."""
    run_id, attempt = run.get("id"), run.get("run_attempt")
    if type(run_id) is not int or run_id < 1 or type(attempt) is not int or attempt < 1:
        raise RecoveryRefused("original CI run lacks an exact run/attempt identity")
    listing = api.get(f"actions/runs/{run_id}/artifacts?per_page=100")
    try:
        artifacts = core.complete_artifact_inventory(listing)
    except core.EligibilityError as error:
        raise RecoveryRefused("candidate hint artifact listing is incomplete") from error
    if len(artifacts) >= 100:
        raise RecoveryRefused("candidate hint artifact listing is incomplete")
    name = f"dependency-candidate-hint-{run_id}-{attempt}"
    hints = [item for item in artifacts if item["name"].startswith("dependency-candidate-hint")]
    if not hints:
        return None
    if len(hints) != 1 or hints[0]["name"] != name:
        raise RecoveryRefused("candidate hint artifacts are ambiguous or conflict with run/attempt")
    return hints[0]


def candidate_hint(
    api: core.GitHub,
    run: dict[str, Any],
    candidate: core.Candidate,
    *,
    artifact: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read one bounded, explicitly untrusted run/attempt-scoped hint."""
    run_id, attempt = run.get("id"), run.get("run_attempt")
    artifact = hint_artifact(api, run) if artifact is None else artifact
    if artifact is None:
        raise RecoveryRefused("original CI has no unique run/attempt candidate hint")
    if (
        artifact.get("expired") is not False
        or type(artifact.get("id")) is not int
        or artifact["id"] < 1
        or type(artifact.get("size_in_bytes")) is not int
        or not 0 < artifact["size_in_bytes"] <= HINT_LIMIT
    ):
        raise RecoveryRefused("candidate hint artifact is expired or exceeds its bounds")
    raw = api.artifact(artifact["id"])
    if len(raw) > HINT_LIMIT:
        raise RecoveryRefused("candidate hint archive exceeds its byte bound")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if (
                len(entries) != 1
                or entries[0].filename != HINT_FILE
                or entries[0].file_size > 4096
                or entries[0].flag_bits & 1
                or entries[0].is_dir()
                or (entries[0].external_attr >> 16) & 0o170000 == 0o120000
            ):
                raise RecoveryRefused("candidate hint archive has an unsupported member")
            payload = json.loads(archive.read(entries[0]), object_pairs_hook=unique_object)
    except _HINT_DECODE_ERRORS as error:
        raise RecoveryRefused("candidate hint archive is malformed") from error
    expected = {
        "schema": 1,
        "repository": api.repository,
        "run_id": run_id,
        "run_attempt": attempt,
        "pull_request": candidate.number,
        "source_head_sha": candidate.source_head,
    }
    if (
        not isinstance(payload, dict)
        or set(payload) != set(expected) | {"candidate_sha", "base_sha"}
        or any(
            type(payload.get(key)) is not type(value) or payload[key] != value
            for key, value in expected.items()
        )
    ):
        raise RecoveryRefused("candidate hint does not match this original run/attempt/source")
    core.revision(payload["candidate_sha"])
    core.revision(payload["base_sha"])
    return payload


def ordered_merge(api: core.GitHub, merge: str, base: str, source: str) -> None:
    """Ancestry cannot substitute for the exact ordered synthetic merge parents."""
    commit = api.get(f"git/commits/{core.revision(merge)}")
    _check_ordered_merge(commit, merge, base, source)


def _check_ordered_merge(commit: dict[str, Any], merge: str, base: str, source: str) -> None:
    parents = commit.get("parents")
    if (
        commit.get("sha") != merge
        or not isinstance(parents, list)
        or [parent.get("sha") if isinstance(parent, dict) else None for parent in parents]
        != [base, source]
    ):
        raise RecoveryRefused("historical/current merge must have direct parents exactly [base, H]")


def inventory(
    api: core.GitHub, revision: str, *, modes: dict[str, str] | None = None
) -> dict[str, str]:
    head = core.revision(revision)
    tree = (
        api.get(f"git/trees/{head}?recursive=1")
        if api._ordinary_objects is None and api._retained_objects is None
        else core.immutable_tree(api, head)
    )
    return _inventory_from_tree(tree, modes)


def _inventory_from_tree(tree: dict[str, Any], modes: dict[str, str] | None) -> dict[str, str]:
    entries = tree.get("tree")
    if tree.get("truncated") is not False or not isinstance(entries, list) or len(entries) > 20000:
        raise RecoveryRefused("recovery Git tree inventory is incomplete or exceeds its bound")
    result: dict[str, str] = {}
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise RecoveryRefused("recovery Git tree inventory is malformed")
        path = entry["path"]
        if path in seen:
            raise RecoveryRefused("recovery Git tree repeats a path")
        seen.add(path)
        if entry.get("type") == "blob" and entry.get("mode") in {"100644", "100755"}:
            result[path] = core.revision(entry.get("sha"))
            if modes is not None:
                modes[path] = entry["mode"]
        elif path == MANIFEST_PATH or (
            path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml"))
        ):
            raise RecoveryRefused("workflow catalog contains a nonregular input")
    return result


@dataclass(frozen=True)
class SignedCallerInventory:
    """Regular files from one complete tree selected by the verified caller signature."""

    api: core.GitHub
    source: str
    files: dict[str, str]
    modes: dict[str, str]

    @property
    def retained_policy_present(self) -> bool:
        return self.modes.get(NATIVE_RETAINED_POLICY_PATH) == "100644"


def signed_caller_inventory(api: core.GitHub, source_sha: str) -> SignedCallerInventory:
    from .retry_accounting import Refused

    source_sha = core.revision(source_sha)
    commit = api.get(f"git/commits/{source_sha}")
    verification, pointer = commit.get("verification"), commit.get("tree")
    if (
        commit.get("sha") != source_sha
        or not isinstance(verification, dict)
        or verification.get("verified") is not True
        or verification.get("reason") != "valid"
        or not isinstance(pointer, dict)
    ):
        raise Refused("retry preparation requires a verified signature on protected source")

    tree_sha = core.revision(pointer.get("sha"))
    tree = api.get(f"git/trees/{tree_sha}?recursive=1")
    if tree.get("sha") != tree_sha:
        raise Refused("protected retry source tree identity changed")
    modes: dict[str, str] = {}
    files = _inventory_from_tree(tree, modes)
    return SignedCallerInventory(api, source_sha, files, modes)


def required_file(
    api: core.GitHub, path: str, sha: str, tree: dict[str, str], *, mode: str | None = None
) -> bytes:
    if path not in tree:
        raise RecoveryRefused(f"recovery requires the regular tracked file {path}")
    profile = api._retained_quote
    if profile is not None and not profile.final and profile.api is api:
        profile.files[(sha, path)] = tree[path]
    cache = api._retained_content if mode in {"100644", "100755"} else None
    key = (api.repository, sha, path)
    pinned = None if cache is None else cache.get(key)
    if pinned is not None:
        api.check_scheduled_work()
        api.check_deadline()
        if pinned[:2] != (mode, tree[path]):
            raise RecoveryRefused("retained immutable content identity changed")
        return pinned[2]
    content = core.file_bytes(api, path, sha)
    if content is None:
        raise RecoveryRefused(f"recovery cannot read the exact tracked file {path}")
    actual = hashlib.sha1(
        b"blob " + str(len(content)).encode() + b"\0" + content, usedforsecurity=False
    ).hexdigest()
    if actual != tree[path]:
        raise RecoveryRefused("recovery file bytes disagree with the tracked Git blob")
    if cache is not None and mode is not None and len(cache) < 32:
        cache[key] = (mode, actual, content)
    return content


def authority(
    api: core.GitHub,
    base: str,
    tree: dict[str, str],
    *,
    modes: dict[str, str] | None = None,
) -> tuple[str, str, bytes]:
    if modes is None:
        modes = {}
    selected, policy_path = parse_manifest(
        required_file(api, MANIFEST_PATH, base, tree, mode=modes.get(MANIFEST_PATH))
    )
    policy = required_file(api, policy_path, base, tree, mode=modes.get(policy_path))
    if len(policy) > 65536:
        raise RecoveryRefused("tracked admission policy exceeds its byte bound")
    return selected, policy_path, policy


def job_blocks(content: bytes) -> dict[str, str]:
    """Recognize the reviewed flat caller shape, never evaluate arbitrary YAML."""
    text = content.decode("utf-8")
    if text.count("\njobs:\n") != 1 or "\t" in text:
        raise RecoveryRefused("caller is outside the reviewed flat workflow shape")
    jobs = text.split("\njobs:\n", 1)[1]
    jobs = re.split(r"(?m)^(?=[A-Za-z][A-Za-z0-9_-]*:)", jobs, maxsplit=1)[0]
    starts = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", jobs))
    result = {}
    for index, start in enumerate(starts):
        name = start[1]
        if name in result:
            raise RecoveryRefused("caller repeats a job identity")
        end = starts[index + 1].start() if index + 1 < len(starts) else len(jobs)
        result[name] = jobs[start.start() : end]
    return result


def reader_shape(
    content: bytes,
    implementation: str,
    *,
    boxferry_admission: bool = False,
) -> None:
    if boxferry_admission:
        from .admission_job import reviewed_caller

        if not reviewed_caller(content, implementation):
            raise RecoveryRefused("retained original v2 reader lacks its exact reviewed caller")
        return
    jobs = job_blocks(content)
    from . import fresh_binding

    if fresh_binding.PLAN_PATH in jobs.get("validation-plan", ""):
        try:
            fresh_binding.caller_shape(content, implementation)
        except core.EligibilityError as error:
            raise RecoveryRefused(str(error)) from error
        return
    reader = jobs.get("lockfile-release-age", "")
    uses = re.findall(r"(?m)^    uses: ([^\s#]+)", reader)
    required = (
        "    name: Dependency eligibility\n",
        "    needs: validation-plan\n",
        "    if: needs.validation-plan.outputs.select_lockfile_release_age == 'true'\n",
        "      candidate_sha: ${{ github.sha }}\n",
        f"      automation_sha: {implementation}\n",
        "      policy_sha: ${{ github.event.pull_request.base.sha || "
        "github.event.merge_group.base_sha || github.sha }}\n",
    )
    if (
        uses != [f"{READER_PATH}@{implementation}"]
        or any(value not in reader for value in required)
        or re.search(r"(?m)^    (?:steps|secrets|env|strategy):", reader)
        or re.search(r"(?m)^      [\w-]+: (?:write|inherit)\s*$", reader)
    ):
        raise RecoveryRefused(
            "actual caller does not have the supported immutable read-only reader"
        )
    aggregates = [block for block in jobs.values() if "    name: Required CI\n" in block]
    if len(aggregates) != 1:
        raise RecoveryRefused("caller lacks a unique fixed Required CI aggregate")
    gate = aggregates[0]
    tokens = (
        "lockfile-release-age",
        "validation-plan",
        "boxferry_ci gate",
        '--tested-sha "${GITHUB_SHA}"',
        '--plan-json "${PLAN_JSON}"',
        '--needs-json "${NEEDS_JSON}"',
        "github.event.merge_group.base_sha",
        f"AUTOMATION_SHA: {implementation}",
    )
    if (
        any(value not in gate for value in tokens)
        or not re.search(r"(?m)^    if: always\(\)(?:\s|$)", gate)
        or not re.search(rb"(?m)^  merge_group:(?: null)?[ \t]*$", content)
        or not any(
            value in gate
            for value in (
                '--policy-sha "${POLICY_SHA}"',
                '--policy-sha "${BASE_SHA}"',
            )
        )
        or not any(
            value in gate
            for value in (
                "HEAD_SHA: ${{ github.event.pull_request.head.sha || "
                "github.event.merge_group.head_sha }}",
                "HEAD_SHA: ${{ github.event.pull_request.head.sha || github.sha }}",
                "HEAD_SHA: ${{ github.event.pull_request.head.sha || "
                "github.event.merge_group.head_sha || github.sha }}",
            )
        )
    ):
        raise RecoveryRefused("fixed aggregate lacks the full combined-candidate queue contract")


def reader_closure(api: core.GitHub, implementation: str) -> None:
    """Read only the canonical immutable closure, matching the executing source."""
    visit = api._ordinary_stock
    final = api._ordinary_final
    sealed = visit is not None and visit.digests is not None
    if visit is not None:
        if sealed:
            visit.require_reader()
        else:
            visit.require_current()
    native = core._NATIVE_RETAINED_READS.get()
    if native is not None:
        native.require_current(api)
        if implementation != native.implementation:
            raise RecoveryRefused("native immutable lookup has a different reader")
    if final is not None or visit is not None or native is not None:
        if final is not None:
            final.check(api)
        # The qualifying client is already canonical. A second counter would
        # lose concurrent parent charges on copy-back.
        canonical = api
    else:
        canonical = core.GitHub("Strukturpiloten/boxferry", api.token)
        canonical.deadline = api.deadline
        canonical.requests = api.requests
        canonical.request_limit = api.request_limit
        canonical._retained_quote = api._retained_quote
        if api._ordinary_objects is not None:
            if api._ordinary_objects.blob_batches is None:
                canonical._ordinary_objects = api._ordinary_objects
            canonical._scheduled_work = api._scheduled_work
    root = Path(__file__).resolve().parents[3]
    reused = api._retained_reader_digests
    modes: dict[str, str] = {}
    verified: dict[tuple[str, str, str, str, str], bytes] = {}
    try:
        native_tree = None if native is None else native.reader_tree
        tree = (
            inventory(canonical, implementation, modes=modes if reused is not None else None)
            if native_tree is None
            else _inventory_from_tree(native_tree, modes)
        )
        batch = None
        if native is not None and "reader" not in native.acquired:
            if any(path not in modes for path in READER_CLOSURE):
                raise RecoveryRefused("recovery requires the complete regular reader closure")
            # Repeated reader checks in the same initial proof use this exact
            # paid inventory. The frame still permits only one reader batch.
            batch = core._native_retained_blob_batch(
                api,
                "reader",
                implementation,
                {path: (modes[path], tree[path]) for path in READER_CLOSURE},
            )
        for path in READER_CLOSURE:
            if final is not None:
                final.check(api)
            if sealed:
                assert visit is not None
                visit.require_reader()
            local = root / path
            key = (
                (canonical.repository, implementation, path, modes[path], tree[path])
                if path in modes
                else None
            )
            digest = reused.get(key) if reused and key is not None else None
            if (final is not None or sealed or reused) and digest is None:
                raise RecoveryRefused("retained reader closure pinned inventory changed")
            remote = None
            if digest is None:
                remote = (
                    required_file(canonical, path, implementation, tree)
                    if batch is None
                    else batch[path]
                )
            if local.is_symlink() or not local.is_file():
                raise RecoveryRefused("immutable reader closure differs from trusted service C")
            content = local.read_bytes()
            if (
                hashlib.sha256(content).digest() != digest
                if digest is not None
                else content != remote
            ):
                raise RecoveryRefused("immutable reader closure differs from trusted service C")
            if path.endswith("eligibility.py") and core.reader_contract(content) != 2:
                raise RecoveryRefused("selected immutable reader lacks expected-base contract 2")
            if remote is not None and key is not None:
                verified[key] = hashlib.sha256(remote).digest()
        canonical.check_deadline()
        if final is not None:
            final.check(api)
        elif sealed:
            assert visit is not None
            visit.require_reader()
        elif reused is not None and not reused:
            reused.update(verified)
            if visit is not None:
                visit.seal_reader(reused)
    finally:
        if canonical is not api:
            api.requests = canonical.requests


def native_retained_initial(
    api: core.GitHub,
    context: ServiceContext,
    number: int,
    original_run: int,
    implementation: str,
    now: datetime,
    dependency_state: dict[str, Any],
    acquire: Acquire,
    *,
    caller: str,
    publisher_job: str,
    deadline: float,
    source_proof: NativeSourceProof | None = None,
) -> tuple[Epoch, Writer, Evidence]:
    """Use the paid read scope only for an enrolled native initial retained proof."""
    from . import retry_routes
    from .fresh_binding import IDENTITIES
    from .retry_selection import ProducerPolicy, source_policy

    work = api._scheduled_work
    if (
        type(api) is not core.GitHub
        or type(context) is not ServiceContext
        or api.repository != core.PRODUCER_REPOSITORY
        or source_policy(api.repository) is not ProducerPolicy.NATIVE_PREFIX
        or work is None
        or api._native_retained_reads_used
        or api._ordinary_objects is not None
        or api._ordinary_stock is not None
        or api._ordinary_final is not None
        or core._ORDINARY_BLOB_VISIT.get() is not None
        or core._RETAINED_RETRY_WINDOW.get() is not None
        or api._retained_objects is not None
        or api._retained_quote is not None
        or core._NATIVE_RETAINED_READS.get() is not None
        or core._NATIVE_EFFECT_REQUEST.get() is not None
        or context.attempt != 1
        or context.can_prepare
        or context.can_effect
        or context.retry_accounting is not None
        or context.frontier.get("observation_only") is not True
        or context.frontier.get("authority") is not False
    ):
        raise RecoveryRefused("native immutable lookup requires a single observation-only C visit")
    api._native_retained_reads_used = True
    credential = hashlib.sha256(api.token.encode()).digest()
    with retry_routes.scoped_proof_window(api, deadline):
        if source_proof is None:
            startup_tree = scoped_reader_closure(api, implementation)
            retry_prefix_reader_closure(api, implementation, caller, retained=True)
        else:
            paths = (
                *SCOPED_READER_CLOSURE,
                *_RETRY_PREFIX_READER_CLOSURE,
                "automation/src/boxferry_ci/retry_native_retained.py",
            )
            if type(source_proof) is not NativeSourceProof or not source_proof.covers(
                api, implementation, caller, paths
            ):
                raise RecoveryRefused("native retained startup source was not proved")
            startup_tree = source_proof.reader_tree(api, implementation, caller)
            _require_native_source_main(api, caller)

        from . import retry_native_retained, retry_prefix, retry_prepare
        from .retry_accounting import RunScope

        epoch = retry_prepare.load_epoch(
            api, caller, implementation, inventory=context.native_caller_inventory
        )
        if (
            epoch.repository_id != IDENTITIES[api.repository][0]
            or publisher_job != epoch.consumer.job
        ):
            raise RecoveryRefused("native immutable lookup differs from the enrolled consumer")
        scope = RunScope(
            api.repository,
            epoch.repository_id,
            core.WORKFLOW_PATH,
            epoch.consumer.workflow_id,
            caller,
            implementation,
            context.run_id,
            context.attempt,
        )
        writer = retry_prefix.bind_consumer(api, epoch, scope, deadline=deadline)
        if not compare_digest(credential, hashlib.sha256(api.token.encode()).digest()):
            raise RecoveryRefused("native immutable lookup credential changed during enrollment")

        with core._retained_immutable_scope(api, True):
            cache = api._retained_objects
            assert cache is not None
            frame = core._NativeRetainedReads(
                api, work, cache, credential, implementation, number, deadline, epoch.expires_at
            )
            frame.reader_tree = startup_tree
            frame.context_token = core._NATIVE_RETAINED_READS.set(frame)
            try:
                evidence = retry_native_retained.authenticate(
                    api,
                    context,
                    number,
                    original_run,
                    implementation,
                    now,
                    dependency_state,
                    acquire,
                    publisher_job=publisher_job,
                    deadline=deadline,
                    expected_epoch=epoch,
                )
                frame.require_current(api)
                if evidence.proof.scope != writer.scope:
                    raise RecoveryRefused(
                        "native immutable lookup evidence differs from the live C job"
                    )
                return epoch, writer, evidence
            finally:
                token = frame.context_token
                frame.context_token = None
                assert token is not None
                core._NATIVE_RETAINED_READS.reset(token)


def scoped_reader_closure(api: core.GitHub, implementation: str) -> dict[str, Any]:
    """Authenticate the extra sender bytes on the canonical producer client."""
    from .retry_routes import scoped_proof_window

    if api.repository != core.PRODUCER_REPOSITORY:
        raise RecoveryRefused("scoped reader closure requires the canonical producer")
    blob_batches = core._take_startup_blob_batches(api)
    with (
        core._ordinary_immutable_scope(api, blob_batches is not None, blob_batches=blob_batches),
        core._retained_immutable_scope(api, False),
        scoped_proof_window(api, api.deadline),
    ):
        # This cache is separate from the selected visit's writer inventory.
        requests = 2 if blob_batches is not None else 1 + len(SCOPED_READER_CLOSURE)
        api.check_scheduled_work(reserve_requests=requests - 1)
        if api.requests + requests > api.request_limit:
            raise AccountingPreclaimDeferred("scoped reader closure cannot leave receipt headroom")
        modes: dict[str, str] = {}
        observed_tree = core.immutable_tree(api, implementation)
        tree = _inventory_from_tree(observed_tree, modes)
        root = Path(__file__).resolve().parents[3]
        if blob_batches is not None:
            core._prefetch_ordinary_blobs(
                api, {(implementation, path) for path in SCOPED_READER_CLOSURE}
            )
        for path in SCOPED_READER_CLOSURE:
            local = root / path
            if modes.get(path) != "100644" or local.is_symlink() or not local.is_file():
                raise RecoveryRefused("scoped reader closure lacks a regular source file")
            remote = required_file(api, path, implementation, tree)
            if local.stat().st_size != len(remote) or local.read_bytes() != remote:
                raise RecoveryRefused("scoped reader closure differs from trusted service C")
        api.check_deadline()
        return observed_tree


_RETRY_PREFIX_READER_CLOSURE = (
    "automation/src/boxferry_ci/retry_prefix.py",
    "automation/src/boxferry_ci/retry_prepare.py",
)
RETRY_PREFIX_SOURCE_REQUESTS = 2 + len(_RETRY_PREFIX_READER_CLOSURE)
_NATIVE_LINEAGE_SOURCE = "automation/src/boxferry_ci/retry_native_lineage.py"
NATIVE_FINAL_SOURCE_REQUESTS = RETRY_PREFIX_SOURCE_REQUESTS + 1


def native_final_reader_closure(
    api: core.GitHub,
    implementation: str,
    caller: str,
    *,
    source_proof: NativeSourceProof | None = None,
) -> None:
    """Revalidate the prefix and lineage source before the final native proof."""
    paths = (*_RETRY_PREFIX_READER_CLOSURE, _NATIVE_LINEAGE_SOURCE)
    if source_proof is None:
        _verify_native_sources(api, implementation, caller, paths)
    else:
        _verify_native_sources(api, implementation, caller, paths, source_proof=source_proof)


def retry_prefix_reader_closure(
    api: core.GitHub,
    implementation: str,
    caller: str,
    *,
    retained: bool = False,
    source_proof: NativeSourceProof | None = None,
) -> None:
    """Independently authenticate extra source prior to dispatch or final proof."""
    paths = _RETRY_PREFIX_READER_CLOSURE
    if retained:
        paths += ("automation/src/boxferry_ci/retry_native_retained.py",)
    if source_proof is None:
        _verify_native_sources(api, implementation, caller, paths)
    else:
        _verify_native_sources(api, implementation, caller, paths, source_proof=source_proof)


def _verify_native_sources(
    api: core.GitHub,
    implementation: str,
    caller: str,
    paths: tuple[str, ...],
    *,
    observed_tree: dict[str, Any] | None = None,
    source_proof: NativeSourceProof | None = None,
) -> None:
    """Compare only exact approved module bytes using a complete paid tree."""
    if api.repository != core.PRODUCER_REPOSITORY or api._scheduled_work is None:
        raise RecoveryRefused("retry preparation source requires a scheduled producer visit")
    caller = core.revision(caller)
    if source_proof is not None and (
        type(source_proof) is not NativeSourceProof
        or not source_proof.covers(api, implementation, caller, paths)
    ):
        raise RecoveryRefused("native immutable closure escaped its verified source")
    requests = 1 if source_proof is not None else len(paths) + (2 if observed_tree is None else 1)
    api.check_scheduled_work(
        reserve_requests=core.RECEIPT_SERVICE_REQUESTS + requests - 1,
        reserve_seconds=core.RECEIPT_SERVICE_SECONDS,
    )
    if api.requests + requests > api.request_limit:
        raise AccountingPreclaimDeferred("retry preparation source lacks request headroom")
    root = Path(__file__).resolve().parents[3]
    modes: dict[str, str] = {}
    with core._ordinary_immutable_scope(api, False), core._retained_immutable_scope(api, False):
        if source_proof is not None:
            tree, modes = source_proof.inventory(api, implementation, caller)
        else:
            tree = (
                inventory(api, implementation, modes=modes)
                if observed_tree is None
                else _inventory_from_tree(observed_tree, modes)
            )
        for path in paths:
            local = root / path
            if modes.get(path) != "100644" or local.is_symlink() or not local.is_file():
                raise RecoveryRefused("retry preparation source lacks a regular tracked file")
            if source_proof is None:
                remote = required_file(api, path, implementation, tree)
                if local.stat().st_size != len(remote) or local.read_bytes() != remote:
                    raise RecoveryRefused(
                        "retry preparation source differs from the trusted reader"
                    )
            elif (
                local.stat().st_size > core.MAX_FILE_BYTES
                or core._git_blob_id(local.read_bytes()) != tree[path]
            ):
                raise RecoveryRefused("native immutable closure differs from trusted reader")

    _require_native_source_main(api, caller)


def _require_native_source_main(api: core.GitHub, caller: str) -> None:
    current = api.get("branches/main")
    commit = current.get("commit")
    if (
        current.get("name") != "main"
        or current.get("protected") is not True
        or not isinstance(commit, dict)
        or commit.get("sha") != caller
    ):
        raise RecoveryRefused("retry preparation protected main changed")
    api.check_deadline()


class NativeSourceProof:
    """One same-visit receipt for exact immutable source, never for live authority."""

    def __init__(
        self,
        api: core.GitHub,
        implementation: str,
        caller: str,
        paths: frozenset[str],
        observed_tree: dict[str, Any],
    ) -> None:
        self._api = ref(api)
        self._credential = hashlib.sha256(api.token.encode()).digest()
        self._implementation = implementation
        self._caller = caller
        self._paths = paths
        self._tree = deepcopy(observed_tree)
        self._work = api._scheduled_work
        self._deadline = api.deadline
        self._owner = os.getpid(), get_ident()
        self._active = True

    def __copy__(self) -> Never:
        raise RecoveryRefused("native source proofs cannot be copied")

    def __deepcopy__(self, _memo: dict[int, object]) -> Never:
        raise RecoveryRefused("native source proofs cannot be copied")

    def __reduce__(self) -> Never:
        raise RecoveryRefused("native source proofs cannot be persisted")

    def covers(
        self, api: core.GitHub, implementation: str, caller: str, paths: Iterable[str]
    ) -> bool:
        return (
            self._active
            and self._api() is api
            and api.repository == core.PRODUCER_REPOSITORY
            and self._credential == hashlib.sha256(api.token.encode()).digest()
            and self._work is not None
            and self._work is api._scheduled_work
            and self._owner == (os.getpid(), get_ident())
            and time.monotonic()
            < min(self._deadline, api.deadline, self._work.deadline - core.RECEIPT_SERVICE_SECONDS)
            and not self._work.deferred
            and (implementation, caller) == (self._implementation, self._caller)
            and self._paths.issuperset(paths)
        )

    def reader_tree(self, api: core.GitHub, implementation: str, caller: str) -> dict[str, Any]:
        if not self.covers(api, implementation, caller, ()):
            raise RecoveryRefused("native startup reader tree escaped its verified scope")
        return deepcopy(self._tree)

    def inventory(
        self, api: core.GitHub, implementation: str, caller: str
    ) -> tuple[dict[str, str], dict[str, str]]:
        modes: dict[str, str] = {}
        files = _inventory_from_tree(self.reader_tree(api, implementation, caller), modes)
        return files, modes

    def close(self) -> None:
        self._active = False
        self._tree = {}


def native_listener(
    api: core.GitHub, implementation: str, caller: str, *, retained: bool
) -> tuple[ModuleType, NativeSourceProof]:
    """Verify native-only module bytes before the registered service can import them."""
    from .retry_routes import scoped_proof_window

    shared = (
        "automation/src/boxferry_ci/retry_native_service.py",
        "automation/src/boxferry_ci/retry_native_policy.py",
        _NATIVE_LINEAGE_SOURCE,
    )
    route = (
        (
            "automation/src/boxferry_ci/retry_native_retained.py",
            "automation/src/boxferry_ci/retry_native_retained_policy.py",
        )
        if retained
        else ("automation/src/boxferry_ci/retry_native_ordinary.py",)
    )
    paths = (*SCOPED_READER_CLOSURE, *_RETRY_PREFIX_READER_CLOSURE, *shared, *route)
    caller = core.revision(caller)
    api.check_scheduled_work(
        reserve_requests=core.RECEIPT_SERVICE_REQUESTS + 2,
        reserve_seconds=core.RECEIPT_SERVICE_SECONDS,
    )
    root = Path(__file__).resolve().parents[3]
    modes: dict[str, str] = {}
    with (
        core._ordinary_immutable_scope(api, False),
        core._retained_immutable_scope(api, False),
        scoped_proof_window(api, api.deadline),
    ):
        observed_tree = core.immutable_tree(api, implementation)
        tree = _inventory_from_tree(observed_tree, modes)
        entries = {}
        for path in paths:
            local = root / path
            if modes.get(path) != "100644" or local.is_symlink() or not local.is_file():
                raise RecoveryRefused("native startup reader lacks a regular tracked source file")
            entries[path] = modes[path], tree[path]
        bodies = core._read_native_immutable_blobs(
            api, implementation, entries, deadline=api.deadline
        )
        for path, body in bodies.items():
            local = root / path
            if local.stat().st_size != len(body) or local.read_bytes() != body:
                raise RecoveryRefused("native startup reader differs from the trusted reader")
        _require_native_source_main(api, caller)
    from . import retry_native_service

    return retry_native_service, NativeSourceProof(
        api, implementation, caller, frozenset(paths), observed_tree
    )


def ruleset_bypasses(
    api: core.GitHub, identifier: int, rules: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Require visible, bounded bypass facts; a filtered field is not an empty list."""
    owner = api.repository.split("/", 1)[0]
    sources = {
        f"{kind} {source}"
        for rule in rules
        if rule.get("ruleset_id") == identifier
        for kind, source in (("Organization", owner), ("Repository", api.repository))
        if rule.get("ruleset_source_type") == kind and rule.get("ruleset_source") == source
    }
    source = next(iter(sources)) if len(sources) == 1 else f"via {api.repository}"
    label = f"ruleset {identifier} ({source})"
    try:
        detail = api.get(f"rulesets/{identifier}?includes_parents=true")
    except core.PROOF_TIMEOUTS:
        raise
    except core.EligibilityError as error:
        # The client exposes errors as text. Only recognize fixed client messages;
        # never copy provider bodies, exception text or candidate metadata to the report.
        reason = "inaccessible; bypass proof unavailable"
        if str(error) in {
            "GitHub metadata response is not valid JSON",
            "GitHub metadata response must be an object",
        }:
            reason = "malformed detail response"
        elif str(error) == "GitHub metadata response exceeds its size budget":
            reason = "oversized detail response"
        elif str(error).startswith("GitHub metadata transport failed:"):
            reason = "transport failed; bypass proof unavailable"
        raise RecoveryRefused(f"{label}: {reason}") from None
    return _validate_ruleset_bypasses(detail, identifier, label)


def _validate_ruleset_bypasses(
    detail: dict[str, Any], identifier: int, label: str
) -> list[dict[str, Any]]:
    if not isinstance(detail, dict):
        raise RecoveryRefused(f"{label}: malformed detail response")
    if type(detail.get("id")) is not int or detail["id"] != identifier:
        raise RecoveryRefused(f"{label}: wrong-identity detail response")
    if "bypass_actors" not in detail:
        raise RecoveryRefused(
            f"{label}: bypass_actors not returned; bypass proof unavailable "
            "(GitHub requires ruleset write access to expose this field)"
        )
    actors = detail["bypass_actors"]
    if not isinstance(actors, list):
        raise RecoveryRefused(f"{label}: malformed bypass_actors; expected a list")
    if len(actors) > 20:
        raise RecoveryRefused(f"{label}: oversized bypass_actors; limit is 20")
    for actor in actors:
        if not isinstance(actor, dict) or "actor_id" not in actor:
            raise RecoveryRefused(f"{label}: malformed bypass actor")
        actor_id = actor["actor_id"]
        # GitHub ignores OrganizationAdmin IDs and returns explicit null. Other
        # actor types still require their exact reviewed integer identity.
        admin = actor.get("actor_type") == "OrganizationAdmin" and (
            actor_id is None or type(actor_id) is int
        )
        role = (
            actor.get("actor_type") == "RepositoryRole" and type(actor_id) is int and actor_id == 5
        )
        if actor.get("bypass_mode") != "always" or not (admin or role):
            raise RecoveryRefused(f"{label}: unsupported or integration bypass actor")
    return actors


def active_queue_protection(api: core.GitHub, branch: str) -> tuple[list[dict[str, Any]], str]:
    rules = core.require_single_entry_queue(api, branch)
    if len(rules) >= 100:
        raise RecoveryRefused("recovery effective rules are incomplete")
    if any(
        not isinstance(rule.get("parameters"), dict)
        for rule in rules
        if rule.get("type") in {"merge_queue", "required_status_checks"}
    ):
        raise RecoveryRefused("recovery effective rule parameters are malformed")
    for rule in rules:
        if rule.get("type") == "required_status_checks":
            checks = rule["parameters"].get("required_status_checks")
            if (
                not isinstance(checks, list)
                or len(checks) > 100
                or not all(
                    isinstance(check, dict) and isinstance(check.get("context"), str)
                    for check in checks
                )
            ):
                raise RecoveryRefused("required status check definitions are malformed")
    queue = [rule for rule in rules if rule.get("type") == "merge_queue"]
    if len(queue) != 1 or queue[0].get("parameters", {}).get("grouping_strategy") != "ALLGREEN":
        raise RecoveryRefused("recovery requires the reviewed ALLGREEN one-entry queue")
    checks = [
        check
        for rule in rules
        if rule.get("type") == "required_status_checks"
        for check in rule.get("parameters", {}).get("required_status_checks", [])
        if isinstance(check, dict) and check.get("context") == "Required CI"
    ]
    if not checks or any(
        (
            check.get("integration_id") is not None
            and (type(check["integration_id"]) is not int or check["integration_id"] != ACTIONS_APP)
        )
        for check in checks
    ):
        raise RecoveryRefused("effective Required CI rule is absent or binds another provider")
    binding = (
        "any-app"
        if any(check.get("integration_id") is None for check in checks)
        else "github-actions"
    )
    return rules, binding


def preactivation_bypass_visibility(
    api: core.GitHub, caller: str, implementation: str
) -> dict[str, Any] | None:
    """Observe the two fixed rule details on an exact inactive, protected caller."""
    from .admission_job import PREPARATION_WORKFLOW
    from .retry_cutover import PATH as CUTOVER_PATH

    _, tree = _signed_service_tree(api, caller)
    leaf = core.SHARED_WORKFLOW_PATH.removeprefix(f"{core.PRODUCER_REPOSITORY}/")
    modes: dict[str, str] = {}
    files = _inventory_from_tree(tree, modes)
    absent = {
        _NATIVE_EPOCH_PATH,
        _NATIVE_APPROVAL_PATH,
        _NATIVE_OBSERVATION_PATH,
        "automation/data/retry-native-policy.json",
        CUTOVER_PATH,
    }
    if any(entry["path"] in absent for entry in tree["tree"]) or any(
        modes.get(path) != "100644" for path in (core.WORKFLOW_PATH, leaf, PREPARATION_WORKFLOW)
    ):
        return None

    root = Path(__file__).resolve().parents[3]
    outer = (root / core.WORKFLOW_PATH).read_bytes()
    pins = re.findall(rb"^      automation-sha: ([a-f0-9]{40})$", outer, re.MULTILINE)
    if len(pins) != 1 or outer.count(pins[0]) != 2 or implementation == "0" * 40:
        return None
    pin = implementation.encode()
    if any(
        core._git_blob_id(raw) != files[path]
        for path, raw in (
            (core.WORKFLOW_PATH, outer.replace(pins[0], pin)),
            (leaf, (root / leaf).read_bytes()),
        )
    ):
        return None
    _require_native_source_main(api, caller)
    preparation = required_file(api, PREPARATION_WORKFLOW, caller, files)
    slot = b'      PREFIX_IMPLEMENTATION: "' + pin + b'"\n'
    # Match the reviewed preparation source with only the producer pin substituted.
    template = b"__SIGNED_DISTRIBUTED_PRODUCER_SHA__"
    if (
        template in preparation
        or preparation.count(slot) != 1
        or hashlib.sha256(preparation.replace(slot, slot.replace(pin, template), 1)).hexdigest()
        != "155adbef58f5eae22954e055f0c01412585fec8bb18ca1f18611c3da826a43e6"
    ):
        return None
    return _bypass_visibility(api)


def _bypass_visibility(api: core.GitHub) -> dict[str, Any]:
    expected = {
        17023551: ("Organization", "Strukturpiloten"),
        26438060: ("Repository", core.PRODUCER_REPOSITORY),
    }
    details: list[dict[str, Any]] = [
        {"id": identifier, "source_type": kind, "source": source, "status": "not-read"}
        for identifier, (kind, source) in expected.items()
    ]
    outcome = {"rules": "unverified", "qualified": False, "rulesets": details}
    try:
        initial = active_queue_protection(api, "main")
        ids: set[int] = set()
        for row in initial[0]:
            identifier = row.get("ruleset_id")
            if type(identifier) is not int or expected.get(identifier) != (
                row.get("ruleset_source_type"),
                row.get("ruleset_source"),
            ):
                return outcome
            ids.add(identifier)
        if ids != expected.keys():
            return outcome
    except (core.EligibilityError, RecoveryRefused):
        return outcome

    for result in details:
        identifier = result["id"]
        try:
            row = api.get(f"rulesets/{identifier}?includes_parents=true")
            if (
                type(row.get("id")) is not int
                or row["id"] != identifier
                or (row.get("target"), row.get("enforcement")) != ("branch", "active")
                or (row.get("source_type"), row.get("source")) != expected[identifier]
            ):
                raise RecoveryRefused("diagnostic ruleset identity differs")
            if "bypass_actors" not in row:
                result["status"] = "omitted"
                continue
            actors = _validate_ruleset_bypasses(row, identifier, "diagnostic ruleset")
        except (core.EligibilityError, RecoveryRefused):
            result["status"] = "unavailable"
            continue
        actor_rows = sorted(
            json.dumps([a["actor_type"], a["actor_id"], a["bypass_mode"]], separators=(",", ":"))
            for a in actors
        )
        result.update(
            status="visible",
            actor_count=len(actors),
            actors_sha256=hashlib.sha256(("[" + ",".join(actor_rows) + "]").encode()).hexdigest(),
        )
    try:
        same = active_queue_protection(api, "main") == initial
    except (core.EligibilityError, RecoveryRefused):
        return outcome
    outcome["rules"] = "stable" if same else "changed"
    outcome["qualified"] = same and all(result["status"] == "visible" for result in details)
    return outcome


def protection(api: core.GitHub, branch: str) -> dict[str, Any]:
    facts, _ = protection_with_rules(api, branch)
    return facts


def protection_with_rules(
    api: core.GitHub, branch: str
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Return both authenticated protection views from the existing paid reads."""
    rules, binding = active_queue_protection(api, branch)
    rulesets = {rule.get("ruleset_id") for rule in rules}
    if not rulesets or any(
        type(identifier) is not int or identifier < 1 for identifier in rulesets
    ):
        raise RecoveryRefused("effective protection lacks dereferenceable ruleset identities")
    bypasses: list[dict[str, Any]] = []
    for identifier in sorted(identifier for identifier in rulesets if isinstance(identifier, int)):
        bypasses.extend(ruleset_bypasses(api, identifier, rules))
    if active_queue_protection(api, branch)[0] != rules:
        raise RecoveryRefused("effective branch rules changed during bypass verification")
    return {"required_ci_binding": binding, "bypass_actors": bypasses}, rules


def required_ci_provider(api: core.GitHub, run: dict[str, Any], jobs: list[dict[str, Any]]) -> None:
    """Authenticate the failing Required CI check on the verified original attempt."""
    run_id, attempt = run["id"], run["run_attempt"]
    aggregates = [job for job in jobs if isinstance(job, dict) and job.get("name") == "Required CI"]
    if len(aggregates) != 1:
        raise RecoveryRefused("original attempt lacks one exact Required CI job")
    aggregate = aggregates[0]
    if any(
        aggregate.get(key) != value
        for key, value in {
            "run_id": run_id,
            "run_attempt": attempt,
            "status": "completed",
            "conclusion": "failure",
        }.items()
    ):
        raise RecoveryRefused("Required CI job belongs to another run/attempt or state")
    url = aggregate.get("check_run_url")
    if not isinstance(url, str):
        raise RecoveryRefused("Required CI check URL is missing or malformed")
    match = re.fullmatch(
        rf"https://api\.github\.com/repos/{re.escape(api.repository)}/check-runs/([0-9]+)", url
    )
    if not match:
        raise RecoveryRefused("Required CI check URL is outside the fixed repository API")
    check = api.get(f"check-runs/{match[1]}")
    app = check.get("app")
    if (
        check.get("id") != int(match[1])
        or check.get("name") != "Required CI"
        or check.get("head_sha") != run.get("head_sha")
        or not isinstance(app, dict)
        or app.get("id") != ACTIONS_APP
        or app.get("slug") != "github-actions"
        or check.get("status") != "completed"
        or check.get("conclusion") != "failure"
    ):
        raise RecoveryRefused("actual Required CI check lacks exact GitHub Actions provenance")
    if aggregate.get("check_suite_id") is not None and aggregate["check_suite_id"] != check.get(
        "check_suite", {}
    ).get("id"):
        raise RecoveryRefused("Required CI check suite does not match the original job")


def original_run_identity(
    api: core.GitHub,
    run_id: int,
    candidate: core.Candidate,
    implementation: str | None,
) -> dict[str, Any]:
    run = api.get(f"actions/runs/{run_id}")
    if not all(isinstance(run.get(field), dict) for field in ("repository", "head_repository")):
        raise RecoveryRefused("original CI repository metadata is malformed")
    if (
        type(run.get("id")) is not int
        or run["id"] != run_id
        or not core.candidate_run(api, run, candidate.source_head)
        or run.get("event") != "pull_request"
        or run.get("status") != "completed"
        or run.get("conclusion") != "failure"
        or type(run.get("run_attempt")) is not int
        or run["run_attempt"] != 1
    ):
        raise RecoveryRefused("original CI is changed, active, successful or already attempted")
    prs = run.get("pull_requests", [])
    if (
        not isinstance(prs, list)
        or len(prs) != 1
        or not isinstance(prs[0], dict)
        or not isinstance(prs[0].get("head"), dict)
        or type(prs[0].get("number")) is not int
        or prs[0].get("number") != candidate.number
        or prs[0].get("head", {}).get("sha") != candidate.source_head
    ):
        raise RecoveryRefused("original CI does not identify the unchanged owned source H")
    if implementation is not None:
        reader_reference(run, implementation)
    return run


def original_attempt_jobs(
    api: core.GitHub, run: dict[str, Any], excluded_jobs: frozenset[str]
) -> list[dict[str, Any]]:
    run_id = run["id"]
    attempt = run["run_attempt"]
    listing = api.get(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    jobs = listing.get("jobs")
    if not isinstance(jobs, list) or len(jobs) > 100 or listing.get("total_count") != len(jobs):
        raise RecoveryRefused("original CI attempt job listing is incomplete")
    required_ci_provider(api, run, jobs)
    for name in excluded_jobs:
        matches = [job for job in jobs if isinstance(job, dict) and job.get("name") == name]
        if len(matches) != 1 or matches[0].get("conclusion") != "skipped":
            raise RecoveryRefused(
                "static excluded original job is missing, duplicated or not skipped"
            )
    failed_reader = False
    for job in jobs:
        if not isinstance(job, dict) or job.get("status") != "completed":
            raise RecoveryRefused("original CI attempt is not fully completed")
        conclusion = job.get("conclusion")
        if conclusion == "skipped" and job.get("name") in excluded_jobs:
            continue
        # No artifact/failed aggregate authenticates a selected skip plan here.
        # Until a bounded trusted plan is available, even planned skips refuse recovery.
        if conclusion not in {"success", "failure"}:
            raise RecoveryRefused("original CI contains unsupported job outcomes")
        if conclusion == "failure" and job.get("name") != "Required CI":
            if job.get("name") not in {
                "Dependency eligibility / Dependency eligibility",
                "Dependency eligibility",
                "Lockfile release age",
            }:
                raise RecoveryRefused("original CI has a failure outside dependency admission")
            failed_reader = True
    if not failed_reader:
        raise RecoveryRefused("original CI has no failed dependency reader")
    return jobs


def original_run(
    api: core.GitHub,
    run_id: int,
    candidate: core.Candidate,
    implementation: str | None,
    *,
    excluded_jobs: frozenset[str] = frozenset(),
    age_candidate: core.Candidate | None = None,
    retained_original: bool = False,
) -> dict[str, Any]:
    run = original_run_identity(api, run_id, candidate, implementation)
    if age_candidate is not None:
        run = core.exact_original_attempt(api, run)
    jobs = original_attempt_jobs(api, run, excluded_jobs)
    if age_candidate is not None:
        from .retry_evidence import prove_age_failure

        if implementation is None:
            raise RecoveryRefused("original age failure has no immutable reader")
        prove_age_failure(
            api, run, age_candidate, jobs, implementation, historical_queue=retained_original
        )
    return run


def report_matches(
    report: object, candidate: core.Candidate, statuses: frozenset[str] = frozenset({"pass"})
) -> bool:
    return (
        isinstance(report, dict)
        and isinstance(report.get("status"), str)
        and report["status"] in statuses
        and type(report.get("pull_request")) is int
        and all(
            report.get(key) == value
            for key, value in {
                "candidate_sha": candidate.head,
                "base_sha": candidate.base,
                "source_head_sha": candidate.source_head,
                "pull_request": candidate.number,
                "scope": candidate.scope,
            }.items()
        )
    )


@dataclass(frozen=True)
class NativeObservationCheckpoint:
    run: int
    ordinal: int
    caller: str
    reader: str
    attempt_digest: str
    observed_at: datetime
    acquired_at: datetime
    reviewed_at: datetime
    commitment: str
    publisher_digest: str | None = None


@dataclass(frozen=True)
class NativeObservationProof:
    """A restored observation bound to the exact authenticated listener visit."""

    api: core.GitHub
    caller: str
    implementation: str
    run: int
    attempt: int
    blob: str
    checkpoint: NativeObservationCheckpoint | None = None
    retained_policy_present: bool = False


@dataclass
class ServiceContext:
    """One immutable protocol checkpoint and the current execution's effect fence."""

    previous: dict[str, Any] | None
    frontier: dict[str, Any]
    created_at: datetime
    run_id: int
    attempt: int
    can_prepare: bool
    can_effect: bool
    checkpoint_run: dict[str, Any] | None = None
    retry_accounting: RequiredAccounting | None = None
    claim_observer: _ClaimObserver | None = None
    native_observation: NativeObservationProof | None = None
    native_caller_inventory: SignedCallerInventory | None = None


def native_observation_proof(
    api: core.GitHub, context: ServiceContext, caller: str, implementation: str
) -> NativeObservationProof | None:
    proof = context.native_observation
    if proof is None:
        return None
    if type(proof) is not NativeObservationProof or (
        proof.api is not api
        or (proof.caller, proof.implementation, proof.run, proof.attempt)
        != (caller, implementation, context.run_id, context.attempt)
        or context.can_prepare
        or context.can_effect
    ):
        raise RecoveryRefused("native observation proof belongs to a different listener")
    return proof


def effect_floor(api: core.GitHub, implementation: str) -> datetime:
    """Use C's immutable date as an enforced policy floor, never creation/age evidence."""
    repository = core.PRODUCER_REPOSITORY
    objects = api._retained_objects or api._ordinary_objects
    floors = objects.effect_floors if objects is not None else None
    key = repository, implementation
    if floors is not None:
        core.revision(implementation)
        api.check_scheduled_work()
        api.check_deadline()
        cached = floors.get(key)
        if cached is not None:
            return cached
    value = api.request("GET", f"/repos/{repository}/git/commits/{implementation}")
    if (
        not isinstance(value, dict)
        or value.get("sha") != implementation
        or not isinstance(value.get("committer"), dict)
    ):
        raise RecoveryRefused("canonical C has no independently readable immutable effect floor")
    floor = core.utc(value["committer"].get("date"))
    if floors is not None:
        api.check_scheduled_work()
        api.check_deadline()
        if len(floors) < 8:
            floors[key] = floor
    return floor


def unstarted_service(api: core.GitHub, run: dict[str, Any]) -> bool:
    """Only a genuinely queued first attempt can use the no-start branch."""
    queued = ("queued", "waiting", "pending", "requested")
    if (
        type(run.get("id")) is not int
        or run["id"] < 1
        or type(run.get("run_attempt")) is not int
        or run["run_attempt"] != 1
        or run.get("status") not in queued
        or "conclusion" not in run
        or run["conclusion"] is not None
    ):
        return False
    listing = api.get(f"actions/runs/{run['id']}/attempts/1/jobs?per_page=100")
    jobs = listing.get("jobs")
    return (
        isinstance(jobs, list)
        and len(jobs) <= 100
        and type(listing.get("total_count")) is int
        and listing.get("total_count") == len(jobs)
        and all(
            isinstance(job, dict)
            and type(job.get("id")) is int
            and job["id"] > 0
            and type(job.get("run_id")) is int
            and job["run_id"] == run["id"]
            and type(job.get("run_attempt")) is int
            and job["run_attempt"] == 1
            and "started_at" in job
            and job.get("started_at") is None
            and "conclusion" in job
            and job.get("conclusion") is None
            and job.get("status") in queued
            for job in jobs
        )
        and len({job["id"] for job in jobs}) == len(jobs)
    )


class ObservationSkipReads:
    """Share registration and exact caller reads only within one detail visit."""

    def __init__(self, api: core.GitHub, branch: str) -> None:
        self.api = api
        self.branch = branch
        self.workflow: dict[str, Any] | None = None
        self.ancestry: dict[str, bool] = {}
        self.callers: dict[str, bytes | None] = {}

    def registration(self) -> dict[str, Any]:
        self.api.check_deadline()
        if self.workflow is None:
            self.workflow = self.api.get("actions/workflows/dependency-eligibility.yml")
        return self.workflow

    def ancestor(self, head: str) -> bool:
        self.api.check_deadline()
        if head not in self.ancestry:
            value = self.api.get(f"compare/{head}...{quote(self.branch, safe='')}")
            self.ancestry[head] = value.get("status") in ("ahead", "identical")
        return self.ancestry[head]

    def caller(self, head: str) -> bytes | None:
        self.api.check_deadline()
        if head not in self.callers:
            self.callers[head] = core.file_bytes(self.api, core.WORKFLOW_PATH, head)
        return self.callers[head]


def skipped_service(
    api: core.GitHub,
    run: dict[str, Any],
    implementation: str,
    branch: str,
    *,
    reads: ObservationSkipReads | None = None,
) -> bool:
    """Prove the exact guarded outer call never dispatched; this is no receipt."""
    if (
        api.repository not in core.REPOSITORIES
        or type(run.get("id")) is not int
        or run["id"] < 1
        or type(run.get("run_attempt")) is not int
        or run["run_attempt"] != 1
        or run.get("status") != "completed"
        or run.get("conclusion") != "skipped"
        or not isinstance(run.get("repository"), dict)
        or run["repository"].get("full_name") != api.repository
        or not isinstance(run.get("event"), str)
        or run["event"] not in core.ALLOWED_EVENTS
        or run.get("path") != core.WORKFLOW_PATH
        or run.get("head_branch") != branch
        or run.get("name") != "Dependency eligibility service"
        or run.get("referenced_workflows")
        != [{"path": f"{core.SHARED_WORKFLOW_PATH}@{implementation}", "sha": implementation}]
    ):
        return False
    head = core.revision(run.get("head_sha"))
    core.revision(implementation)
    reads = reads if reads is not None else ObservationSkipReads(api, branch)
    workflow = reads.registration()
    if (
        type(run.get("workflow_id")) is not int
        or run["workflow_id"] < 1
        or type(workflow.get("id")) is not int
        or workflow["id"] != run["workflow_id"]
        or workflow.get("path") != core.WORKFLOW_PATH
        or workflow.get("name") != run["name"]
    ):
        return False
    if not reads.ancestor(head):
        return False
    raw_caller = reads.caller(head)
    if raw_caller is None:
        return False
    expected = (
        "  eligibility:\n    name: Trusted dependency metadata\n    if: >-\n"
        "      github.event_name == 'schedule' || (github.event_name == 'workflow_run' && "
        "(github.event.workflow_run.event == 'pull_request' || "
        "github.event.workflow_run.event == 'merge_group'))\n"
        "    permissions:\n      actions: write\n      checks: read\n      contents: read\n"
        "      pull-requests: write\n      statuses: write\n"
        f"    uses: {core.SHARED_WORKFLOW_PATH}@{implementation} # automation-v1 interface v1\n"
        f"    with:\n      automation-sha: {implementation}\n"
    )
    if job_blocks(raw_caller) != {"eligibility": expected}:
        return False
    listing = api.get(f"actions/runs/{run['id']}/attempts/1/jobs?per_page=100")
    jobs = listing.get("jobs")
    if type(listing.get("total_count")) is not int or listing["total_count"] != 1:
        return False
    if not isinstance(jobs, list) or len(jobs) != 1 or not isinstance(jobs[0], dict):
        return False
    job = jobs[0]
    if (
        type(job.get("id")) is not int
        or job["id"] < 1
        or type(job.get("run_id")) is not int
        or job["run_id"] != run["id"]
        or type(job.get("run_attempt")) is not int
        or job["run_attempt"] != 1
        or job.get("name") != "Trusted dependency metadata"
        or job.get("workflow_name") != run["name"]
        or job.get("head_sha") != head
        or job.get("head_branch") != branch
        or job.get("status") != "completed"
        or job.get("conclusion") != "skipped"
        or job.get("steps") != []
        or job.get("labels") != []
        or not {"runner_id", "runner_name", "runner_group_id", "runner_group_name"} <= job.keys()
        or any(value is not None for key, value in job.items() if key.startswith("runner_"))
    ):
        return False
    for mapping, fields in (
        (run, ("created_at", "updated_at", "run_started_at")),
        (job, ("started_at", "completed_at")),
    ):
        for field in fields:
            if field not in mapping or (
                mapping[field] is not None and not isinstance(mapping[field], str)
            ):
                return False
            if mapping[field] is not None:
                core.utc(mapping[field])
    artifacts = api.get(f"actions/runs/{run['id']}/artifacts?per_page=100")
    return (
        type(artifacts.get("total_count")) is int
        and artifacts["total_count"] == 0
        and artifacts.get("artifacts") == []
    )


def immutable_service_source(run: dict[str, Any]) -> str:
    references = run.get("referenced_workflows")
    if (
        not isinstance(references, list)
        or len(references) > 30
        or not all(
            isinstance(item, dict)
            and isinstance(item.get("path"), str)
            and isinstance(item.get("sha"), str)
            for item in references
        )
    ):
        raise RecoveryRefused("service history immutable reference metadata is malformed")
    source = core.service_revision(run)
    if source is None:
        raise RecoveryRefused("service history has unknown immutable implementation")
    return source


def checkpoint_payload(
    api: core.GitHub,
    run: dict[str, Any],
    implementation: str,
    branch: str,
    floor: datetime,
    now: datetime,
    *,
    expected_digest: str | None = None,
) -> dict[str, Any]:
    if immutable_service_source(run) != implementation or not core.trusted_run(
        api, run, implementation, branch
    ):
        raise RecoveryRefused(
            "service history has no completed-success same-C checkpoint authority"
        )
    identifier, attempt = run.get("id"), run.get("run_attempt")
    if type(identifier) is not int or identifier < 1 or type(attempt) is not int or attempt < 1:
        raise RecoveryRefused("checkpoint run/attempt identity is malformed")
    created = core.utc(run.get("created_at"))
    payload = validate_state(
        core.run_artifact(
            api,
            identifier,
            require_explicit_live_artifact=True,
            expected_digest=expected_digest,
            require_digest=True,
            accounting_owner_run=run,
        ),
        repository=api.repository,
        run_id=identifier,
        implementation=implementation,
        now=now,
    )
    frontier = payload.get("recovery_frontier")
    if (
        attempt != 1
        or payload.get("run_attempt") != attempt
        or not isinstance(frontier, dict)
        or frontier.get("protocol") != 1
        or frontier.get("floor") != floor.isoformat()
        or frontier.get("service_created_at") != created.isoformat()
        or type(frontier.get("authority")) is not bool
        or created < floor
    ):
        raise RecoveryRefused("checkpoint artifact does not bind its exact server attempt/floor")
    return payload


def merge_budgets(selected: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """Union only conservative observations/budgets; reports remain one exact receipt."""
    result = deepcopy(selected)
    reruns = result.setdefault("reruns", {})
    subjects = result.setdefault("ordinary_subjects", {})
    recoveries = result.setdefault("recoveries", {})
    first_seen = result["dependency_state"]["first_seen"]
    for payload in evidence:
        for head, identifier in payload.get("reruns", {}).items():
            if head in reruns and reruns[head] != identifier:
                raise RecoveryRefused("same-C history has conflicting normal retry budgets")
            reruns[head] = identifier
        for subject, identifier in payload.get("ordinary_subjects", {}).items():
            if subject in subjects and subjects[subject] != identifier:
                raise RecoveryRefused("history has conflicting ordinary retry aliases")
            subjects[subject] = identifier
        for key, entry in payload.get("recoveries", {}).items():
            existing = recoveries.get(key)
            if existing is not None:
                bindings = (
                    "original_run_id",
                    "original_attempt",
                    "pull_request",
                    "source_head_sha",
                    "authority",
                    "hinted_candidate_sha",
                    "hinted_base_sha",
                    "kind",
                    "merge_base_sha",
                    "transition_fingerprint",
                    "original_identity_sha256",
                )
                if any(existing.get(name) != entry.get(name) for name in bindings):
                    raise RecoveryRefused(
                        "same-C history has conflicting original recovery bindings"
                    )
                if existing["phase"] != "prepared":
                    continue
            recoveries[key] = deepcopy(entry)
        for key, instant in payload["dependency_state"]["first_seen"].items():
            if key not in first_seen or core.utc(instant) < core.utc(first_seen[key]):
                first_seen[key] = instant
    return result


def merge_observation_evidence(selected: dict[str, Any], other: dict[str, Any]) -> dict[str, Any]:
    """Union verified facts from observer snapshots without adopting old receipts."""
    combined = merge_budgets(selected, [other])
    inherited = other.get("recovery_frontier") or {}
    frontier = combined.get("recovery_frontier") or {}
    inherited_observer = inherited.get("accounting_observer")
    selected_observer = frontier.get("accounting_observer")
    cutover = frontier.get("cutover")
    same_record = cutover is not None and cutover == inherited.get("cutover")
    enrolled_temporary = (
        same_record
        and inherited_observer is not None
        and inherited.get("cutover_terminal") is not True
        and inherited.get("cutover_refused") is not True
        and selected_observer is not None
        and selected_observer["lineage"] == inherited_observer["lineage"]
    )
    for key in ("cutover", "predecessor_run_id", "fence", "legacy_fence"):
        if frontier.get(key) is None and inherited.get(key) is not None:
            frontier[key] = inherited[key]
    if (
        not enrolled_temporary
        and frontier.get("legacy_fence") is None
        and inherited.get("fence") not in (None, frontier.get("fence"))
    ):
        frontier["legacy_fence"] = inherited["fence"]
    for key in ("cutover_refused", "cutover_terminal"):
        if inherited.get(key) is True:
            frontier[key] = True
    pending = {
        (item["run_id"], item["run_attempt"]): item
        for state in (frontier, inherited)
        for item in state.get("pending", [])
    }
    if "pending_overflow" in inherited or "pending_overflow" in frontier:
        if "pending_overflow" in inherited:
            frontier.setdefault("pending_overflow", inherited["pending_overflow"])
        frontier["observation_gap_overflow"] = True
        inherited_gaps = set(inherited.get("observation_gaps", []))
        gaps = set(frontier.get("observation_gaps", []))
        frontier["observation_gaps"] = (sorted(inherited_gaps) + sorted(gaps - inherited_gaps))[
            : core.MAX_OBSERVATION_GAPS
        ]
        frontier["cutover_terminal"] = True
        frontier["authority"] = False
        frontier["observation_only"] = True
    if pending:
        if (
            selected_observer is not None
            or inherited_observer is not None
            or "pending_overflow" in frontier
        ):
            bound_accounting_pending(frontier, set(pending))
        else:
            frontier["pending"] = list(pending.values())
    if frontier:
        combined["recovery_frontier"] = frontier
    return combined


def retry_observation_history(
    api: core.GitHub,
    previous: dict[str, Any] | None,
    implementation: str,
    branch: str,
    now: datetime,
    history: core.ObservationHistory,
) -> dict[str, Any] | None:
    """Retry at most once after establishing that this caller has no record."""
    retry = core.ObservationHistory(prior_expected=True)
    try:
        with api.receipt_budget(deadline=api.deadline - 180):
            reread = core.previous_state(api, implementation, branch, now, history=retry)
        if reread is not None and previous is not None:
            reread = merge_observation_evidence(reread, previous)
    except (core.EligibilityError, RecoveryRefused):
        if retry.metadata_since is not None and retry.metadata_through is not None:
            history.retain_metadata_interval(retry.metadata_since, retry.metadata_through)
        if retry.overflow:
            history.overflow = True
            history.record_gaps(set(history.gaps or []) | set(retry.gaps or []), incomplete=True)
        return previous
    if retry.metadata_since is not None and retry.metadata_through is not None:
        history.retain_metadata_interval(retry.metadata_since, retry.metadata_through)
    if retry.metadata_coverage is not None:
        history.remember_metadata_coverage(retry.metadata_coverage)
    history.writers.update(retry.writers)
    for run_id in retry.gaps or []:
        history.completed.pop(run_id, None)
    history.completed.update(retry.completed)
    history.carried_gaps.update(retry.carried_gaps)
    history.deferred_successes = retry.deferred_successes
    missing = set(history.gaps or []) - retry.verified
    history.verified.update(retry.verified)
    history.retained_gaps = (history.retained_gaps | retry.retained_gaps) - history.verified
    history.overflow |= retry.overflow
    history.record_gaps(
        missing | set(retry.gaps or []), incomplete=bool(missing) or retry.gaps is not None
    )
    history.unidentified_gap = retry.unidentified_gap
    history.unavailable = retry.unavailable
    return reread if reread is not None else previous


def ordinary_subject(number: int, source_head: str) -> str:
    return hashlib.sha256(f"{number}:{source_head}".encode()).hexdigest()


def spent_ordinary(previous: dict[str, Any] | None, run_id: int, candidate: core.Candidate) -> bool:
    if previous is None:
        return False
    reruns = previous.get("reruns", {})
    return (
        run_id in reruns.values()
        or candidate.head in reruns
        or ordinary_subject(candidate.number, candidate.source_head)
        in previous.get("ordinary_subjects", {})
    )


def spent_reservation(
    reservations: dict[str, Any], run_id: int, candidate: core.Candidate, *, label: bool = False
) -> bool:
    for entry in reservations.values():
        if entry["phase"] == "prepared":
            continue
        if (
            entry["original_run_id"] == run_id
            or entry.get("hinted_candidate_sha") == candidate.head
            or (
                entry.get("pull_request") in (None, candidate.number)
                and entry.get("source_head_sha") == candidate.source_head
            )
        ):
            return True
        if (
            label
            and entry["kind"] in ("handoff", "native-legacy-handoff")
            and entry.get("pull_request") in (None, candidate.number)
        ):
            return True
    return False


def history_inventory(api: core.GitHub, lower: datetime) -> dict[str, Any]:
    return api.get(
        "actions/workflows/dependency-eligibility.yml/runs?per_page=100&created="
        + quote(">=" + lower.isoformat(), safe="")
    )


def complete_history_rows(listing: dict[str, Any]) -> list[dict[str, Any]]:
    runs = listing.get("workflow_runs")
    if (
        not isinstance(runs, list)
        or len(runs) > 100
        or type(listing.get("total_count")) is not int
        or listing.get("total_count") != len(runs)
        or not all(isinstance(run, dict) for run in runs)
    ):
        raise RecoveryRefused(
            "service checkpoint history is incomplete; effect budget is suspended"
        )
    return runs


def history_ids(api: core.GitHub, lower: datetime) -> list[int]:
    identifiers = [run.get("id") for run in complete_history_rows(history_inventory(api, lower))]
    if any(type(identifier) is not int or identifier < 1 for identifier in identifiers) or len(
        set(identifiers)
    ) != len(identifiers):
        raise RecoveryRefused("service checkpoint history has ambiguous run identities")
    return cast(list[int], identifiers)


def history_runs(api: core.GitHub, lower: datetime) -> list[dict[str, Any]]:
    identifiers = history_ids(api, lower)
    result = [api.get(f"actions/runs/{identifier}") for identifier in identifiers]
    if any(
        type(run.get("id")) is not int or run["id"] != identifier
        for run, identifier in zip(result, identifiers, strict=True)
    ):
        raise RecoveryRefused("service history response changed an exact run identity")
    return result


def service_context(
    api: core.GitHub,
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    implementation: str,
    branch: str,
    now: datetime,
    *,
    observe_without_record: bool = True,
    observations: core.ObservationHistory | None = None,
) -> ServiceContext:
    """Advance a bounded same-C checkpoint, preserving every uncertainty and budget."""
    from . import retry_selection

    policy = retry_selection.source_policy(api.repository)
    accounted_source = policy is not retry_selection.ProducerPolicy.LEGACY
    identifier, attempt = current["id"], current["run_attempt"]
    created = core.utc(current.get("created_at"))
    floor: datetime | None = None
    fence: str | None = None
    checkpoint: dict[str, Any] | None = None
    selected = previous
    evidence: list[dict[str, Any]] = []
    candidates: list[tuple[dict[str, Any], dict[str, Any]]] = []
    pending: list[dict[str, int]] = []
    cutover_refused = False
    prior = (previous or {}).get("recovery_frontier") or {}
    try:
        if type(identifier) is not int or identifier < 1 or type(attempt) is not int or attempt < 1:
            raise RecoveryRefused("current service run/attempt identity is malformed")
        floor = effect_floor(api, implementation)
        from . import retry_cutover

        cutover = retry_cutover.load(api, current, branch)
        if cutover is not None:
            cutover_refused = True
            reconcile = retry_selection.select if accounted_source else retry_cutover.context
            return reconcile(
                api,
                current,
                previous,
                implementation,
                branch,
                now,
                floor,
                cutover,
                observations=observations,
            )
        if observations is not None and observations.unavailable is not None:
            selected = previous = retry_observation_history(
                api, previous, implementation, branch, now, observations
            )
            prior = (previous or {}).get("recovery_frontier") or {}
        if accounted_source and observations is None:
            observations = core.ObservationHistory()
        if (observe_without_record or accounted_source) and observations is not None:
            context = observation_context(
                api, current, previous, implementation, branch, created, floor, now, observations
            )
            return retry_selection.disabled(context, policy) if accounted_source else context
        if previous is not None:
            evidence.append(previous)
            if previous.get("observations_migrated"):
                fence = (
                    "service history crosses a source revision; retry budget needs reconciliation"
                )
        lower = floor
        if previous is not None and previous.get("implementation_revision") == implementation:
            anchor_id = previous["run_id"]
            prior_frontier = previous.get("recovery_frontier", {})
            if prior_frontier.get("authority") is False:
                anchor_id = prior_frontier.get("predecessor_run_id")
            if anchor_id is not None:
                anchor = api.get(f"actions/runs/{anchor_id}")
                if anchor.get("id") != anchor_id:
                    raise RecoveryRefused(
                        "checkpoint predecessor response changed its exact run ID"
                    )
                anchor_state = checkpoint_payload(api, anchor, implementation, branch, floor, now)
                if not anchor_state["recovery_frontier"]["authority"]:
                    raise RecoveryRefused("selected predecessor is not checkpoint authority")
                lower = core.utc(anchor["created_at"])
                candidates.append((anchor, anchor_state))
                evidence.append(anchor_state)
        window = history_runs(api, lower)
        if created >= lower and not any(run.get("id") == identifier for run in window):
            raise RecoveryRefused("service history omits the independently known current execution")
        for run in window:
            if run.get("id") == identifier and run.get("run_attempt") == attempt:
                continue
            if (
                not isinstance(run.get("repository"), dict)
                or run["repository"].get("full_name") != api.repository
                or run.get("path") != core.WORKFLOW_PATH
                or run.get("head_branch") != branch
            ):
                raise RecoveryRefused("service history has unsupported caller provenance")
            source = immutable_service_source(run)
            if source != implementation:
                fence = (
                    "service history crosses a source revision; retry budget needs reconciliation"
                )
                continue
            if core.utc(run.get("created_at")) < lower:
                raise RecoveryRefused("service history escaped its exact checkpoint time window")
            if run.get("run_attempt") != 1:
                fence = "prior same-C service attempts are ambiguous; effect budget is suspended"
                continue
            if run.get("status") != "completed":
                if not unstarted_service(api, run):
                    pending.append({"run_id": run["id"], "run_attempt": run["run_attempt"]})
                continue
            if run.get("conclusion") != "success":
                if not unstarted_service(api, run) and not skipped_service(
                    api, run, implementation, branch
                ):
                    fence = (
                        "prior same-C service may have effected without terminal budget evidence"
                    )
                continue
            try:
                state = checkpoint_payload(api, run, implementation, branch, floor, now)
            except ValueError as error:
                fence = str(error)
                continue
            evidence.append(state)
            if state["recovery_frontier"].get("cutover") is not None:
                fence = "previous protected cutover record is unavailable"
                cutover_refused = True
            if state["recovery_frontier"]["authority"]:
                candidates.append((run, state))
        if candidates:
            checkpoint, selected = max(
                candidates,
                key=lambda item: (
                    core.utc(item[0]["created_at"]),
                    item[0]["id"],
                ),
            )
        if selected is None and evidence:
            selected = evidence[-1]
        if selected is not None:
            selected = merge_budgets(selected, evidence)
        for state in evidence:
            inherited = state.get("recovery_frontier", {}).get("fence")
            if inherited:
                fence = inherited
        fence = prior.get("fence") or fence
    except ValueError as error:
        fence = str(error)
        if previous is not None:
            selected = previous
    if checkpoint is None and fence is None:
        # A new source or missing history cannot prove that earlier writers
        # left the allowance unused. Keep evaluating metadata under the fence.
        fence = "no authenticated continuing retry budget; history needs reconciliation"
    if attempt != 1:
        fence = "current service rerun has unresolved prior attempts; effect budget is suspended"
    ordered = all(
        core.utc(run["created_at"]) <= created and run["id"] < identifier for run, _ in candidates
    )
    active = floor is not None and created >= floor
    incomplete = observations is not None and observations.gaps is not None
    if observations is not None or prior.get("cutover") is not None:
        known_pending = {(item["run_id"], item["run_attempt"]): item for item in pending}
        known_pending.update(
            ((item["run_id"], item["run_attempt"]), item) for item in prior.get("pending", [])
        )
        pending = list(known_pending.values())
    authority = active and ordered and not pending and not incomplete
    frontier = {
        "protocol": 1,
        "floor": None if floor is None else floor.isoformat(),
        "service_created_at": created.isoformat(),
        "authority": authority and not observe_without_record,
        "fence": fence,
        "pending": pending,
        "predecessor_run_id": None if checkpoint is None else checkpoint["id"],
        "observation_only": observe_without_record
        or not (authority and fence is None and attempt == 1),
        "cutover_refused": cutover_refused
        or bool((previous or {}).get("recovery_frontier", {}).get("cutover_refused")),
    }
    if observations is not None:
        observations.write_gaps(frontier)
    legacy_fence = prior.get("legacy_fence")
    if legacy_fence is None and prior.get("fence") != fence:
        legacy_fence = prior.get("fence")
    if legacy_fence is not None:
        frontier["legacy_fence"] = legacy_fence
    if prior.get("cutover") is not None:
        # A failed record lookup or a changed protected caller can occur before
        # cutover reconciliation starts. Preserve its last anchor and disputes.
        frontier["cutover"] = prior["cutover"]
        frontier["cutover_terminal"] = prior.get("cutover_terminal") is True
        frontier["authority"] = authority = False
        frontier["observation_only"] = True
        frontier["predecessor_run_id"] = prior.get("predecessor_run_id")
        frontier["fence"] = fence = fence or "protected cutover could not be reconciled"
    if not ordered:
        frontier["refusal"] = (
            "an independently verified newer checkpoint forbids this older execution"
        )
    elif not active:
        frontier["refusal"] = "current service predates the immutable C effect floor"
    context = ServiceContext(
        selected,
        frontier,
        created,
        identifier,
        attempt,
        not accounted_source
        and not observe_without_record
        and (active and ordered and fence is None and attempt == 1 and not incomplete),
        not accounted_source
        and not observe_without_record
        and (authority and fence is None and attempt == 1),
        checkpoint,
    )
    return retry_selection.disabled(context, policy) if accounted_source else context


def observation_row_agreement(row: dict[str, Any], run: dict[str, Any]) -> bool | None:
    """Distinguish a match, a conflict, and missing or malformed evidence."""
    fields = {
        "id": (int,),
        "run_number": (int,),
        "workflow_id": (int,),
        "run_attempt": (int,),
        "head_sha": (str,),
        "event": (str,),
        "path": (str,),
        "head_branch": (str,),
        "status": (str,),
        "conclusion": (str, type(None)),
    }
    complete = True
    for key, types in fields.items():
        if any(key not in item or type(item[key]) not in types for item in (row, run)):
            complete = False
        elif row[key] != run[key]:
            return False
    try:
        if core.utc(row.get("created_at")) != core.utc(run.get("created_at")):
            return False
    except core.EligibilityError:
        return None
    return True if complete else None


def observation_sequence_covers(
    listing: dict[str, Any],
    current: dict[str, Any],
    lower: datetime,
    writers: dict[int, dict[str, Any]],
    *,
    initial: bool,
) -> bool:
    """An exact inclusive range in the registered workflow's provider ordinals."""
    workflow, number = current.get("workflow_id"), current.get("run_number")
    if (
        type(workflow) is not int
        or workflow < 1
        or type(number) is not int
        or number < 1
        or current.get("status") != "in_progress"
        or "conclusion" not in current
        or current["conclusion"] is not None
    ):
        return False
    try:
        rows = complete_history_rows(listing)
        ordinals: set[int] = set()
        by_id: dict[int, dict[str, Any]] = {}
        for row in rows:
            identifier, ordinal = row.get("id"), row.get("run_number")
            if (
                type(identifier) is not int
                or identifier < 1
                or identifier in by_id
                or type(ordinal) is not int
                or ordinal < 1
                or ordinal in ordinals
                or type(row.get("workflow_id")) is not int
                or row["workflow_id"] != workflow
                or core.utc(row.get("created_at")) < lower
            ):
                return False
            ordinals.add(ordinal)
            by_id[identifier] = row
        if not ordinals or max(ordinals) - min(ordinals) + 1 != len(rows):
            return False
        end = core.utc(current["created_at"])
        known = [run for run in writers.values() if lower <= core.utc(run["created_at"]) <= end]
        if any(
            type(run.get("workflow_id")) is not int or run["workflow_id"] != workflow
            for run in known
        ):
            return False
        anchors = [run for run in known if core.utc(run["created_at"]) == lower]
        if not anchors and min(ordinals) == 1:
            # A positively identified first writer can cover a retained floor
            # that predates this registration. An unanchored later row cannot.
            anchors = [run for run in known if run.get("run_number") == 1]
        if not anchors and not (initial and number == 1 and end == lower):
            return False
        # Confirm both edges and any intervening writer already authenticated,
        # including writers that used another pin.
        for run in [current, *known]:
            row = by_id.get(run["id"])
            if row is None or observation_row_agreement(row, run) is not True:
                return False
        return True
    except (core.EligibilityError, RecoveryRefused):
        return False


_NATIVE_OBSERVATION_PATH = "automation/data/retry-native-observations.json"
_NATIVE_APPROVAL_PATH = "automation/data/retry-native-approval.json"
_NATIVE_EPOCH_PATH = "automation/data/retry-prefix-epoch.json"
NATIVE_RETAINED_POLICY_PATH = ".github/dependency-native-retained-policy.json"
_NATIVE_OBSERVATION_ANCHOR = "7b6f78d46f4867ac19ba71e6b53f38b80759fff5d6360291d982f3e536312be6"
_NATIVE_OBSERVATION_RUNS = "actions/workflows/dependency-eligibility.yml/runs"
_NATIVE_REPOSITORY_ID = 1318220645
_NATIVE_WORKFLOW_ID = 406525455
_MAX_OBSERVATION_BOOTSTRAP_SUCCESSES = 4
_MAX_OBSERVATION_SOURCE_DEPTH = 10
_MAX_OBSERVATION_DEFERRED = 2


def _observation_run(run: dict[str, Any], branch: str) -> None:
    for key in ("repository", "head_repository"):
        repo = run.get(key)
        if (
            not isinstance(repo, dict)
            or type(repo.get("id")) is not int
            or repo["id"] != _NATIVE_REPOSITORY_ID
            or repo.get("full_name") != core.PRODUCER_REPOSITORY
        ):
            raise RecoveryRefused("native observation run has a different repository owner")
    source = core.service_revision(run)
    if (
        any(type(run.get(k)) is not int or run[k] < 1 for k in ("id", "run_number"))
        or type(run.get("run_attempt")) is not int
        or run["run_attempt"] != 1
        or type(run.get("workflow_id")) is not int
        or run["workflow_id"] != _NATIVE_WORKFLOW_ID
        or run.get("head_branch") != branch
        or run.get("path") != core.WORKFLOW_PATH
        or run.get("event") not in ("schedule", "workflow_run")
        or source is None
        or run.get("referenced_workflows")
        != [{"path": f"{core.SHARED_WORKFLOW_PATH}@{source}", "sha": source}]
        or not isinstance(run.get("status"), str)
        or "conclusion" not in run
        or (run["conclusion"] is not None and not isinstance(run["conclusion"], str))
    ):
        raise RecoveryRefused("native observation run has no exact registered attempt")
    core.revision(run.get("head_sha"))
    core.utc(run.get("created_at"))


def _signed_service_tree(api: core.GitHub, caller: str) -> tuple[dict[str, Any], dict[str, Any]]:
    commit = api.get(f"git/commits/{caller}")
    verification, pointer = commit.get("verification"), commit.get("tree")
    committer = commit.get("committer")
    if (
        commit.get("sha") != caller
        or not isinstance(verification, dict)
        or verification.get("verified") is not True
        or verification.get("reason") != "valid"
        or not isinstance(pointer, dict)
        or not isinstance(committer, dict)
    ):
        raise RecoveryRefused("native observation root is outside exact signed caller source")
    tree_id = core.revision(pointer.get("sha"))
    tree = api.get(f"git/trees/{tree_id}?recursive=1")
    if tree.get("sha") != tree_id:
        raise RecoveryRefused("native observation root tree identity changed")
    return commit, tree


def _observation_tree(
    api: core.GitHub,
    caller: str,
    expected: dict[str, str],
    *,
    before_root: bool = False,
    modes: dict[str, str] | None = None,
) -> tuple[datetime, str | None]:
    from .retry_cutover import PATH as CUTOVER_PATH

    commit, tree = _signed_service_tree(api, caller)
    if modes is None:
        modes = {}
    entries = _inventory_from_tree(tree, modes)
    forbidden = {CUTOVER_PATH}
    if before_root:
        forbidden.update(
            (
                _NATIVE_OBSERVATION_PATH,
                _NATIVE_APPROVAL_PATH,
                _NATIVE_EPOCH_PATH,
                "automation/data/retry-native-policy.json",
                NATIVE_RETAINED_POLICY_PATH,
                ".github/dependency-native-retained-policy.staged.json",
                ".github/dependency-retry-accounting.json",
            )
        )
    if any(entry["path"] in forbidden for entry in tree["tree"]) or any(
        modes.get(path) != "100644" or entries.get(path) != blob for path, blob in expected.items()
    ):
        raise RecoveryRefused("native observation source or an activation root changed")
    parents = commit.get("parents")
    first = None
    if parents is not None:
        if (
            not isinstance(parents, list)
            or not 1 <= len(parents) <= 2
            or not all(isinstance(parent, dict) for parent in parents)
        ):
            raise RecoveryRefused("native observation signed first-parent identity is malformed")
        identities = [core.revision(parent.get("sha")) for parent in parents]
        if len(set(identities)) != len(identities) or caller in identities:
            raise RecoveryRefused("native observation signed first-parent identity repeats")
        first = identities[0]
    return core.utc(commit["committer"].get("date")), first


def _observation_merge_time(api: core.GitHub, introduction: str) -> datetime:
    """Authenticate when the exact signed first rooted source landed on main."""
    associated = api.items(f"commits/{introduction}/pulls?per_page=100")
    if len(associated) != 1:
        raise RecoveryRefused("native observation introduction has no unique merged pull request")
    summary = associated[0]
    number = summary.get("number")
    if type(number) is not int or number < 1:
        raise RecoveryRefused("native observation introduction pull request identity is invalid")
    exact = api.get(f"pulls/{number}")
    if exact.get("merged") is not True:
        raise RecoveryRefused("native observation introduction pull request is not merged")
    for row in (summary, exact):
        base = row.get("base")
        repo = base.get("repo") if isinstance(base, dict) else None
        if (
            type(row.get("number")) is not int
            or row["number"] != number
            or row.get("state") != "closed"
            or row.get("merge_commit_sha") != introduction
            or not isinstance(base, dict)
            or base.get("ref") != "main"
            or not isinstance(repo, dict)
            or type(repo.get("id")) is not int
            or repo["id"] != _NATIVE_REPOSITORY_ID
            or repo.get("full_name") != core.PRODUCER_REPOSITORY
        ):
            raise RecoveryRefused("native observation introduction pull request changed identity")
    landed = core.utc(exact.get("merged_at"))
    if core.utc(summary.get("merged_at")) != landed:
        raise RecoveryRefused("native observation introduction landing time changed")
    return landed


def _observation_introduction(
    api: core.GitHub,
    caller: str,
    rehearsal: str,
    signed: tuple[datetime, str | None],
    objects: dict[str, str],
) -> tuple[datetime, set[str]]:
    """Prove the first protected introduction at the direct child of inactive F."""
    if caller == rehearsal:
        raise RecoveryRefused("native observation root cannot name its own publisher")
    visited = {caller}
    introduced = caller
    signed_at, parent = signed
    for _ in range(_MAX_OBSERVATION_SOURCE_DEPTH):
        if parent == rehearsal:
            floor, _ = _observation_tree(
                api, rehearsal, {core.WORKFLOW_PATH: objects[core.WORKFLOW_PATH]}, before_root=True
            )
            adopted = _observation_merge_time(api, introduced)
            if not floor <= signed_at <= adopted:
                raise RecoveryRefused("native observation signed activation chronology changed")
            return adopted, visited
        if parent is None or parent in visited:
            break
        introduced = parent
        visited.add(introduced)
        older, parent = _observation_tree(api, introduced, objects)
        if older > signed_at:
            raise RecoveryRefused("native observation signed activation chronology changed")
        signed_at = older
    raise RecoveryRefused(
        "native observation root is outside the bounded signed rehearsal ancestry"
    )


def _complete_observation_frontier(state: dict[str, Any]) -> dict[str, Any]:
    frontier = state.get("recovery_frontier")
    if (
        not isinstance(frontier, dict)
        or frontier.get("authority") is not False
        or frontier.get("observation_only") is not True
        or any(
            key in frontier
            for key in (
                "pending_overflow",
                "observation_gap_overflow",
                "observation_metadata_since",
                "cutover",
                "accounting_observer",
            )
        )
        or frontier.get("cutover_refused") is True
        or frontier.get("observation_gaps") == []
    ):
        raise RecoveryRefused("native observation checkpoint has unidentified history")
    return frontier


def assert_observation_carry(earlier: dict[str, Any], later: dict[str, Any]) -> None:
    """Check that the newer observation has preserved known age and exact denials."""
    old, new = _complete_observation_frontier(earlier), _complete_observation_frontier(later)
    if (
        core.utc(new["service_created_at"]) < core.utc(old["service_created_at"])
        or core.utc(later["observed_at"]) < core.utc(earlier["observed_at"])
        or not set(old.get("observation_gaps", [])) <= set(new.get("observation_gaps", []))
        or any(item not in new.get("pending", []) for item in old.get("pending", []))
    ):
        raise RecoveryRefused("native observation checkpoint lost earlier writer custody")
    for field in ("fence", "legacy_fence"):
        old_fence = old.get(field)
        if old_fence is not None and old_fence not in (new.get("fence"), new.get("legacy_fence")):
            raise RecoveryRefused("native observation checkpoint dropped an inherited fence")
    for field in ("reruns", "ordinary_subjects", "recoveries"):
        if any(later.get(field, {}).get(k) != item for k, item in earlier.get(field, {}).items()):
            raise RecoveryRefused(
                "native observation checkpoint lost an earlier effect restriction"
            )
    ages = later["dependency_state"]["first_seen"]
    for key, instant in earlier["dependency_state"]["first_seen"].items():
        if key not in ages or core.utc(ages[key]) != core.utc(instant):
            raise RecoveryRefused("native observation checkpoint changed an earlier first-seen age")


def _native_observation_root(
    data: bytes, now: datetime, implementation: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    import base64

    if len(data) > 32_768:
        raise RecoveryRefused("native observation root exceeds its bounded record size")
    try:
        root = json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as error:
        raise RecoveryRefused("native observation root is malformed") from error
    if (
        not isinstance(root, dict)
        or root.keys()
        != {"schema", "reader", "approval", "epoch", "workflow", "custody", "anchor", "checkpoint"}
        or root["schema"] != "boxferry.native-observations.v1"
        or root["reader"] != implementation
        or not isinstance(root["custody"], str)
        or not re.fullmatch(r"[a-f0-9]{64}", root["custody"])
        or not isinstance(root["anchor"], str)
    ):
        raise RecoveryRefused("native observation root has no exact protected custody")
    try:
        raw = base64.b64decode(root["anchor"], validate=True)
    except ValueError as error:
        raise RecoveryRefused("native observation anchor has malformed bytes") from error
    if hashlib.sha256(raw).hexdigest() != _NATIVE_OBSERVATION_ANCHOR:
        raise RecoveryRefused("native observation anchor changed the inherited 1769 state")
    held = validate_state(
        json.loads(raw),
        repository=core.PRODUCER_REPOSITORY,
        run_id=50590256585,
        implementation="ef1554bedf673b56e395b88a4876c0437cf9d0d6",
        now=now,
    )
    checkpoint = root["checkpoint"]
    minimal = {"run", "ordinal", "caller", "reader", "archive"}
    timed = minimal | {"attempt_digest", "observed_at", "acquired_at", "reviewed_at"}
    if (
        not isinstance(checkpoint, dict)
        or checkpoint.keys() not in (minimal, timed, timed | {"publisher_digest"})
        or type(checkpoint["run"]) is not int
        or checkpoint["run"] <= held["run_id"]
        or type(checkpoint["ordinal"]) is not int
        or checkpoint["ordinal"] <= 1769
        or not isinstance(checkpoint["archive"], str)
        or not re.fullmatch(r"[a-f0-9]{64}", checkpoint["archive"])
    ):
        raise RecoveryRefused("native observation root lacks a distinct later reviewed checkpoint")
    for field in ("caller", "reader"):
        core.revision(checkpoint[field])
    if "attempt_digest" in checkpoint:
        for field in ("attempt_digest", "publisher_digest"):
            if field in checkpoint and (
                type(checkpoint[field]) is not str
                or not re.fullmatch(r"[a-f0-9]{64}", checkpoint[field])
            ):
                raise RecoveryRefused("native observation checkpoint has no exact publisher digest")
        for field in ("observed_at", "acquired_at", "reviewed_at"):
            stamp = checkpoint[field]
            if not isinstance(stamp, str) or stamp != core.utc(stamp).isoformat().replace(
                "+00:00", "Z"
            ):
                raise RecoveryRefused("native observation checkpoint has noncanonical custody time")
    return root, held


def _observation_window(
    api: core.GitHub,
    prior: dict[str, Any],
    current: dict[str, Any],
    branch: str,
    *,
    reviewed_publisher: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    lower, through = core.utc(prior["created_at"]), core.utc(current["created_at"])
    first, last = prior["run_number"], current["run_number"]
    if not 0 < last - first < 100 or lower > through or prior["id"] >= current["id"]:
        raise RecoveryRefused("native observation checkpoint chronology is unsupported")
    listing = history_inventory(api, lower)
    if not observation_sequence_covers(
        listing, current, lower, {prior["id"]: prior}, initial=False
    ):
        raise RecoveryRefused("native observation continuation has an incomplete writer interval")
    recent: list[dict[str, Any]] = []
    previous_time = lower
    for row in sorted(complete_history_rows(listing), key=lambda item: item["run_number"]):
        _observation_run(row, branch)
        if reviewed_publisher is not None and row["id"] == prior["id"]:
            _require_observation_publisher(api, row, reviewed_publisher)
        created = core.utc(row["created_at"])
        if created < previous_time or (row["run_number"] < first and created != lower):
            raise RecoveryRefused("native observation continuation writer chronology changed")
        previous_time = created
        if row["run_number"] > last:
            if row["status"] not in ("queued", "pending", "requested", "waiting"):
                raise RecoveryRefused("a newer native observation writer may already have executed")
        elif first < row["run_number"] < last:
            recent.append(row)
    return recent


def _observation_completed_before(completed: datetime, cutoff: datetime) -> bool:
    # Provider timestamps at whole-second precision cannot establish order
    # inside that second, even when the persisted observation has fractions.
    if completed.microsecond == 0:
        cutoff = cutoff.replace(microsecond=0)
    return completed < cutoff


def _publisher_time(value: object, *, canonical: bool = False) -> datetime:
    if type(value) is not str or not value.endswith("Z"):
        raise RecoveryRefused("noncanonical protected timestamp")
    try:
        instant = datetime.fromisoformat(value)
    except ValueError as error:
        raise RecoveryRefused("invalid protected timestamp") from error
    if canonical and instant.isoformat().replace("+00:00", "Z") != value:
        raise RecoveryRefused("noncanonical callback witness timestamp")
    return instant


def _publisher_digest(fields: tuple[object, ...]) -> str:
    return hashlib.sha256(
        json.dumps(fields, separators=(",", ":"), sort_keys=True).encode()
    ).hexdigest()


def rehearsal_digest(row: dict[str, Any], reader: str, actors: list[int], pulls: list[int]) -> str:
    return _publisher_digest(
        (
            _NATIVE_REPOSITORY_ID,
            _NATIVE_WORKFLOW_ID,
            row["id"],
            row["run_number"],
            row["run_attempt"],
            row["check_suite_id"],
            row["path"],
            row["head_sha"],
            reader,
            row["event"],
            row["status"],
            row["conclusion"],
            row["created_at"],
            row["updated_at"],
            actors,
            pulls,
        )
    )


def rehearsal_attempt(row: dict[str, Any], api: core.GitHub, reader: str) -> str:
    from .admission_job import check_receipt_publisher_origin

    try:
        check_receipt_publisher_origin(api, row)
    except core.EligibilityError as error:
        raise RecoveryRefused(
            "preactivation writer lacks the exact publisher registration"
        ) from error
    refs = row.get("referenced_workflows")
    if (
        row["run_attempt"] != 1
        or type(refs) is not list
        or len(refs) != 1
        or core.service_revision(row) != reader
        or row.get("status") != "completed"
        or row.get("conclusion") not in ("success", "failure", "cancelled", "skipped")
        or _publisher_time(row.get("created_at")) > _publisher_time(row.get("updated_at"))
    ):
        raise RecoveryRefused("preactivation writer does not match the closed rehearsal source")
    pulls = row.get("pull_requests")
    if (
        type(pulls) is not list
        or not all(
            type(pr) is dict and type(pr.get("number")) is int and 0 < pr["number"] < 10**20
            for pr in pulls
        )
        or len({pr["number"] for pr in pulls}) != len(pulls)
    ):
        raise RecoveryRefused("preactivation writer PR associations are missing or ambiguous")
    actors = []
    for field in ("actor", "triggering_actor"):
        actor = row.get(field)
        if type(actor) is not dict:
            raise RecoveryRefused("preactivation writer actor is unknown")
        identifier = actor.get("id")
        if type(identifier) is not int or not 0 < identifier < 10**20:
            raise RecoveryRefused("noncanonical provider identity")
        actors.append(identifier)
    return rehearsal_digest(row, reader, actors, sorted(pr["number"] for pr in pulls))


def checkpoint_publisher(row: dict[str, Any], api: core.GitHub, reader: str) -> tuple[str, str]:
    from .admission_job import PUBLISHER_FIELDS

    attempt_digest = rehearsal_attempt(row, api, reader)
    if (
        not all(key in row for key in PUBLISHER_FIELDS)
        or not _publisher_time(row["created_at"], canonical=True)
        <= _publisher_time(row["run_started_at"], canonical=True)
        <= _publisher_time(row["updated_at"], canonical=True)
        or row["conclusion"] != "success"
    ):
        raise RecoveryRefused("exact checkpoint publisher metadata is incomplete or unordered")
    return attempt_digest, _publisher_digest(tuple(row[key] for key in PUBLISHER_FIELDS))


def _require_observation_publisher(
    api: core.GitHub, run: dict[str, Any], reviewed: dict[str, Any]
) -> None:
    try:
        if "publisher_digest" in reviewed:
            identity = checkpoint_publisher(run, api, reviewed["reader"])
            matches = identity == (reviewed["attempt_digest"], reviewed["publisher_digest"])
        else:
            matches = rehearsal_attempt(run, api, reviewed["reader"]) == reviewed["attempt_digest"]
    except RecoveryRefused as error:
        raise RecoveryRefused(
            "native observation protected checkpoint publisher invalid"
        ) from error
    if not matches:
        raise RecoveryRefused("native observation protected checkpoint publisher changed")


def _open_observation_checkpoint(
    api: core.GitHub,
    run: dict[str, Any],
    implementation: str,
    branch: str,
    now: datetime,
    through: datetime,
    digest: str | None = None,
    *,
    verified_head: bool = False,
    reviewed_publisher: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from .admission_job import PUBLISHER_FIELDS

    _observation_run(run, branch)
    identifier = run["id"]
    source = core.service_revision(run)
    assert source is not None
    exact = api.get(f"actions/runs/{identifier}/attempts/1")
    _observation_run(exact, branch)
    completed = core.utc(run.get("updated_at"))
    if (
        tuple(exact.get(key) for key in PUBLISHER_FIELDS)
        != tuple(run.get(key) for key in PUBLISHER_FIELDS)
        or observation_row_agreement(exact, run) is not True
        or not core.trusted_run(
            api,
            run,
            implementation,
            branch,
            allow_ancestor_observations=True,
            verified_heads={run["head_sha"]} if verified_head else None,
        )
    ):
        raise RecoveryRefused("native observation predecessor is not the exact successful attempt")
    if reviewed_publisher is not None:
        _require_observation_publisher(api, run, reviewed_publisher)
        _require_observation_publisher(api, exact, reviewed_publisher)
    inventory = api.get(f"actions/runs/{identifier}/artifacts?per_page=100")
    core.complete_artifact_inventory(inventory)
    if not core.observation_archive_owner(
        run, core.state_artifact_entry(inventory, require_explicit_live_artifact=True)
    ):
        raise RecoveryRefused("native observation archive has a different provider owner")
    state = validate_state(
        core.run_artifact(
            api,
            identifier,
            inventory=inventory,
            require_explicit_live_artifact=True,
            require_digest=True,
            expected_digest=digest,
        ),
        repository=api.repository,
        run_id=identifier,
        implementation=source,
        now=now,
    )
    frontier = _complete_observation_frontier(state)
    stamp = core.utc(run["created_at"])
    if (
        state.get("run_attempt") != 1
        or core.utc(frontier["service_created_at"]) != stamp
        or not stamp <= core.utc(state["observed_at"]) <= completed
        or not _observation_completed_before(completed, through)
        or identifier in frontier.get("observation_gaps", [])
    ):
        raise RecoveryRefused("native observation archive has an unsupported attempt or chronology")
    return state


def _listed_observation(api: core.GitHub, summary: dict[str, Any], branch: str) -> dict[str, Any]:
    exact = api.get(f"actions/runs/{summary['id']}")
    _observation_run(exact, branch)
    if (exact["id"], exact["run_number"], exact["status"], exact["conclusion"]) != (
        summary["id"],
        summary["run_number"],
        "completed",
        "success",
    ):
        raise RecoveryRefused("native observation success listing changed the exact predecessor")
    return exact


def _observation_successes(
    listed: list[dict[str, Any]],
    recent: list[dict[str, Any]],
    prior: dict[str, Any],
    opened: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Reconcile both inventories with every exact successful publisher in the suffix."""
    first = (prior["run_number"], prior["id"])
    found = {
        (row["run_number"], row["id"])
        for row in recent
        if (row["status"], row["conclusion"]) == ("completed", "success")
    }
    compared = {(row["run_number"], row["id"]) for row in opened}
    expected = {(row["run_number"], row["id"]) for row in listed if row["run_number"] >= first[0]}
    if found != compared or expected != compared | {first}:
        raise RecoveryRefused("native observation continuation missed a newer success")
    opened_ids = {row["id"] for row in opened}
    expected_rows = {row["id"]: row for row in recent if row["id"] in opened_ids}
    if any(
        observation_row_agreement(expected_rows[row["id"]], row) is not True
        or core.service_revision(expected_rows[row["id"]]) != core.service_revision(row)
        or core.utc(expected_rows[row["id"]].get("updated_at")) != core.utc(row.get("updated_at"))
        for row in opened
    ):
        raise RecoveryRefused("native observation successful writer changed within the interval")
    return [row for row in recent if row["id"] not in expected_rows]


def _observation_chain(
    earlier_run: dict[str, Any],
    earlier_state: dict[str, Any],
    later_state: dict[str, Any],
) -> None:
    if not _observation_completed_before(
        core.utc(earlier_run["updated_at"]), core.utc(later_state["observed_at"])
    ):
        raise RecoveryRefused("native observation successful publishers were not serialized")
    assert_observation_carry(earlier_state, later_state)


def _restore_deferred_observations(
    api: core.GitHub,
    run: dict[str, Any],
    state: dict[str, Any],
    deferred: list[tuple[dict[str, Any], dict[str, Any]]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Fold exact no-send publications without losing authenticated earlier metadata."""
    custody = core.ObservationHistory()
    custody.observe_native_retained(state)
    custody.read_metadata_frontier(state["recovery_frontier"])
    for later_run, later_state in reversed(deferred):
        _observation_chain(run, state, later_state)
        custody.observe_native_retained(later_state)
        # Allocated stock fallback can forget prior optional coverage. The
        # exact rooted archive is now opened again; preserve that proof.
        frontier = later_state["recovery_frontier"]
        coverage = core.MetadataCoverage.from_frontier(frontier)
        prior = custody.metadata_coverage
        if prior is None or (
            coverage is not None
            and coverage.since <= prior.through
            and prior.since <= coverage.through
        ):
            custody.read_metadata_frontier(frontier)
        run, state = later_run, later_state
    if custody.native_retained_conflict:
        raise RecoveryRefused(
            "native observation deferred suffix has a conflicting retained locator"
        )
    if custody.native_retained_locator is not None:
        state[core.NATIVE_RETAINED_PREPARATION_LOCATOR] = custody.native_retained_locator
    else:
        state.pop(core.NATIVE_RETAINED_PREPARATION_LOCATOR, None)
    custody.write_metadata_coverage(state["recovery_frontier"])
    api.check_deadline()
    return run, state


def _transitional_observation_publisher(
    api: core.GitHub,
    row: dict[str, Any],
    exact: dict[str, Any],
    summary: dict[str, Any],
    reader: str,
) -> dict[str, str]:
    """Bind the complete census and latest publisher to the original attempt."""
    from .admission_job import PUBLISHER_FIELDS

    if not all(key in row for key in PUBLISHER_FIELDS) or tuple(
        row[key] for key in PUBLISHER_FIELDS
    ) != tuple(exact.get(key) for key in PUBLISHER_FIELDS):
        raise RecoveryRefused("native observation transitional callback is not exact")
    # The stock success-page protocol allows an id/ordinal projection. Any
    # additional supplied provider fields must retain their original meaning.
    if summary.get("id") != exact["id"] or any(
        summary[key] != exact.get(key)
        for key in (*PUBLISHER_FIELDS, "actor", "triggering_actor", "pull_requests")
        if key in summary
    ):
        raise RecoveryRefused("native observation transitional callback success listing changed")
    identity = checkpoint_publisher(exact, api, reader)
    if checkpoint_publisher(row, api, reader) != identity:
        raise RecoveryRefused("native observation transitional callback is not exact")
    return {"reader": reader, "attempt_digest": identity[0], "publisher_digest": identity[1]}


def _bootstrap_observation(
    api: core.GitHub,
    current: dict[str, Any],
    implementation: str,
    branch: str,
    now: datetime,
    signed: tuple[datetime, str | None],
    objects: dict[str, str],
    original: dict[str, Any],
    held: dict[str, Any],
    newest: dict[str, Any],
    listed: list[dict[str, Any]],
    *,
    deferred: list[tuple[dict[str, Any], dict[str, Any]]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    rehearsal = original["caller"]
    adopted, active = _observation_introduction(
        api, current["head_sha"], rehearsal, signed, objects
    )
    if adopted > core.utc(current["created_at"]):
        raise RecoveryRefused("native observation introduction postdates the active writer")
    prior = (
        newest
        if newest["id"] == original["run"]
        else _listed_observation(
            api, original | {"id": original["run"], "run_number": original["ordinal"]}, branch
        )
    )
    if (prior["id"], prior["run_number"], prior["head_sha"], core.service_revision(prior)) != (
        original["run"],
        original["ordinal"],
        rehearsal,
        original["reader"],
    ):
        raise RecoveryRefused("native observation reviewed predecessor changed identity")
    reviewed = original if "attempt_digest" in original else None
    recent = _observation_window(api, prior, current, branch, reviewed_publisher=reviewed)
    deferred_writers = {run["id"]: (run, state) for run, state in deferred or []}
    successes = [
        row
        for row in recent
        if row["id"] not in deferred_writers
        and (row["status"], row["conclusion"]) == ("completed", "success")
    ]
    if len(successes) > _MAX_OBSERVATION_BOOTSTRAP_SUCCESSES:
        raise RecoveryRefused("native observation bootstrap success coverage exceeds its bound")
    active_seen = False
    for row in recent:
        caller, source = row["head_sha"], core.service_revision(row)
        created = core.utc(row["created_at"])
        if caller == rehearsal and source == original["reader"] and created <= adopted:
            if active_seen:
                raise RecoveryRefused("native observation bootstrap writer source moved backward")
            continue
        if caller not in active or source != implementation or created < adopted:
            raise RecoveryRefused("native observation bootstrap writer source is not protected")
        active_seen = True

    state = _open_observation_checkpoint(
        api,
        prior,
        implementation,
        branch,
        now,
        adopted,
        original["archive"],
        verified_head=True,
        reviewed_publisher=reviewed,
    )
    if "attempt_digest" in original and not (
        core.utc(original["observed_at"]) == core.utc(state["observed_at"])
        and core.utc(prior["updated_at"])
        < core.utc(original["acquired_at"])
        <= core.utc(original["reviewed_at"])
        < adopted
    ):
        raise RecoveryRefused(
            "native observation checkpoint disagrees with archive custody chronology"
        )
    assert_observation_carry(held, state)
    opened = []
    original_prior = prior
    # A queued receiving run can predate the final inactive callback's completion.
    # Its actual service start, and every already-published deferred observation,
    # are independent upper bounds. Neither changes the reviewed adoption bound.
    receiving = min([now, *(core.utc(state["observed_at"]) for _, state in deferred or [])])
    for row in successes:
        exact = newest if row["id"] == newest["id"] else _listed_observation(api, row, branch)
        if (
            exact["head_sha"] != rehearsal
            or core.service_revision(exact) != original["reader"]
            or (exact["event"] == "schedule" and original["reader"] != implementation)
        ):
            raise RecoveryRefused("native observation bootstrap successful writer source changed")
        through = adopted
        publisher = None
        crossing = not _observation_completed_before(core.utc(exact.get("updated_at")), adopted)
        if crossing:
            # Only the independently authenticated callback class is relevant.
            # No triggering payload, eligibility, or effect authority is inferred.
            if (
                row is not successes[-1]
                or exact["event"] != "workflow_run"
                or original["reader"] != implementation
                or not _observation_completed_before(core.utc(exact["created_at"]), adopted)
                or not _observation_completed_before(adopted, core.utc(exact.get("updated_at")))
            ):
                raise RecoveryRefused("native observation transitional callback is not exact")
            through = receiving
            summary = next((item for item in listed if item["id"] == exact["id"]), {})
            publisher = _transitional_observation_publisher(
                api, row, exact, summary, implementation
            )
        later = _open_observation_checkpoint(
            api,
            exact,
            implementation,
            branch,
            now,
            through,
            verified_head=True,
            reviewed_publisher=publisher,
        )
        if crossing and (
            any(
                key in later
                for key in (
                    core.NATIVE_OBSERVATION_ROOT,
                    core.NATIVE_OBSERVATION_DEFERRED,
                    core.NATIVE_OBSERVATION_INTERRUPTED,
                    core.NATIVE_RETAINED_PREPARATION_LOCATOR,
                    "scoped_retained_observation",
                )
            )
            or any(
                later.get(key, {}) != state.get(key, {})
                for key in ("reruns", "ordinary_subjects", "recoveries")
            )
        ):
            raise RecoveryRefused(
                "native observation transitional callback contains new authority or spend"
            )
        _observation_chain(prior, state, later)
        opened.append(exact)
        prior, state = exact, later
    if deferred:
        prior, state = _restore_deferred_observations(api, prior, state, deferred)
        opened.extend(run for run, _ in deferred)
    recent = _observation_successes(listed, recent, original_prior, opened)
    return prior, state, recent


def _continued_observation(
    api: core.GitHub,
    current: dict[str, Any],
    implementation: str,
    branch: str,
    now: datetime,
    signed: tuple[datetime, str | None],
    objects: dict[str, str],
    marker: str,
    original: dict[str, Any],
    held: dict[str, Any],
    newest: dict[str, Any],
    listed: list[dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    caller = current["head_sha"]
    deferred: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for index, row in enumerate(listed[: _MAX_OBSERVATION_DEFERRED + 1]):
        run = newest if index == 0 else _listed_observation(api, row, branch)
        source = core.service_revision(run)
        if deferred and run["head_sha"] == original["caller"]:
            return _bootstrap_observation(
                api,
                current,
                implementation,
                branch,
                now,
                signed,
                objects,
                original,
                held,
                run,
                listed,
                deferred=deferred,
            )
        if run["run_number"] <= original["ordinal"] or source != implementation:
            raise RecoveryRefused("native observation predecessor is outside the reviewed custody")
        same_caller = run["head_sha"] == caller
        if not same_caller:
            _observation_tree(api, run["head_sha"], objects)
        state = _open_observation_checkpoint(
            api,
            run,
            implementation,
            branch,
            now,
            now,
            verified_head=same_caller,
        )
        disposition = state.get(core.NATIVE_OBSERVATION_ROOT)
        if disposition == marker:
            # For a root with publisher_digest only this reader can mint the
            # exact marker, after the paid cold publisher join. An older reader
            # rejects that root shape, and a deferred archive cannot substitute.
            assert_observation_carry(held, state)
            recent = _observation_window(api, run, current, branch)
            recent = _observation_successes(listed, recent, run, [row for row, _ in deferred])
            if deferred:
                run, state = _restore_deferred_observations(api, run, state, deferred)
            return run, state, recent
        if state.get(core.NATIVE_OBSERVATION_DEFERRED) != marker:
            raise RecoveryRefused("native observation archive has no exact continuing checkpoint")
        deferred.append((run, state))
    raise RecoveryRefused("native observation deferred suffix exceeds its recovery bound")


def native_observation_context(
    api: core.GitHub,
    current: dict[str, Any],
    implementation: str,
    branch: str,
    now: datetime,
    observations: core.ObservationHistory,
) -> ServiceContext | None:
    """Restore one signed cumulative observation and prove the exact newer writer interval."""
    from .retry_selection import ProducerPolicy, source_policy

    ordinal = current.get("run_number")
    if (
        source_policy(api.repository) is not ProducerPolicy.NATIVE_PREFIX
        or api.repository != core.PRODUCER_REPOSITORY
        or branch != "main"
        or type(ordinal) is not int
        or ordinal <= 1769
        or current.get("run_attempt") != 1
        or current.get("workflow_id") != _NATIVE_WORKFLOW_ID
        or current.get("status") != "in_progress"
        or current.get("conclusion") is not None
        or core.service_revision(current) != implementation
    ):
        return None
    _observation_run(current, branch)
    caller = core.revision(current["head_sha"])
    try:
        data = core.file_bytes(api, _NATIVE_OBSERVATION_PATH, caller)
    except TypeError as error:
        raise RecoveryRefused("native observation root response is malformed") from error
    if data is None:
        return None
    root, held = _native_observation_root(data, now, implementation)
    object_ids = {
        _NATIVE_OBSERVATION_PATH: core._git_blob_id(data),
        _NATIVE_APPROVAL_PATH: core.revision(root["approval"]),
        _NATIVE_EPOCH_PATH: core.revision(root["epoch"]),
        core.WORKFLOW_PATH: core.revision(root["workflow"]),
    }
    modes: dict[str, str] = {}
    signed = _observation_tree(api, caller, object_ids, modes=modes)
    if not signed[0] <= core.utc(current["created_at"]) <= now:
        raise RecoveryRefused("native observation caller or active writer chronology changed")
    marker = hashlib.sha256(data).hexdigest()
    observations.native_observation_verified_root = marker
    listing = api.get(f"{_NATIVE_OBSERVATION_RUNS}?per_page=30&status=success")
    total, rows = listing.get("total_count"), listing.get("workflow_runs")
    if (
        type(total) is not int
        or total < 1
        or not isinstance(rows, list)
        or len(rows) != min(total, 30)
        or any(
            not isinstance(row, dict)
            or any(type(row.get(k)) is not int or row[k] < 1 for k in ("id", "run_number"))
            for row in rows
        )
        or any(len({row[k] for row in rows}) != len(rows) for k in ("id", "run_number"))
    ):
        raise RecoveryRefused("native observation successful writer list is incomplete")
    successes = sorted(rows, key=lambda row: row["run_number"], reverse=True)
    original = root["checkpoint"]
    if successes[0]["run_number"] < original["ordinal"]:
        raise RecoveryRefused(
            "native observation success listing rolls back the reviewed checkpoint"
        )
    newest = _listed_observation(api, successes[0], branch)
    if newest["head_sha"] == original["caller"]:
        prior, state, recent = _bootstrap_observation(
            api,
            current,
            implementation,
            branch,
            now,
            signed,
            object_ids,
            original,
            held,
            newest,
            successes,
        )
    else:
        prior, state, recent = _continued_observation(
            api,
            current,
            implementation,
            branch,
            now,
            signed,
            object_ids,
            marker,
            original,
            held,
            newest,
            successes,
        )
    source = state["implementation_revision"]
    prior_frontier = state["recovery_frontier"]
    stamp = core.utc(prior["created_at"])

    # A failed or unsettled C can have lost its state mirror. Keep its exact
    # obligation; the independent native writer census and complete P prefix
    # must still account for every possible effect before a sender can act.
    gaps = set(prior_frontier.get("observation_gaps", []))
    pending = {(item["run_id"], item["run_attempt"]) for item in prior_frontier.get("pending", [])}
    if sum(row["conclusion"] == "skipped" for row in recent) > 4:
        raise RecoveryRefused("native observation skip evidence exceeds the visit bound")
    skip_reads = ObservationSkipReads(api, branch)
    for row in recent:
        status, conclusion, identifier = row["status"], row["conclusion"], row["id"]
        if status == "completed":
            if conclusion not in ("failure", "cancelled", "skipped"):
                raise RecoveryRefused("native observation continuation has an unknown completion")
            if conclusion == "skipped":
                exact = api.get(f"actions/runs/{identifier}")
                _observation_run(exact, branch)
                if (
                    observation_row_agreement(row, exact) is not True
                    or core.service_revision(row) != core.service_revision(exact)
                    or core.utc(row.get("updated_at")) != core.utc(exact.get("updated_at"))
                ):
                    raise RecoveryRefused("native observation skipped writer changed identity")
                if skipped_service(
                    api, exact, immutable_service_source(exact), branch, reads=skip_reads
                ):
                    continue
            gaps.add(identifier)
        elif (
            status in ("queued", "in_progress", "pending", "requested", "waiting")
            and conclusion is None
        ):
            pending.add((identifier, row["run_attempt"]))
        else:
            raise RecoveryRefused("native observation continuation has an unknown writer state")
    if len(gaps) > core.MAX_OBSERVATION_GAPS or len(pending) > MAX_PENDING:
        raise RecoveryRefused("native observation continuation exceeds the exact obligation bound")
    created = core.utc(current["created_at"])
    frontier = {
        **prior_frontier,
        "floor": effect_floor(api, implementation).isoformat(),
        "service_created_at": created.isoformat(),
        "predecessor_run_id": None,
        "pending": [{"run_id": run, "run_attempt": attempt} for run, attempt in sorted(pending)],
        "observation_gaps": sorted(gaps),
    }
    api.check_deadline()
    if source == implementation:
        observations.observe_native_retained(state)
        if observations.native_retained_conflict:
            raise RecoveryRefused("native observation archive has a conflicting retained locator")
    else:
        state.update(reports={}, scan_cursor=0, observations_migrated=True)
        for key in ("scan_after", "scan_ordinary_next", "scan_recovery"):
            state.pop(key, None)
    state["run_created_at"] = stamp.isoformat()
    observations.native_observation_root = marker
    checkpoint = None
    if "attempt_digest" in original:
        checkpoint = NativeObservationCheckpoint(
            original["run"],
            original["ordinal"],
            original["caller"],
            original["reader"],
            original["attempt_digest"],
            core.utc(original["observed_at"]),
            core.utc(original["acquired_at"]),
            core.utc(original["reviewed_at"]),
            hashlib.sha256(
                json.dumps(
                    (original, root["custody"]), separators=(",", ":"), sort_keys=True
                ).encode()
            ).hexdigest(),
            original.get("publisher_digest"),
        )
    proof = NativeObservationProof(
        api,
        caller,
        implementation,
        current["id"],
        1,
        object_ids[_NATIVE_OBSERVATION_PATH],
        checkpoint,
        retained_policy_present=modes.get(NATIVE_RETAINED_POLICY_PATH) == "100644",
    )
    return ServiceContext(
        state, frontier, created, current["id"], 1, False, False, native_observation=proof
    )


def observation_context(
    api: core.GitHub,
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    implementation: str,
    branch: str,
    created: datetime,
    floor: datetime,
    now: datetime,
    observations: core.ObservationHistory,
) -> ServiceContext:
    """Keep the recent actor metadata without reopening effect checkpoints."""
    identifier, attempt = current["id"], current["run_attempt"]
    prior = (previous or {}).get("recovery_frontier") or {}

    pending = {(item["run_id"], item["run_attempt"]): item for item in prior.get("pending", [])}
    carried = (
        set(observations.gaps or [])
        | observations.carried_gaps
        | set(prior.get("observation_gaps", []))
    )
    targets = carried | {run_id for run_id, _ in pending}
    unread: set[int] = set()
    closed: dict[int, dict[str, Any]] = {}
    listed: dict[int, list[dict[str, Any]]] = {}
    has_counted_inventory = False
    conflicts: set[int] = set()
    unconfirmed: set[int] = set()
    resolved = observations.verified | {identifier}
    if previous is not None and previous["run_id"] not in (observations.gaps or []):
        resolved.add(previous["run_id"])
    lower = created
    if previous and previous.get("run_created_at") is not None:
        lower = min(created, core.utc(previous["run_created_at"]))
    elif observations.prior_expected or current.get("run_number") != 1:
        # Without a verified observation, begin at the existing source floor.
        # The listing and detail budgets still bound the work.
        lower = min(created, floor)
    initial = (
        previous is None
        and observations.metadata_since is None
        and observations.gaps is None
        and observations.unavailable is None
    )
    if observations.metadata_since is not None:
        lower = min(lower, observations.metadata_since)
    observations.retain_metadata_interval(lower, created)
    reads = ObservationSkipReads(api, branch)
    workflow_id = current.get("workflow_id")

    def check_detail(run_id: int, run: dict[str, Any]) -> None:
        rows = listed.get(run_id)
        if not rows:
            return
        agreements = [observation_row_agreement(row, run) for row in rows]
        if False in agreements:
            conflicts.add(run_id)
        if agreements != [True]:
            unconfirmed.add(run_id)

    def check_omission(run: dict[str, Any]) -> None:
        run_id = run["id"]
        if (
            run_id in listed
            or type(workflow_id) is not int
            or workflow_id < 1
            or type(run.get("workflow_id")) is not int
            or run["workflow_id"] != workflow_id
            or type(run.get("run_number")) is not int
            or run["run_number"] < 1
        ):
            return
        try:
            observed = core.utc(run.get("created_at"))
        except core.EligibilityError:
            unconfirmed.add(run_id)
            return
        if lower <= observed <= created:
            unconfirmed.add(run_id)
            if has_counted_inventory:
                conflicts.add(run_id)

    def registered_success(run: dict[str, Any]) -> bool:
        if (
            type(workflow_id) is not int
            or workflow_id < 1
            or type(run.get("workflow_id")) is not int
            or run["workflow_id"] != workflow_id
        ):
            return False
        registration = reads.registration()
        return (
            type(registration.get("id")) is int
            and registration["id"] == workflow_id
            and registration.get("path") == core.WORKFLOW_PATH
        )

    def close_successes() -> None:
        for writer in observations.writers.values():
            check_omission(writer)
        for run_id in targets & observations.writers.keys():
            check_detail(run_id, observations.writers[run_id])
        for run_id in sorted(
            (targets & observations.completed.keys()) - closed.keys() - {identifier}
        ):
            run = observations.completed[run_id]
            if registered_success(run):
                api.check_deadline()
                closed[run_id] = run

    incomplete = observations.unidentified_gap or observations.gaps == []
    unclosed_execution = False
    try:
        with api.receipt_budget(deadline=api.deadline - 180):
            listing = history_inventory(api, lower)
            rows = listing.get("workflow_runs")
            if isinstance(rows, list):
                for row in rows[:100]:
                    if isinstance(row, dict) and type(row.get("id")) is int and row["id"] > 0:
                        listed.setdefault(row["id"], []).append(row)
                unread = set(listed) - resolved
            with suppress(RecoveryRefused):
                has_counted_inventory = len(complete_history_rows(listing)) == len(listed)
            try:
                close_successes()
                # Prioritize retained identities in the visible window. Use any
                # remaining budget for the ones outside it.
                eligible = (unread | targets) - resolved - closed.keys()
                for run_id in sorted(
                    eligible,
                    key=lambda rid: (
                        rid in listed,
                        rid in observations.deferred_successes,
                        rid in targets,
                        rid,
                    ),
                    reverse=True,
                ):
                    try:
                        run = api.get(f"actions/runs/{run_id}")
                    except core.MissingResource:
                        continue
                    check_detail(run_id, run)
                    run_attempt = run.get("run_attempt")
                    if (
                        type(run.get("id")) is not int
                        or run["id"] != run_id
                        or type(run_attempt) is not int
                        or run_attempt < 1
                        or not isinstance(run.get("repository"), dict)
                        or run["repository"].get("full_name") != api.repository
                        or run.get("path") != core.WORKFLOW_PATH
                        or run.get("head_branch") != branch
                        or (run_id not in targets and core.utc(run.get("created_at")) < lower)
                    ):
                        continue
                    source = immutable_service_source(run)
                    event = run.get("event")
                    if isinstance(event, str) and event in core.ALLOWED_EVENTS:
                        check_omission(run)
                    if run.get("status") != "completed":
                        if run_id not in unread:
                            continue
                        if (run_id, run_attempt) not in pending and not unstarted_service(api, run):
                            pending[(run_id, run_attempt)] = {
                                "run_id": run_id,
                                "run_attempt": run_attempt,
                            }
                        unread.remove(run_id)
                    elif (
                        type(workflow_id) is int
                        and run.get("workflow_id") == workflow_id
                        and skipped_service(api, run, source, branch, reads=reads)
                    ):
                        api.check_deadline()
                        closed[run_id] = run
                    elif run_id in targets and run_id in observations.deferred_successes:
                        # The bounded success page named this run, but its normal
                        # baseline short-circuit did not read the archive.
                        deferred = core.previous_run_state(
                            api, run_id, implementation, branch, now, history=observations, run=run
                        )
                        if deferred is None:
                            continue
                        deferred_frontier = deferred.get("recovery_frontier") or {}
                        deferred_gaps = deferred_frontier.get("observation_gaps")
                        if run_id in (deferred_gaps or []):
                            carried.add(run_id)
                        if run_id in observations.completed and registered_success(run):
                            previous = (
                                deferred
                                if previous is None
                                else merge_observation_evidence(previous, deferred)
                            )
                            pending.update(
                                ((item["run_id"], item["run_attempt"]), item)
                                for item in deferred_frontier.get("pending", [])
                            )
                            carried.update(deferred_frontier.get("observation_gaps", []))
                            observations.overflow |= (
                                deferred_frontier.get("observation_gap_overflow") is True
                            )
                            observations.read_metadata_frontier(deferred_frontier)
                            incomplete |= (
                                deferred_gaps == []
                                and "observation_metadata_since" not in deferred_frontier
                            )
                            targets.update(carried)
                            targets.update(pending_id for pending_id, _ in pending)
                            close_successes()
                    elif run_id in unread and (
                        run.get("conclusion") != "success" or run_attempt != 1
                    ):
                        unclosed_execution = True
                    # A successful run only closes its observation gap after its
                    # archive is authenticated by the bounded success-page reader.
            finally:
                if not unconfirmed and observation_sequence_covers(
                    listing, current, lower, observations.writers, initial=initial
                ):
                    api.check_deadline()
                    observations.cover_metadata_interval(
                        core.MetadataCoverage(lower, created), created
                    )
    except (core.EligibilityError, RecoveryRefused):
        incomplete = True

    gaps = carried | unread | conflicts
    for run_id, run in closed.items():
        if run_id not in unconfirmed:
            pending.pop((run_id, run["run_attempt"]), None)
    remaining_ids = {run_id for run_id, _ in pending}
    gaps.difference_update(closed.keys() - remaining_ids - unconfirmed)

    # Keep contradictory exact pairs first if the merged frontier cannot fit.
    # Record omitted IDs where possible and keep overflow even if their IDs fit.
    pending_items = sorted(pending.values(), key=lambda item: item["run_id"] not in conflicts)
    omitted = pending_items[core.MAX_OBSERVATION_GAPS :]
    if omitted:
        observations.overflow = True
        gaps.update(item["run_id"] for item in omitted)
    observations.record_gaps(gaps, incomplete=incomplete or bool(gaps), priority=conflicts)

    prior = (previous or {}).get("recovery_frontier") or {}
    fence = prior.get("fence")
    if prior.get("cutover") is not None:
        fence = fence or "protected cutover could not be reconciled"
    elif previous is None:
        fence = "no authenticated continuing retry budget; history needs reconciliation"
    elif previous.get("observations_migrated"):
        fence = (
            fence or "service history crosses a source revision; retry budget needs reconciliation"
        )
    if attempt != 1:
        fence = "current service rerun has unresolved prior attempts; effect budget is suspended"
    if unclosed_execution:
        fence = fence or "recent service execution lacks completed original writer evidence"

    frontier = {
        "protocol": 1,
        "floor": floor.isoformat(),
        "service_created_at": created.isoformat(),
        "authority": False,
        "fence": fence,
        "pending": pending_items[: core.MAX_OBSERVATION_GAPS],
        "predecessor_run_id": None,
        "observation_only": True,
        "cutover_refused": prior.get("cutover_refused") is True,
    }
    if prior.get("cutover") is not None:
        for name in (
            "cutover",
            "cutover_terminal",
            "predecessor_run_id",
            "accounting_observer",
            "pending_overflow",
        ):
            if name in prior:
                frontier[name] = prior[name]
    legacy_fence = prior.get("legacy_fence") or prior.get("fence")
    if legacy_fence is not None and (
        prior.get("legacy_fence") is not None or legacy_fence != fence
    ):
        frontier["legacy_fence"] = legacy_fence
    observations.write_gaps(frontier)
    return ServiceContext(previous, frontier, created, identifier, attempt, False, False)


def require_effect(
    api: core.GitHub, context: ServiceContext, implementation: str, branch: str
) -> dict[str, Any]:
    """Fresh exact-attempt and monotonic checks immediately before either action path."""
    from .retry_selection import allows_generic_retry

    if not allows_generic_retry(api.repository, context.retry_accounting):
        raise RecoveryRefused("source does not authorize generic retry effects")
    if not context.can_effect or context.checkpoint_run is None:
        raise RecoveryRefused("no completed clean same-C checkpoint authorizes this service effect")
    current = api.get(f"actions/runs/{context.run_id}")
    if context.frontier.get("cutover") is not None:
        from .retry_cutover import PATH

        record = core.file_bytes(api, PATH, core.revision(current.get("head_sha")))
        protected = core.file_bytes(api, PATH, core.target_revision(api, branch))
        if (
            record is None
            or record != protected
            or hashlib.sha256(record).hexdigest() != context.frontier["cutover"]
        ):
            context.frontier["fence"] = (
                "protected dependency writer cutover changed before the effect"
            )
            context.frontier["authority"] = False
            context.can_effect = False
            context.can_prepare = False
            raise RecoveryRefused(str(context.frontier["fence"]))
    checkpoint = api.get(f"actions/runs/{context.checkpoint_run['id']}")
    if (
        current.get("id") != context.run_id
        or current.get("status") != "in_progress"
        or "conclusion" not in current
        or current["conclusion"] is not None
        or current.get("run_attempt") != context.attempt
        or context.attempt != 1
        or core.utc(current.get("created_at")) != context.created_at
        or checkpoint.get("id") != context.checkpoint_run.get("id")
        or immutable_service_source(current) != implementation
        or current.get("path") != core.WORKFLOW_PATH
        or current.get("head_branch") != branch
        or checkpoint.get("run_attempt") != context.checkpoint_run.get("run_attempt")
        or any(
            checkpoint.get(key) != context.checkpoint_run.get(key)
            for key in ("head_sha", "workflow_id", "run_number", "referenced_workflows")
        )
        or not core.trusted_run(api, checkpoint, implementation, branch)
        or core.utc(checkpoint.get("created_at")) > context.created_at
        or checkpoint.get("id", context.run_id) >= context.run_id
    ):
        context.frontier["fence"] = "effect-time actor/checkpoint changed; budget suspended"
        context.frontier["authority"] = False
        if context.frontier.get("cutover") is not None:
            context.frontier["cutover_terminal"] = True
        context.can_effect = False
        context.can_prepare = False
        raise RecoveryRefused(str(context.frontier["fence"]))
    return current


def reader_reference(run: dict[str, Any], revision: str) -> None:
    values = run.get("referenced_workflows")
    if (
        not isinstance(values, list)
        or len(values) > 30
        or not all(isinstance(item, dict) and isinstance(item.get("path"), str) for item in values)
    ):
        raise RecoveryRefused("original immutable workflow references are malformed")
    references = [
        item
        for item in run.get("referenced_workflows", [])
        if isinstance(item, dict) and item.get("path", "").split("@", 1)[0] == READER_PATH
    ]
    if len(references) != 1 or any(
        references[0].get(key) != value
        for key, value in {
            "path": f"{READER_PATH}@{revision}",
            "sha": revision,
        }.items()
    ):
        raise RecoveryRefused("original run lacks the exact verified immutable reader reference")


def graph_proof(
    api: core.GitHub,
    run: dict[str, Any],
    candidate: core.Candidate,
    implementation: str,
    *,
    hint: dict[str, Any] | None = None,
) -> tuple[core.Candidate, str, str, frozenset[str]]:
    hint = candidate_hint(api, run, candidate) if hint is None else hint
    historical = core.Candidate(
        hint["base_sha"],
        hint["candidate_sha"],
        candidate.number,
        candidate.source_head,
        candidate.actor_login,
        candidate.actor_type,
        "pull_request",
    )
    if historical.base == candidate.base:
        raise RecoveryRefused("historical hint does not identify an older base")
    ordered_merge(api, historical.head, historical.base, candidate.source_head)
    ordered_merge(api, candidate.head, candidate.base, candidate.source_head)
    core.require_ancestor(api, historical.base, candidate.base)
    trees = {
        sha: inventory(api, sha)
        for sha in {
            historical.base,
            historical.head,
            candidate.source_head,
            candidate.base,
            candidate.head,
        }
    }
    old_authority = authority(api, historical.base, trees[historical.base])
    new_authority = authority(api, candidate.base, trees[candidate.base])
    if new_authority[0] != implementation:
        raise RecoveryRefused("current tracked authority does not equal executing trusted C")
    catalogs = {
        sha: {
            path: blob
            for path, blob in tree.items()
            if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path)
        }
        for sha, tree in trees.items()
    }
    if any(not catalog for catalog in catalogs.values()):
        raise RecoveryRefused("recovery workflow catalog is empty")
    path = core.workflow_file(api.repository)
    old_caller = required_file(api, path, historical.base, trees[historical.base])
    tested_caller = required_file(api, path, historical.head, trees[historical.head])
    current_caller = required_file(api, path, candidate.base, trees[candidate.base])
    # A candidate-controlled workflow change needs the existing exact pin-upgrade proof.
    reader_revision = old_authority[0]
    if tested_caller != old_caller:
        if not core.retry_ci_upgrade(api, historical, old_caller, tested_caller, implementation):
            raise RecoveryRefused(
                "historical caller changed outside the reviewed exact pin upgrade"
            )
        reader_revision = implementation
    reader_shape(tested_caller, reader_revision)
    reader_reference(run, reader_revision)
    reader_shape(current_caller, implementation)
    from .fresh_binding import historical_event_selection

    historical_event_selection(
        api, run, historical, reviewed_caller=tested_caller, executing=implementation
    )
    kind = "retained-graph"
    if old_authority != new_authority:
        kind = "handoff"
    if any(catalog != catalogs[historical.base] for catalog in catalogs.values()):
        # Changed catalogs must be explained by a genuine trusted authority transition or
        # the already proven exact original caller upgrade. Otherwise refuse, never label.
        if old_authority[0] == implementation and tested_caller == old_caller:
            raise RecoveryRefused("unexplained workflow catalog change refuses recovery")
        kind = "handoff"
    excluded = frozenset[str]()
    if kind == "retained-graph":
        reader_closure(api, implementation)
        if api.repository == "Strukturpiloten/docker-lens":
            excluded = static_pr_exclusions(api.repository, tested_caller, old_authority[2])
    return historical, kind, reader_revision, excluded


def label_unused(
    api: core.GitHub, number: int, now: datetime, *, source_head: str, since: str
) -> None:
    try:
        definition = api.get(f"labels/{REBASE_LABEL}")
    except core.MissingResource as error:
        raise RecoveryRefused(
            "provision the fixed repository rebase label before handoff"
        ) from error
    if definition.get("name") != REBASE_LABEL:
        raise RecoveryRefused("fixed Renovate rebase label metadata is untrusted")
    labels = api.items(f"issues/{number}/labels?per_page=100")
    if len(labels) >= 100:
        raise RecoveryRefused("current label listing is truncated; handoff budget is suspended")
    if any(label.get("name") == REBASE_LABEL for label in labels):
        raise RecoveryRefused("fixed rebase label is already present; awaiting Renovate")
    lower = core.utc(since)
    if lower > now:
        raise RecoveryRefused("original CI label-history boundary is in the future")
    owner, repository = api.repository.split("/", 1)
    query = """query RecoveryLabelHistory(
      $owner: String!, $name: String!, $number: Int!, $since: DateTime!
    ) {
      repository(owner:$owner,name:$name) {
        nameWithOwner
        pullRequest(number:$number) {
          number state headRefOid
          timelineItems(last:100,itemTypes:[LABELED_EVENT,UNLABELED_EVENT],since:$since) {
            pageInfo {hasPreviousPage hasNextPage startCursor endCursor}
            nodes {
              __typename
              ... on LabeledEvent {createdAt label {name}}
              ... on UnlabeledEvent {createdAt label {name}}
            }
          }
        }
      }
    }"""
    response = api.request(
        "POST",
        "/graphql",
        {
            "query": query,
            "variables": {
                "owner": owner,
                "name": repository,
                "number": number,
                "since": lower.isoformat(),
            },
        },
    )
    if not isinstance(response, dict) or response.get("errors"):
        raise RecoveryRefused("filtered label history query failed; handoff budget is suspended")
    data = response.get("data")
    repository_data = data.get("repository") if isinstance(data, dict) else None
    pr = repository_data.get("pullRequest") if isinstance(repository_data, dict) else None
    if (
        not isinstance(repository_data, dict)
        or repository_data.get("nameWithOwner") != api.repository
        or not isinstance(pr, dict)
        or pr.get("number") != number
        or pr.get("state") != "OPEN"
        or pr.get("headRefOid") != source_head
    ):
        raise RecoveryRefused("filtered label history does not identify the unchanged owned PR")
    timeline = pr.get("timelineItems")
    page = timeline.get("pageInfo") if isinstance(timeline, dict) else None
    nodes = timeline.get("nodes") if isinstance(timeline, dict) else None
    if (
        not isinstance(page, dict)
        or page.get("hasPreviousPage") is not False
        or page.get("hasNextPage") is not False
        or not isinstance(nodes, list)
        or len(nodes) > 100
    ):
        raise RecoveryRefused("filtered label history is incomplete; handoff budget is suspended")
    # GitHub's totalCount can describe the unfiltered timeline even with since/itemTypes.
    # Completeness comes from both pageInfo flags, never equality with totalCount.
    for event in nodes:
        if (
            not isinstance(event, dict)
            or event.get("__typename") not in {"LabeledEvent", "UnlabeledEvent"}
            or not isinstance(event.get("label"), dict)
            or not isinstance(event["label"].get("name"), str)
        ):
            raise RecoveryRefused("filtered label history contains malformed/unsupported events")
        instant = core.utc(event.get("createdAt"))
        if not lower <= instant <= now:
            raise RecoveryRefused("filtered label history has an invalid timestamp")
        if event["label"]["name"] == REBASE_LABEL:
            raise RecoveryRefused(
                "fixed rebase handoff was already consumed; awaiting a fresh head"
            )


def historical_status_run(
    api: core.GitHub,
    candidate: core.Candidate,
    report: dict[str, Any],
    service_run: int,
    now: datetime,
    implementation: str,
    reader_revision: str,
    branch: str,
    *,
    protected_queue_required: bool,
    before: core.ReceiptStatusSnapshot,
    boxferry_admission: bool = False,
) -> tuple[int | None, core.VerifiedCandidateReceipt | None]:
    """Select a historical status URL and separately return any completed proof."""
    report["evidence_kind"] = HISTORICAL_REPORT
    if protected_queue_required:
        report["protected_queue_required"] = True
    if reader_revision != implementation:
        # An authority handoff can retain independently evaluated metadata.
        # Publishing it as the original reader's receipt would shadow A.
        return None, None
    scope = admission_context = None
    if boxferry_admission:
        from .admission_job import enrolled_receipt_base

        if (
            candidate.scope != "pull_request"
            or not protected_queue_required
            or not report_matches(report, candidate, frozenset({"pass", "waiting", "failure"}))
            or not enrolled_receipt_base(api, candidate.base, reader_revision)
        ):
            raise RecoveryRefused("retained receipt lacks exact protected BoxFerry PR admission")
        admission_context = core.admission_status_name(
            reader_revision, "pull_request", candidate.number
        )
        report[core.ADMISSION_RECEIPT_CONTEXT] = admission_context
    else:
        scope = core.ordinary_receipt_context(
            api, candidate.base, reader_revision, candidate.number
        )
        if scope is not None:
            report["ordinary_receipt_context"] = scope
    if report_matches(report, candidate):
        if isinstance(before, core.PROOF_TIMEOUTS):
            raise before
        if before is None:
            return None, None
        try:
            with api.receipt_budget():
                receipt = core.verified_candidate_receipt(
                    api,
                    candidate.head,
                    reader_revision,
                    branch,
                    now,
                    expected_base_sha=candidate.base,
                    require_explicit_live_artifact=True,
                    require_exact_attempt=True,
                    ordinary_context=scope,
                    admission_context=admission_context,
                    admission_source=(candidate.number, candidate.source_head)
                    if admission_context is not None
                    else None,
                    allow_incomplete_pass_fallback=True,
                    strict_discovery=True,
                    publication_run_id=service_run,
                    expected_status_page=before,
                )
        except core.PROOF_TIMEOUTS:
            raise
        except core.EligibilityError:
            # Keep any usable pass visible while discovery is uncertain.
            return None, None
        if receipt is not None:
            if (
                report_matches(receipt.report, candidate)
                and receipt.report.get("evidence_kind") == HISTORICAL_REPORT
                and (
                    receipt.report.get("protected_queue_required", False)
                    is protected_queue_required
                )
            ):
                return receipt.run_id, receipt
    return service_run, None


def publish_historical_report(
    api: core.GitHub,
    candidate: core.Candidate,
    report: dict[str, Any],
    service_run: int,
    now: datetime,
    implementation: str,
    reader_revision: str,
    branch: str,
    *,
    protected_queue_required: bool,
    before: core.ReceiptStatusSnapshot,
    boxferry_admission: bool = False,
) -> tuple[bool, core.VerifiedCandidateReceipt | None]:
    status_run, receipt = historical_status_run(
        api,
        candidate,
        report,
        service_run,
        now,
        implementation,
        reader_revision,
        branch,
        protected_queue_required=protected_queue_required,
        before=before,
        boxferry_admission=boxferry_admission,
    )
    if status_run is None:
        return False, None
    if report["status"] == "pass" and isinstance(before, tuple):
        try:
            return core.confirm_or_publish_candidate_pass(api, report, service_run, before, receipt)
        except core.PROOF_TIMEOUTS:
            raise
        except core.EligibilityError:
            return False, None
    if boxferry_admission:
        context = core.report_status_context(report)
        try:
            core.require_unchanged_admission_status(api, candidate.head, context, before)
        except core.PROOF_TIMEOUTS:
            raise
        except core.EligibilityError:
            return False, None
    core.report_status(api, report, status_run)
    return True, None


def prepared_in_prior_checkpoint(
    context: ServiceContext, key: str, reservation: dict[str, Any]
) -> bool:
    previous = context.previous
    if not context.can_effect or previous is None:
        return False
    prior = previous.get("recoveries", {}).get(key)
    prepared_run = reservation.get("prepared_service_run")
    checkpoint_run = previous.get("run_id")
    return (
        prior is not reservation
        and prior == reservation
        and reservation["phase"] == "prepared"
        and previous.get("implementation_revision") == reservation["authority"]
        and type(prepared_run) is int
        and type(checkpoint_run) is int
        and 0 < prepared_run <= checkpoint_run < context.run_id
    )


class RecoveryRefusedAfterObservation(RecoveryRefused):
    """Report a refused preparation together with the observations already accepted."""

    def __init__(self, reason: str, dependency_state: dict[str, Any]) -> None:
        super().__init__(reason)
        self.dependency_state = dependency_state


class RecoveryProofDeferred(core.ProofDeadline):
    """A known pre-dispatch proof deferral with the latest observed ages."""

    def __init__(self, reason: str, dependency_state: dict[str, Any]) -> None:
        super().__init__(reason)
        self.dependency_state = dependency_state


class RebaseOwnerRefused(RecoveryRefused):
    """An ownership refusal leaves the existing handoff allowance intact."""


def renovate_source_ref(
    pull: dict[str, Any], repository: str, identity: tuple[str, str, str, str, str]
) -> str | None:
    head = pull.get("head")
    if (
        identity[3:] != ("renovate[bot]", "Bot")
        or pull.get("draft") is not False
        or not isinstance(head, dict)
        or not isinstance(head.get("repo"), dict)
        or head["repo"].get("full_name") != repository
        or not isinstance(head.get("ref"), str)
        or re.fullmatch(r"renovate/[A-Za-z0-9._/-]+", head["ref"]) is None
    ):
        return None
    return head["ref"]


def require_rebase_owner(
    api: core.GitHub,
    candidate: core.Candidate,
    branch: str,
    *,
    source_ref: str | None = None,
    observed_author: tuple[str, str] | None = None,
) -> str:
    pull = api.get(f"pulls/{candidate.number}")
    identity = core.pr_identity(pull, api.repository, candidate.number, expected_target=branch)
    if candidate.scope != "pull_request" or identity[:3] != (
        branch,
        candidate.head,
        candidate.source_head,
    ):
        raise RecoveryRefused("PR source or tested graph changed before rebase handoff")
    head = pull["head"]
    repository = head.get("repo")
    if (
        type(pull.get("draft")) is not bool
        or not isinstance(repository, dict)
        or not isinstance(repository.get("full_name"), str)
        or re.fullmatch(r"[^/\s]+/[^/\s]+", repository["full_name"]) is None
        or not isinstance(head.get("ref"), str)
        or not head["ref"]
    ):
        raise RecoveryRefused("PR ownership metadata is unavailable or malformed")
    # Bind the target after the final PR read on both ownership outcomes.
    if core.target_revision(api, branch) != candidate.base:
        raise RecoveryRefused("protected target changed before rebase handoff")
    live_ref = renovate_source_ref(pull, api.repository, identity)
    if (
        live_ref is None
        or identity[3:] != (candidate.actor_login, candidate.actor_type)
        or (observed_author is not None and identity[3:] != observed_author)
        or (source_ref is not None and live_ref != source_ref)
    ):
        raise RebaseOwnerRefused(
            "fixed rebase handoff requires the exact current owned Renovate PR"
        )
    return live_ref


def require_live_rebase(
    api: core.GitHub, candidate: core.Candidate, branch: str, *, source_ref: str | None = None
) -> None:
    """Rebind the exact protected target and tested graph before classifying ownership."""
    live = core.pr_candidate(api, candidate.number, expected_target=branch)
    if (
        replace(live, actor_login=candidate.actor_login, actor_type=candidate.actor_type)
        != candidate
    ):
        raise RecoveryRefused("protected target or tested graph changed before rebase handoff")
    require_rebase_owner(
        api,
        candidate,
        branch,
        source_ref=source_ref,
        observed_author=(live.actor_login, live.actor_type),
    )


def consume(
    api: core.GitHub,
    run: dict[str, Any],
    candidate: core.Candidate,
    reservation: dict[str, Any],
    reader_revision: str | None,
    service_run: int,
    branch: str,
    now: datetime,
    context: ServiceContext,
    *,
    retained: RetainedBinding | None = None,
    historical_receipt: core.VerifiedCandidateReceipt | None = None,
    historical_candidate: core.Candidate | None = None,
    current_receipt: core.VerifiedCandidateReceipt | None = None,
    source_ref: str | None = None,
    excluded_jobs: frozenset[str] = frozenset(),
) -> None:
    from .retry_selection import allows_generic_retry

    mode = context.retry_accounting
    if not allows_generic_retry(api.repository, mode):
        raise RecoveryRefused("BoxFerry recovery requires the selected accounting mode")
    if not 0 < reservation["prepared_service_run"] < service_run:
        return
    identifier = run["id"]
    label_handoff = reservation["kind"] in {"handoff", "native-legacy-handoff"}
    if mode is not None and (
        label_handoff
        or candidate.scope != "pull_request"
        or reservation["kind"] not in {"retained-original", "retained-graph"}
    ):
        raise RecoveryRefused("protected accounting does not admit this recovery route")
    if retained is None:
        confirmed = original_run(
            api,
            identifier,
            candidate,
            reader_revision,
            excluded_jobs=excluded_jobs,
            age_candidate=historical_candidate,
        )
        protection_proof = protection(api, branch)
        if label_handoff:
            require_live_rebase(api, candidate, branch, source_ref=source_ref)
        elif not core.still_current(api, candidate, branch, defer_on_deadline=True):
            raise RecoveryRefused("PR changed before consuming the prepared recovery")
    else:
        fresh = retained_proof(api, candidate.number, reservation["authority"], branch)
        if fresh != retained or reservation.get("original_identity_sha256") != fresh.identity:
            raise RecoveryRefused("retained original changed before consuming prepared recovery")
        protection_proof = protection(api, branch)
        if retained_pr(api, candidate.number, branch) != RetainedBinding(
            fresh.historical, fresh.target, fresh.identity
        ):
            raise RecoveryRefused("retained source or target changed before the effect")
        confirmed = original_run(
            api,
            identifier,
            candidate,
            reader_revision,
            excluded_jobs=fresh.excluded_jobs,
            age_candidate=candidate,
            retained_original=True,
        )
        hint = candidate_hint(api, confirmed, candidate)
        if (hint["candidate_sha"], hint["base_sha"]) != (candidate.head, candidate.base):
            raise RecoveryRefused("original hint changed before consuming prepared recovery")
        from .fresh_binding import historical_event_selection

        historical_event_selection(api, confirmed, candidate)
    if label_handoff:
        label_unused(
            api, candidate.number, now, source_head=candidate.source_head, since=run["created_at"]
        )
    elif (
        historical_receipt is None
        or reader_revision != reservation["authority"]
        or (retained is None and (current_receipt is None or historical_candidate is None))
    ):
        raise RecoveryRefused("original retry has no compatible immutable reader receipt")
    # The reader and strict protection checks can take time. Revalidate the
    # exact writer and retry budget immediately before recording the effect.
    actor = require_effect(api, context, reservation["authority"], branch)
    api.check_deadline()
    if label_handoff:
        require_live_rebase(api, candidate, branch, source_ref=source_ref)
    elif historical_receipt is not None:
        target = candidate.base if retained is None else retained.target
        receipts = (
            (historical_receipt,)
            if current_receipt is None
            else (current_receipt, historical_receipt)
        )
        with api.receipt_budget():
            if core.target_revision(api, branch) != target:
                raise RecoveryRefused("protected target changed before the original retry")
            if not core.live_candidate_receipts(api, *receipts):
                return
            # The endpoint accepts a run ID only. This final read shares the
            # status deadline and narrows the race without an atomic precondition.
            latest = api.get(f"actions/runs/{identifier}")
        if type(latest.get("run_attempt")) is not int or any(
            latest.get(field) != confirmed.get(field)
            for field in (
                "id",
                "run_attempt",
                "status",
                "conclusion",
                "event",
                "path",
                "head_sha",
                "workflow_id",
                "check_suite_id",
                "created_at",
                "pull_requests",
                "repository",
                "head_repository",
                "referenced_workflows",
            )
        ):
            raise RecoveryRefused("original attempt changed before the failed-jobs request")
    api.check_deadline()

    def record_attempt() -> None:
        reservation["phase"] = "attempted"
        reservation["effect_service_run"] = service_run

    def record_charge() -> None:
        reservation["phase"] = "uncertain"
        reservation["effect_service_run"] = service_run

    try:
        if mode is not None:
            from . import retry_routes

            if historical_receipt is None:
                raise RecoveryRefused("accounting retry lacks a historical receipt")
            retry_routes.retained(
                api,
                mode,
                context,
                actor,
                branch,
                candidate,
                confirmed,
                reservation,
                protection_proof,
                historical_receipt,
                retained,
                historical_candidate,
                current_receipt,
                excluded_jobs,
                record_charge,
                record_attempt,
            )
        elif label_handoff:
            record_attempt()
            api.post(f"issues/{candidate.number}/labels", {"labels": [REBASE_LABEL]})
        else:
            record_attempt()
            api.post(f"actions/runs/{identifier}/rerun-failed-jobs", {})
    except ValueError:
        if reservation["phase"] != "attempted":
            raise
        reservation["phase"] = "uncertain"
        # Reconciliation only: a timeout can never trigger another POST.
        if label_handoff:
            # Even unavailable reconciliation leaves this label attempt terminal.
            with suppress(ValueError):
                reservation["observed_labels"] = [
                    label.get("name")
                    for label in api.items(f"issues/{candidate.number}/labels?per_page=100")
                ][:100]
        else:
            with suppress(ValueError):
                observed = api.get(f"actions/runs/{identifier}")
                reservation["observed_attempt"] = observed.get("run_attempt")


def native_caller(content: bytes) -> None:
    """Recognize only the reviewed historical native 72-hour admission shape."""
    jobs = job_blocks(content)
    age = jobs.get("lockfile-release-age", "")
    tokens = (
        "    name: Lockfile release age\n",
        "    needs: validation-plan\n",
        "    steps:\n",
        "    if: needs.validation-plan.outputs.select_lockfile_release_age == 'true'\n",
        "      - name: Reject newly introduced dependencies younger than three days\n",
        "python3 .github/strukturpiloten-shared/scripts/lockfile_release_age.py",
        '--base "${BASE_SHA}" --head "${HEAD_SHA}" --minimum-age-hours 72',
        "BASE_SHA: ${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha }}",
        "HEAD_SHA: ${{ github.event.pull_request.head.sha || github.event.merge_group.head_sha }}",
    )
    aggregates = [job for job in jobs.values() if "    name: Required CI\n" in job]
    if (
        any(token not in age for token in tokens)
        or READER_PATH.encode() in content
        or re.search(r"(?m)^    uses:", age)
        or len(aggregates) != 1
        or any(
            token not in aggregates[0]
            for token in (
                "    if: always()",
                "lockfile-release-age",
                "validation-plan",
                '--tested-sha "${GITHUB_SHA}"',
                '--plan-json "${PLAN_JSON}"',
                '--needs-json "${NEEDS_JSON}"',
            )
        )
    ):
        raise RecoveryRefused("no-hint source is outside the reviewed native admission profile")


def native_age_failure(api: core.GitHub, run: dict[str, Any]) -> None:
    listing = api.get(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100")
    jobs = listing.get("jobs")
    if not isinstance(jobs, list) or len(jobs) > 100 or listing.get("total_count") != len(jobs):
        raise RecoveryRefused("native admission attempt job listing is incomplete")
    age = [
        job for job in jobs if isinstance(job, dict) and job.get("name") == "Lockfile release age"
    ]
    if len(age) != 1 or any(
        age[0].get(key) != value
        for key, value in {
            "run_id": run["id"],
            "run_attempt": run["run_attempt"],
            "status": "completed",
            "conclusion": "failure",
        }.items()
    ):
        raise RecoveryRefused("native admission failure lacks the exact original run/attempt")
    url = age[0].get("check_run_url", "")
    match = re.fullmatch(
        rf"https://api\.github\.com/repos/{re.escape(api.repository)}/check-runs/([0-9]+)", url
    )
    if not match:
        raise RecoveryRefused("native admission check URL is outside the fixed repository API")
    check = api.get(f"check-runs/{match[1]}")
    app = check.get("app")
    if (
        not isinstance(app, dict)
        or check.get("id") != int(match[1])
        or check.get("name") != "Lockfile release age"
        or check.get("head_sha") != run["head_sha"]
        or app.get("id") != ACTIONS_APP
        or app.get("slug") != "github-actions"
        or check.get("status") != "completed"
        or check.get("conclusion") != "failure"
    ):
        raise RecoveryRefused("native admission failure lacks exact GitHub Actions provenance")
    steps = age[0].get("steps")
    if (
        not isinstance(steps, list)
        or not 1 <= len(steps) <= 100
        or not all(
            isinstance(step, dict)
            and step.get("status") == "completed"
            and step.get("conclusion") in {"success", "skipped", "failure"}
            for step in steps
        )
        or [step.get("name") for step in steps if step["conclusion"] == "failure"]
        != ["Reject newly introduced dependencies younger than three days"]
    ):
        raise RecoveryRefused("native failure is outside the known admission policy step")


def renovate_commit(commit: dict[str, Any]) -> bool:
    author, committer = commit.get("author"), commit.get("committer")
    if (
        not isinstance(author, dict)
        or author.get("login") != "renovate[bot]"
        or author.get("type") != "Bot"
        or not isinstance(committer, dict)
    ):
        return False
    if committer.get("login") == "renovate[bot]" and committer.get("type") == "Bot":
        return True
    record = commit.get("commit")
    verification = record.get("verification") if isinstance(record, dict) else None
    return (
        committer.get("login") == "web-flow"
        and committer.get("type") == "User"
        and isinstance(verification, dict)
        and verification.get("verified") is True
        and verification.get("reason") == "valid"
    )


def version_only(before: object, after: object, path: tuple[str, ...] = ()) -> bool:
    if before == after:
        return True
    if isinstance(before, dict) and isinstance(after, dict) and before.keys() == after.keys():
        return all(version_only(before[key], after[key], (*path, key)) for key in before)
    sections = {
        "dependencies",
        "dev-dependencies",
        "build-dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    }
    return (
        isinstance(before, str)
        and isinstance(after, str)
        and (
            (len(path) >= 2 and path[-2] in sections)
            or (len(path) >= 3 and path[-3] in sections and path[-1] == "version")
        )
    )


def python_pin_changes(before: object, after: object) -> set[tuple[str, str, str]]:
    """Compare only existing exact dotted package pins at four finite TOML locations."""
    normal: set[tuple[str, str, str]] = set()
    builders: set[tuple[str, str, str]] = set()
    pin = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9]+(?:\.[0-9]+)+)")

    def compare(old: object, new: object, path: tuple[str, ...]) -> None:
        if old == new:
            return
        if isinstance(old, dict) and isinstance(new, dict) and old.keys() == new.keys():
            for key in old:
                compare(old[key], new[key], (*path, key))
            return
        allowed = (
            path in {("project", "dependencies"), ("build-system", "requires")}
            or (len(path) == 3 and path[:2] == ("project", "optional-dependencies"))
            or (len(path) == 2 and path[0] == "dependency-groups")
        )
        if (
            not allowed
            or not isinstance(old, list)
            or not isinstance(new, list)
            or len(old) != len(new)
        ):
            raise RecoveryRefused("Python source changed outside exact dependency-version pins")
        for previous, current in zip(old, new, strict=True):
            if previous == current:
                continue
            left = pin.fullmatch(previous) if isinstance(previous, str) else None
            right = pin.fullmatch(current) if isinstance(current, str) else None
            if left is None or right is None or left[1] != right[1]:
                raise RecoveryRefused("Python dependency pin syntax, name or order is unsupported")
            changed = (left[1], left[2], right[2])
            (builders if path == ("build-system", "requires") else normal).add(changed)

    compare(before, after, ())
    if not normal or not builders <= normal:
        raise RecoveryRefused("Python builder must mirror a changed locked normal/dev package pin")
    return normal


def python_lock_coverage(
    api: core.GitHub,
    path: str,
    changes: set[tuple[str, str, str]],
    base: str,
    source: str,
    files: list[Any],
    trees: dict[str, dict[str, str]],
) -> None:
    """Use the normal PyPI identity/integrity decoder, never any changed lock bytes."""
    from .dependencies import _uv

    lock = "automation/uv.lock" if path == "automation/pyproject.toml" else "uv.lock"
    if not any(
        isinstance(item, dict)
        and item.get("filename") == lock
        and item.get("status") == "modified"
        and item.get("previous_filename") is None
        for item in files
    ):
        raise RecoveryRefused("Python pins require their modified same-project uv.lock")
    with tempfile.TemporaryDirectory(prefix="boxferry-retained-python-metadata-") as temporary:
        root = Path(temporary)
        before, after = root / "before.lock", root / "after.lock"
        before.write_bytes(required_file(api, lock, base, trees[base]))
        after.write_bytes(required_file(api, lock, source, trees[source]))
        old, new = _uv(before), _uv(after)
    for name, old_version, new_version in changes:
        normalized = re.sub(r"[-_.]+", "-", name).lower()
        previous = {package for package in old if package.name == normalized}
        current = {package for package in new if package.name == normalized}
        if len(previous) != 1 or len(current) != 1:
            raise RecoveryRefused(
                "Python pin coverage requires one canonical locked package per name"
            )
        left, right = next(iter(previous)), next(iter(current))
        if (
            left.version != old_version
            or right.version != new_version
            or old_version == new_version
            or left.ecosystem != "python"
            or right.ecosystem != "python"
            or left.source != "https://pypi.org"
            or right.source != "https://pypi.org"
            or not left.integrity
            or not right.integrity
        ):
            raise RecoveryRefused(
                "Python pin versions do not match exact old/new locked identities"
            )


def ordinary_native_changes(
    api: core.GitHub,
    comparison: dict[str, Any],
    candidate: core.Candidate,
    merge_base: str,
    trees: dict[str, dict[str, str]],
    modes: dict[str, dict[str, str]],
    *,
    python_manifests: bool = False,
) -> None:
    from .cargo_tools import COVERAGE_FILE, DOCKERFILE, coverage_version

    commits, files = comparison.get("commits"), comparison.get("files")
    if (
        not isinstance(commits, list)
        or not 1 <= len(commits) <= 20
        or type(comparison.get("total_commits")) is not int
        or type(comparison.get("ahead_by")) is not int
        or comparison.get("total_commits") != len(commits)
        or comparison.get("ahead_by") != len(commits)
        or not all(
            isinstance(commit, dict)
            and isinstance(commit.get("sha"), str)
            and core.SHA.fullmatch(commit["sha"]) is not None
            and renovate_commit(commit)
            for commit in commits
        )
        or not any(commit.get("sha") == candidate.source_head for commit in commits)
    ):
        raise RecoveryRefused(
            "native branch has unknown/human changes or incomplete commit ownership"
        )
    tip = api.get(f"commits/{candidate.source_head}")
    if tip.get("sha") != candidate.source_head or not renovate_commit(tip):
        raise RecoveryRefused("native branch tip is not the exact owned Renovate commit")
    if not isinstance(files, list) or not 1 <= len(files) < 300:
        raise RecoveryRefused("native ordinary dependency file scope is incomplete")
    seen: set[str] = set()
    for item in files:
        path = item.get("filename") if isinstance(item, dict) else None
        if (
            not isinstance(path, str)
            or path in seen
            or item.get("status") != "modified"
            or item.get("previous_filename") is not None
        ):
            raise RecoveryRefused(
                "native handoff requires unchanged closed dependency file ownership"
            )
        seen.add(path)
        cargo = path == "Cargo.toml" or re.fullmatch(r"crates/[^/]+/Cargo.toml", path) is not None
        npm = path in {"package.json", "automation/devcontainer/package.json"}
        python = python_manifests and path in {"pyproject.toml", "automation/pyproject.toml"}
        coverage = path == COVERAGE_FILE
        if path not in core.LOCK_PATHS and not cargo and not npm and not python and not coverage:
            raise RecoveryRefused(
                "retained source supports only the reviewed package manifests and known locks"
                if python_manifests
                else "native handoff excludes publication or unrelated product changes"
            )
        if (
            path not in trees[merge_base]
            or path not in trees[candidate.source_head]
            or (modes[merge_base][path] != modes[candidate.source_head][path])
        ):
            raise RecoveryRefused("native dependency file is new, missing or changed mode")
        if coverage:
            if DOCKERFILE in trees[merge_base] or DOCKERFILE in trees[candidate.source_head]:
                raise RecoveryRefused("coverage version file requires an image-less repository")
            before = required_file(api, path, merge_base, trees[merge_base])
            after = required_file(api, path, candidate.source_head, trees[candidate.source_head])
            try:
                previous, current = (
                    coverage_version(data.decode("ascii")) for data in (before, after)
                )
            except ValueError as error:
                raise RecoveryRefused("coverage version file is malformed") from error
            if (
                previous == current
                or before.replace(previous.encode(), current.encode(), 1) != after
            ):
                raise RecoveryRefused("coverage source requires a genuine version-only edit")
        if cargo or npm or python:
            before = required_file(api, path, merge_base, trees[merge_base])
            after = required_file(api, path, candidate.source_head, trees[candidate.source_head])
            if cargo or python:
                old, new = tomllib.loads(before.decode()), tomllib.loads(after.decode())
            else:
                old = json.loads(before, object_pairs_hook=unique_object)
                new = json.loads(after, object_pairs_hook=unique_object)
            if python:
                python_lock_coverage(
                    api,
                    path,
                    python_pin_changes(old, new),
                    merge_base,
                    candidate.source_head,
                    files,
                    trees,
                )
            elif not version_only(old, new):
                raise RecoveryRefused("native manifest includes a non-dependency-version change")


def native_proof(
    api: core.GitHub,
    run: dict[str, Any],
    candidate: core.Candidate,
    implementation: str,
    branch: str,
) -> dict[str, str]:
    """Prove a current-only transition; M is never described as old tested P/X/A."""
    require_live_rebase(api, candidate, branch)
    if hint_artifact(api, run) is not None:
        raise RecoveryRefused("native handoff requires complete true hint absence")
    comparison = api.get(f"compare/{candidate.base}...{candidate.source_head}")
    base = comparison.get("merge_base_commit")
    merge_base = core.revision(base.get("sha") if isinstance(base, dict) else None)
    base_commit = comparison.get("base_commit")
    if (
        not isinstance(base_commit, dict)
        or base_commit.get("sha") != candidate.base
        or comparison.get("status") not in {"ahead", "diverged"}
        or merge_base == candidate.base
    ):
        raise RecoveryRefused("native handoff has no genuine admitted reader transition")
    core.require_ancestor(api, merge_base, candidate.base)
    core.require_ancestor(api, merge_base, candidate.source_head)
    ordered_merge(api, candidate.head, candidate.base, candidate.source_head)
    modes: dict[str, dict[str, str]] = {
        sha: {}
        for sha in {
            merge_base,
            candidate.source_head,
            candidate.base,
            candidate.head,
        }
    }
    trees = {sha: inventory(api, sha, modes=modes[sha]) for sha in modes}
    catalogs = {
        sha: {
            path: (blob, modes[sha][path])
            for path, blob in tree.items()
            if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path)
        }
        for sha, tree in trees.items()
    }
    if (
        not catalogs[merge_base]
        or catalogs[candidate.source_head] != catalogs[merge_base]
        or catalogs[candidate.base] == catalogs[merge_base]
        or catalogs[candidate.head] != catalogs[candidate.base]
    ):
        raise RecoveryRefused("native source/current workflow catalogs do not prove a transition")
    manifests: dict[str, tuple[str, str] | None] = {}
    for sha, tree in trees.items():
        if MANIFEST_PATH not in tree:
            manifests[sha] = None
        else:
            content = required_file(api, MANIFEST_PATH, sha, tree)
            if len(content) > 8192:
                raise RecoveryRefused("native manifest record exceeds its bound")
            manifests[sha] = (modes[sha][MANIFEST_PATH], hashlib.sha256(content).hexdigest())
    if (
        manifests[candidate.source_head] != manifests[merge_base]
        or manifests[candidate.head] != manifests[candidate.base]
    ):
        raise RecoveryRefused(
            "native manifest presence/mode/bytes changed outside the trusted base"
        )
    path = core.workflow_file(api.repository)
    native_caller(required_file(api, path, merge_base, trees[merge_base]))
    native_age_failure(api, run)
    selected = authority(api, candidate.base, trees[candidate.base])
    if selected[0] != implementation:
        raise RecoveryRefused("current native handoff base does not select admitted C")
    reader_shape(required_file(api, path, candidate.base, trees[candidate.base]), implementation)
    reader_closure(api, implementation)
    ordinary_native_changes(api, comparison, candidate, merge_base, trees, modes)
    fingerprint = hashlib.sha256(
        json.dumps(
            {
                "merge_base": merge_base,
                "legacy_catalog": catalogs[merge_base],
                "current_catalog": catalogs[candidate.base],
                "legacy_manifest": manifests[merge_base],
                "current_manifest": manifests[candidate.base],
                "authority": implementation,
                "policy": [selected[1], hashlib.sha256(selected[2]).hexdigest()],
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()
    return {"merge_base_sha": merge_base, "transition_fingerprint": fingerprint}


def native_handoff(
    api: core.GitHub,
    run: dict[str, Any],
    candidate: core.Candidate,
    report: dict[str, Any],
    previous: dict[str, Any] | None,
    reservations: dict[str, Any],
    key: str,
    *,
    implementation: str,
    service_run: int,
    branch: str,
    now: datetime,
    context: ServiceContext,
) -> None:
    from .retry_selection import ProducerPolicy, source_policy

    if (
        source_policy(api.repository) is not ProducerPolicy.LEGACY
        or context.retry_accounting is not None
    ):
        return
    if spent_reservation(reservations, run["id"], candidate, label=True):
        return
    if not report_matches(report, candidate):
        raise RecoveryRefused("native no-hint handoff requires a full current N/B eligibility pass")
    if core.utc(run.get("created_at")) > context.created_at:
        raise RecoveryRefused("earlier-created service cannot target a future original CI run")
    proof = native_proof(api, run, candidate, implementation, branch)
    facts = protection(api, branch)
    bindings = {
        "kind": "native-legacy-handoff",
        "original_run_id": run["id"],
        "original_attempt": run["run_attempt"],
        "pull_request": candidate.number,
        "source_head_sha": candidate.source_head,
        "authority": implementation,
        **proof,
    }
    reservation = reservations.get(key)
    if reservation is None:
        require_live_rebase(api, candidate, branch)
        reservations[key] = {
            **bindings,
            "phase": "prepared",
            "prepared_at": now.isoformat(),
            "prepared_service_run": service_run,
            "protection": facts,
        }
        return
    if any(reservation.get(name) != value for name, value in bindings.items()):
        raise RecoveryRefused("native handoff transition changed; original budget is suspended")
    prior = None if previous is None else previous.get("recoveries", {}).get(key)
    if (
        not context.can_effect
        or previous is None
        or previous.get("implementation_revision") != implementation
        or not isinstance(prior, dict)
        or prior.get("phase") != "prepared"
        or any(prior.get(name) != value for name, value in bindings.items())
        or not report_matches(previous["reports"].get(candidate.head), candidate)
    ):
        return
    if native_proof(api, run, candidate, implementation, branch) != proof:
        raise RecoveryRefused("native transition drifted immediately before handoff")
    source_ref = require_rebase_owner(api, candidate, branch)
    consume(
        api,
        run,
        candidate,
        reservation,
        None,
        service_run,
        branch,
        now,
        context,
        source_ref=source_ref,
    )


def recover_run(
    api: core.GitHub,
    identifier: int,
    candidate: core.Candidate,
    report: dict[str, Any],
    state: dict[str, Any],
    previous: dict[str, Any] | None,
    reservations: dict[str, Any],
    reports: dict[str, Any],
    *,
    implementation: str,
    service_run: int,
    branch: str,
    now: datetime,
    context: ServiceContext,
    current_receipt: core.VerifiedCandidateReceipt | None = None,
) -> dict[str, Any]:
    from .retry_selection import allows_generic_retry

    mode = context.retry_accounting
    if not allows_generic_retry(api.repository, mode):
        return state
    if not context.can_prepare:
        return state
    if spent_reservation(reservations, identifier, candidate):
        return state
    if spent_ordinary(previous, identifier, candidate):
        # The normal equal-base path already consumed this original run's budget.
        # Do not depend on eventual run_attempt propagation or a changing merge SHA.
        return state
    key = hashlib.sha256(
        f"{api.repository}:{identifier}:{candidate.source_head}:{implementation}".encode()
    ).hexdigest()
    reservation = reservations.get(key)
    if reservation is not None and reservation.get("phase") != "prepared":
        return state
    kind = None
    label_handoff = False
    historical_recorded = False
    source_ref = None
    status_run = None
    evaluated_state = state
    try:
        run = original_run_identity(api, identifier, candidate, None)
        artifact = hint_artifact(api, run)
        if artifact is None:
            if mode is not None:
                return state
            original_attempt_jobs(api, run, frozenset())
            native_handoff(
                api,
                run,
                candidate,
                report,
                previous,
                reservations,
                key,
                implementation=implementation,
                service_run=service_run,
                branch=branch,
                now=now,
                context=context,
            )
            return state
        hint = candidate_hint(api, run, candidate, artifact=artifact)
        if hint["base_sha"] == candidate.base:
            return state  # The unchanged ordinary equal-base path owns this run.
        historical, kind, reader_revision, excluded_jobs = graph_proof(
            api, run, candidate, implementation, hint=hint
        )
        label_handoff = kind == "handoff"
        if label_handoff and mode is not None:
            return state
        original_attempt_jobs(api, run, excluded_jobs)
        if label_handoff:
            if spent_reservation(reservations, identifier, candidate, label=True):
                return state
            source_ref = require_rebase_owner(api, candidate, branch)
        facts = protection(api, branch)
        before = core.observe_receipt_status_page(api, historical.head)
        old_report = core.evaluate(api, historical, state, now, historical=True)
        evaluated_state = old_report.pop("state")

        if not label_handoff and not core.still_current(
            api, candidate, branch, defer_on_deadline=True
        ):
            raise RecoveryRefused("source/current candidate changed during historical evaluation")
        # Queued workflows can be created before a preparation's wall-clock timestamp.
        # Scan from the original CI creation, including failed and cancelled executions.
        if core.utc(run.get("created_at")) > context.created_at:
            raise RecoveryRefused("earlier-created service cannot target a future original CI run")
        bindings = {
            "original_run_id": identifier,
            "original_attempt": run["run_attempt"],
            "pull_request": candidate.number,
            "source_head_sha": candidate.source_head,
            "authority": implementation,
            "hinted_candidate_sha": historical.head,
            "hinted_base_sha": historical.base,
            "kind": kind,
        }
        if reservation is not None and any(
            reservation.get(name) != value for name, value in bindings.items()
        ):
            raise RecoveryRefused("prepared recovery binding changed; retry budget is suspended")
        historical_receipt = None
        if label_handoff:
            status_run, receipt = historical_status_run(
                api,
                historical,
                old_report,
                service_run,
                now,
                implementation,
                reader_revision,
                branch,
                protected_queue_required=False,
                before=before,
            )
            # Discovery may have outlasted the selected owner or the protected graph.
            require_live_rebase(api, candidate, branch, source_ref=source_ref)
            api.check_deadline()
            if status_run is not None:
                if old_report["status"] == "pass" and isinstance(before, tuple):
                    accepted, _ready = core.confirm_or_publish_candidate_pass(
                        api, old_report, service_run, before, receipt
                    )
                    if not accepted:
                        raise RecoveryRefused("historical status changed before the handoff")
                else:
                    core.report_status(api, old_report, status_run)
            reports[historical.head] = old_report
            state = evaluated_state
            historical_recorded = True
        else:
            accepted, historical_receipt = publish_historical_report(
                api,
                historical,
                old_report,
                service_run,
                now,
                implementation,
                reader_revision,
                branch,
                protected_queue_required=False,
                before=before,
            )
            if accepted:
                reports[historical.head] = old_report
            else:
                reports.pop(historical.head, None)
        if reservation is None:
            if label_handoff and status_run is not None:
                # The status write itself may have outlasted the live binding.
                require_live_rebase(api, candidate, branch, source_ref=source_ref)
                api.check_deadline()
            reservations[key] = {
                **bindings,
                "phase": "prepared",
                "prepared_at": now.isoformat(),
                "prepared_service_run": service_run,
                "protection": facts,
            }
            return evaluated_state
        if kind == "retained-graph":
            ready = (
                prepared_in_prior_checkpoint(context, key, reservation)
                and historical_receipt is not None
                and report_matches(report, candidate)
                and current_receipt is not None
                and current_receipt.run_id != service_run
                and report_matches(current_receipt.report, candidate)
                and not (current_receipt.report.keys() & {"evidence_kind", "fresh_binding"})
                and not current_receipt.report.get("protected_queue_required")
            )
        else:
            # A label requests a fresh graph; it does not approve either graph or waive its hold.
            previous_reports = {} if previous is None else previous["reports"]
            prior = (previous_reports.get(historical.head), previous_reports.get(candidate.head))
            ready = all(
                report_matches(value, expected, frozenset({"pass", "waiting"}))
                for value, expected in zip(
                    (old_report, report, *prior),
                    (historical, candidate, historical, candidate),
                    strict=True,
                )
            )
        if ready and context.can_effect:
            consume(
                api,
                run,
                candidate,
                reservation,
                reader_revision,
                service_run,
                branch,
                now,
                context,
                historical_receipt=historical_receipt,
                historical_candidate=None if label_handoff else historical,
                current_receipt=None if label_handoff else current_receipt,
                source_ref=source_ref,
                excluded_jobs=excluded_jobs,
            )
    except RebaseOwnerRefused:
        # Keep the ordinary report and any previously recorded handoff evidence.
        if label_handoff:
            return state
        raise
    except AccountingPreclaimDeferred as error:
        raise RecoveryProofDeferred(str(error), evaluated_state) from error
    except ValueError as error:
        if (
            isinstance(error, core.PROOF_TIMEOUTS)
            and (
                kind is not None
                or (reservation is not None and reservation["kind"] == "retained-graph")
            )
            and (reservation is None or reservation["phase"] == "prepared")
        ):
            raise RecoveryProofDeferred(str(error), evaluated_state) from error
        if reservation is not None:
            reservation["phase"] = "suspended"
            reservation["reason"] = str(error)
        if historical_recorded:
            if reservation is None:
                raise RecoveryRefusedAfterObservation(str(error), state) from error
            return state
        raise RecoveryRefused(str(error)) from error
    return evaluated_state


class RetainedBindingChanged(RecoveryRefused):
    """An observed identity/target movement cannot restart resolution within this actor."""


@dataclass(frozen=True)
class RetainedBinding:
    """A historical PR graph and observed live target, never a current merge candidate."""

    historical: core.Candidate
    target: str
    identity: str
    excluded_jobs: frozenset[str] = frozenset()


def static_pr_exclusions(repository: str, caller: bytes, policy: bytes) -> frozenset[str]:
    """Recognize only three reviewed false-on-PR job shapes, not selector expressions."""
    blocks = job_blocks(caller)
    try:
        jobs = json.loads(policy, object_pairs_hook=unique_object)["jobs"]
    except (ValueError, KeyError, TypeError) as error:
        raise RecoveryRefused(
            "static event exclusions lack a trusted policy job inventory"
        ) from error
    if (
        not isinstance(jobs, list)
        or not 1 <= len(jobs) <= 100
        or not all(isinstance(job, str) and re.fullmatch(r"[A-Za-z0-9_-]+", job) for job in jobs)
        or len(set(jobs)) != len(jobs)
    ):
        raise RecoveryRefused("static event exclusions have malformed policy jobs")
    shapes: tuple[tuple[str, str, str], ...] = ()
    if repository == "Strukturpiloten/docker-lens":
        shapes = (
            (
                "hosted-prerequisite-diagnostic",
                "Hosted prerequisite diagnostic (not native validation)",
                "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'",
            ),
            (
                "native-conformance",
                "Native Engine ${{ matrix.lane }}",
                "github.event_name == 'push' && github.ref == 'refs/heads/main'",
            ),
        )
    elif repository == "Strukturpiloten/boxferry-website":
        shapes = (
            (
                "publish-site",
                "Publish validated website",
                ">-\n      github.event_name == 'push' && github.ref == 'refs/heads/main' &&\n"
                "      needs.pr-gate.result == 'success'",
            ),
        )
    excluded: set[str] = set()
    for identifier, name, condition in shapes:
        if identifier not in blocks:
            continue
        block = blocks[identifier]
        names = re.findall(r"(?m)^    name: ([^\n]+)$", block)
        conditions = re.findall(r"(?m)^    if: ([^\n]*(?:\n      [^\n]+)*)", block)
        if names != [name] or conditions != [condition] or identifier in jobs:
            raise RecoveryRefused("non-PR job differs from its exact trusted event shape")
        if sum(f"    name: {name}\n" in value for value in blocks.values()) != 1:
            raise RecoveryRefused("static excluded job name is ambiguous")
        if identifier == "native-conformance":
            strategy = re.findall(r"(?m)^    strategy:\n((?:      [^\n]*\n)+)", block)
            expected = (
                "      fail-fast: false\n      matrix:\n        lane:\n          [\n"
                "            debian11-rootful,\n            debian11-rootless,\n"
                "            upstream-rootful,\n            upstream-rootless,\n          ]\n"
            )
            if strategy != [expected]:
                raise RecoveryRefused("native event exclusion has an unsupported matrix shape")
            gate = blocks.get("check-gate", "")
            revisions = re.findall(
                rf"(?m)^    uses: {re.escape(READER_PATH)}@([a-f0-9]{{40}})"
                r"(?:[ \t]+#[^\n]*)?$",
                blocks.get("lockfile-release-age", ""),
            )
            checkouts = re.findall(
                r"(?m)^        uses: (actions/checkout@[a-f0-9]{40} # v[0-9]+\.[0-9]+\.[0-9]+)$",
                gate,
            )
            if len(revisions) != 1 or len(checkouts) != 1:
                raise RecoveryRefused("native aggregate lacks its exact immutable pin bindings")
            expected_gate = _DOCKER_REQUIRED_GATE.replace(
                "__ADMISSION_SHA__", revisions[0]
            ).replace("__CHECKOUT_PIN__", checkouts[0])
            accepted_gates = (
                expected_gate,
                expected_gate.replace("    runs-on: ubuntu-24.04\n", "    runs-on: ubuntu-26.04\n"),
            )
            if gate.rstrip("\n") not in {value.rstrip("\n") for value in accepted_gates}:
                raise RecoveryRefused(
                    "native event exclusion requires the complete reviewed aggregate"
                )
        if identifier == "publish-site" and (
            "    needs: [pr-gate]\n" not in block
            or "    needs: [validation-plan, quality, lockfile-release-age]\n"
            not in blocks.get("pr-gate", "")
        ):
            raise RecoveryRefused("publisher exclusion is not downstream of the fixed PR gate")
        excluded.add(name)
    if repository == "Strukturpiloten/docker-lens" and len(excluded) != len(shapes):
        raise RecoveryRefused("Docker PR exclusions require both exact protected jobs")
    return frozenset(excluded)


def _retained_base(api: core.GitHub, merge: str, source: str, target: str) -> str:
    # Only the exact immutable graph is shared, and only within one W proof.
    # The caller always brackets it with fresh PR and branch reads.
    cache = api._retained_graph_proof
    key = (api.repository, merge, source, target)
    if cache is not None and key in cache:
        api.check_scheduled_work()
        api.check_deadline()
        return cache[key]
    commit = api.get(f"git/commits/{merge}")
    parents = commit.get("parents")
    if not isinstance(parents, list) or len(parents) != 2:
        raise RecoveryRefused("retained original lacks two ordered merge parents")
    parent = parents[0]
    base = core.revision(parent.get("sha") if isinstance(parent, dict) else None)
    if api._retained_content is None and cache is None and api._ordinary_objects is None:
        ordered_merge(api, merge, base, source)
    else:
        _check_ordered_merge(commit, merge, base, source)
    if base == target:
        raise RecoveryRefused("retained original is not an older-base graph")
    core.require_ancestor(api, base, target)
    comparison = api.get(f"compare/{target}...{merge}")
    merge_base = comparison.get("merge_base_commit")
    if (
        comparison.get("status") != "diverged"
        or not isinstance(merge_base, dict)
        or merge_base.get("sha") != base
    ):
        raise RecoveryRefused("PR does not expose the supported stale original merge")
    api.check_deadline()
    if cache is not None and not cache:
        cache[key] = base
    return base


def retained_pr(api: core.GitHub, number: int, branch: str) -> RetainedBinding:
    """Positively prove the stale [P,H] graph; the live candidate resolver stays strict."""

    def identity(pull: dict[str, Any]) -> tuple[tuple[str, str, str, str, str], str]:
        value = core.pr_identity(pull, api.repository, number, expected_target=branch)
        source_ref = renovate_source_ref(pull, api.repository, value)
        title = pull.get("title")
        if source_ref is None or not isinstance(title, str) or not 1 <= len(title) <= 512:
            raise RecoveryRefused("retained original requires an unchanged owned Renovate PR")
        fingerprint = hashlib.sha256(
            json.dumps([value, title, source_ref], separators=(",", ":")).encode()
        ).hexdigest()
        return value, fingerprint

    observed, fingerprint = identity(api.get(f"pulls/{number}"))
    _, merge, source, actor, actor_type = observed
    target = core.target_revision(api, branch)
    base = _retained_base(api, merge, source, target)
    try:
        unchanged = identity(api.get(f"pulls/{number}")) == (observed, fingerprint)
        unchanged = unchanged and core.target_revision(api, branch) == target
    except core.PROOF_TIMEOUTS:
        raise
    except ValueError as error:
        raise RetainedBindingChanged("retained PR changed during proof") from error
    if not unchanged:
        raise RetainedBindingChanged("retained PR source, title or target moved during proof")
    return RetainedBinding(
        core.Candidate(base, merge, number, source, actor, actor_type, "pull_request"),
        target,
        fingerprint,
    )


def probe_retained(
    api: core.GitHub,
    number: int,
    branch: str,
    *,
    run: dict[str, Any] | None = None,
    source_head: str | None = None,
) -> RetainedBinding | None:
    """A bounded hint locates work; only affirmative stale proof selects recovery."""
    try:
        if run is None:
            if not isinstance(source_head, str) or core.SHA.fullmatch(source_head) is None:
                return None
            workflow = core.workflow_file(api.repository).rsplit("/", 1)[1]
            listing = api.get(
                f"actions/workflows/{workflow}/runs?head_sha={source_head}&per_page=20"
            )
            runs = listing.get("workflow_runs")
            if not isinstance(runs, list) or len(runs) > 20:
                return None
            run = next(
                (
                    item
                    for item in runs
                    if isinstance(item, dict) and core.candidate_run(api, item, source_head)
                ),
                None,
            )
            if run is None:
                return None
        artifact = hint_artifact(api, run)
        if artifact is None:
            return None  # No extra live PR/target reads for ordinary no-hint callers.
        binding = retained_pr(api, number, branch)
        hint = candidate_hint(api, run, binding.historical, artifact=artifact)
        if (hint["candidate_sha"], hint["base_sha"]) != (
            binding.historical.head,
            binding.historical.base,
        ):
            return None
        return binding
    except RetainedBindingChanged as error:
        raise core.EligibilityError("retained binding moved; next event must re-resolve") from error
    except ValueError:
        # A failed locator/proof grants no authority; the strict live resolver decides.
        return None


def retained_proof(
    api: core.GitHub,
    number: int,
    implementation: str,
    branch: str,
    *,
    boxferry_admission: bool = False,
) -> RetainedBinding:
    """Reuse closed source/reader and ordinary dependency ownership, without inventing N/B."""
    binding = retained_pr(api, number, branch)
    original = binding.historical
    comparison = api.get(f"compare/{original.base}...{original.source_head}")
    base_commit, merge_base = comparison.get("base_commit"), comparison.get("merge_base_commit")
    if not isinstance(base_commit, dict) or not isinstance(merge_base, dict):
        raise RecoveryRefused("retained source comparison lacks exact base/merge-base metadata")
    source_base = core.revision(merge_base.get("sha"))
    if (
        base_commit.get("sha") != original.base
        or comparison.get("status") not in {"ahead", "diverged"}
        or (comparison["status"] == "ahead") != (source_base == original.base)
    ):
        raise RecoveryRefused("retained source comparison is not anchored to the original base")
    if source_base != original.base:
        core.require_ancestor(api, source_base, original.base)
        core.require_ancestor(api, source_base, original.source_head)
    modes: dict[str, dict[str, str]] = {
        sha: {}
        for sha in {original.base, original.head, original.source_head, binding.target, source_base}
    }
    trees = {sha: inventory(api, sha, modes=modes[sha]) for sha in modes}
    catalogs = [
        {
            path: (blob, modes[sha][path])
            for path, blob in tree.items()
            if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path)
        }
        for sha, tree in trees.items()
    ]
    if not all(catalogs) or any(catalog != catalogs[0] for catalog in catalogs):
        raise RecoveryRefused("retained original workflow catalogs changed; transition required")
    selected = authority(api, original.base, trees[original.base], modes=modes[original.base])
    if selected[0] != implementation or any(
        authority(api, sha, tree, modes=modes[sha]) != selected for sha, tree in trees.items()
    ):
        raise RecoveryRefused("retained original requires the same admitted authority and policy")
    caller_path = core.workflow_file(api.repository)
    caller = required_file(
        api,
        caller_path,
        original.base,
        trees[original.base],
        mode=modes[original.base].get(caller_path),
    )
    if boxferry_admission and api.repository != core.PRODUCER_REPOSITORY:
        raise RecoveryRefused("retained original v2 reader belongs to another repository")
    reader_shape(caller, implementation, boxferry_admission=boxferry_admission)
    reader_closure(api, implementation)
    ordinary_native_changes(
        api, comparison, original, source_base, trees, modes, python_manifests=True
    )
    excluded = static_pr_exclusions(api.repository, caller, selected[2])
    if retained_pr(api, number, branch) != binding:
        raise RecoveryRefused("retained binding changed during closed-source proof")
    core._native_retained_candidate(api, original)
    return RetainedBinding(original, binding.target, binding.identity, excluded)


def recover_retained(
    api: core.GitHub,
    number: int,
    state: dict[str, Any],
    previous: dict[str, Any] | None,
    reservations: dict[str, Any],
    reports: dict[str, Any],
    *,
    implementation: str,
    service_run: int,
    branch: str,
    now: datetime,
    context: ServiceContext,
    original_run_id: int | None = None,
) -> dict[str, Any]:
    """Recheck only O/P and retry its existing waiter; fresh protected Q remains mandatory."""
    from .retry_selection import allows_generic_retry

    if not context.can_prepare or not allows_generic_retry(
        api.repository, context.retry_accounting
    ):
        return state
    observed = retained_pr(api, number, branch)
    historical = observed.historical
    if original_run_id is None:
        file_name = core.workflow_file(api.repository).rsplit("/", 1)[1]
        listing = api.get(
            f"actions/workflows/{file_name}/runs?head_sha={historical.source_head}&per_page=20"
        )
        runs = listing.get("workflow_runs")
        if not isinstance(runs, list) or len(runs) > 20:
            raise RecoveryRefused("retained original CI discovery exceeds its bound")
        run = next(
            (
                item
                for item in runs
                if isinstance(item, dict) and core.candidate_run(api, item, historical.source_head)
            ),
            None,
        )
        if run is None:
            return state
        original_run_id = run.get("id")
    if type(original_run_id) is not int or original_run_id < 1:
        raise RecoveryRefused("retained original run identifier is malformed")
    key = hashlib.sha256(
        f"{api.repository}:{original_run_id}:{historical.source_head}:{implementation}".encode()
    ).hexdigest()
    reservation = reservations.get(key)
    if spent_reservation(reservations, original_run_id, historical):
        return state
    if (reservation is not None and reservation.get("phase") != "prepared") or spent_ordinary(
        previous, original_run_id, historical
    ):
        return state
    try:
        raw = api.get(f"actions/runs/{original_run_id}")
        if raw.get("status") != "completed" or raw.get("conclusion") == "success":
            return state
        proof = retained_proof(api, number, implementation, branch)
        if (proof.historical, proof.target, proof.identity) != (
            observed.historical,
            observed.target,
            observed.identity,
        ):
            raise RecoveryRefused("retained original changed during discovery")
        run = original_run(
            api, original_run_id, historical, implementation, excluded_jobs=proof.excluded_jobs
        )
        hint = candidate_hint(api, run, historical)
        if (hint["candidate_sha"], hint["base_sha"]) != (historical.head, historical.base):
            raise RecoveryRefused("hint does not locate the observed stale original graph")
        from .fresh_binding import historical_event_selection

        historical_event_selection(api, run, historical)
        if core.utc(run.get("created_at")) > context.created_at:
            raise RecoveryRefused("earlier-created service cannot target future original CI run")
        facts = protection(api, branch)
        bindings = {
            "original_run_id": original_run_id,
            "original_attempt": run["run_attempt"],
            "pull_request": historical.number,
            "source_head_sha": historical.source_head,
            "authority": implementation,
            "hinted_candidate_sha": historical.head,
            "hinted_base_sha": historical.base,
            "original_identity_sha256": proof.identity,
            "kind": "retained-original",
        }
        if reservation is not None and any(
            reservation.get(name) != value for name, value in bindings.items()
        ):
            raise RecoveryRefused("prepared retained-original bindings changed; budget suspended")
        before = core.observe_receipt_status_page(api, historical.head)
        report = core.evaluate(api, historical, state, now, historical=True)
        state = report.pop("state")
        if retained_pr(api, number, branch) != observed:
            raise RecoveryRefused("retained original changed during metadata evaluation")
        accepted, historical_receipt = publish_historical_report(
            api,
            historical,
            report,
            service_run,
            now,
            implementation,
            implementation,
            branch,
            protected_queue_required=True,
            before=before,
        )
        if accepted:
            reports[historical.head] = report
        else:
            reports.pop(historical.head, None)
        if reservation is None:
            reservations[key] = {
                **bindings,
                "phase": "prepared",
                "prepared_at": now.isoformat(),
                "prepared_service_run": service_run,
                "protection": facts,
            }
        elif historical_receipt is not None and prepared_in_prior_checkpoint(
            context, key, reservation
        ):
            consume(
                api,
                run,
                historical,
                reservation,
                implementation,
                service_run,
                branch,
                now,
                context,
                retained=proof,
                historical_receipt=historical_receipt,
            )
        return state
    except AccountingPreclaimDeferred as error:
        raise RecoveryProofDeferred(str(error), state) from error
    except ValueError as error:
        if isinstance(error, core.PROOF_TIMEOUTS) and (
            reservation is None or reservation["phase"] == "prepared"
        ):
            raise RecoveryProofDeferred(str(error), state) from error
        if reservation is not None:
            reservation["phase"] = "suspended"
            reservation["reason"] = str(error)
        raise RecoveryRefused(str(error)) from error


def recover(
    api: core.GitHub,
    candidate: core.Candidate,
    report: dict[str, Any],
    state: dict[str, Any],
    previous: dict[str, Any] | None,
    reservations: dict[str, Any],
    reports: dict[str, Any],
    *,
    implementation: str,
    service_run: int,
    branch: str,
    now: datetime,
    context: ServiceContext,
    diagnostics: core.OperatorObservations | None = None,
    current_receipt: core.VerifiedCandidateReceipt | None = None,
) -> dict[str, Any]:
    """Prepare then consume one older-base recovery; equal-base retries stay separate."""
    from .retry_selection import allows_generic_retry

    if candidate.scope != "pull_request" or not allows_generic_retry(
        api.repository, context.retry_accounting
    ):
        return state
    file_name = core.workflow_file(api.repository).rsplit("/", 1)[1]
    listing = api.get(
        f"actions/workflows/{file_name}/runs?head_sha={candidate.source_head}&per_page=20"
    )
    runs = listing.get("workflow_runs", [])
    if not isinstance(runs, list) or len(runs) > 20:
        raise RecoveryRefused("candidate CI listing exceeds its supported recovery bound")
    for summary in runs:
        if not core.candidate_run(api, summary, candidate.source_head):
            continue
        prs = summary.get("pull_requests", [])
        if len(prs) != 1 or prs[0].get("number") != candidate.number:
            continue
        identifier = summary.get("id")
        if type(identifier) is not int or identifier < 1:
            raise RecoveryRefused("original CI identifier is malformed")
        if diagnostics is not None:
            diagnostics.record_run(identifier, summary)
        return recover_run(
            api,
            identifier,
            candidate,
            report,
            state,
            previous,
            reservations,
            reports,
            implementation=implementation,
            service_run=service_run,
            branch=branch,
            now=now,
            context=context,
            current_receipt=current_receipt,
        )
    return state
