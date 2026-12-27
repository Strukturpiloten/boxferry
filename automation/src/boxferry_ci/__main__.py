"""Shared workflow entry point. All repository configuration is explicit."""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import signal
import sys
import tempfile
import time
import tomllib
from collections.abc import Callable
from functools import partial
from pathlib import Path

from boxferry_ci.contracts import ContractError, exact_sha, object_value, relative_path
from boxferry_ci.gate import (
    GateDiagnostics,
    GateFailure,
    supplemental_gate_diagnostics,
    verify_devcontainer_gate,
    verify_gate,
    verify_native_conformance,
)
from boxferry_ci.planner import Comparison, git, git_text, make_plan, verify_policy_revision
from boxferry_ci.podman_native import NATIVE_JOB, select_native_conformance
from boxferry_ci.policy import DEFAULT_TASKS, Policy, Task, load_policy
from boxferry_ci.runner import (
    RunCancelled,
    RunResult,
    append_job_summary,
    protected_values,
    redact,
    run,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "gate", "run", "run-local", "check-task", "check-focused"):
        command = sub.add_parser(name)
        command.add_argument("--repository-root", type=Path, required=True)
        location = command.add_mutually_exclusive_group(required=True)
        location.add_argument("--config", type=Path)
        location.add_argument("--policy-root", type=Path)
        command.add_argument("--event", default="local" if name == "run-local" else "")
        command.add_argument("--base-sha", default="")
        command.add_argument("--head-sha", default="")
        command.add_argument("--tested-sha", "--candidate-sha", dest="tested_sha", default="")
        command.add_argument("--policy-sha", default="")
        command.add_argument("--automation-sha", default="")
        command.add_argument("--report-json", type=Path)
        command.add_argument("--summary", type=Path)
        if name in {"plan", "run-local"}:
            command.add_argument("--base-ref", default="origin/main")
            command.add_argument("--force-full", "--full", dest="force_full", action="store_true")
        if name in {"plan", "gate"}:
            command.add_argument(
                "--bootstrap-podman-native-conformance",
                action="store_true",
                help="Enable the native prerequisite on the reviewed pre-adoption PodmanLens base.",
            )
        if name == "plan":
            command.add_argument("--github-output", type=Path)
        elif name == "gate":
            command.add_argument("--plan-json", required=True)
            command.add_argument("--needs-json", required=True)
            command.add_argument("--require-focused-observation", action="store_true")
            command.add_argument(
                "--devcontainer-validation",
                action="store_true",
                help="Require reviewed Dev Container seed/selected exact-candidate evidence.",
            )
        elif name in {"run", "check-task"}:
            command.add_argument("--task", required=True)
            if name == "run":
                command.add_argument("--require-configured-task", action="store_true")
        elif name == "run-local":
            command.add_argument("--docs-only", action="store_true")
        else:
            command.add_argument("--profile", required=True)
        if name in {"plan", "check-focused"}:
            command.add_argument("--focused-observation")
    dependencies = sub.add_parser("dependencies")
    dependencies.add_argument("--base", type=Path, required=True)
    dependencies.add_argument("--head", type=Path, required=True)
    dependencies.add_argument("--repository-root", type=Path)
    dependencies.add_argument("--state", type=Path)
    dependencies.add_argument("--output", type=Path, required=True)
    sub.add_parser("tools", help="Install canonical integrity-pinned Linux development tools")
    return parser


def _policy(args: argparse.Namespace) -> Policy:
    config = args.config or args.policy_root / "scripts/validation-policy.json"
    policy = load_policy(config)
    strict = args.command in {"check-task", "check-focused"} or getattr(
        args, "require_configured_task", False
    )
    if strict or args.automation_sha:
        from boxferry_ci.bootstrap import automation_identity

        expected = exact_sha(args.automation_sha, "automation SHA")
        automation_identity(args.repository_root, expected, allow_dirty_self=not strict)
    if args.command in {"run", "run-local", "check-task"}:
        if strict:
            exact_sha(args.tested_sha, "tested SHA")
            expected_policy = exact_sha(args.policy_sha, "trusted policy SHA")
            if git_text(policy.path.parent, "rev-parse", "HEAD") != expected_policy:
                raise ContractError("policy checkout does not match the trusted policy SHA")
        if args.tested_sha and git_text(args.repository_root, "rev-parse", "HEAD") != exact_sha(
            args.tested_sha, "tested SHA"
        ):
            raise ContractError("source checkout does not match the tested SHA")
        if args.event in {"pull_request", "merge_group"}:
            verify_policy_revision(
                policy,
                args.policy_sha,
                Comparison(
                    args.event,
                    exact_sha(args.base_sha, "base SHA"),
                    exact_sha(args.head_sha, "head SHA"),
                    exact_sha(args.tested_sha, "tested SHA"),
                ),
            )
        elif strict:
            # Shared source admission selects trusted policy independently of the candidate.
            # Recheck its immutable bytes at preflight and again at execution.
            verify_policy_revision(
                policy,
                args.policy_sha,
                Comparison(
                    args.event,
                    exact_sha(args.policy_sha, "trusted policy SHA"),
                    exact_sha(args.tested_sha, "tested SHA"),
                    exact_sha(args.tested_sha, "tested SHA"),
                ),
            )
    return policy


def _task(args: argparse.Namespace, policy: Policy) -> Task:
    if getattr(args, "command", "") == "check-task" or getattr(
        args, "require_configured_task", False
    ):
        if args.task not in policy.tasks:
            raise ContractError(
                f"task {args.task!r} is not explicitly configured for {policy.repository}"
            )
        return policy.tasks[args.task]
    if args.task != "rust-quality" or args.task in policy.tasks:
        return policy.task(args.task)
    # Optional aliases are selected from trusted policy history, never PR source.
    trusted_root = Path(git_text(policy.path.parent, "rev-parse", "--show-toplevel"))
    revision = exact_sha(
        args.policy_sha or git_text(trusted_root, "rev-parse", "HEAD"), "policy SHA"
    )
    raw = git(trusted_root, "show", f"{revision}:.cargo/config.toml")
    if raw is None:
        raise ContractError("trusted Rust alias inventory is missing")
    aliases = object_value(tomllib.loads(raw.decode()).get("alias"), "trusted cargo aliases")
    mandatory = ("ci-check", "ci-policy", "ci-clippy", "ci-test", "ci-doctest", "ci-doc")
    if not set(mandatory) <= aliases.keys():
        raise ContractError("trusted Rust alias inventory lacks the standard quality contract")
    optional = ("ci-core", "ci-compose", "ci-podman", "ci-quadlet", "ci-application", "ci-package")
    calls = [DEFAULT_TASKS["rust-quality"][0]]
    calls.extend(("cargo", alias) for alias in (*mandatory, *optional) if alias in aliases)
    return Task(tuple(calls))


def _snapshot(root: Path, revision: str, target: Path) -> None:
    from .operational import MAX_FILE_BYTES, SnapshotCache, inventory_blobs

    revision = exact_sha(revision, "dependency revision")
    listing = git(root, "ls-tree", "-r", "-z", revision) or b""
    if len(listing) > 4 * 1024 * 1024:
        raise ContractError("dependency tree exceeded its metadata byte budget")
    entries: list[dict[str, str]] = []
    for raw in listing.split(b"\0"):
        if not raw:
            continue
        metadata, raw_path = raw.split(b"\t", 1)
        mode, kind, sha = metadata.decode("ascii").split(" ")
        entries.append(
            {
                "mode": mode,
                "type": kind,
                "sha": sha,
                "path": relative_path(raw_path.decode("utf-8"), "dependency metadata path"),
            }
        )
    from .git_source import INVENTORY

    operational = inventory_blobs({"truncated": False, "tree": entries}, extra_paths=(INVENTORY,))
    cache = SnapshotCache()
    started = time.monotonic()
    count, total = 0, 0
    for entry in entries:
        path = entry["path"]
        if path not in {
            "Cargo.lock",
            "package-lock.json",
            "uv.lock",
            "automation/uv.lock",
            "Cargo.toml",
        }:
            if path not in operational and (
                not path.startswith("crates/") or not path.endswith("/Cargo.toml")
            ):
                continue
        if entry["type"] != "blob" or entry["mode"] not in {"100644", "100755"}:
            raise ContractError("dependency input is not a regular immutable Git blob")
        count += 1
        if count > 128 or time.monotonic() - started > 60:
            raise ContractError("dependency snapshot exceeded its file/time budget")
        content = git(root, "show", f"{revision}:{path}")
        if content is None:
            raise ContractError(f"dependency metadata unavailable at {revision}: {path}")
        if len(content) > MAX_FILE_BYTES:
            raise ContractError("dependency snapshot file exceeded its byte budget")
        total += len(content)
        if total > 8_000_000:
            raise ContractError("dependency snapshot exceeded its total byte budget")
        cache.put(entry["sha"], content)
        destination = target / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)


def _plan(
    args: argparse.Namespace, policy: Policy, *, gate_observation: str | None = None
) -> dict[str, object]:
    observation = (
        gate_observation if args.command == "gate" else getattr(args, "focused_observation", None)
    )
    observed_path = None
    if observation is not None:
        from boxferry_ci.focused_observation import verified_path

        observed_path = verified_path(
            args.repository_root,
            policy,
            Comparison(args.event, args.base_sha, args.head_sha, args.tested_sha),
            args.automation_sha,
            "check" if args.command == "check-focused" else args.command,
            observation,
        )
    return make_plan(
        args.repository_root,
        policy,
        event=args.event,
        base_sha=args.base_sha,
        head_sha=args.head_sha,
        tested_sha=args.tested_sha,
        policy_sha=args.policy_sha,
        base_ref=getattr(args, "base_ref", "origin/main"),
        force_full=getattr(args, "force_full", False),
        observed_path=observed_path,
    )


def _native_selection(
    args: argparse.Namespace, policy: Policy, plan: dict[str, object]
) -> bool | None:
    return select_native_conformance(
        args.repository_root,
        policy,
        Comparison(
            args.event,
            exact_sha(plan["base_sha"], "base SHA"),
            exact_sha(plan["head_sha"], "head SHA"),
            exact_sha(plan["tested_sha"], "tested SHA"),
        ),
        bootstrap=args.bootstrap_podman_native_conformance,
    )


def _write_report(args: argparse.Namespace, report: dict[str, object]) -> None:
    path: Path | None = getattr(args, "report_json", None)
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        encoded = redact(json.dumps(report, indent=2, sort_keys=True), protected_values(os.environ))
        path.write_text(encoded + "\n", encoding="utf-8")
    summary: Path | None = getattr(args, "summary", None)
    if summary is None and os.environ.get("GITHUB_STEP_SUMMARY"):
        summary = Path(os.environ["GITHUB_STEP_SUMMARY"])
    append_job_summary(
        summary, lambda: _render_report_summary(report), path, getattr(args, "github_output", None)
    )


def _render_report_summary(report: dict[str, object]) -> str:
    stream = io.StringIO()
    stream.write(f"Validation: {report.get('status', 'unknown')}\n\n")
    results = report.get("results", [])
    if isinstance(results, list):
        for result in results:
            if isinstance(result, dict) and isinstance(result.get("diagnostic"), dict):
                if isinstance(result.get("argv"), list):
                    command = redact(json.dumps(result["argv"]), protected_values(os.environ))
                    stream.write(f"- argv: {command}\n")
                diagnostic = result["diagnostic"]
                for key in (
                    "stage",
                    "cause",
                    "affected_input",
                    "evidence_link",
                    "next_action",
                ):
                    text = redact(str(diagnostic.get(key, "")), protected_values(os.environ))
                    text = text.replace("\n", " ")
                    if key == "next_action" and report.get("stage") == "gate":
                        text = (
                            "Inspect the exact Required CI inputs and any independent job "
                            "failures before deciding how to obtain new CI."
                        )
                    stream.write(f"- {key}: {text}\n")
    if "cause" in report:
        stream.write(f"Cause: {report['cause']}\n")
    return stream.getvalue()


def _execute(args: argparse.Namespace, calls: tuple[tuple[str, ...], ...], timeout: int) -> int:
    root = args.repository_root.resolve()
    target = os.environ.get("CARGO_TARGET_DIR")
    if target:
        resolved = (root / target).resolve()
        if resolved == root or not resolved.is_relative_to(root):
            raise ContractError("CARGO_TARGET_DIR must stay inside the current candidate worktree")
    results: list[RunResult] = []
    # This override belongs to the shared uv invocation. Consumer commands may
    # sync an independent project; retain PATH/VIRTUAL_ENV for ordinary Python.
    environment = os.environ.copy()
    shared_environment = environment.get("UV_PROJECT_ENVIRONMENT")
    if shared_environment and Path(shared_environment).parent == root / "target/shared-python":
        environment.pop("UV_PROJECT_ENVIRONMENT")
    for index, call in enumerate(calls):
        result = run(
            call,
            cwd=args.repository_root.resolve(),
            environment=environment,
            stage=f"{getattr(args, 'task', 'local')}:{index + 1}",
            timeout_seconds=timeout,
            affected_input=args.tested_sha or "local checkout",
            evidence_link=str(args.report_json or "captured command output"),
        )
        results.append(result)
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        if result.status != "success":
            break
    status = results[-1].status
    _write_report(args, {"schema": 1, "status": status, "results": [r.to_dict() for r in results]})
    if status == "cancelled":
        return 130
    return 0 if status == "success" else 1


def _cancel(_signum: int, _frame: object) -> None:
    raise RunCancelled("workflow cancellation")


def _write_gate_diagnostics(
    error: Exception,
    comparison: Comparison | None,
    repository: str | None,
    collect: Callable[[], GateDiagnostics] | None = None,
    *,
    report_path: Path | None = None,
) -> None:
    """The genuine aggregate has the exact selected needs without listener discovery."""
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target is None:
        return
    run, attempt = os.environ.get("GITHUB_RUN_ID", ""), os.environ.get("GITHUB_RUN_ATTEMPT", "")
    workflow_ref = os.environ.get("GITHUB_WORKFLOW_REF", "").partition("@")[0]
    own_workflow = f"{repository}/.github/workflows/"
    if (
        repository is None
        or comparison is None
        or os.environ.get("GITHUB_REPOSITORY") != repository
        or os.environ.get("GITHUB_SHA") != comparison.tested_sha
        or os.environ.get("GITHUB_JOB") not in {"pr-gate", "check-gate"}
        or workflow_ref not in {own_workflow + "ci.yml", own_workflow + "check.yml"}
        or re.fullmatch(r"[1-9][0-9]{0,18}", run) is None
        or re.fullmatch(r"[1-9][0-9]{0,18}", attempt) is None
    ):
        return
    append_job_summary(
        Path(target),
        lambda: _render_gate_diagnostics(error, comparison, run, attempt, collect),
        report_path,
    )


def _render_gate_diagnostics(
    error: Exception,
    comparison: Comparison,
    run: str,
    attempt: str,
    collect: Callable[[], GateDiagnostics] | None,
) -> str:
    if collect is not None:
        outcomes, complete = collect()
    elif isinstance(error, GateFailure):
        outcomes, complete = error.selected_outcomes, True
    else:
        outcomes, complete = (), False
    lines = [
        "\n### Required CI evidence",
        f"Run `{run}/{attempt}` tested `{comparison.tested_sha}`.",
        f"Compared base `{comparison.base_sha}` and source `{comparison.head_sha}`.",
    ]
    if outcomes:
        ordered = sorted(outcomes, key=lambda row: row[1] == "success")
        for name, result in ordered[:100]:
            if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,79}", name):
                lines.append(f"- Selected `{name}`: {result}.")
        if len(outcomes) > 100:
            lines.append(f"- {len(outcomes) - 100} more selected outcomes in the gate log.")
        failures = {name for name, result in outcomes if result != "success"}
        if failures - {"lockfile-release-age"}:
            lines.append("Resolve independent CI failures before seeking new protected CI.")
        elif failures:
            lines.append(
                "Inspect the exact dependency waiter. A red aggregate supplies no retry authority."
            )
        else:
            lines.append("Inspect the gate log for the aggregate failure.")
    else:
        lines.append("Selected independent job outcomes are unknown. Inspect the gate log.")
    if outcomes and not complete:
        lines.append("Other selected outcomes could not be established from the available inputs.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "cargo-tools":
        from boxferry_ci.cargo_tools import main as cargo_tools_main

        return cargo_tools_main(arguments[1:])
    if arguments and arguments[0] == "tools":
        from boxferry_ci.tooling import main as tools_main

        return tools_main(arguments[1:])
    args = _parser().parse_args(arguments)
    previous = signal.signal(signal.SIGTERM, _cancel)
    gate_comparison = None
    gate_repository = None
    supplemental_diagnostics = None
    try:
        if args.command == "dependencies":
            from boxferry_ci.dependencies import check_dependencies

            state = None
            if args.state and args.state.exists():
                state = object_value(json.loads(args.state.read_text()), "dependency state")
            if args.repository_root:
                with tempfile.TemporaryDirectory(prefix="boxferry-dependencies-") as temporary:
                    base, head = Path(temporary) / "base", Path(temporary) / "head"
                    base.mkdir()
                    head.mkdir()
                    _snapshot(args.repository_root, str(args.base), base)
                    _snapshot(args.repository_root, str(args.head), head)
                    from .dependency_snapshots import validate_pair

                    validate_pair(base, head, ())
                    report = check_dependencies(base, head, state=state)
            else:
                report = check_dependencies(args.base, args.head, state=state)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
            print(json.dumps(report, sort_keys=True))
            return 0 if report["status"] == "pass" else 1
        policy = _policy(args)
        if args.command == "plan":
            plan = _plan(args, policy)
            native_selected = _native_selection(args, policy, plan)
            encoded = json.dumps(plan, sort_keys=True, separators=(",", ":"))
            if args.github_output:
                with args.github_output.open("a", encoding="utf-8") as stream:
                    stream.write(f"plan={encoded}\nprofile={plan['profile']}\n")
                    jobs = object_value(plan["jobs"], "plan jobs")
                    for job, selected in jobs.items():
                        stream.write(f"select_{job.replace('-', '_')}={str(selected).lower()}\n")
                    if native_selected is not None:
                        stream.write(f"select_native_conformance={str(native_selected).lower()}\n")
            print(encoded)
            plan_report: dict[str, object] = {"schema": 1, "status": "success", "plan": plan}
            if native_selected is not None:
                plan_report["native_conformance_selected"] = native_selected
            _write_report(args, plan_report)
        elif args.command == "check-focused":
            from boxferry_ci.focused import validate_focused

            plan = _plan(args, policy)
            if plan["profile"] != args.profile:
                raise ContractError("focused validation differs from the exact tested-tree plan")
            validate_focused(
                args.repository_root,
                Comparison(
                    args.event,
                    exact_sha(plan["base_sha"], "base SHA"),
                    exact_sha(plan["head_sha"], "head SHA"),
                    exact_sha(plan["tested_sha"], "tested SHA"),
                ),
                args.profile,
            )
            print(f"Focused {args.profile} validation passed for {plan['tested_sha']}")
        elif args.command == "gate":
            comparison = Comparison(
                args.event,
                exact_sha(args.base_sha or args.tested_sha, "base SHA"),
                exact_sha(args.head_sha or args.tested_sha, "head SHA"),
                exact_sha(args.tested_sha, "tested SHA"),
            )
            gate_comparison, gate_repository = comparison, policy.repository
            verifier = verify_devcontainer_gate if args.devcontainer_validation else verify_gate
            delivered_needs = json.loads(args.needs_json)
            gate_observation = None
            if args.require_focused_observation:
                from boxferry_ci.focused_launch import SLOTS

                delivered_needs = dict(object_value(delivered_needs, "aggregate job dependencies"))
                slot = SLOTS["gate"]
                if slot not in delivered_needs:
                    raise ContractError(
                        "Required CI lacks its independent focused observation dependency"
                    )
                gate_observation = json.dumps(delivered_needs.pop(slot))
            expected_plan = _plan(args, policy, gate_observation=gate_observation)
            native_selected = _native_selection(args, policy, expected_plan)
            needs = delivered_needs
            supplemental_diagnostics = partial(
                supplemental_gate_diagnostics,
                args.plan_json,
                delivered_needs,
                policy,
                comparison,
                expected_plan=expected_plan,
                native_selected=native_selected,
                devcontainer=args.devcontainer_validation,
            )
            native_result = None
            if native_selected is not None:
                needs, native_result = verify_native_conformance(
                    needs, native_selected, comparison.tested_sha
                )
            supplied_plan = json.loads(args.plan_json)
            try:
                results = verifier(
                    supplied_plan,
                    needs,
                    policy,
                    comparison,
                    expected_plan=expected_plan,
                )
                if args.require_focused_observation and expected_plan["profile"] in {
                    "root-gitignore",
                    "agent-guidance",
                }:
                    waiter = object_value(needs["lockfile-release-age"], "dependency admission")
                    receipt = object_value(waiter.get("outputs"), "dependency admission outputs")
                    if (
                        receipt.get("candidate_sha"),
                        receipt.get("admission_implementation_sha"),
                        receipt.get("admission_status"),
                        receipt.get("admission_evidence_kind"),
                    ) != (
                        comparison.tested_sha,
                        args.automation_sha,
                        "eligible",
                        "exact-A-service-receipt",
                    ):
                        raise ContractError("Required CI lacks exact dependency receipt evidence")
            except GateFailure as error:
                if (
                    args.devcontainer_validation
                    and os.environ.get("BOXFERRY_FRESH_GATE_EVIDENCE") == "1"
                ):
                    from boxferry_ci.fresh_retry import AGE_FAILURE, gate_marker

                    if str(error) == AGE_FAILURE:
                        marker = gate_marker(
                            comparison,
                            args.automation_sha,
                            supplied_plan,
                            delivered_needs,
                            policy,
                            expected_plan,
                            native_selected,
                        )
                        if marker is not None:
                            print(marker)
                raise
            if native_result is not None:
                results.append((NATIVE_JOB, native_result))
            gate_report: dict[str, object] = {"status": "success", "results": results}
            print(json.dumps(gate_report, sort_keys=True))
            _write_report(args, gate_report)
        elif args.command == "check-task":
            _task(args, policy)
            # Selection is read-only and cannot attest successful command execution.
            return 0
        elif args.command == "run":
            task = _task(args, policy)
            return _execute(args, task.commands, task.timeout_seconds)
        else:
            plan = _plan(args, policy)
            profiles = plan["profiles"]
            if not isinstance(profiles, list):
                raise ContractError("invalid local plan profiles")
            if args.docs_only and profiles == ["full"]:
                raise ContractError(
                    "docs-only cannot omit checks required by the actual changed paths"
                )
            calls: list[tuple[str, ...]] = []
            for profile in profiles:
                if not isinstance(profile, str):
                    raise ContractError("invalid local profile")
                for call in policy.local_commands[profile]:
                    if call not in calls:
                        calls.append(call)
            return _execute(args, tuple(calls), 7200)
    except (OSError, ValueError, RunCancelled) as error:
        cause = redact(str(error), protected_values(os.environ))
        diagnostic = {
            "stage": args.command,
            "cause": cause,
            "affected_input": str(getattr(args, "repository_root", "validation input")),
            "evidence_link": str(getattr(args, "report_json", None) or "captured command output"),
            "next_action": (
                "Correct the named input or infrastructure cause and rerun the same candidate."
            ),
        }
        report = {
            "schema": 1,
            "status": "failed" if isinstance(error, GateFailure) else "infrastructure",
            "stage": args.command,
            "cause": cause,
            "results": [{"diagnostic": diagnostic}],
        }
        _write_report(args, report)
        print(json.dumps(report, sort_keys=True), file=sys.stderr)
        if args.command == "gate":
            _write_gate_diagnostics(
                error,
                gate_comparison,
                gate_repository,
                supplemental_diagnostics,
                report_path=args.report_json,
            )
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
