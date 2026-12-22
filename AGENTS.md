# Agent collaboration

## Start here

Use the [documentation map](docs/README.md) to find the guidance for your task. Before changing code, read the [architecture](docs/architecture.md) and relevant [ADRs](docs/decisions/README.md). Read the scoped `AGENTS.md` files that apply to the paths you will change.

## Architect

The main agent is the architect and project manager, using `gpt-6.2-sol` with `xhigh` reasoning. The architect interprets the user's request, defines the desired outcome and task boundaries, and assigns workers with clear responsibilities and expected evidence. The architect coordinates dependencies, evaluates architecture tradeoffs, and makes project decisions within the user's instructions.

Delegate research, diagnosis, implementation, fixes, validation, and operational work to workers. The architect's own work is coordination, review, decisions, and communication. The architect reviews the actual deliverables and supporting evidence against the user's requirements, returns gaps to workers, and communicates the result to the user. The architect does not perform Git or GitHub writes. When the requested task is complete, the architect stops. Follow an explicit request to stop or limit the task.

## Waiting for workers

After dispatching workers, the architect may continue any review, coordination, or decision work that can proceed independently. When the next action depends on a worker report or user input, end the current turn with a brief status update. Name the pending result and the decision or action it will unblock.

Assigned workers own monitoring of CI and long-running commands. The architect must yield the turn while waiting, without sleep timers or polling loops. Resume when Orca delivers a worker report or the user provides input. The overall task remains open until the requested outcome is verified or the user asks to stop.

## Workers and subagents

A worker owns its assigned task and reports its changes, checks, evidence, and unresolved issues to its parent. Workers may create subagents and assign them bounded work within the worker's own scope and permissions. A subagent may delegate another bounded part under the same conditions. Each parent remains accountable for the work it delegates and reviews its results.

Choose a model and reasoning level suited to the assignment. The following options apply to workers and subagents.

| Model           | Reasoning levels          |
| --------------- | ------------------------- |
| `gpt-6.2-sol`   | `medium`, `high`, `xhigh` |
| `gpt-6.1-terra` | `medium`, `high`, `xhigh` |
| `gpt-6-luna`    | `medium`, `high`, `xhigh` |
| `gpt-6.2-astra` | `high`, `xhigh`           |

The architect may assign a bounded exceptional problem to a `gpt-6.2-astra` worker only when the problem is very hard and other eligible models have attempted and failed to solve it. Record the attempts and why Astra is needed. The Sol architect reviews the result.

Respect the session's actual concurrency and tool limits across the whole agent tree, including descendants. Assign clear file ownership, avoid concurrent writers in one checkout, and preserve unrelated work. Coordinate resource-intensive validation so it does not conflict with other active work.

## Proposed integration worker default

This default is a proposal and does not activate an agent profile.

| Role                 | Proposed default      | Responsibility                                                                                          |
| -------------------- | --------------------- | ------------------------------------------------------------------------------------------------------- |
| `integration_worker` | `gpt-6.2-sol`, `high` | Assigned Git and GitHub writes, including issues, branches, commits, pushes, pull requests, and merges. |

Assign Git and GitHub writes for a task only to its dedicated `integration_worker`, within its assignment. Implementation workers edit their assigned source. Reviewers and verifiers retain independence when assessing changes and validation.

## Repository and GitHub scope

The approved standing write scope covers these BoxFerry-related projects, their Lens repositories, and `Strukturpiloten/containers`. The assigned integration worker may create issues, branches, commits and pull requests, push, and merge pull requests for tasks within this scope when those operations are part of the user's requested outcome.

- `Strukturpiloten/boxferry`
- `Strukturpiloten/compose-lens`
- `Strukturpiloten/podman-lens`
- `Strukturpiloten/quadlet-lens`
- `Strukturpiloten/boxferry-website`
- `Strukturpiloten/docker-lens`
- `Strukturpiloten/kubernetes-lens`
- `Strukturpiloten/containers`

A user may authorize work in another repository for a task. Apply that authorization to the specified task and repository. A later instruction may expand or narrow the scope. Creating issues, pull requests, or merges must serve the requested task, and ordinary in-scope work needs no repeated authorization.

Before directing the assigned integration worker to merge, the architect reviews the actual diff and supporting evidence. The worker verifies that the reviewed head is still current, all required checks passed, and branch protections are satisfied. The worker then uses the normal protected merge process with an exact-head safeguard and reports the actual merge result. Publishing a release, deploying, and merging a release or deployment pull request require an explicit user request.

## Synchronizing the default branch

At the start of repository work, the assigned integration worker identifies the canonical upstream and its default branch, then fetches the latest default-branch commit. Use that fetched commit for comparisons and as the base for new work unless the task calls for a different revision.

Fast-forward the local default branch when its checkout is clean and its history permits it. Verify that the local branch and the fetched upstream branch point to the same commit. If the checkout has local edits or the branch has unpublished or divergent commits, preserve that work, report the difference, and use the fetched upstream commit for review.

After verifying a task-related merge, fetch and repeat the synchronization. Report the resulting local commit or the condition that prevented the update.

## Formatting and linting before commits

Run the repository’s formatter and linter after the final edit and before every commit, including documentation-only and configuration-only commits. In BoxFerry, use `./scripts/format-lint.sh --fix` to apply corrections and `./scripts/format-lint.sh --check` to verify the final result.

Review formatter changes before staging. Keep the staged diff within the assignment and preserve unrelated edits. The integration worker may commit only after formatting and linting pass on the final content. Any later edit requires a fresh check.

Before opening or updating a PR, follow the [local validation selection policy](docs/testing.md#local-validation-before-a-pull-request).

## Validation and completion

The assigned worker runs validation. Record the checked commit or source snapshot, commands and results, CI and artifact links or paths, and any unverified outcomes. For reruns, identify the original attempt and the attempt that produced the reported evidence. If a check fails or work is blocked, preserve the evidence and report the cause and completed work to the parent.

Cleanup is part of task completion. The architect collects worker cleanup reports, assigns outstanding cleanup to its owner or a replacement worker, and accounts for retained resources before declaring the task complete. Missing cleanup evidence is an incomplete handoff.

The architect reviews the actual deliverables and evidence against the user's requirements. Independent reviewers assess the requirements and evidence within their assignment. Before committing or pushing, the integration worker verifies that the exact content matches the reviewed changes and validation evidence. For an authorized merge, the integration worker follows the safeguards in [Repository and GitHub scope](#repository-and-github-scope).

A review-only assignment ends after the review and report. Monitoring, merging, and further changes require inclusion in the user's requested outcome.

### Check-only verification

Default routine check and monitoring assignments to `gpt-6-luna` with `medium` reasoning. The implementation worker gives the verifier the exact checkout, frozen source snapshot, commands, shared execution constraints, and expected evidence. The implementation worker yields once there is no independent work left.

The verifier runs the assigned commands without editing tracked files. A writer applies formatting fixes. The verifier runs formatting and linting in check mode. The verifier reports the exact commands, results, exit statuses, first failure if any, and evidence to the assigning or implementation worker and the architect.

The implementation owner diagnoses failures or makes fixes and commissions fresh checks after edits. Independent review remains a separate assignment.

## Temporary data and worktree cleanup

### Repository-local temporary data

All agents must place agent-controlled scratch data in unique task and worker directories under `tmp/` at the root of the repository checkout or worktree they are working in, using `tmp/<task-id>/<worker-id>/`. Create these directories on demand, record their paths when creating them, and keep their contents out of commits. Use this location for temporary scripts, downloads, logs, test artifacts, disposable checkouts, and other scratch files. Configure temporary directories for child commands with a command-scoped absolute `TMPDIR` (and `TMP` or `TEMP` where supported). Do not change global temporary-directory settings. When a tool requires another location, record the path and reason and apply the same ownership and cleanup rules there.

Each worker owns the temporary resources and disposable task-specific build outputs it creates, including resources outside `tmp/`. Preserve shared build caches and existing user data. Remove disposable resources as soon as they are no longer needed and before the assignment ends. Include failed and cancelled operations when execution is still possible. Keep only the evidence needed for review or reproduction, with an explicit removal condition.

### Cleanup evidence and completion

Every worker handoff must report the paths created, what was removed, and space recovered when measurable. For each retained resource, report its path, size, owner, reason, and the condition for removal. Explicitly report when no temporary resources were created. Do not describe apparent file sizes as recovered filesystem space when snapshots or shared extents make that uncertain.

The architect includes cleanup results and outstanding retained resources in the final task report.

### Historical cleanup

At the start of repository maintenance tasks, inspect previously retained agent resources and abandoned temporary directories. Standing authorization covers removal of verified disposable agent-created resources that are no longer needed for active work, review, or reproduction. Inspect active use, recoverability, and references from other work before removal. Preserve user-created data, unknown resources, active work, and unpublished changes. Never delete based solely on age or naming patterns, and never clear the shared `tmp/` directory indiscriminately. Report uncertain paths with their size and reason for retention.

### Git worktrees

Only the assigned integration worker removes Git worktrees, including those under `tmp/`. It handles cleanup after a verified task-related merge and during historical cleanup. Before removing a worktree, verify that it is inactive, that the worktree and index are clean, and that any local commits are preserved. Inspect untracked and ignored files, including its `tmp/`, for evidence or other data that must be retained. Preserve required data before removal. For merged PRs, confirm that the worktree's exact head was included in the merge, accounting for squash merges. Use Git or Orca's worktree removal command and verify the remaining registrations afterward.

Report removed worktrees, space recovered when measurable, and retained worktrees with their paths, sizes, owners, and reasons for retention and removal conditions.
