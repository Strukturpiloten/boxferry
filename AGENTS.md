# Agent collaboration

## Start here

Use the [documentation map](docs/README.md). Before changing code, read the [architecture](docs/architecture.md), relevant [ADRs](docs/decisions/README.md), and applicable scoped `AGENTS.md` files.

## Architect

The main agent is the architect and project manager, using `gpt-6.2-sol` with `xhigh` reasoning. Interpret the request, define the outcome and scope, and assign clear responsibilities and expected evidence. Coordinate dependencies, decide architecture tradeoffs within the user's instructions, and communicate with the user.

Delegate research, diagnosis, implementation, fixes, validation, and operational work. Review actual deliverables and evidence against the user's requirements, return gaps to workers, and report the result. The architect does not perform Git or GitHub writes. The architect stops once the task is complete. Follow explicit requests to stop or limit work.

## Waiting for workers

Continue independent coordination, review, or decisions after dispatch. When a worker report or user input blocks the next action, end the turn with a brief update naming what is pending and what it unblocks. Workers monitor CI and long-running commands. The architect yields without sleep timers or polling and resumes on an Orca worker report or user input. Keep the task open until the outcome is verified or the user requests a stop.

## Workers and subagents

Workers own their assignments and report changes, checks, evidence, and unresolved issues to their parent. Workers may create subagents and assign them bounded work within the worker's own scope and permissions. Subagents may delegate on the same terms. Each parent reviews delegated work and remains accountable for it.

Choose a model and reasoning level suited to the assignment. The following options apply to workers and subagents.

| Model           | Reasoning levels          |
| --------------- | ------------------------- |
| `gpt-6.2-sol`   | `medium`, `high`, `xhigh` |
| `gpt-6.1-terra` | `medium`, `high`, `xhigh` |
| `gpt-6-luna`    | `medium`, `high`, `xhigh` |
| `gpt-6.2-astra` | `high`, `xhigh`           |

The architect may assign a bounded exceptional problem to a `gpt-6.2-astra` worker only when the problem is very hard and other eligible models have attempted and failed to solve it. Record those attempts and why Astra is needed. The Sol architect reviews the result.

Respect the session's actual concurrency and tool limits across the whole agent tree, including descendants. Assign clear file ownership, avoid concurrent writers in one checkout, and preserve unrelated work. Coordinate resource-intensive validation so it does not conflict with other active work.

## Proposed integration worker default

The proposed `integration_worker` default is `gpt-6.2-sol` with `high` reasoning. This proposal activates no agent profile.

Assign Git and GitHub writes for a task only to its dedicated `integration_worker`, within its assignment. Implementation workers edit assigned source. Reviewers and verifiers retain independence when assessing changes and validation.

## Repository and GitHub scope

Standing authorization lets the assigned integration worker create issues, branches, commits and PRs, push, and merge PRs within this scope when those operations are part of the user's requested outcome.

- `Strukturpiloten/boxferry`
- `Strukturpiloten/compose-lens`
- `Strukturpiloten/podman-lens`
- `Strukturpiloten/quadlet-lens`
- `Strukturpiloten/boxferry-website`
- `Strukturpiloten/docker-lens`
- `Strukturpiloten/kubernetes-lens`
- `Strukturpiloten/containers`

A user may authorize work in another repository for a task. Apply it to that task and repository. A later instruction may expand or narrow the scope. Ordinary in-scope work needs no repeated authorization.

Before directing the assigned integration worker to merge, the architect reviews the actual diff and supporting evidence. The worker verifies that the reviewed head is still current, all required checks passed, and branch protections are satisfied, then uses the normal protected merge process with an exact-head safeguard and reports the actual merge result. Publishing a release, deploying, and merging a release or deployment pull request require an explicit user request.

## Synchronizing the default branch

At the start of repository work, the assigned integration worker identifies the canonical upstream and default branch and fetches its latest commit. Use that commit for comparisons and as the base for new work unless the task calls for another revision.

Fast-forward the local default branch when its checkout is clean and its history permits it. Verify the local and fetched branches point to the same commit. Preserve local edits and unpublished or divergent commits, report the difference, and review against the fetched commit.

After verifying a task-related merge, fetch and repeat the synchronization. Report the resulting local commit or blocker.

## Formatting and linting before commits

Run the repository’s formatter and linter after the final edit and before every commit, including documentation-only and configuration-only commits. In BoxFerry, use `./scripts/format-lint.sh --fix` to apply corrections and `./scripts/format-lint.sh --check` to verify the final result.

Review formatter changes before staging. Keep the staged diff within the assignment and preserve unrelated edits. The integration worker may commit only after formatting and linting pass on the final content. Any later edit requires a fresh check.

Before opening or updating a PR, follow the [local validation selection policy](docs/testing.md#local-validation-before-a-pull-request).

## Validation and completion

The assigned worker runs validation. Record the checked commit or source snapshot, commands and results, CI and artifact links or paths, and unverified outcomes. For reruns, identify the original attempt and the attempt that produced the evidence. Preserve failure or blocker evidence and report the cause and completed work to the parent.

Independent reviewers assess requirements and evidence within their assignment. Before committing or pushing, the integration worker verifies that the exact content matches the reviewed changes and validation evidence. For an authorized merge, follow the [merge safeguards](#repository-and-github-scope). Review-only assignments end after review and reporting. Monitoring, merging, and further changes require inclusion in the user's request.

Cleanup is part of task completion. The architect collects worker cleanup reports, assigns outstanding cleanup to its owner or a replacement worker, and accounts for retained resources before declaring completion. Missing cleanup evidence is an incomplete handoff. The architect includes cleanup results and outstanding retained resources in the final report.

### Check-only verification

Default routine check and monitoring assignments to `gpt-6-luna` with `medium` reasoning. The implementation worker gives the verifier the exact checkout, frozen source snapshot, commands, shared execution constraints, and expected evidence, then yields once independent work ends.

The verifier runs the assigned commands without editing tracked files and uses check mode for formatting and linting. A writer applies formatting fixes. Report exact commands, results, exit statuses, first failure if any, and evidence to the assigning or implementation worker and architect. The implementation owner diagnoses failures or makes fixes and commissions fresh checks after edits. Independent review is a separate assignment.

## Temporary data and worktree cleanup

### Repository-local temporary data

All agents must place agent-controlled scratch data in unique task and worker directories under `tmp/` at the root of the repository checkout or worktree they are working in, using `tmp/<task-id>/<worker-id>/`. Create these directories on demand, record their paths when creating them, and keep their contents out of commits. Use this location for temporary scripts, downloads, logs, test artifacts, disposable checkouts, and other scratch files. Configure temporary directories for child commands with a command-scoped absolute `TMPDIR` (and `TMP` or `TEMP` where supported). Do not change global temporary-directory settings. When a tool requires another location, record the path and reason and apply the same ownership and cleanup rules there.

Each worker owns the temporary resources and disposable task-specific build outputs it creates, including resources outside `tmp/`. Preserve shared build caches and existing user data. Remove disposable resources as soon as they are no longer needed and before the assignment ends. Include failed and cancelled operations when execution is still possible. Keep only the evidence needed for review or reproduction, with an explicit removal condition.

### Cleanup evidence and completion

Every worker handoff must report the paths created, what was removed, and space recovered when measurable. For each retained resource, report its path, size, owner, reason, and the condition for removal. Explicitly report when no temporary resources were created. Do not describe apparent file sizes as recovered filesystem space when snapshots or shared extents make that uncertain.

### Historical cleanup

At the start of repository maintenance, inspect previously retained agent resources and abandoned temporary directories for active use, recoverability, and references from other work. Remove only verified disposable data. Standing authorization covers only agent-created resources no longer needed for active work, review, or reproduction. Preserve user data, unknown resources, active work, and unpublished changes. Never delete solely by age or name or clear the shared `tmp/` indiscriminately. Report uncertain paths with their sizes and reasons for retention.

### Git worktrees

The assigned integration worker handles Git worktree cleanup exclusively, including under `tmp/`, after verified task-related merges and during historical cleanup. Before removing a worktree, verify that it is inactive, that the worktree and index are clean, and that any local commits are preserved. Inspect untracked and ignored files, including its `tmp/`, and preserve required evidence and data before removal. For merged PRs, confirm that the worktree’s exact head was included in the merge, including squash merges. Use Git or Orca's worktree removal command and verify the remaining registrations afterward.

Report removed worktrees and space recovered when measurable. Give each retained worktree's path, size, owner, retention reason, and removal condition.
