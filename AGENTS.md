# Agent collaboration

## Start here

Use the [documentation map](docs/README.md). Before changing code, read the [architecture](docs/architecture.md), relevant [ADRs](docs/decisions/README.md), and applicable scoped `AGENTS.md` files.

## Architect

The main agent is the architect and project manager. The standing owner selection for the architect is GPT-6.2 Sol (`gpt-6.2-sol`) with `xhigh` reasoning. Session launch settings determine the actual model and reasoning.

The architect defines scope, makes project and architecture decisions, and speaks to the user. Delegate research, diagnosis, implementation, fixes, validation, and operations. Personally review the actual diff or deliverable and evidence against the user's requirements, return gaps to their owners, and report the outcome. The architect does not perform Git or GitHub writes.

For multi-step work, keep one compact plan in the existing shared task or issue, or in the session plan. Give each user-visible outcome one owner. Use `Outcome | prerequisites | owner | write boundaries | done when | evidence | next decision` for each assignment. Prioritize the critical path and advance independent work in parallel within the worker limit.

Before dispatching, compare the assignment with active owners and existing evidence. Keep overlapping work with its current owner and reuse evidence that satisfies the assignment. Owners resolve routine choices within their scope.

Before first dispatch or after resuming, check the session's role list and available worker capacity. Record role, owner, scope, and completion criterion before spawning. For a missing or stale profile, reload a trusted session from the checkout and recheck before dispatch. If the integration profile remains unavailable or cannot perform the assigned operation, use the named substitute procedure below. Flag any assignment that still lacks an approved worker and advance independent work. Role ownership applies regardless of sandbox permissions.

## Workers and subagents

Default to one worker. Limit the whole tree to four active workers, including nested and reserved workers but excluding the architect, or fewer if the session requires. Respect the session's actual concurrency and tool limits across the whole agent tree, including descendants. Workers may create subagents only with the architect's approval and assign them bounded work within the worker's own scope and permissions. Workers review and remain accountable for delegated work. Subagents cannot delegate.

The standing owner selection applies across all eight repositories to new launches, retries, nested work, bots, and automations. Choose an exact role, model ID, and effort for each assignment. The only allowed models are GPT-6.2 Sol (`gpt-6.2-sol`), GPT-6.1 Terra (`gpt-6.1-terra`), GPT-6 Luna (`gpt-6-luna`), and exceptionally GPT-6.3 Astra (`gpt-6.3-astra`). Each may use `medium`, `high`, or `xhigh`. Use Luna `medium` for routine checks and CI monitoring, Terra `medium` for simple documentation and configuration, Sol `medium` for triage, Sol `high` for core work, and Sol `xhigh` for difficult analysis.

Use Astra only after a documented technical Sol failure on the same question and architect approval. A Sol agent must subsequently review the result. Environment, network, and CI failures do not justify Astra escalation. Record the failure and approval.

Pass explicit `--model` and `--effort` where supported and select an explicit pinned profile for named roles. Do not use model aliases, implicit defaults, or implicit fallback for model or effort. Before substantive work, check the requested and effective settings and the actual admitted model and effort. Record the pair in the handoff. On resume, terminal reuse, or a one-time chat wake, verify the intended pair first. Chat wakes keep the pinned pair and a new pair requires a fresh launch. Do not reuse an incompatible session. Preserve work, safely stop a mismatch, and relaunch only after verifying the settings. See the [Orca setup guide](docs/development/orca-agents.md) for a launch example.

Keep writes within assigned paths, avoid concurrent writers in one checkout, and preserve unrelated work. Reserve the shared resource-intensive slot only for actual contention for a host, runner, lock, or other resource. External waiting releases the slot unless that contention persists.

## Handoffs and waiting

Send handoffs directly to dependent workers when possible and share the same evidence with the architect. Give one compact final report per assignment with the result, checks, gaps, and cleanup. Skip routine status, acknowledgments, relays, and heartbeat requests. Interrupt only for a material blocker, decision, changed risk, or handoff that unblocks work. State the concrete blocker and proposed choice. Retry only when new evidence or a changed condition warrants it, within applicable retry limits.

Assign one worker to monitor each CI run or long-running command. The architect continues independent work. When a dependency blocks an outcome, record the pending report or decision and what it unblocks, and advance independent work. Resume when Orca delivers a worker report or the user provides input. Skip timers and polling by default.

Stop when the outcome is verified. Review-only assignments end with the review report. Monitoring, merging, and further changes follow the standing authorization and task-specific boundaries below. Follow user requests to pause, stop, or limit work. Propagate pauses and stops to affected descendants, cancel pending waits, verify who stopped, and preserve the last safe state. Resume user-paused work only on user direction.

## Repository and GitHub scope

Assign exactly one integration writer per task for Git, GitHub, and worktree writes. Prefer the checked-in `integration_worker` profile. If the profile is unavailable or cannot perform the assigned operation, the architect may explicitly name one `gpt-6.2-sol` worker with `high` reasoning and existing appropriate permissions to assume the same integration role, scope, review, and cleanup duties. Record the reason and the transfer of scope and work state. Preserve pending work and confirm any outgoing writer has stopped before activating a substitute. Role transfer grants no additional permissions and requires verified model and effort.

An owner assignment for implementation or maintenance authorizes routine work and eligible ordinary protected merges needed for that outcome in these repositories, subject to task-specific limits and the [standing authorization and escalation rules](docs/development/orca-agents.md#standing-authorization-and-escalation). The architect sets priorities and reviews outcomes. Development owns engineering. Maintenance owns Renovate maintenance. Integration owns integration operations and the exact Git and GitHub write handoff.

- `Strukturpiloten/boxferry`
- `Strukturpiloten/compose-lens`
- `Strukturpiloten/podman-lens`
- `Strukturpiloten/quadlet-lens`
- `Strukturpiloten/boxferry-website`
- `Strukturpiloten/docker-lens`
- `Strukturpiloten/kubernetes-lens`
- `Strukturpiloten/containers`

A user may authorize work in another repository for a task. Apply it to that task and repository. A later instruction may expand or narrow the scope. Ordinary in-scope work needs no repeated authorization. This includes existing automatic website and documentation publication through Pages or the site's existing workflow triggered by an otherwise authorized ordinary protected merge, including website lockfile updates. The [owner approval boundaries](docs/development/orca-agents.md#standing-authorization-and-escalation) apply to releases, deployment changes, and other reserved decisions.

Before directing the assigned integration worker to merge, the architect reviews the actual diff and supporting evidence. The worker verifies that the reviewed head is still current, all required checks passed, and required approvals and branch and environment protections are satisfied, then uses the normal protected merge process with an exact-head safeguard and reports the result. Follow the owner-approval boundaries in the standing authorization.

## Synchronizing the default branch

At the start of repository work, the integration worker identifies the canonical upstream and default branch and fetches its latest commit. Use it for comparisons and as the base for new work unless the task calls for another revision.

Fast-forward the local default branch when its checkout is clean and its history permits it. Verify the local and fetched branches match. Preserve local edits and unpublished or divergent commits, report the difference, and review against the fetched commit. After verifying a task-related merge, fetch and repeat the synchronization. Report the resulting local commit or blocker.

## Formatting and linting before commits

Run applicable formatting, lint, and whitespace checks on the changed files after the final edit and before every commit, including documentation and configuration changes.

Review formatting changes before staging and keep the staged diff within scope. The integration worker may commit only after the applicable checks pass on the final content. Any edit requires a fresh check.

Before opening or updating an ordinary PR, follow the [changed-file checks](docs/testing.md#local-validation-before-a-pull-request). Local tests and full local CI are optional for ordinary PRs. Explicit task-specific validation and release qualification still apply.

## Validation and completion

Assign one verifier per snapshot and test suite. Use one independent review per distinct question that needs review. Honor required independent gates and revalidation. Reuse artifacts only when inputs and scope match and evidence meets freshness requirements, including those for live checks. Record evidence once and link to it.

Before committing or pushing, the integration worker verifies that the exact content matches the reviewed changes and validation evidence. The architect accounts for cleanup, assigns outstanding work to its owner or a replacement, and reports cleanup and retained resources at completion.

### Check-only verification

Default routine check and monitoring assignments to `gpt-6-luna` with `medium` reasoning. Give the verifier the checkout, frozen snapshot, commands, execution constraints, and expected evidence. The verifier runs the assigned commands without editing tracked files and uses check mode for formatting and linting. A writer applies formatting fixes. The implementation owner diagnoses failures or makes fixes and commissions fresh checks after edits. Independent review is a separate assignment.

Record the checked commit or snapshot, commands, results and exit statuses, first failure and known cause, CI and artifact links or paths, and unverified outcomes. For reruns, identify the original attempt and the attempt that supplies the evidence. Preserve failure and blocker evidence.

## Temporary data and worktree cleanup

### Repository-local temporary data

Create scratch data on demand under `tmp/<task-id>/<worker-id>/` at the checkout root. Record paths at creation and keep scratch data out of commits. Set command-scoped absolute `TMPDIR`, plus `TMP` or `TEMP` where supported. When a tool requires another location, record its path and reason and apply the same cleanup rules there.

Workers own their temporary resources and task-specific build outputs, including outside `tmp/`. Remove disposable resources as soon as they are unneeded and before the assignment ends. Include failed and cancelled operations when execution is possible. Preserve shared caches and user data. Retain only evidence needed for review or reproduction.

### Cleanup evidence and completion

Report created paths, removals, and space recovered when measurable. For each retained resource give its path, size, owner, reason, and removal condition. Report when no temporary resources were created. Distinguish apparent sizes from measured space recovered. Cleanup evidence is required for handoff.

### Historical cleanup

At the start of maintenance, inspect abandoned and retained agent resources for active use, recoverability, and references. Remove only verified disposable data. Standing authorization covers agent-created resources no longer needed for active work, review, or reproduction. Preserve user data, unknown resources, active work, and unpublished changes. Never delete solely by age or name or clear all of shared `tmp/`. Report uncertain paths, sizes, and reasons for retention.

### Git worktrees

The assigned integration worker handles Git worktree cleanup exclusively after verified merges and during historical cleanup, including under `tmp/`. Before removal, verify that it is inactive, that the worktree and index are clean, and that any local commits are preserved. Inspect untracked and ignored files, including its `tmp/`, and preserve needed data. For merged PRs, confirm that the worktree’s exact head was included in the merge, including squash merges. Use Git or Orca's worktree removal command and verify the remaining registrations afterward. Include worktrees in the cleanup report.
