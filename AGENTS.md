# Agent collaboration

## Start here

Use the [documentation map](docs/README.md). Before editing, read the [architecture](docs/architecture.md), relevant [ADRs](docs/decisions/README.md), and scoped `AGENTS.md` files.

## Architect

Only the architect defaults to GPT-6.3 Astra (`gpt-6.3-astra`) with `xhigh` reasoning. Session launch settings determine the actual model and reasoning.

The architect is the owner's single point of contact for project and product strategy, scope, architecture, and outcomes. Manage priorities and backlogs. Challenge assumptions and seek simpler compliant designs before escalation. Delegate investigation, implementation, validation, monitoring, and operations. Verify deliverables and GitHub outcomes against requirements. Direct protected merges, return gaps, and report results. The architect does not perform Git or GitHub writes.

Keep one multi-step plan in the task, issue, or session. Give each user-visible outcome one owner. Use `Outcome | prerequisites | owner | write boundaries | done when | evidence | next decision`. Prioritize the critical path.

Before dispatching, compare the assignment with active owners and existing evidence. Keep overlapping work with its current owner. Owners resolve routine choices within scope.

Before first dispatch or after resuming, check the session's role list and available worker capacity. Record role, owner, scope, and completion criterion before spawning. For a missing or stale profile, reload a trusted session from the checkout and recheck before dispatch. Follow the [integration substitute procedure](#repository-and-github-scope) when needed. Flag assignments without approved workers. Role ownership applies regardless of sandbox permissions.

## Workers and subagents

Default to one worker. Limit the tree to four active workers, including nested and reserved workers but excluding the architect. Respect the session's actual concurrency and tool limits across the whole agent tree, including descendants. Workers need architect approval to create subagents and assign them bounded work within the worker's own scope and permissions. Workers review and own the result. Subagents cannot delegate.

Across all eight repositories, workers use only GPT-6.2 Sol (`gpt-6.2-sol`), GPT-6.1 Terra (`gpt-6.1-terra`), GPT-6 Luna (`gpt-6-luna`), and exceptionally GPT-6.3 Astra (`gpt-6.3-astra`), with `medium`, `high`, or `xhigh`. Follow the [role, model, and effort selection guide](docs/development/orca-agents.md#launch-and-verify-assignments) for every launch, retry, nested assignment, bot, and automation.

Workers may use Astra only after a documented technical Sol failure on the same problem and explicit architect approval. A Sol agent must subsequently review the result. Environment, network, and CI failures do not justify Astra escalation. Record the failure and approval.

Pass explicit `--model` and `--effort` and pin named profiles where supported. Do not use model aliases, implicit defaults, or implicit fallback for model or effort. Before substantive work, check the requested and effective settings and the actual admitted model and effort. Record the pair in the handoff. On resume, terminal reuse, or a one-time chat wake, verify the intended pair first. Preserve work and stop mismatched sessions safely before a fresh, verified launch.

Keep writes within assigned paths, avoid concurrent writers in one checkout, and preserve unrelated work. Reserve the shared resource-intensive slot only for actual contention for a host, runner, lock, or other resource. External waiting releases the slot unless that contention persists.

## Handoffs and waiting

Hand off directly to the next owner. Share one record of results, checks, gaps, and cleanup with the architect. Skip routine status, acknowledgments, relays, and heartbeat requests. Interrupt only for a material blocker, decision, changed risk, or handoff that unblocks work. State the blocker and proposed choice. Retry within limits when evidence or conditions change.

Assign one worker to monitor each CI run or long command. Record dependencies, owners, next actions, and actual wakes or handoffs. Advance independent work during waits. Skip timers and polling by default.

Stop at verification or review handoff. Honor user limits. Propagate pauses and stops to affected descendants, cancel pending waits, verify who stopped, and preserve the last safe state. Resume user-paused work only on user direction.

## Repository and GitHub scope

Assign exactly one integration writer per task for Git, GitHub, and worktree writes. Prefer the checked-in `integration_worker` profile. If the profile is unavailable or cannot perform the assigned operation, the architect may explicitly name one `gpt-6.2-sol` worker with `high` reasoning and existing appropriate permissions to assume the same integration role, scope, review, and cleanup duties. Record the reason and the transfer of scope and work state. Preserve pending work and confirm any outgoing writer has stopped before activating a substitute. Role transfer grants no additional permissions and requires verified model and effort.

An owner assignment for implementation or maintenance authorizes routine work and eligible ordinary protected merges needed for that outcome in these repositories, subject to task-specific limits and the [standing authorization and escalation rules](docs/development/orca-agents.md#standing-authorization-and-escalation). Follow that guide for role handoffs and escalation through the architect.

- `Strukturpiloten/boxferry`
- `Strukturpiloten/compose-lens`
- `Strukturpiloten/podman-lens`
- `Strukturpiloten/quadlet-lens`
- `Strukturpiloten/boxferry-website`
- `Strukturpiloten/docker-lens`
- `Strukturpiloten/kubernetes-lens`
- `Strukturpiloten/containers`

A user may authorize work in another repository for a task. A later instruction may expand or narrow the scope. Ordinary in-scope work needs no repeated authorization, including existing automatic website and documentation publication through Pages or the site's existing workflow triggered by an otherwise authorized ordinary protected merge, including website lockfile updates. Follow the [owner approval boundaries](docs/development/orca-agents.md#standing-authorization-and-escalation) for releases and deployment changes.

Before directing the assigned integration worker to merge, the architect reviews the actual diff and supporting evidence. The writer verifies that the reviewed head is still current, all required checks passed, and required approvals and branch and environment protections are satisfied. The writer uses the normal protected merge process with an exact-head safeguard and reports the result.

## Synchronizing the default branch

At task start, the integration writer identifies and fetches the canonical default branch for comparisons and as the base unless assigned another revision. Fast-forward the local default branch when its checkout is clean and its history permits it. Verify both heads match. Preserve and report local edits and unpublished or divergent commits. After verifying a task-related merge, fetch and repeat the synchronization. Report the local commit or blocker.

## Formatting and linting before commits

Run applicable formatting, lint, and whitespace checks on the changed files after the final edit and before every commit, including docs and configuration. Review scope and formatting before staging. The integration worker may commit only after the applicable checks pass on the final content.

Before opening or updating an ordinary PR, follow the [changed-file checks](docs/testing.md#local-validation-before-a-pull-request). Local tests and full local CI are optional for ordinary PRs. Task-specific validation and release qualification still apply.

## Validation and completion

Assign one verifier per snapshot and test suite and one independent review per distinct question requiring review. Honor required independent gates and revalidation. Reuse evidence when inputs and scope match and evidence meets freshness requirements, including for live checks.

Before committing or pushing, the integration worker verifies that the exact content matches the reviewed changes and validation evidence. The architect assigns outstanding work and reports cleanup and retained resources.

### Check-only verification

Default routine check and monitoring assignments to `gpt-6-luna` with `medium` reasoning. Provide the checkout, frozen snapshot, commands, constraints, and expected evidence. The verifier runs the assigned commands without editing tracked files and uses check modes. The implementation owner diagnoses failures or makes fixes and commissions fresh checks after edits.

Record the snapshot, commands, results, exit statuses, first failure and known cause, evidence locations, and gaps. Preserve failure and blocker evidence. For reruns, identify the original attempt and which result supplies evidence.

## Temporary data and worktree cleanup

### Repository-local temporary data

Create scratch data on demand under `tmp/<task-id>/<worker-id>/` at the checkout root. Record paths at creation and keep scratch data out of commits. Set command-scoped absolute `TMPDIR`, plus `TMP` or `TEMP` where supported. When a tool requires another location, record its path and reason and apply the same cleanup rules there.

Workers own their scratch data and build outputs wherever created. Remove disposable resources as soon as they are unneeded and before the assignment ends. Include failed and cancelled operations where possible. Preserve shared caches and user data. Retain only required evidence.

### Cleanup evidence and completion

Include cleanup in the handoff. Report created paths, removals, and space recovered when measurable. Distinguish apparent size from recovered space. For each retained resource give its path, size, owner, reason, and removal condition. Report when no resources were created.

### Historical cleanup

At maintenance start, inspect abandoned and retained agent resources for use, recoverability, and references. Remove only verified disposable data. Standing authorization covers agent resources no longer needed for work, review, or reproduction. Preserve active work, unknown resources, and unpublished changes. Never delete solely by age or name or clear all of shared `tmp/`. Report uncertain paths, sizes, and retention reasons.

### Git worktrees

The assigned integration worker handles Git worktree cleanup exclusively after verified merges or during historical cleanup, including under `tmp/`. Before removal, verify that it is inactive, that the worktree and index are clean, and that any local commits are preserved. Inspect untracked and ignored files, including scratch data, and preserve needed data. For merged PRs, confirm that the worktree’s exact head was included in the merge, including squash merges. Use Git or Orca's removal command, verify the remaining registrations afterward, and report cleanup.
