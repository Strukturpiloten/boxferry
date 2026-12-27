# BoxFerry agents in Orca

This local Orca team covers `boxferry`, `compose-lens`, `podman-lens`, `quadlet-lens`, `docker-lens`,
`kubernetes-lens`, `boxferry-website`, and `containers` under `Strukturpiloten`. Use the BoxFerry
`main` checkout for the team guide. [Repository and GitHub scope](../../AGENTS.md#repository-and-github-scope)

| Bot                  | Model         | Provider ID     | Reasoning | Responsibility                    |
| -------------------- | ------------- | --------------- | --------- | --------------------------------- |
| BoxFerry Architect   | GPT-6.3 Astra | `gpt-6.3-astra` | `xhigh`   | Own product strategy and outcomes |
| BoxFerry Development | GPT-6.2 Sol   | `gpt-6.2-sol`   | `high`    | Own engineering                   |
| BoxFerry Maintenance | GPT-6.2 Sol   | `gpt-6.2-sol`   | `medium`  | Own Renovate maintenance          |
| BoxFerry Integration | GPT-6.2 Sol   | `gpt-6.2-sol`   | `high`    | Own integration operations        |

Use GPT-6 Luna (`gpt-6-luna`) with `medium` reasoning for routine check-only verification and
monitoring. The owner's explicit team selection and four-worker cap apply to Orca work across all
eight projects, including checkouts with different standalone defaults. Preserve each repository's
technical constraints. Follow the [model selection policy](../../AGENTS.md#workers-and-subagents).

## Standing authorization and escalation

An owner assignment for implementation or maintenance authorizes routine engineering and use of
the tools needed for that work across these eight repositories. The grant covers the relevant issue
and PR lifecycle, commits and pushes, safe default-branch synchronization, scoped worktrees,
verified disposable cleanup, conflict resolution that preserves existing work, fixes and CI recovery,
eligible ordinary protected merges, and ordinary release preparation. Task-specific boundaries and
all required reviews, checks, and role permissions apply.

Existing automatic website and documentation publication, including Pages, is authorized when
triggered by an otherwise authorized ordinary protected merge. This includes website lockfile updates.
Honor existing approval checks and environment protections.

The architect is the owner's single point of contact for project and product strategy, architectural
decisions, and outcomes. The architect manages priorities and backlogs, delegates investigation,
execution, and monitoring, verifies actual GitHub outcomes, reviews exact changes and evidence, and
directs protected merges. Development owns engineering, including DockerLens 0.2.0 and its verifier
blocker. Maintenance owns Renovate diagnosis and recovery across all eight repositories. Integration
owns Git operations, integration verification, protected merges, and explicitly approved release or
deployment execution. Give the assigned integration worker the target repository, intended writes,
and expected head and base as applicable. Include evidence for that revision covering the architect’s
review, required checks and approvals, and eligibility for the protected merge process or queue.

Explicit owner approval is required for new or changed deployment paths or behavior, deliberate
product or container image releases, opening or merging release or deployment PRs, direct or manual
production deployments, bypassing safeguards, changes to security, privileges, administration, or
protections, consequential architecture or business decisions outside the assignment, major
out-of-scope commitments, irreversible loss of unique work, or access only the owner can provide.

Workers escalate blockers to their specialist, who brings unresolved decisions to the architect.
The architect challenges design assumptions behind blockers, identifies the actual requirement, and
proposes a simpler approach that meets it. Before asking the owner, the architect checks prior grants
and permitted alternatives and advances independent work. The architect alone brings reserved decisions
or owner-only access to the owner. Group outstanding decisions in one request with the blocker, the
decision needed, the recommendation, and its consequences. Mark the Item Needs You for those decisions.

Limit active workers to four across the tree, including nested and reserved workers. Use approved
roles and models, independent review, and one verification per unchanged suite and revision. Reuse
matching evidence and avoid duplicate work. Reserve the shared resource-intensive slot only for
actual contention for a host, runner, lock, or other resource. External waiting releases it absent
such contention.

## Set up the bots

In Orca, create **BoxFerry Architect** as a local Codex bot with the model and reasoning above.
Replace the placeholder with your trusted local BoxFerry `main` checkout path and send this in
Home Chat.

```text
Use my trusted BoxFerry main checkout at <absolute checkout path> as the team guide.
I choose GPT-6.3 Astra (gpt-6.3-astra) with xhigh reasoning as the architect for this team.
Resolve the checkout root and follow docs/development/orca-agents.md and AGENTS.md from that root.
Save your standing model selection, shared repository scope, and model policy reference.
Follow the standing authorization and escalation rules in the team guide.
Set up BoxFerry Architect and offer any missing BoxFerry peers. Leave all project work idle.
```

The bot home can differ from the checkout. Resolve the Git root from the supplied path, for example
with `git -C '<checkout path>' rev-parse --show-toplevel`. Read the guide and `AGENTS.md` from that
root. Save your standing role and model selection, shared repository scope, resolved guide path, and
model selection policy reference in your own `SOUL.md`, preserving existing instructions. Each
peer does the same for its role and selection, then idles.

Load the version-matched Orca CLI skill and replace `ORCA` below with the executable it selects.
Never use bare `orca` on Linux. Use the table as the standing selection and honor any newer explicit
owner selection that complies with the model policy. Check the saved default for each existing bot
and correct a stale default with the command below. A saved default applies to future chats. Verify
the actual admitted model and effort of the active chat before proceeding, and use a fresh chat if
the pair differs. Do not duplicate existing bots.

```text
ORCA bot set --environment local --bot '<name>' --agent codex --model '<provider ID>' --effort '<reasoning>' --json
```

Only **BoxFerry Architect** offers peers. Check
`ORCA bot list --environment local --json`, pending Home Chat offer cards, and setup receipts.
Offer each missing peer once and record the receipt. Reconcile uncertain receipts before making
any offer. The owner presses **Create bot** on each card.

```text
ORCA bot create --offer --agent codex --name '<peer name>' --model '<provider ID>' --effort '<reasoning>' --purpose '<purpose>' --watches 'On demand only' --does '<responsibility>' --reports 'Results on the assigned Item' --json
```

Use the name, provider ID, reasoning, and responsibility from the peer's row. For `--purpose`, use
“Read `<absolute guide path>` on setup, remember the `<peer name>` role, standing model selection,
shared repository scope, and model selection policy reference, follow the standing authorization and
escalation rules, and stay idle.” Replace both placeholders before offering and pass the purpose as
one argument. Use the same resolved path to
`docs/development/orca-agents.md` for all three peers.

Keep bot setup to role memory, offers, and any Planned Items the owner requests. Apply the standing
grant when the owner assigns project work. Orca's default **Look around**
and **Memory upkeep** jobs can use the agent plan. The owner can turn off Look around in settings
or ask in Home Chat, “Turn off Look around for this bot.” Set **Memory upkeep** to **Off** separately
in each bot's settings. [Orca bot documentation](https://orca.dev/docs/bots/)

## Launch and verify assignments

Select the exact role, provider ID, and effort before every launch, retry, nested assignment, bot,
or automation. Select an explicit pinned profile for a named role where supported. A model flag or a
role name in a prompt does not load a named profile. Pass `--model` and `--effort` where supported.
For example, from the intended checkout, start a supervised worker for a prepared existing
documentation task using Terra. Replace `<task_id>` with that task's ID.

```text
ORCA orchestration worker-start --environment local --task <task_id> --worktree current --agent codex --model gpt-6.1-terra --effort medium --full --json
```

Link the current Item via `--item` when applicable. The launch receipt's `launch.requested` and
`launch.effective` fields provide selection evidence. Inspect the returned dispatch ID with
`ORCA orchestration worker-show --environment local --dispatch <dispatch_id> --full --json`. Confirm that
`result.worker.startOptions.runtime` has source `admitted` and matching model and effort before
substantive work. Hold the assignment if that evidence is missing or mismatched, and record the admitted pair
in the handoff. On resume, terminal reuse, or a one-time chat wake, verify the
intended pair again. Chat wakes keep the pinned pair. A new pair requires a fresh launch. Preserve
work and safely stop an incompatible session, then relaunch only with verified settings.

Do not use model aliases, implicit defaults, or implicit fallback for model or effort. The trusted project
configuration provides a Sol `medium` fallback, but does not replace explicit selection. These are
operating rules for the team.

Only the architect defaults to `gpt-6.3-astra` with `xhigh` reasoning. Use Sol `medium` for triage,
Sol `high` for core implementation and integration, Sol `xhigh` for difficult analysis, Terra
`medium` for simple documentation or configuration, and Luna `medium` for checks or CI monitoring.
Workers may use Astra only after a documented technical Sol failure on the same problem and explicit
architect approval, followed by Sol review. Environment, network, and CI failures do not qualify.
Keep one owner per outcome and one verifier per snapshot and suite. Reuse matching evidence and
reserve the shared slot only for actual resource contention as described above.

## Assign work on demand

Keep one native Item and one owner per outcome. Check `ORCA bot item list --everyone --all --json`,
including later pages, and reuse any Item that already covers the outcome. Use
`bot item add --status planned` with a title, scope in the description, and a `--done-means`
criterion. Leave it Planned until the owner starts it. Use the target repository’s own checkout
and base new work on its default branch. Follow its instructions and check available worker
profiles, active ownership, remaining capacity, and usable evidence before dispatch. Assign one
integration writer per task before any Git, GitHub, or worktree writes. Use the checked-in
`integration_worker` profile. For a missing or stale profile, reload a trusted session from the
checkout and recheck before dispatch. If it remains unavailable or cannot perform the assigned
operation, follow the [named substitute procedure](../../AGENTS.md#repository-and-github-scope).
Bot setup and role assignment confer no additional permissions.

After the owner starts an Item, assign it to the specialist who owns the next action. Development,
Maintenance, and Integration hand off routine work directly to one another on that same Item. Use
its current version when ownership changes. Reassignment wakes the receiving bot.

```text
ORCA bot item reassign <id> --to 'bot:BoxFerry Maintenance' --expected-version <version> --note '<scope and next decision>' --json
```

Use the assigned peer's name in the command. Mark the Item In progress when work starts. Link
workers and evidence to the Item. Record the outcome, PR, changes, checks, next action, gaps, and
cleanup once as applicable. A handoff names the next action and its owner. Reply directly to a
question or when a result unblocks the recipient. Record status on the Item. Skip routine status
messages, acknowledgments, and relays. Send the Item to the architect when a decision or review is
due. The architect handles team coordination and reports meaningful results to the owner in the
requesting chat.

For an external dependency, mark the Item Waiting and record the blocker, next action, responsible
owner, and actual wake or handoff. Use an existing CI monitor, age wake, reply, or one-time wake tied
to the dependency. A status update alone provides no wake. Release idle capacity, advance independent
work, and refresh the Item when the dependency resolves. Keep Look around and Memory upkeep off and
skip recurring automations. Apply the repository's pause and stop rules to linked work.

Only the assigned integration writer performs Git, GitHub, and worktree writes. The architect
reviews the diff and evidence before directing a merge of the named head. The writer verifies that
head, required checks and approvals, and branch and environment protections before using the
normal protected merge process with an exact-head safeguard. Follow the
[standing authorization and escalation rules](#standing-authorization-and-escalation).

## Handle idle Renovate PRs

On an assigned Renovate pass, group identical failures, hand engineering fixes directly to Development,
and advance unaffected PRs during waits. If a green, eligible PR stays idle, Maintenance checks the
live head and base, repository automation and queue, current ownership, and competing actions. Honor
Renovate-only requirements, explicit holds, and release-base coordination. If the protected route is
available and no conflicting action is underway, hand the exact repository, PR, head, base, intended
operation, authorization, and evidence directly to Integration on the same Item. Before acting, the
assigned writer refreshes those facts and verifies current eligibility, the architect's review and
direction, and all required checks, approvals, and protections. If eligibility or revisions changed,
record the dependency or obtain fresh review and checks before proceeding.

## Cleanup

Keep scratch data in `tmp/<task-id>/<worker-id>/` at the checkout root. Record paths and clean up
disposable data when done. After a verified merge, only the assigned integration writer removes
the worktree. Confirm it is inactive, the worktree and index are clean, the exact head was included
even after a squash merge, and local commits and needed data are preserved. Verify the remaining
registrations and report cleanup. [Repository cleanup rules](../../AGENTS.md#temporary-data-and-worktree-cleanup)

## Optional read-only Items

- **BoxFerry CI decision** · Development. Compare current CI behavior and blockers with options
  for time, cost, protections, and rollout. Get the owner's decision before edits.
- **BoxFerry Renovate exceptions** · Maintenance. Make one pass over open BoxFerry Renovate PRs.
  Separate ordinary waits from actionable exceptions. Report the top case with its URL, head,
  blocker, and next action.
