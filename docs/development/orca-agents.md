# Agent collaboration

Read the target checkout's [AGENTS.md](../../AGENTS.md) and scoped instructions. They define the
repository's ownership, workflows, checks, and publication gates. The owner selects the team and
its repository scope. Honor any newer explicit owner selection that complies with the model policy.

BoxFerry owns this guide, `.codex/config.toml`, and the six `.codex/agents/` profiles. Copy those
eight files from BoxFerry unchanged to the other seven projects. BoxFerry and the five Lens
projects share one engineering workflow with project-specific tests. Containers and Website keep
their distinct workflows.

## Roles and model selection

| Role                 | Model         | Provider ID     | Reasoning | Responsibility                              |
| -------------------- | ------------- | --------------- | --------- | ------------------------------------------- |
| BoxFerry Architect   | GPT-6.3 Astra | `gpt-6.3-astra` | `xhigh`   | Strategy, scope, approvals, and outcomes    |
| BoxFerry Development | GPT-6.2 Sol   | `gpt-6.2-sol`   | `high`    | Engineering and fixes                       |
| BoxFerry Maintenance | GPT-6.2 Sol   | `gpt-6.2-sol`   | `medium`  | Routine maintenance and dependency recovery |
| BoxFerry Integration | GPT-6.2 Sol   | `gpt-6.2-sol`   | `high`    | Assigned Git, GitHub, and worktree writes   |

The architect is the owner's single point of contact for project and product strategy, architectural
decisions, and outcomes. The architect manages priorities, assigns work, reviews the actual diff and
evidence, verifies GitHub outcomes, and directs authorized protected merges.

The checked-in Sol `high` profiles are `implementation_worker`, `integration_worker`,
`specification_researcher`, and `reviewer`. Use Sol `medium` for triage and Sol `xhigh` for difficult
analysis. Use `presentation_worker` with GPT-6.1 Terra (`gpt-6.1-terra`) and `medium` reasoning for
bounded documentation, visual inspection, and presentation. Use `verifier` with GPT-6 Luna
(`gpt-6-luna`) and `medium` reasoning for routine check-only verification and monitoring.
Only the architect defaults to `gpt-6.3-astra` with `xhigh` reasoning. Workers may use Astra only
after a documented technical Sol failure on the same problem and explicit architect approval,
followed by Sol review. Environment, network, and CI failures do not qualify.

## Launch and verify assignments

Select the exact role, provider ID, and effort before every launch, retry, nested assignment, bot,
or automation. Pin the checked-in profile for a named role where supported. Verify the admitted role
and checkout against the assignment. Pass explicit `--model` and `--effort` where supported. Do not
use model aliases, implicit defaults, or implicit fallback for model or effort. A saved default
applies to future chats. Verify the actual admitted model and effort of the active chat against the
requested and effective settings before substantive work. Hold the assignment if that evidence is
missing or mismatched. Record the admitted pair in the handoff. Recheck it on resume, terminal reuse,
or one-time chat wake. Preserve work and safely stop an incompatible session before a fresh, verified
launch.

For a native worker launch, use the dispatch ID to read its admission receipt.

```text
orca orchestration worker-show --dispatch <id> --json --full
```

Compare the requested and effective model and effort at `result.worker.startOptions.launch.requested`
and `result.worker.startOptions.launch.effective` with the model and effort at
`result.worker.startOptions.runtime`. Require matching settings and `runtime.source == "admitted"`.
Treat the request alone as intent. Admission requires evidence from the running worker.

For a supported managed terminal launch, use the worker's own thread ID and active turn ID to find
its current persisted session and turn records. Verify the actual pair against the requested and
effective settings. For either route, verify the exact named role and scoped runtime where required.
Match the repository and checkout, approval policy, filesystem permissions, and network restrictions
to the assignment. When exact role evidence is required, compare the loaded developer instructions
with the pinned profile.

Preserve existing standing selections and team scope when configuring peers. The architect reconciles
existing peers and pending offers before offering missing roles for owner approval. Keep peers idle
until assigned and use on-demand work.

Use the intended repository's trusted checkout and base new work on its canonical default branch
unless assigned another revision. Check the live role inventory, active ownership, capacity, and
matching evidence before dispatch. Flag assignments without an approved worker. The team has a total
of four worker slots across all eight projects, including nested workers and reservations. The
architect is outside that cap. Honor tighter runtime limits. Delegation by workers requires architect
approval and bounded scope. Subagents cannot delegate.

## Ownership and handoffs

Keep one Item and one owner per outcome. Reuse an existing Item and record the assignment, write
boundaries, completion criteria, evidence, and next decision. Keep overlapping work with its current
owner. Start work only on assignment. Development, Maintenance, and Integration hand off routine work
directly to one another on that same Item. Record the checked revision, links, changes, results, gaps,
cleanup, and next owner there. Skip routine status, acknowledgments, relays, and heartbeat requests.
Send the Item to the architect for a decision, review, material blocker, or change in risk.

Assign one verifier per frozen snapshot and check suite, and one independent reviewer per distinct
review question. Reuse matching evidence. The implementation owner makes corrections and requests
fresh checks after changes. Run applicable formatting, lint, and whitespace checks on changed files
after the final edit, before every commit, and before opening or updating an ordinary PR. Local tests
and full local CI are optional for ordinary PRs. Honor task-specific checks, hosted protection, and
release qualification.

Assign one Luna `medium` monitor to each CI run or long command. Use an existing event or one-time
wake tied to the dependency. A status update alone provides no wake. Record the blocker, responsible
owner, next action, and actual wake or handoff. Skip timers and polling by default. Advance independent
work during waits and reserve shared heavy capacity only while genuinely contending for a resource.
Propagate stops and pauses, cancel pending waits, verify who stopped, and preserve the last safe state.

## Integration and protected merges

Only the assigned integration writer performs Git, GitHub, and worktree writes. Prefer the checked-in
`integration_worker` profile. If it is missing or stale, reload a trusted session from the checkout
and recheck. If it remains unavailable or cannot perform the operation, the architect may explicitly
name one Sol `high` worker with verified admission and existing permissions as a substitute. Record
why, the transferred scope and work state, and that any outgoing writer has stopped. The same role,
write boundaries, review requirements, and cleanup duties apply. A role assignment grants no access.

Give the writer the repository, intended operations, and expected head and base. Before any write,
the writer confirms the live checkout identity, assigned ownership, and current write scope. The
architect reviews the exact diff and evidence before directing a protected merge. Before committing or pushing,
the writer verifies that the content matches the reviewed changes and validation evidence. Before
acting on a merge, the writer refreshes the head and base, current eligibility, and architect direction.
Verify that the reviewed head is current, required checks and approvals have passed, and branch and
environment protections are satisfied. Use the normal protected process with an exact-head safeguard
and report the actual result. If the owner reserves the merge, the writer gives the exact PR, head,
base, and protection evidence to the architect for owner action. Refresh evidence or review if
revisions or eligibility change.

## Standing authorization and escalation

An owner assignment for implementation or maintenance authorizes routine engineering and use of the
tools needed for that work in the authorized repositories. This includes the relevant issue and PR
lifecycle, commits and pushes, safe default-branch synchronization, scoped worktrees, verified
disposable cleanup, conflict resolution that preserves existing work, fixes and CI recovery, eligible
ordinary protected merges, and ordinary release preparation. Task limits, role boundaries, checks,
and review requirements apply. Existing automatic website and documentation publication, including
Pages, is authorized when triggered by an otherwise authorized ordinary protected merge. This includes
website lockfile updates. Honor existing approval checks and environment protections.

Explicit owner approval is required for new or changed deployment paths or behavior, deliberate product
or container image releases, opening or merging release or deployment PRs, deliberate deployments
(including direct or manual production deployments), bypassing safeguards, changes to security, privileges, administration, or protections,
consequential architecture or business decisions outside the assignment, major out-of-scope commitments,
irreversible loss of unique work, or access only the owner can provide.

Workers escalate blockers to their specialist, who brings unresolved decisions to the architect. Before
asking the owner, the architect checks prior grants and permitted alternatives and advances independent
work. The architect alone brings reserved decisions or owner-only access to the owner. Group outstanding
decisions in one request with the blocker, decision needed, recommendation, and consequences.

## Cleanup

Create scratch data under `tmp/<task-id>/<worker-id>/` at the checkout root. Record paths when created
and use command-scoped absolute `TMPDIR` and, where supported, `TMP` or `TEMP`. Record any required
location outside that directory and apply the same cleanup rules. Keep scratch out of commits. Remove
verified disposable resources, including failed or cancelled runs, when unneeded. Preserve shared
caches, user data, and unpublished work. Check active use, recoverability, and references before
historical cleanup. Report removals and measured space recovered. For retained
evidence, record the path, size, owner, reason, and removal condition.

Only the integration writer removes worktrees. Before removal, verify that the worktree is inactive,
the worktree and index are clean, and local commits and needed untracked or ignored data are preserved.
For merged PRs, verify inclusion of the exact head, including squash merges. Verify the remaining
registrations afterward. Follow the target repository's cleanup procedures.
