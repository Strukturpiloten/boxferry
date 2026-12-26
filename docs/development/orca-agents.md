# BoxFerry agents in Orca

This local Orca team covers `boxferry`, `compose-lens`, `podman-lens`, `quadlet-lens`, `docker-lens`,
`kubernetes-lens`, `boxferry-website`, and `containers` under `Strukturpiloten`. Use the BoxFerry
`main` checkout for the team guide. [Repository and GitHub scope](../../AGENTS.md#repository-and-github-scope)

| Bot                  | Model         | Provider ID     | Reasoning | Responsibility                         |
| -------------------- | ------------- | --------------- | --------- | -------------------------------------- |
| BoxFerry Architect   | GPT-6.3 Astra | `gpt-6.3-astra` | `xhigh`   | Plan, delegate, and review outcomes    |
| BoxFerry Development | GPT-6.2 Sol   | `gpt-6.2-sol`   | `high`    | Investigate, implement, and fix issues |
| BoxFerry Maintenance | GPT-6.2 Sol   | `gpt-6.2-sol`   | `medium`  | Triage exceptions on demand            |
| BoxFerry Integration | GPT-6.2 Sol   | `gpt-6.2-sol`   | `high`    | Coordinate the `integration_worker`    |

Use GPT-6 Luna (`gpt-6-luna`) with `medium` reasoning for routine check-only verification and
monitoring. The owner selects the architect model for the session.

## Set up the bots

In Orca, create **BoxFerry Architect** as a local Codex bot with the model and reasoning above.
Replace the placeholder with your trusted local BoxFerry `main` checkout path and send this in
Home Chat.

```text
Use my trusted BoxFerry main checkout at <absolute checkout path> as the team guide.
I choose GPT-6.3 Astra (gpt-6.3-astra) with xhigh reasoning as the architect for this team.
Resolve the checkout root and follow docs/development/orca-agents.md and AGENTS.md from that root.
Save the shared repository scope and remember that release and deployment actions need my explicit approval.
Set up BoxFerry Architect and offer any missing BoxFerry peers. Leave all project work idle.
```

The bot home can differ from the checkout. Resolve the Git root from the supplied path, for example
with `git -C '<checkout path>' rev-parse --show-toplevel`. Read the guide and `AGENTS.md` from that
root. Save your standing role, the shared repository scope, and the resolved guide path in your
own `SOUL.md`, preserving existing instructions. Each peer does the same for its role, then idles.

Only **BoxFerry Architect** offers peers. Load the version-matched Orca CLI skill and replace `ORCA`
below with the executable it selects. Never use bare `orca` on Linux. Check
`ORCA bot list --environment local --json`, pending Home Chat offer cards, and setup receipts.
Offer each missing peer once and record the receipt. Reconcile uncertain receipts before making
any offer. The owner presses **Create bot** on each card.

```text
ORCA bot create --offer --agent codex --name '<peer name>' --model '<provider ID>' --effort '<reasoning>' --purpose '<purpose>' --watches 'On demand only' --does '<responsibility>' --reports 'Results on the assigned Item' --json
```

Use the name, provider ID, reasoning, and responsibility from the peer's row. For `--purpose`, use
“Read `<absolute guide path>` on setup, remember the `<peer name>` role and shared repository scope,
keep release and deployment actions under explicit owner approval, and stay idle.” Replace both
placeholders before offering and pass the purpose as one argument. Use the same resolved path to
`docs/development/orca-agents.md` for all three peers.

Keep setup to role memory, offers, and any Planned Items the owner requests. Leave worktrees,
connectors, project checks, and automations for separate requests. Orca's default **Look around**
and **Memory upkeep** jobs can use the agent plan. The owner can turn off Look around in settings
or ask in Home Chat, “Turn off Look around for this bot.” Set **Memory upkeep** to **Off** separately
in each bot's settings. [Orca bot documentation](https://orca.dev/docs/bots/)

## Assign work on demand

Keep one native Item and one owner per outcome. Check `ORCA bot item list --everyone --all --json`,
including later pages, and reuse any Item that already covers the outcome. Use
`bot item add --status planned` with a title, scope in the description, and a `--done-means`
criterion. Leave it Planned until the owner starts it. Use the target repository’s own checkout
and base new work on its default branch. Follow its instructions and check available worker
profiles, active ownership, remaining capacity, and usable evidence before dispatch. Assign one dedicated
`integration_worker` per task before any Git or GitHub writes. This Orca setup does not install a
Codex profile or grant permissions.

After the owner starts an Item, use its current version to assign it to a peer. Reassignment wakes
the peer.

```text
ORCA bot item reassign <id> --to 'bot:BoxFerry Maintenance' --expected-version <version> --note '<scope and next decision>' --json
```

Use the assigned peer's name in the command. Mark the Item In progress when work starts. Link
workers to that Item and keep checks and monitoring under one owner per scope. The specialist
records evidence, gaps, and cleanup on the Item and returns it once with
`--to 'bot:BoxFerry Architect'` for review. Avoid duplicate messages and automatic wakes. Apply the
repository's pause and stop rules to linked work.

Only the assigned `integration_worker` performs Git, GitHub, and worktree writes. The architect
reviews the diff and evidence before directing a merge of the named head. The worker verifies that
head, required checks, and branch protections before using the protected merge process. Release
and deployment actions require explicit owner authorization.

## Cleanup

Keep scratch data in `tmp/<task-id>/<worker-id>/` at the checkout root. Record paths and clean up
disposable data when done. After a verified merge, only the assigned `integration_worker` removes
the worktree. Confirm it is inactive, the worktree and index are clean, the exact head was included
even after a squash merge, and local commits and needed data are preserved. Verify the remaining
registrations and report cleanup. [Repository cleanup rules](../../AGENTS.md#temporary-data-and-worktree-cleanup)

## Optional read-only Items

- **BoxFerry CI decision** · Development. Compare current CI behavior and blockers with options
  for time, cost, protections, and rollout. Get the owner's decision before edits.
- **BoxFerry Renovate exceptions** · Maintenance. Make one pass over open BoxFerry Renovate PRs.
  Separate ordinary waits from actionable exceptions. Report the top case with its URL, head,
  blocker, and next action.
