# Shared development automation

[ADR 0092](decisions/0092-shared-development-automation.md) assigns shared [automation](../automation/) and [workflows](../.github/workflows/) to BoxFerry. Lens and website checks retain independent validation and adoption.

## Revisions and admission

[ADR 0101](decisions/0101-retire-zero-age-delta-bootstrap.md) retires new zero-age proofs.
Historical workflows retain the [original bootstrap evidence](decisions/0097-read-only-zero-age-delta-bootstrap.md).

Bind tested `github.sha` as `candidate_sha`, the reusable workflow's full BoxFerry SHA as
`automation_sha`, and the trusted PR/merge-queue base or other event candidate as `policy_sha`.
Check policy paths against the trusted checkout. The [admission reader](../.github/workflows/shared-dependency-wait.yml)
uses only the exact base manifest. Base A checks candidate B and reports implementation A. CI validates B.
Ordinary changed dependencies keep the 72-hour hold and complete first-party Lens exemption. Push,
manual and release add no age hold. See
[ADR 0093](decisions/0093-exact-candidate-cargo-tools.md) and [ADR 0095](decisions/0095-bounded-older-base-dependency-recovery.md).

[Fresh PR binding](development/fresh-pr-binding.md) covers the proposed immutable bootstrap,
stale-event selection, exact receipts, split proof and adoption limits. Current bases keep ordinary
admission and retry. Ambiguous stale proof refuses. The
[protected dependency retry cutover](development/dependency-retry-cutover.md) governs finite allowance
carryover and resumed ordinary effects.

## Validation and repository boundaries

For PRs and merge queues, the planner compares trusted base and tested candidate. Known unions
select their checks. Unknown or unsafe changes select the complete plan. `Required CI` requires
selected jobs to succeed. Missing, failed or cancelled jobs and unexpected skips fail closed.
BoxFerry’s [policy](../scripts/shared-validation-policy.json) keeps fifteen prior jobs. The
[automation package](../automation/src/boxferry_ci/) owns selection and aggregation.

Hosted main/manual/release and the local [pre-publication gate](../scripts/check-all.sh) stay
complete. Ordinary PRs require applicable [changed-file checks](testing.md#local-validation-before-a-pull-request).
Local planning and full CI are optional. `require_configured_task: true` rejects missing or
malformed tasks before Rust setup. Legacy defaults apply otherwise. The
[Dev Container seed adapter](../automation/src/boxferry_ci/devcontainer_seed.py) stays opt-in with
reviewed approvals. Under #563, image qualification and updater activation stay separate. Ordinary
adoption enables no image jobs or schedules.

See [PodmanLens Fedora qualification and caller adoption](decisions/0092-shared-development-automation.md#conditional-podmanlens-native-qualification).
The [Fedora 45 digest exception](decisions/0103-fedora45-same-tag-admission.md)
requires its own exact-candidate proof and verified consumer adoption.

The [Python project](../automation/pyproject.toml) and [lockfile](../automation/uv.lock) own uv, Ruff and ty. The interface-1 loader verifies pinned source. The [Node action](../.github/actions/shared-node/action.yml) uses locked Python, producer CI version and cache inputs. Native automation validates Node ownership and replacements; Rust checks Action pins. Updater caching stays disabled; adoption awaits producer admission. Repositories own checks, thresholds, native suites, binaries and evidence under [ADR 0079](decisions/0079-native-test-runtime-selection.md).

[Proposed original-graph recovery](decisions/0098-preserved-original-dependency-recheck.md)
preserves versions across base movement. Historical receipts cannot approve current merges:
original immutable waiters and fresh protected queues remain mandatory. Consumer activation
and live recovery evidence remain separate.

## Daily checks and agent repairs

Use locked Python for Python tasks. Follow [local verification](development-environment.md#local-verification),
the [agent contract](../AGENTS.md), and applicable independent review and task-specific checks.

## Manifest-selected formatters

Use the [shared formatter guide](development/shared-formatters.md) for local/hosted commands,
caller rules, protected offline image execution and coordinated adoption. Producer npm owns
versions; consumers select the same admitted automation revision.

## Pinning and publication

Align workflow and checkout pins; coordinate upgrades and Renovate ownership. Rollback restores both reviewed full SHAs. ADR 0092 permits a labelled, reviewed, complete-gate-tested full SHA bootstrap until the first automation release tag; floating refs remain prohibited. External Actions retain integrity and release-tag requirements. `automation-v1` advances non-forced only for shared-source changes admitted by complete main CI; consumer-only pins cannot trigger a loop.

Release evidence binds the exact candidate. Publication requires the caller’s protected environment and explicit approval. The shared crate component and unpublished products remain validation-only without publication authority; callers retain product safeguards. See [release policy](releasing.md) and [shared release validation](../.github/workflows/shared-release-validation.yml).

## API comparison purpose

[ADR 0096](decisions/0096-development-and-published-api-baselines.md) defines event, initial-API and
rollout rules. Ordinary CI compares development APIs against trusted Git history. Legacy calls
default to published. Release selects published and requires exact-candidate
`published_api_candidate_sha`, including validation-only runs. The selected manifest version
determines published compatibility. Intent overrides fail. Manual CI stays development when nested
Release retains `workflow_dispatch`. Missing history, source mutation and failed checks block
published evidence. Explicit private workspace libraries receive API checks. Default selection
excludes private support libraries.

## Nested dependency audit arguments

The shared workflow sets `manifest-path` and passes Cargo Deny `--config` before `check`. A required
Box-only producer job tests four audit categories with non-default policy in a nested fixture.
Default policy rejects its synthetic license. The guarded `dependency-action-fixture/` stays isolated from
`_automation`. The [fixture README](../automation/tests/fixtures/cargo-deny-action/README.md)
records controls, provenance and ownership. Admission requires hosted fixture success and complete
gates. Consumer adoption, native qualification, image and App evidence, and publication approval
stay separate.

The shared unittest entrypoint bounds and redacts capture, neutralizes workflow commands,
and distinguishes test/reporting failures. CI, local and Release share discovery;
incomplete drainage or exceeded budgets fail validation.

## Eligibility resolution diagnostics

Diagnostics contain validated identities, stages and counts; unknowns are `null`.
Four bounded records exclude raw API, environment and credential values and confer no authority.

After archiving state, the listener may observe preactivation bypass visibility. The eight-read,
ten-second limit reserves 32 requests and 40 seconds for service. Socket timeouts use the shorter
of ten seconds and time remaining. The listener discards replies at or after the window deadline.

The [dependency CI runbook](development/dependency-ci-diagnostics.md) covers holds,
receipt timeouts, stale CI, suspended recovery and independent required jobs.

## Read-only release inventory

Credential-free [inventory preparation](../.github/workflows/shared-release-inventory.yml) requires
successful release validation and both exact-candidate gate receipts (`candidate_sha`,
`published_api_candidate_sha`) before emitting either after inventory validation.
