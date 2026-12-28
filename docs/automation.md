# Shared development automation

[ADR 0092](decisions/0092-shared-development-automation.md) assigns shared [automation](../automation/) and [workflows](../.github/workflows/) to BoxFerry. Lens and website checks retain independent validation and adoption.

## Revisions and admission

[ADR 0101](decisions/0101-retire-zero-age-delta-bootstrap.md) retires new zero-age proofs.
Historical workflows retain the [original bootstrap evidence](decisions/0097-read-only-zero-age-delta-bootstrap.md).

Immutable caller identities: `candidate_sha` is tested `github.sha`; `automation_sha` matches the reusable workflow's full BoxFerry SHA; `policy_sha` is the trusted PR/merge-queue base, or candidate for other events. Validate policy paths against the trusted checkout. The [admission reader](../.github/workflows/shared-dependency-wait.yml) reads the exact base manifest: for base A/candidate B, A checks the exact candidate, reporting implementation A; CI validates B. There is no candidate fallback. Ordinary changed dependencies retain the 72-hour hold and the complete first-party Lens exemption; push/manual/release validation adds no age hold. See [ADR 0093](decisions/0093-exact-candidate-cargo-tools.md) and [ADR 0095](decisions/0095-bounded-older-base-dependency-recovery.md).

[Fresh PR binding](development/fresh-pr-binding.md) documents the proposed immutable
bootstrap, stale-event selection, exact receipts, split proof and adoption limits.
Current event bases retain ordinary admission and retry; ambiguous stale proof refuses.
The [protected dependency retry cutover](development/dependency-retry-cutover.md) defines
when a new listener can carry forward the finite allowances and resume ordinary effects.

## Validation and repository boundaries

For PRs/merge queues, the planner compares trusted base and tested candidate; known unions select their checks, unknown/unsafe changes select the complete plan. `Required CI` requires successful selected jobs and only planned skips; missing, failed, cancelled or unexpected skips fail closed. BoxFerry’s [policy](../scripts/shared-validation-policy.json) retains all fifteen prior policy jobs; the [automation package](../automation/src/boxferry_ci/) owns selection and aggregation.

Main, manual, and release hosted gates and the local [pre-publication gate](../scripts/check-all.sh) remain complete. Ordinary PRs require the applicable [changed-file checks](testing.md#local-validation-before-a-pull-request). The local planner and full local CI remain available for optional development feedback. Legacy defaults remain; `require_configured_task: true` rejects missing or malformed tasks before Rust setup. The [Dev Container seed adapter](../automation/src/boxferry_ci/devcontainer_seed.py) stays opt-in with reviewed approvals. Image qualification and updater activation remain separate under #563; ordinary adoption enables no image job or schedule.

See [PodmanLens Fedora qualification and caller adoption](decisions/0092-shared-development-automation.md#conditional-podmanlens-native-qualification).
The [Fedora 45 digest exception](decisions/0103-fedora45-same-tag-admission.md)
requires its own exact-candidate proof and verified consumer adoption.

The [Python project](../automation/pyproject.toml) and [lockfile](../automation/uv.lock) own uv, Ruff and ty. The interface-1 loader verifies pinned source. The [Node action](../.github/actions/shared-node/action.yml) uses locked Python, producer CI version and cache inputs. Native automation validates Node ownership and replacements; Rust checks Action pins. Updater caching stays disabled; adoption awaits producer admission. Repositories own checks, thresholds, native suites, binaries and evidence under [ADR 0079](decisions/0079-native-test-runtime-selection.md).

[Proposed original-graph recovery](decisions/0098-preserved-original-dependency-recheck.md)
preserves versions across base movement. Historical receipts cannot approve current merges:
original immutable waiters and fresh protected queues remain mandatory. Consumer activation
and live recovery evidence remain separate.

## Daily checks and agent repairs

Use locked Python for Python tasks and follow [local verification](development-environment.md#local-verification) and the [agent contract](../AGENTS.md). Follow applicable independent review and explicit task-specific validation requirements.

## Manifest-selected formatters

Use the [shared formatter guide](development/shared-formatters.md) for local/hosted commands,
caller rules, protected offline image execution and coordinated adoption. Producer npm owns
versions; consumers select the same admitted automation revision.

## Pinning and publication

Align workflow and checkout pins; coordinate upgrades and Renovate ownership. Rollback restores both reviewed full SHAs. ADR 0092 permits a labelled, reviewed, complete-gate-tested full SHA bootstrap until the first automation release tag; floating refs remain prohibited. External Actions retain integrity and release-tag requirements. `automation-v1` advances non-forced only for shared-source changes admitted by complete main CI; consumer-only pins cannot trigger a loop.

Release evidence binds the exact candidate. Publication requires the caller’s protected environment and explicit approval. The shared crate component and unpublished products remain validation-only without publication authority; callers retain product safeguards. See [release policy](releasing.md) and [shared release validation](../.github/workflows/shared-release-validation.yml).

## API comparison purpose

[ADR 0096](decisions/0096-development-and-published-api-baselines.md) defines event, initial-API and rollout rules. Ordinary CI selects development against trusted Git history; legacy calls default to published. Release selects published and requires `published_api_candidate_sha` for its exact candidate, including validation-only mode. Published checks infer compatibility from the selected manifest version and reject intent overrides. Manual CI remains development even when nested Release retains `workflow_dispatch`. Missing history, source mutation and failed checks cannot produce published evidence. Explicit private workspace libraries receive API checks; default selection excludes private support libraries.

## Nested dependency audit arguments

The shared workflow passes Cargo Deny `--config` before `check` and sets `manifest-path`. The required Box-only producer job tests a nested fixture with non-default policy and four audit categories; default policy rejects its synthetic license. Its guarded `dependency-action-fixture/` stays isolated from `_automation`. The [fixture README](../automation/tests/fixtures/cargo-deny-action/README.md) records controls, provenance and ownership. Hosted fixture success and complete gates precede admission; consumer adoption, native qualification, image and App evidence, and publication approval remain separate.

The shared unittest entrypoint bounds and redacts capture, neutralizes workflow commands,
and distinguishes test/reporting failures. CI, local and Release share discovery;
incomplete drainage or exceeded budgets fail validation.

## Eligibility resolution diagnostics

Diagnostics contain validated identities, stages and counts; unknowns are `null`.
Four bounded records exclude raw API, environment and credential values and confer no authority.

After the listener writes its archive, the optional preactivation bypass visibility observation
can make up to eight reads in a ten-second window. The listener sets the request limit and
deadline to reserve 32 requests and 40 seconds of service capacity. Each socket timeout is capped
at ten seconds or the time remaining, whichever is shorter. The listener also checks the window
deadline when a reply returns and discards replies received at or after it.

The [dependency CI runbook](development/dependency-ci-diagnostics.md) covers holds,
receipt timeouts, stale CI, suspended recovery and independent required jobs.

## Read-only release inventory

Credential-free [inventory preparation](../.github/workflows/shared-release-inventory.yml) requires
successful release validation and both exact-candidate gate receipts (`candidate_sha`,
`published_api_candidate_sha`) before emitting either after inventory validation.
