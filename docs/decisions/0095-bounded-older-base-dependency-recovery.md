# ADR 0095: Bounded dependency recovery across target-base movement

- Status: Proposed; producer code may be admitted before consumer activation.
- Date: 2026-11-04
- Related: [ADR 0092](0092-shared-development-automation.md),
  [ADR 0094](0094-official-devcontainer-feature-updates.md), issue #566.

## Context

A dependency PR can retain the same source head H while its target advances from
P to B. GitHub can retain the original tested merge X for an old CI run while
REST identifies that run by H and the live PR supplies a new merge N. Repeatedly
rebasing every behind branch creates extra CI; blindly retrying an old run or
assigning N's eligibility to H would confuse different tested graphs.

## Decision

The existing equal-base retry remains unchanged. Older-base recovery uses the
trusted default-branch listener, never candidate commands or a dispatcher.
A bounded artifact names an untrusted hinted merge O and base P for one original
run/attempt. It establishes no producing-job provenance and cannot establish X.
The service independently requires O's direct parents, in order, to be exactly
[P,H], verifies P on current target history, and verifies N's parents [B,H].

Retaining the old graph requires the base-selected authority A to equal current
trusted service implementation C. Tracked manifests, policies, complete workflow
catalogs at P/O/H/B and the closed canonical reader implementation must agree.
Both the actual immutable caller reader and A must support the expected-base
contract. Legacy reader arguments remain unchanged; unknown declarations fail.
Unsupported workflow shapes refuse recovery rather than execute candidate YAML.
Both older-base modes conservatively refuse any skipped job in the original CI
attempt: this implementation has no independently authenticated selected-skip plan.
A legitimately planned skip therefore remains outside supported recovery until
that additional proof exists; the ordinary equal-base retry is unchanged.

The normal dependency evaluator checks O/P and N/B separately, including all
integrity, operational and age policy. Reports and dependency statuses identify
their own exact merge and base. The actual old waiter still consumes only X/P/A;
a forged O different from X cannot approve that waiter. The service never writes
Required CI or substitutes a success on source H.

Recovery requires a current mandatory ALLGREEN queue with build/merge limits one,
its full combined-candidate gate, effective Required CI rules, and read-back
ruleset bypass facts. An omitted rule integration ID is recorded as an any-app
rule, not described as server-side provider binding. Separately, the exact
original run and attempt must contain a unique fixed Required CI job whose
fixed-origin check-run URL resolves to GitHub Actions app 15368, slug
github-actions, and the run's actual REST head. Explicit wrong providers,
integration bypasses, incomplete metadata and unsupported shapes refuse recovery.
This mechanism changes no repository protection settings and uses no admin path.
A successful ruleset-detail response can omit `bypass_actors` when the caller lacks
write access to that ruleset. Omission remains unknown and refuses recovery;
only an explicit visible list, including an empty list, provides bypass facts.
OrganizationAdmin IDs are ignored by GitHub and can be explicitly null; the
reviewed RepositoryRole bypass still requires integer ID 5 and mode `always`.
Diagnostics identify bounded ruleset/source facts without response bodies.
The separately enrolled BoxFerry-native pilot in
[ADR 0107](0107-native-dependency-retry-prefix.md#bounded-administrator-only-retained-pilot)
has its own bounded evidence contract. This ADR's live visibility requirement applies to
its existing routes.

A completed trusted artifact first persists separate reports and a prepared
reservation. A later completed receipt can authorize one logical effect, keyed
by original run, unchanged source H and authority C across base churn. Effect-time
run/attempt, queue, provider and PR reads precede the request. A timeout never
causes an HTTP retry. Increased attempts, consumed reservations, failed service
history, missing artifacts or incomplete bounded history suspend the budget.
This is conservative crash reconciliation, not a claim of exactly-once HTTP.

The canonical immutable commit C's committer date E is a self-enforced effect
floor, not source-creation provenance or dependency age. Every normal retry and
new handoff refuses actors whose server creation time predates E. Clean genesis
requires complete bounded history from E; it cannot reset lost earlier evidence.
Healthy completed same-C checkpoints then move the inclusive history window
forward, retaining all original budgets and uncertainty across a 72-hour hold.
A checkpoint must bind its server run attempt and must have both creation time
no later than the current actor and a strictly smaller run ID. Older queued
actors cannot act or mint clean authority. Every later success, failure,
cancellation and earlier attempt is reconciled; only provably unstarted queued
jobs are harmless. Active possible effects defer the frontier until closure.
An authenticated first-attempt skipped outer reusable call is also no-effect
history only when complete jobs/artifact metadata proves the known caller,
no runner, steps, labels or artifacts. Placeholder timestamps are not dispatch
proof; this exception provides neither receipt nor checkpoint authority.

A genuine authority/workflow transition can request one native Renovate `rebase`
label handoff. The label must already exist with its fixed name; the service does
not create labels, select candidate-controlled labels, remove/readd labels,
close/reopen, merge, or install a permanent keep-updated label. Label history reads only label/unlabel events since the original CI run, requiring
both pagination flags to prove completeness; unrelated force-push noise is excluded.
Label presence or prior label effects consume the handoff; requesting a label is not successful
recovery. Any fresh graph still receives ordinary age, integrity and CI checks.

A separate native no-hint transition uses only current N/B eligibility. Complete
artifact metadata must prove true hint absence; malformed or conflicting present
hints never select this branch. Authoritative compare B...H supplies merge-base M;
H must preserve M's native workflow catalog and manifest presence, mode and bytes.
An old manifest may be present and does not establish old P/X/A. B must actually
adopt C's new reader, so B equal to M refuses before adoption. Exact owned ordinary
Renovate changes, original-run provider/policy-step failure, current pass and a
later completed matching current receipt precede the same bounded fixed-label
request. Comparison commits and independently read tip require the Bot author and
either the same Bot committer or verified/valid GitHub web-flow signature. No old
candidate, eligibility report, status or original-run rerun is created. New head
and fresh CI remain necessary; requesting a label is not successful recovery.

The common preset explicitly couples `rebaseLabel: rebase` to the trusted service
constant and has no permanent keep-updated label. Consumer overrides must remain
coherent during adoption; candidate settings never choose the write target.

The common preset may use native Renovate `rebaseWhen: auto` with these coupled
proofs and regressions. Native Renovate retains unchanged branches behind a
merge queue, still rebases conflicts and preserves queue/automerge/pruning
behavior. The separate limited DevContainer updater retains its explicit
behind-base policy. The 72-hour hold, complete first-party Lens exemption,
fixed qualification targets and release approvals remain in force.

## Authenticated pre-effect queue movement

A valid target ref moving during initial merge-group resolution can close as an explicit
no-action deferral only after the independent tree and unique source binding, unchanged
source/author/title, protections and queue composition are reread within the proof deadline.
The terminal checkpoint preserves inherited first-seen data, finite ledgers, scan cursor and
complete frontier, including existing fences and pending attempts. It contains no candidate
report and sends no status, retry or handoff. Malformed, expired, unknown, combined-movement
and post-effect failures retain their strict paths. Existing failed same-authority history is
never retroactively accepted or cleared; later stable events use the normal checkpoint protocol.

A completed merge-group callback may also find an empty queue after its exact tested
commit became the target. That observation alone is insufficient. The bounded closure
requires successful same-repository CI at that SHA, its exact immutable reader reference,
an exact match between the completed callback's source ID and both source-run reads,
one direct tested parent, and a successful same-authority queue receipt naming that
parent, PR and source head. The named same-repository PR must be closed and explicitly
merged at that exact tested SHA, with a valid merge time after CI creation. The original
base and tested trees must contain identical admission manifest, policy and supported
immutable CI caller, selecting the executing authority. Fresh reads must retain the
source run/attempt, PR identity/author/title, protections, empty queue and exact target
within the existing deadline. The service persists a no-action checkpoint before any
candidate evaluation or effect; it does not mint another candidate report or status.
Both queue reads must explicitly contain their requested `nodes` list. This closure also
requires a complete receipt artifact listing and explicit `expired: false`, followed by
authenticated archive acquisition and the existing receipt provenance/time validation;
legacy receipt consumers retain their existing invocation and metadata requirements.

Unknown, incomplete, expired, changed or ambiguous evidence, unsuccessful CI, other
callback actions, multiple-parent groups and a target already advanced beyond the tested
SHA retain strict failure. This deliberately narrow lifecycle proof neither reconstructs
removed queue entries nor assumes that absence proves cancellation safety. It preserves
all inherited budgets, first-seen observations, cursor, pending attempts and historical
fences. Source admission and coherent rollout, a real successful no-action closure, and
later ordinary recovery with fresh protected-queue testing remain separate acceptance.

## Evidence and activation

Focused tests cover wrong/missing base receipts, legacy argv, ordered parents,
forged O versus actual X, all seven prepared consumer reader/gate shapes, actual
run/job/check provenance, immutable source/archive closure and finite effects.
The native regression executes unmodified Renovate 44.139.0 modules from the
integrity-pinned runtime recorded in `automation/renovate-runtime.json`; its
platform effects are mocked. A separate native GitHub regression loads the full
unmodified module with authored synthetic transport fixtures: direct merge success
returns before enqueue, rejected direct merge can enqueue, and failed queue admission
remains failure. The higher-level `platform.mergePr` stub establishes reuse/automerge
behavior only; it does not prove queue-only integration. This direct-merge-capable
integration is why current unavailable bypass proof must still refuse recovery.
These fixtures establish neither live bypass visibility nor genuine recovery or
fresh-queue acceptance. Command:
`BOXFERRY_RENOVATE_PACKAGE=<verified-runtime> PYTHONPATH=automation/src python3 -m unittest discover -s automation/tests -p test_recovery_renovate.py`.
Renovate is AGPL-3.0-only; no oracle source is copied or redistributed by this
change. Existing runtime provenance and integrity records remain authoritative.

Producer admission alone does not activate consumers. Each final consumer must
adopt the immutable listener/reader/preset together, grant only trusted-listener
checks:read and pull-requests:write, and validate its exact candidate. The
pre-adoption BoxFerry local behind-base override and its assertion remain until
that later adoption. Missing proof remains an actionable refusal; rollout and
complete publication gates are independently verified by the primary agent.
