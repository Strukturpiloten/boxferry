# ADR 0098: Original dependency recheck before fresh protected queue validation

- Status: proposed; implementation and admission remain separate
- Date: 2026-11-07
- Builds on: [ADR 0095](0095-bounded-older-base-dependency-recovery.md), issue #613

## Context

GitHub may retain a PR merge `O` with ordered parents `[P,H]` after main advances to `B`.
The strict current-candidate resolver correctly refuses that merge. Forcing a rebase can change
lock resolutions and restart dependency holds. The maintainer approved preserving versions,
rechecking the original graph/base, then independently validating the fresh protected queue.
ADR 0095 remains proposed history; this proposal changes only the retained-original sequence
and the finite static event exclusions below.

## Decision

Keep live PR, `still_current` and queue candidate guards unchanged. Only an affirmative,
stable stale-graph proof selects a separate historical binding. It requires an unchanged owned
Renovate source, exact ordered parents, original-base ancestry, matching closed workflow
catalogs/policies and the same admitted immutable reader authority. The source fork `M` may predate tested `P`;
its authenticated comparison and ancestry bind only Renovate source custody. Its catalog/policy
must match the same closed set; reports and the waiter still use `O/P`, never `M`. Unknown, malformed,
conflicted, pending, closed or moving inputs cannot authorize recovery.

The initial mode reuses ordinary Cargo/npm manifest and known lock-file ownership proof.
Locked Python updates permit only exact dotted package pins at existing supported declaration
locations in root or automation pyproject files. Each changed name needs one unique canonical
old/new same-project uv-lock identity with valid hashes; an unrelated lock change is insufficient.
Build requirements must mirror a changed locked normal/dev pin. Metadata, includes, markers,
extras, source settings and tool/compiler constraints stay fixed; other syntax refuses.

It evaluates inert `O/P` metadata with normal integrity, publication-time and first-seen rules.
Third-party direct/transitive updates retain 72 hours; the whole attributable first-party Lens
update exception remains unchanged. No branch, manifest or lock resolution is rewritten.

The hint locates `O`; it cannot prove the actually executed `X`. Reports identify only `O/P`.
Only the original immutable waiter can consume its exact `X/P/A` receipt and permit the
original authentic Required CI aggregate to succeed. A different valid hint may waste the
finite retry, but cannot approve `X`, source `H` or a future queue candidate.

Completed durable preparation and a later completed matching receipt may authorize one
existing original-run `rerun-failed-jobs` request. Fresh source, target, provider, original
attempt, protection and checkpoint reads precede it. Existing normal retries share the same
allowance. Before reserving an ordinary PR retry, the service checks the original run's
attempt-specific candidate hint. A conflict with either the current synthetic SHA or base,
or an unreadable or ambiguous hint, prevents the ordinary retry without spending its budget.
A matching hint is only a consistency check. Confirmed absence preserves the legacy path,
and the service still checks that the candidate is current before retrying. Base churn cannot
reset consumed or uncertain budgets. Timeout, cancellation, failed or missing history, changed
attempts and incomplete artifacts keep their existing fences. No ambiguous POST is repeated.

A retained retry can rediscover the original reader's exact completed historical pass
after unrelated PR or protected queue checkpoints. Its preparation must remain in the
authenticated prior ledger and name a service run earlier than the current visit. A
retained-graph retry also needs a completed current-graph pass for exact `N/B`. Both
graphs are re-evaluated. The authenticated original attempt must show that its exact
reader failed at the waiter after the hint prerequisites succeeded. The waiter
must have consumed an age-only receipt for the original graph and Required CI must
identify that rejection as its sole selected failure. Legacy runs without that
evidence remain ineligible. A later current-graph pass cannot establish the cause
of an earlier failure.

Before dispatch, each required receipt must still have its exact visible status,
completed publisher attempt and unique live archive in a complete inventory.
Every artifact ID in that inventory must be positive and unique. The final
bounded window checks all publisher and artifact metadata before reading either
role's status page. Separate graph bindings apply even when one archive carries
both reports. The original run and exact attempt records must agree about the
PR association. The tested base still comes from the authenticated event and
the bound Git objects.
Preparation and receipt provenance remain separate from current protected
authority. A final exact original-attempt read narrows the dispatch race. The
[GitHub rerun endpoint](https://docs.github.com/en/rest/actions/workflow-runs#re-run-failed-jobs-from-a-workflow-run)
accepts a run ID and provides no expected-attempt precondition. A known deadline
during pre-dispatch proof preserves an unused prepared reservation and accepted
observations for a later visit. This includes a socket timeout that reaches the clipped
proof deadline on either the authenticated download or its signed HTTPS redirect.
After an ambiguous request the attempt remains
uncertain. Hosted authorization still depends on durable effect accounting and protected
qualification. [BoxFerry #629](https://github.com/Strukturpiloten/boxferry/issues/629)

Ordinary current PR readiness also survives intervening successful scans that omit that PR.
After fresh full-graph evaluation passes, the service may resolve the exact candidate's existing
status through the authenticated completed-run receipt validator.
The report must match candidate, base, source head, PR, scope and implementation; the unique
artifact must be explicitly live in a complete bounded listing. The service leaves an
already-visible completed receipt in place for the bounded retry. Both receipt routes verify the original immutable
reader, actual event and tested commit, GitHub Actions Required CI check, and current effective
ALLGREEN queue rules. The same-run request carries no bypass proof. Historical and label operations
still require explicit bypass evidence. The separately enrolled BoxFerry-native pilot in
[ADR 0107](0107-native-dependency-retry-prefix.md#bounded-administrator-only-retained-pilot)
specifies a bounded proof for its own retained route. Receipt discovery supplies readiness
only and preserves current observations when evidence is unavailable. Queue and historical receipts keep their own
candidate bindings.
The ordinary effect reads the first attempt's jobs and then rechecks its exact
policy receipt and original run before the request. It treats an original run already spent by either path as consumed, even when the live
merge SHA changes or GitHub still reports attempt 1 after an ambiguous response.
A reader may discover an earlier completed receipt behind an unfinished positive status.
Pending and failed policy statuses block reuse. A writer never reposts the URL of an earlier
completed receipt. It may publish its own independently evaluated pass and use that receipt
on a subsequent visit after it is complete and visible.

When a bounded writer lookup establishes a stale archive and cannot start another
lookup within its request allowance, it can publish its own freshly evaluated pass.
The visible remainder must contain only well-formed older
success links in that context. Uncertain reads and unresolved holds in that remainder
leave the existing status in place. The writer compares the ordered provider status identities
from before evaluation against the page immediately before publication, treating contexts
case-insensitively when looking for blockers. The order and timestamp of authenticated status
rows and the archived evaluation timestamp establish whether a pass follows a conflicting
observation. The waiter applies the same chronology check to a retained pass using the
status page it read to find that receipt. Equal or unknown timestamps cannot establish
supersession. The original legacy
waiter also requires the exact context spelling to consume a waiting receipt.
After publication the writer requires the exact status identity returned by the create response
ahead of the same page, within the provider's 100-row window. If that confirmation fails, the new archive
omits the candidate pass. The newly published report becomes usable only after its service
run completes and its receipt passes the ordinary checks. The
[GitHub status API](https://docs.github.com/en/rest/commits/statuses) exposes separate reads
and writes. A concurrent change can fall between them or be temporarily invisible.

A first adoption requires the [protected retry-budget cutover](../development/dependency-retry-cutover.md).
Subsequent healthy pins can continue an authenticated, contiguous writer history under the same
protected record. Known spent and uncertain entries carry across pins. A missing predecessor,
incompatible rollback or unresolved writer history keeps the affected operations fenced.
Candidate evaluation and whole-run receipt validation continue while retries and rebase handoffs
are fenced.

Original green permits only normal admission into the protected ALLGREEN queue with build
and merge limits one. A real fresh combined candidate must independently pass its complete
reviewed gate and current candidate/base age/integrity checks. Historical reports cannot
replace that evidence. The service neither enqueues nor merges, and changes no protections.

## Static event exclusions and compatibility

Only three closed-source non-policy job shapes can be skipped on an authenticated original
PR event: DockerLens's dispatch diagnostic and push-only native matrix, and the website's
push-only publisher. Exact observed names, literal conditions and aggregate branches must
match. DockerLens uses the complete reviewed Required CI aggregate on either Ubuntu 24.04 or
Ubuntu 26.04. Only the authenticated historical caller and policy can establish both skips, and
the initial and final original-attempt job inventories must confirm them. The native aggregate
still requires skipped native jobs on PR/queue and successful
native jobs on main push. Unknown, missing, duplicate, failed or cancelled jobs refuse.
There is no expression interpreter, generic matrix expansion or trusted candidate plan artifact.
Dynamic planned skips, including image selection `false`, remain unsupported.

Expected-base reader contract 2, immutable source closure, existing scopes and workflow inputs
suffice. The original base authority must equal the service source. A legacy reader cannot
become capable retroactively or accept a receipt relabelled under another authority. Only
existing genuine authority/workflow transitions retain the one fixed native Renovate rebase
label fallback; ordinary stale graphs do not trigger it. A fallback may change resolutions
and restart the ordinary hold. The limited feature updater's behind-base policy is unchanged.

## Consequences and evidence

Focused authored and recorded regressions cover source binding, exact static skip shapes,
wrong hints, ledger union, drift and transport ambiguity. Recorded Docker Rust-failure and
website-success runs prove presentation only and remain ineligible recovery examples.
Complete primary/independent gates, exact-source admission and coherent consumer adoption
remain required. Genuine registry evaluation, automated post-maturity original retry and
subsequent fresh protected queue success are separate acceptance evidence, not established
by source or mocked tests. Release/publication approvals remain unchanged.
