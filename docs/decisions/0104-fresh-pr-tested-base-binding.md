# ADR 0104: Opted-in fresh PR tested-base binding

- Status: proposed; producer admission and consumer activation remain separate
- Date: 2026-12-07
- Related: [ADR 0095](0095-bounded-older-base-dependency-recovery.md),
  [ADR 0098](0098-preserved-original-dependency-recheck.md), issues #613 and #745
- Number 0103 is reserved by the concurrent #743 producer change.

## Context

A newly created ordinary PR run can execute synthetic commit X with ordered parents
`[B,H]` while its event records an older base P. P may select an older automation
authority. GitHub may subsequently replace its live merge with distinct N having
the same parents and full tree. Selecting P or evaluating only N cannot approve
the immutable reader running X. This is neither historical `[P,H]` recovery nor
authority migration.

## Decision

Introduce explicit `fresh-pr-base-v1` source binding. Legacy `event` mode and reader
contracts 1/2 retain their arguments and meaning. The initial allowlist covers
BoxFerry, ComposeLens, PodmanLens and QuadletLens by reviewed repository, owner and CI workflow
IDs, same-repository original-attempt Renovate PRs targeting protected main, and
the existing ordinary dependency ownership proof. Other callers remain in event
mode. There is no generic YAML evaluator or arbitrary-code bootstrap.

The caller requests `auto-pr-base-v1` only for PRs. Before loading selected code,
the admitted bootstrap compares its actual tested merge's ordered parents with
the event base/source. Equal event bases retain event mode, including ordinary
package/tool/workflow changes, authority-upgrade adoption and later attempts.
Only a positively stale event enters fresh proof: P must be an ancestor of current
protected B, with owned unchanged source and the existing narrow dependency diff.
Unsupported or failed stale proof refuses; it cannot fall back to another authority.
The plan emits the resolved mode for every downstream slot. Its early run/attempt
locator records that selection; registration alone and PR titles select nothing.
Default/explicit event-mode PR calls also emit a locator. The direct fresh reader
reads original P from its event separately from its explicit B input, matches B
to the independently protected target and never produces the plan's locator.

The immutable `shared-validation-plan.yml` is adopted as `validation-plan` on
protected main before activation. Its inline isolated standard-library bootstrap
reads fixed-origin bounded metadata and regular Git blobs. Before checking out,
installing or importing policy-selected code, it matches the registered immutable
bootstrap and reader references against the protected caller declarations, verifies
the protected manifest selects that exact C, requires X's ordered parents `[B,H]`,
and closes the tested workflow/manifest/policy source against B. A candidate's
full SHA input or manifest does not supply initial authority. The reader repeats
the same inline bootstrap before its selected-code checkout. Both entry points
are checked against one inert canonical template; neither executes a helper from
an unadmitted checkout. Both use the same protected, admitted immutable C.

The admitted resolver independently verifies current B, source H, original
run/attempt/workflow/repository identities. The trusted service alone additionally
checks the actual GitHub Actions source job/check provider, using its existing
`checks:read` scope. Immutable source/reader jobs bind their own GitHub execution
context without adding that scope. The resolver verifies both X and live N have exactly `[B,H]` and the same full
tree. Tested workflow catalogs, manifest and policy must match B including file
modes. The authenticated source fork M-to-H comparison must pass the unchanged
ordinary owned dependency-diff proof. M/H may legitimately predate B's CI adoption;
their catalog is not treated as today's protected caller. The source job records
a separate bounded run/attempt locator before installing tooling. Its schema has
observed `event_base_sha=P`, never a replacement claim that P was tested.

The default-branch service repeats the graph/source/run/provider proof and closes
the immutable implementation against its own trusted source. A separate service
branch freshly evaluates the located X/B under the normal dependency age and
integrity evaluator, then repeats the binding proof before issuing X's status and
report. Equivalent live N may change during evaluation; different parents, tree,
source or current target refuse. No N receipt or historical receipt is relabelled.
The ordinary live, queue, `still_current` and historical recovery guards remain
strict. The existing original/canonical reader closure additionally includes the
new transitively imported module; its requirements are not relaxed.

The completed trusted artifact contains an exact `fresh_binding` descriptor:
schema/capability, repository/name/ID, PR, source run/attempt and workflow ID, X, B,
H, tree, selected A and service C, immutable bootstrap/reader refs, observed P,
proof kind and observation time. A(B) must equal C. The reader validates the normal
authenticated completed service receipt and this entire descriptor (except the
independent observation instant), requires an explicitly live artifact and a
proof no older than 24 hours, and compares X to its own GitHub SHA and exact held
checkout. It rereads source/target/run identity after a passing receipt.
Missing, expired, malformed, ambiguous or prior-run evidence refuses.

This composes two proofs. The service proves which Git object/base it evaluated;
the immutable job proves its own executed SHA. REST's source head H, registered
callee metadata, unsigned locators and equal trees do not independently attest X
to the service. Stronger service-side execution attestation would require a new
reviewed primitive and is outside this decision.

All opted-in task, API baseline, image and aggregate slots use the source plan's
common B. `shared-source` independently verifies fresh binding in its explicit
mode using read-only metadata and matches the configured path to B's manifest.
Development API baseline selection and each image qualification entry point independently
prove the same B against the original event, tested candidate and held checkout.
The gate still recomputes the plan under B/X and requires genuine selected-job
outcomes; successful source binding does not imply dependency eligibility. Queue,
push, manual and release validation retain event mode and their existing complete
or native requirements.

## Fourth caller: PodmanLens

The producer also admits PodmanLens repository 1339989072 and CI workflow
338173591 under the same owner, source closure, bootstrap, descriptor and reader
contract. The canonical bootstrap emits identical inline copies; no consumer-local
protocol fork, permission grant or dependency-policy exception is introduced.
Its protected twelve-job caller retains the active native policy, both root modes,
cleanup and exact-attempt native evidence gate. Shared planner outputs forward both
native selection and API release-type selection at both output layers. Unchanged
native input remains an explicit planned skip; ordinary PR/queue native changes
retain qualification, and unsupported stale native changes refuse the narrow proof.
Immutable fixture/provenance and focused native aggregate tests establish source
compatibility only. The previous three-consumer approval remains baseline evidence;
this integrated producer requires fresh complete validation and independent review
before admission, then separate four-consumer adoption and hosted acceptance.

## Effects, timing and alternatives

The plan uploads its selection/locator immediately after bootstrap admission,
before selected-code checkout or installation. The requested callback waits at
most 120 seconds for it. Completion
and the existing schedule can find it later. A missing locator or a refused fresh proof on
the exact callback closes as a no-candidate deferral. It carries the existing checkpoint,
observations and ledgers. The immutable reader retains its
90-second bounded receipt wait; late or absent evidence fails closed. This slice
authorizes only the existing exact-object dependency status. It introduces no
retry, rebase, branch/ref/event generator, queue admission, merge, Required CI
status, permission grant, OIDC token or protection change. Historical recovery and
its unknown-bypass refusal, checkpoints and finite ledgers stay unchanged. A
72-hour hold can still outlast the first reader and needs separately proven
recovery; this source-binding capability does not supply it.

Ordinary current-event-base holds use the bounded same-run retry in ADR 0098. For an
opted-in first attempt, the exact immutable plan step must log the digest of the ordinary
selection. The service authenticates that step through the run, attempt, job, check and
suite. The locator alone supplies discovery. Stale-event retries remain deferred.
A failed-jobs rerun may reuse a completed successful ordinary source plan's
selection only after exact earlier-attempt/reference/job/check-provider proof and
unchanged live X/B/H reproof. Fresh locators remain original-attempt only.
Fresh statuses use a source-run/attempt namespace so another run on the same X
cannot mask an exact retained receipt; legacy latest-status semantics stay unchanged.
Scheduled proof/evaluation is incremental after live queue work, with request/time
reserves, a cursor following processed work and one immutable closure proof per C.
The global 500-request/480-second budgets are unchanged.

Authenticated first-seen observations retain their existing trust and persistence;
missing observations restart the conservative hold. Integrity/audit/Rust failures
remain failures. A manual reopen, a candidate-chosen helper, and treating equal
trees as receipt interchangeability are rejected alternatives.

## Adoption and evidence

The [adoption contract](../development/fresh-pr-binding.md) identifies every
consumer slot and an authored runnable caller shape. Consumer manifests, callers,
listener and presets must later adopt the same admitted immutable successor.
No consumer is activated by this producer change. Existing native Actions and
shared source-slot Renovate owners cover the added definitions; fixture identities
remain outside extraction.

Focused source/entry-point/receipt tests cover the recorded stale-event tuples,
equivalent synthetic churn, wrong object/run/provider/authority, closure changes,
absent/late evidence and unchanged legacy refusals. Complete producer validation,
independent review, admission, coherent adoption, a real fresh X/B/C service
receipt and successful genuine Required CI followed by independently fresh
protected-queue validation remain separate required evidence. The advisory fixes
for ComposeLens #239 and QuadletLens #197 remain separate blockers to using those
PRs as successful hosted acceptance.

## Read-only age and continuation evidence

The first-attempt immutable fresh waiter can provide a distinct causal age
marker when it consumes an authenticated exact waiting report. The immutable
Source plan records the full exact selection and the supplemental native
selector. Trusted observers can authenticate an original PodmanLens failed
attempt, including a versioned independent gate proof validated from actual
delivered needs and receipts, and independently verify a later mature passing receipt for the same
X/B/H/C graph. The original job and continued attempt have separate proof
roles. The original descriptor and locator remain scoped to attempt 1.

The internal continuation verifier requires a positive exact #629 grant and
provider dispatch attribution from a separate trusted adapter. The hosted
workflows and source action still refuse a stale-event attempt 2. Retained
proof after B moves remains a separate #613 stage. See the [caller and evidence
contract](../development/fresh-pr-binding.md#fresh-age-evidence-and-inactive-continuation).
