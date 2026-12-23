# ADR 0107: GitHub-native accounting for one dependency retry

- Status: proposed. The route requires protected activation and hosted qualification.
- Date: 2026-12-20
- Related: [ADR 0095](0095-bounded-older-base-dependency-recovery.md),
  [ADR 0098](0098-preserved-original-dependency-recheck.md),
  [ADR 0106](0106-durable-dependency-retry-accounting.md),
  [protected retry cutover](../development/dependency-retry-cutover.md),
  and issues [#613](https://github.com/Strukturpiloten/boxferry/issues/613),
  [#629](https://github.com/Strukturpiloten/boxferry/issues/629), and
  [#747](https://github.com/Strukturpiloten/boxferry/issues/747).

## Decision

Use a distinct protected GitHub preparation workflow as the durable debit prerequisite for
the BoxFerry-native route. This is an alternative to ADR 0106's same-job accounting and
controller closure. The initial lane covers one original attempt at a time for a same-repository
Renovate `renovate/cargo-lock-file-maintenance` PR with only a regular `Cargo.lock` modification.
The scheduled dependency listener, C, is the sole automated sender for that lane. Queue retries,
rebase labels, generic recovery effects and release actions remain outside this route.

Protected source must select the exact workflow registrations and blobs, the immutable
implementation, the GitHub preparation dispatch actor and the finite accounting window.
An independently verified owner record must establish which credentials and delegation paths
can act, how they are confined, and that protection and writer controls cover the interval
through disposition. The proposed listener reads `automation/data/retry-native-approval.json`
from its exact signed protected caller. The regular file uses schema
`boxferry.native-retry-approval.v1` and binds the SHA-256 digests of the independent owner
evidence, the complete reviewed source inventory and the exact native policy record.
The policy's `epoch` contains the complete approved preparation epoch. Both routes require its
exact canonical file and join the registered C and preparation workflows, their protected blobs
and jobs, dispatch actor, lease and ordinal cap. Common `protection` binds the effective rules
and Required CI. The retained policy independently binds Required CI and applicable bypass facts.
The retained stages verify current protection and the selected bypass evidence and carry the same
policies, approval and epoch from the authenticated opening to current main. Exact historical
restrictions apply to both PR and merge-queue selectors. The repository and provider readbacks
corroborate those facts. The workflow token's declared permissions, a signed commit or GitHub's
bot identity alone cannot establish exclusive sender coverage. Manual reruns retain the separate race in ADR 0098.

### Ordinary first and optional retained admission

Start with ordinary same-base originals. C uses the authenticated observation proof or a
verified signed caller inventory to check for the regular active retained policy. Without it,
C skips retained probes, follow-ups and carried locators. Preparation independently checks its
own signed source for the regular active policy before any retained debit. It also authenticates
that C and the preparation job use the same signed caller commit for that intent. Ambiguous
source evidence leaves retained dormant. Ordinary current-base checks and the legacy send
fence still apply.

If opting into later admission, precommit the independently reviewed regular policy on B at
`.github/dependency-native-retained-policy.staged.json`. This file is absent on inactive F and
unchanged from B onward. Keep `.github/dependency-native-retained-policy.json` absent on B.
One later protected signed commit G on B's first-parent line may add the exact staged bytes
at that active path. The verifier checks the regular file's Git object identity and the exact
protected PR landing of G. The landing must be within the same epoch and strictly before the
original opening. A retained graph that crosses G is ineligible. The applicable bypass evidence
and the other retained proofs still apply. Unstaged histories keep exact writer-control
equality, including the existing combined activation. A changed stage, removal, replacement,
rollback or second transition fails closed.

Both phases share one epoch, preparation prefix from ordinal one, alias and spend history,
observation root, writer continuity, and all existing limits and deadlines. Admission at G
adds no allowance and extends no deadline. The staged transition requires compatible source
qualified while inactive. Retained acquisition and final reproof each charge two extra GETs
for G's protected PR association and exact merge record, in addition to signed ancestry
reads. Ordinary and unstaged retained proofs keep their existing prices for this check.

On a staged retained send visit, dispatch and authorization may reuse the startup reader
tree and the already verified immutable prefix and lineage blob identities. Both phases
recheck local file modes and exact blob identities and read protected main live. The source
proof is confined to that visit and closes after the authorization source check or on an
earlier exit. The final retained reproof still reads its source tree, G's protected landing,
and the live PR, attempt, receipt and protection evidence independently.

### Bounded administrator-only retained pilot

The default and legacy paths require live, visible applicable bypass actors. BoxFerry's native
retained-original route has an opt-in administrator-only pilot with separate approval. It
covers protected `main` in BoxFerry, organization ruleset 17023551 owned by
`Strukturpiloten` and repository ruleset 26438060 owned by `Strukturpiloten/boxferry`. Other
repositories and recovery routes keep their existing proofs. An omitted actor list in itself
remains unknown.

Before enrollment, independently acquire and compare authenticated observations for each
ruleset, including the actual applicable rules, complete visible bypass actor list and exact
ruleset identity. The observations must agree for each ruleset. Each complete actor list must
contain exactly `OrganizationAdmin` with actor ID `null` and `RepositoryRole` with integer ID 5,
both in `always` mode, irrespective of entry order. The owner explicitly commits to keeping
the reviewed administrator-only bypass assignments fixed throughout the permitted interval.
The protected retained policy v1 carries the optional `admin_bypass` object with `mode` set
to `owner-reviewed-admin-only-v1`, `evidence` set to the lowercase SHA-256 of that review and
commitment, and `expires` set to a canonical UTC deadline in `YYYY-MM-DDTHH:MM:SSZ` form.
The deadline cannot exceed either the common policy expiry or the preparation epoch expiry.
The preparation epoch lasts at most twelve days.
The common policy's `retained_admin_bypass_sha256` binds the object in the
`boxferry:native-retained-admin-bypass:v1` domain, with BoxFerry repository ID 1318220645,
route `retained-original`, topic `renovate/cargo-lock-file-maintenance`, the exact ruleset
identities and the approved administrator actor projection. The existing independent approval
binds the exact common policy. The retained protection digest binds the Required CI provider
and administrator-only review digest. Common protection keeps its effective-rule and Required
CI binding. The retained verifier selects the pilot only after validating lineage, epoch and
approvals. Complete the inactive source and protection checks before protected admission.
A qualifying hosted retry and its fresh protected queue validation can establish hosted
proof for the pilot only after admission. Publishing the producer or adopting its pin does
not activate the pilot.

The approved evidence supplies actor facts only when an otherwise verified ruleset detail
response omits the actor field. At every applicable retained stage, bracket both current
detail reads with live effective rule reads for current `main` and verify Required CI.
Both rulesets must be active branch rulesets with the exact enrolled identity and must
apply in both live views. A visible actor list must match the enrolled administrator-only
projection. Missing rulesets, unavailable or inconsistent protection reads, changed rules
or actors, expired evidence or changed authorization leave the retained route fenced. The
approved deadline bounds the opening and authority lease and is rechecked through preparation
and the final retry request. The pilot works with the existing listener credentials
and needs neither an always-on broker nor an administrative read on each run. Its authority
covers a retry request under the existing debit rules and grants no bypass of the queue, PR
requirements or GitHub protection.

Retire the pilot before changing an applicable ruleset or its bypass assignments. Account for
in-flight work and retain previous debits before another reviewed enrollment. Hidden actor
edits can leave the visible rules and ruleset metadata unchanged. An actor list identifies
eligible roles. It gives no evidence about changes to individual membership or delegated
access. Reassess such changes if they affect the approved automation boundary. Independent
sender and downstream delivery checks remain required throughout the interval.

## Preparation and send

1. C authenticates one live first-attempt scheduled job by repository, workflow registration,
   caller and reader source, run, attempt and job. It binds the admitted original and full route
   proof to the invocation and its nonce. Before dispatch it reserves the entire remaining path
   and verifies the visible prefix for capacity, overlapping aliases and prior use of the C slot.
   The preparation job and the final authorizer independently verify the prefix again. The same
   live C sends one dispatch to the fixed preparation workflow on protected main. The approved transport
   uses REST version `2026-03-10` and requires HTTP 200 with the numeric run ID and matching
   canonical run URLs. A lost or ambiguous reply ends this invocation's send path.
2. Preparation independently binds the protected source and exact dispatch actor, the live C
   and the original. It reads the ordered preparation history beginning at the registration's
   first ordinal. A new charge covers the original run ID, tested commit and exact PR/source
   pair together. Ordinary and retained-original requests share these keys. Inherited spends,
   hard denials, unresolved ref or label effects, alternate tested or queue aliases and shared
   caps still apply. Incomplete coverage or an overlapping allowance prevents the charge
   from arming a send.
3. Before opening the failed-jobs request, C independently verifies the complete prefix from
   ordinal one through the exact returned preparation ordinal. Each successful slot must have
   authentic first-attempt completion, the expected GitHub Actions job and Check, and a unique
   live artifact whose digest and prior-prefix link agree. The selected slot must commit a new
   debit for this very invocation and original. Across these distinct workflows, verified
   terminal success and the exact debit supply the causal prerequisite that a same-run
   `needs` edge would otherwise express.
4. C repeats current route, receipt, authority, protection and original-attempt proof. It
   consumes a local permit once at the final opener. Only the same live job and invocation can
   use it. A timeout, changed proof or unknown response ends the send path. A later listener
   can account for the debit but cannot reuse the permit. A committed debit stays spent even
   if C stops before the request, loses its response or never publishes a final checkpoint.
   A successful HTTP response confirms request acceptance. The original CI outcome and the
   new queue result each require separate evidence.

A closed first attempt can establish non-issuance only when independent evidence
authenticates its exact terminal state under an immutable source that requires successful
preparation before any opener. The initial producer recognizes an authenticated terminal
cancellation. A failed preparation stays fenced unless the exact closed, non-issuing first
attempt can be positively verified under that same prerequisite. A terminal label, missing
artifact or empty job log supplies no proof on its own. Unknown, changed, ambiguous or
contradictory evidence keeps the affected history fenced. A terminal C or a missing C
checkpoint alone says nothing about whether a debit was committed. If an accepted dispatch
loses its reply, a successfully committed preparation still spends its allowance and any
later visit must prove the full prefix. C interruption after successful preparation leaves
a committed debit spent. No time-based reset, ordinal rollover or refund is allowed. The
initial epoch admits at most twelve preparation ordinals and twelve days. Fix both endpoints
and the priced ordinal cap at the outset. Either endpoint or a change to the cap changes the
epoch identity. Preflight and final authorization need every required live archive, and a
send must occur before the earliest applicable epoch, owner, archive or service deadline.
A longer artifact retention request cannot extend those deadlines. Changing or replacing a
used epoch does not carry its verified prefix into a new allowance.

On the signed preactivation caller, bind the rehearsal and a distinct, already successful
observation. Adopt the reviewed checkpoint together with the authority records on its direct
signed successor. Observation continuation restores accumulated facts from the reviewed
archive and a bounded newer writer interval. It carries forward ages,
spends and unresolved history. Authorization still needs the independent writer census, complete
preparation prefix and fresh final proof. Missing or interrupted continuation can leave the
native route fenced even when stock eligibility still publishes. The reviewed Cargo supplier
must be in place by activation and before the original opens. The writer interval pins
`.github/renovate.json`. Keep the split dormant while mixed PR #362 can still overlap.
Require a verified terminal disposition and positive evidence that competing Cargo work and
outstanding old-topic effects cannot reach the new opening. Any action on #362 needs its own
authorization.

Keep the existing same-caller callback witness and cancelled-schedule path. The proposed
`historical-pending-replacement-v1` witness adds `replacement`, `source_chain`, `scope` and
`scheduled_publisher` to the v2 callback fields. It binds the exact historical callback
between an earlier successful schedule and a later successful schedule on the actual
signed inactive F. The independent approval binds a complete writer bridge and reviewed
denial of effects across its signed inactive sources. The later schedule may publish the
observation checkpoint. Cold restore verifies the root's captured `publisher_digest` for
that checkpoint. Warm reuse requires the same authenticated observation root. Adopt the
root on F's direct signed successor. The historical cancellation earns no publication,
refund or settlement of inherited uncertainty. Qualify the reader separately and keep
the existing limits.

Cold restore can carry one final `workflow_run` success from signed inactive F with the same
pinned reader as its direct signed successor B. Its creation must strictly precede B's protected
landing. Its verified completion must strictly follow that landing and strictly precede the live
visit's service evaluation and any earlier deferred observation. The reviewed checkpoint and the
other successes from inactive F complete before B lands, and all F rows precede the active caller
rows in the census. The callback counts against the existing limit of four intervening successes.
Require exact publisher agreement and the original live observation-only archive. Carry ages, gaps
and pending writers with exact equality of the retry, ordinary subject and recovery ledgers. A
native continuation marker or retained preparation state disqualifies the archive. Triggering CI,
scheduler causality and any effect or settlement require their own evidence.

The native trial can price two weekly opportunities in one upfront window. The second may
need a fresh 72-hour hold and subsequent S, R and W observations. A second attempt needs a
new independently authenticated opening after disposition of the first PR, with prior spend
and uncertainty carried through protected history. A reused topic spelling or a newer base
supplies no fresh allowance. A lost earlier spend mirror fences same-topic reuse even when the
preparation prefix still preserves the debit. An unavailable opening, incomplete history or unaffordable quote
can end the trial before both results are observed.

## Candidate boundaries and qualification

Ordinary admission requires the original tested base to remain current. A completed exact PR
receipt can be reused after unrelated visits, with fresh evaluation and proof of the original
sole age-wait failure. Retained-original admission binds the authentic earlier opening and
the original tested merge with ordered parents `[P,H]`, where P is the original base and H
is the unchanged Renovate source. It requires continuous protected first-parent history
from P to newer main and the applicable bypass proof for the selected mode. The retained PR
base must agree across the independently authenticated PR views and belong to that interval.
Live main must separately match its exact current tip. An earlier preparation observation and an exact
historical receipt under the original immutable reader must come from completed successful
visits. Loss of the visible retained receipt leaves the original fenced.

The original reruns against its original tested merge. An enrolled waiter checks the order of
its scoped statuses and live receipt expiry at delivery. An unverifiable newer hold or failure
blocks an older pass. Current combined merge-queue validation needs its own fresh receipt and
protected checks under ADR 0098.

Producer publication, pin adoption, the native opening marker and preparation registration
precede separately protected activation. Follow the [operator sequence](../development/dependency-retry-cutover.md#github-native-boxferry-rollout)
and preserve the existing 72-hour minimum, first-seen, integrity and protection rules. The proposal requires
a real pending replacement rehearsal with outbound effects denied, a full cold cost within
existing reserves and a genuine unattended retry and separate protected queue pass under the
admitted producer. Detached evidence can qualify source behavior for review. Hosted provider
identity, effective credential restrictions and operational recovery require their own evidence.
