# Protected dependency retry cutover

Dependency evaluation, successful whole-run receipts and permission to request a retry have separate proofs. The global cutover suspends retries and rebase handoffs after a source change with incomplete effect history. Releasing a consumer pin does not authorize an old or uncertain target.

## Ordinary same-base retry

An ordinary retry uses a completed exact receipt for the active candidate. The listener re-evaluates the complete graph and authenticates the first CI attempt, its route and the fixed immutable failed receipt step. That step must have consumed an exact completed report with an age-only hold, and the genuine Required CI gate must name only that selected job as failing. Applicable rules must positively require an ALLGREEN queue with build and merge limits of one and Required CI. The one allowed request reruns failed jobs on that original run. Its second attempt can consume the exact completed candidate receipt without a new plan upload. The fresh combined queue candidate still runs its own checks.

The listener can find the receipt in its previous checkpoint or through the candidate status's completed service run. Both paths use the same receipt and writer checks. Discovery uses at most 12 requests and ten seconds per lookup, including archive redirects, while reserving 32 requests and 40 seconds for service work. An unfinished publisher's success status cannot replace an authenticated completed receipt. A newer policy wait or failure blocks reuse even if its archive expires. A new exact evaluation can publish its own URL and become usable after the publisher completes. Uncertain discovery leaves the existing status discoverable. Ordinary readers on an admitted base use a status scoped to their immutable source and PR. Late publication by a legacy shared-context writer cannot replace that scoped result. The waiter uses the same scope on a failed-jobs-only attempt 2. Queue and legacy read paths retain their existing context. The listener accounts for the tested commit, original run, PR and source head before sending the request. An ambiguous response consumes the same allowance.

The listener's declared scopes cover effective branch rules and Actions check evidence. Repository ruleset bypass actors can be hidden from this token and remain unknown. Historical and retained-original recovery and rebase handoffs require visible bypass evidence under [ADR 0095](../decisions/0095-bounded-older-base-dependency-recovery.md) by default. The [bounded BoxFerry pilot](#bounded-administrator-only-retained-pilot) is available only through separate protected enrollment. Each repository needs an observation-only rehearsal of the exact fixed-step log and signed-hop reads under its actual listener token. Confirm this access before enabling effects. An unsupported legacy receipt format or inaccessible log leaves that original attempt fenced. [Effective rules](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch) · [Ruleset visibility](https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset) · [Workflow step logs](https://docs.github.com/en/rest/actions/workflow-jobs#download-step-logs-for-a-workflow-run-job)

Retained-graph and retained-original retries publish the historical report under the context selected by the original immutable reader at its protected tested base. An adopted reader uses its own PR and authority context. A legacy reader at a base without the record uses the shared context. A historical failed-jobs request needs a prior completed, exact report that the original waiter can discover in that context. A current publication alone cannot authorize an effect. The historical evidence kind, retained-original queue requirement and stricter protections still apply. A newer hold blocks reuse of an old pass. An authority handoff cannot publish a receipt on behalf of the old reader.

An enrolled hosted waiter confirms scoped status order after reading the exact archive and checks
live expiry before returning it. A newer hold or failure in that scope blocks an older pass even
when its archive is missing, expired or cannot be verified. An already observed incomplete success
may still permit the prior exact receipt. The complete read fits the same per-poll limits and
one 120-second waiter window.

A live requested or completed merge-group callback locates the tested SHA. The listener
independently verifies the current protected queue graph and publishes its own exact evaluation.
The callback alone establishes neither a CI outcome nor retry authority.

An enrolled hosted BoxFerry queue waiter can accept the newest scoped pass when the latest-run and exact-attempt responses differ only in their whole-second `updated_at` values. Both timestamps must enclose the publication and observation chronology and must be at or before the poll cutoff. After archive verification, the same poll confirms the exact attempt, latest run and complete ordered status page again, then checks the live expiry and deadline. All reads and archive redirects share the existing 12-request, ten-second lookup. Evidence that no longer fits that lookup remains unavailable. Only the exact queue wait receives this report. All PR, retained, publication and retry proofs continue to require exact publisher agreement.

The hosted ordinary wait includes the scope and repository reads. A fresh-binding wait starts after initial source admission and includes the final source confirmation for a passing receipt. The client clamps socket timeouts and rejects proof after the deadline, including after a body read, JSON or archive decoding and cached proof lookup. These limits prevent late results from authorizing effects or passing a waiter. A body read can still return after the deadline because the socket timeout bounds blocking operations, and JSON and archive decoding run to completion. The enclosing workflow retains its own runtime limit.

## Proposed same-job accounting for one BoxFerry PR

The installed producer still selects legacy behavior and has no installed protected owner for this route.
The global version-2 cutover below reconciles the registered workflow's writer history.
The per-subject route keeps global retry and preparation authority off and qualifies one exact first attempt.
It is limited to a same-repository Renovate PR that changes only `Cargo.lock`.
The original PR and ref must originate under the reviewed routing, with no inherited subject association.

Protected source must select the route. An independent owner must authenticate the current subject, both event routes, the exact sending run, attempt, job and invocation, and the ledger lineage, admission generation and lease.
The PR and merge-group waiters both use the rendered job name `BoxFerry dependency admission v2 / Exact dependency receipt v2`.
The PR status uses `boxferry admission v2/pr/<reader SHA>/<PR>` and the queue status uses `boxferry admission v2/queue/<reader SHA>`.
The job name alone cannot establish either status role.

- **Ordinary.** While the original tested base and graph remain current, the first attempt must have failed solely on the age hold. A later completed service receipt for that same graph and reader can establish readiness after unrelated scans omit the PR. The sending listener still re-evaluates the graph and verifies the original failure.
- **Retained original.** After protected main advances, the original tested commit, base and PR head remain the retry target. The newer base supplies the current ancestry and protection checks. The retry requires separately authenticated completed preparation, visible bypass evidence and a historical receipt for the original graph under the original PR status. That receipt marks the fresh protected queue checks as required.

Both routes share one failed-jobs allowance across the original run, tested commit and exact PR and source pair. The sending job must durably charge all those keys together through the protected owner and verify the charge independently before it can send once.
A committed charge stays spent if its reply is lost. An unresolved reply keeps the affected allowance fenced. Verified closure can settle an exact pending writer only with complete sender coverage.
A gap in sender or history coverage blocks the route. An older unresolved effect can remain fenced for other subjects only if independent evidence proves that it cannot reach this one. Overlapping spends, denials, label or ref restrictions and shared caps still block it.
A passing original can proceed through normal queue admission. The fresh combined queue candidate still needs its own queue-role receipt and a complete protected validation.

The route remains proposed under [ADR 0106](../decisions/0106-durable-dependency-retry-accounting.md).
Offline controls establish local behavior. Activation requires an approved protected owner, independently verified durable custody and writer isolation, and proof that the cold route fits the existing limits.
A separately authorized hosted rehearsal with outbound effects disabled must show real pending-run replacement, complete sender coverage and no possible unrecorded charge or action.
Hosted acceptance also needs unattended receipt reuse after intervening visits, a genuine post-maturity retry and a separate green protected queue run.

## GitHub-native BoxFerry rollout

[ADR 0107](../decisions/0107-native-dependency-retry-prefix.md) proposes the separate GitHub-native
route. Its preparation workflow records the debit, and the same live scheduled listener visit
must verify the ordered history and repeat admission before requesting one failed-jobs rerun.
The earlier retained-original preparation observation and the eligibility receipt each keep
their own role. Preparation registration, a new branch or a new reader pin grants no retry.

1. **Land and distribute the compatible producer first.** Keep the existing workflow catalog and
   pins in the producer PR. Verify the signed landing, successful main validation and exact
   distribution. Qualify both v2 receipt roles under the held event-base reader and verify the
   signed-source guard for ordinary-only operation. Qualify optional same-epoch retained
   admission and historical callback support before inactive adoption if the rollout uses
   either. Keep the existing same-caller callback and cancelled-schedule checks.
2. **Adopt the producer in one inactive consumer PR.** For #807, repin all 43 existing slots
   together to the signed, distributed producer while retries are inactive. Verify the existing
   pre-checkout opening marker in the native `Validation plan`, the read-only metadata permissions
   in `.github/workflows/dependency-retry-prepare.yml` and its matching BoxFerry-local Renovate
   manager.

   For an earlier consumer with 42 slots, move those pins to the signed, distributed producer,
   add the exact pre-checkout opening marker and register the read-only preparation workflow and
   its manager. Pin the new preparation slot to the same producer as the other 42. If this
   combined change cannot qualify through the existing checks, land the pin update, marker and
   preparation registration in that order while inactive. Verify both receipt roles against the
   corresponding catalog at each landing.

   In either case, verify that the exact normalized catalog matches the stored reviewed catalog.
   Qualify separate ordinary and protected-queue receipts under the trusted event-base reader and
   check the proposed setup separately. Bind the actual numeric preparation registration and
   confirm independent runner capacity while the listener waits. Leave preparation unused until
   activation.

3. **Rehearse on the signed preactivation caller F.** Independently deny preparation dispatch,
   failed-jobs dispatch and label writes. Verify the sender boundary in a later visit and
   preserve the complete intervening writer history. A terminal result or missing archive alone
   cannot prove what an unconfined writer did.

   A cancelled callback can serve as the rehearsal only through a protected callback witness.
   For a same-caller witness, record the replaced pending C attempt on F, its observed
   registration and ordinal. For the same-caller callback witness, review the exact F listener
   attempt and job, actual pending admission and a provider-owned same-group replacement reason
   as separate evidence.
   Independently establish that preparation,
   retries, labels and ref writes were physically denied for every payload and credential over
   the covered interval. Bind separate scheduled C/1 executions on F before and after the
   cancellation. Bind each execution to its numeric job and exact successful attempt.
   The later schedule may also publish the protected observation checkpoint. Use the same
   checkpoint and archive in the callback review and the observation root.

   Record the pending admission, replacement observation and later terminal read separately.
   Use `replaced_at` as the authenticated upper observation bound for displacement. A positively
   identified terminal or group transition must show that the same R has already been replaced.
   Independently bind the scheduler reason to that R and group and preserve the request spans.
   The upper bound must precede the following schedule's actual execution. An observation at or
   after that execution cannot close the bracket. Do not derive the bound from the runner-less
   job's `started_at`, terminal `updated_at`, later page retrieval or a presumed replacing request.

   For `executed_at`, capture an independently authenticated early execution marker from the exact
   numeric job. When that schedule also publishes the checkpoint, the marker must be at or before
   the archive's internal `observed_at`. An early evaluation step can supply this evidence. The
   bypass-visibility log follows the state save and supplies separate protection evidence.
   Record the publisher's internal state timestamp, later archive acquisition and independent
   review before adoption. Generic annotations, group snapshots and empty job fields alone leave
   the replacement unqualified. Keep the upstream run, replacing request and other effects
   unresolved unless separately proved.

   The proposed `historical-pending-replacement-v1` witness keeps those timing and custody
   checks. It adds four fields to the v2 callback witness. `replacement` binds the exact
   cancelled attempt and its terminal evidence to the protected bridge row. `source_chain`
   binds the independently reviewed signed first-parent source chain ending at inactive F.
   For each source, verify the caller, reader, reusable workflow, actions, runtime, credential
   scope and denial of preparation, retry, label and ref effects. `scope` binds the witness
   to the exact protected repository, topic, listener, caller, reader and epoch opening.
   `scheduled_publisher` binds the exact successful F schedule in the live writer census.

   Authenticate the earlier successful schedule and cancelled callback against their exact
   independently reviewed caller and reader entries in the bridge. Then authenticate a fresh
   successful scheduled C/1 on signed inactive F as the first live writer.
   Require earlier execution and completion before pending admission, and replacement
   before both the terminal read and later execution. Review terminal evidence before
   checkpoint review and protected adoption. The later schedule can publish the checkpoint.
   Otherwise verify a separate successful F checkpoint and the order of both publications.
   Bind the exact job, state time and original archive. On cold restore, verify the
   captured `publisher_digest` against the authenticated checkpoint attempt and publisher
   metadata, with agreement between the latest and exact attempt reads. Warm reuse requires
   the same authenticated observation root in a verified continuing checkpoint. Carry
   every bridge row and inherited restriction from the held anchor. Keep the 600-row
   bridge, 16-source and 131,072-byte record ceilings. Use the existing runtime request
   budget and measure the actual record and cold reads.
   Leave the rollout inactive if the proof does not fit.

   In the numeric job log of a completed F schedule, find
   `Dependency eligibility preactivation bypass visibility:` followed by one JSON object.
   The service emits it after saving state and sending normal status updates.
   Match its `run`, `attempt`, `workflow`, `caller` and `reader` to the independently
   verified C/1 execution. Positive evidence has `rules: "stable"`, `qualified: true`, and
   `status: "visible"` for both organization ruleset 17023551 and repository ruleset 26438060.
   Each visible entry includes `actor_count` and `actors_sha256` for the validated actor
   projection. The statuses `omitted`, `unavailable` and `not-read`, an unstable rules
   bracket, or a missing log line leave live retained visibility unqualified. A separately
   approved administrator-only pilot has its own independent evidence. Ordinary effects
   still require actual effective rules and Required CI. The diagnostic supplies no retry
   authority and does not replace the live protection reads.

4. **Capture and review a successful pre-root observation.** On F, verify a genuinely completed
   publisher and record its exact run, ordinal, caller, reader and raw archive digest. Carry the
   held observation anchor and its inherited obligations into that later archive. Account for
   every intervening scheduled or callback writer across adoption and verify the actual
   publisher chronology. Record a refused mixed-reader completed callback as an uncovered writer
   and retain any independent requested queue receipt. If the installed pin changes, verify the
   coherent pins and requalify the new signed F with fresh rehearsal and pre-root observation.
   Hold activation if the transition does not fit the bounded proof.

   The first cold restore can carry one final successful `workflow_run` on signed inactive F
   across B's landing. It must use the same pinned reader as B and have been created strictly
   before the landing. Require completion strictly after the landing and before the live visit
   starts service evaluation. If restoring deferred visits, require completion before their earliest
   observation as well. A whole-second tie leaves the sequence unqualified. This callback counts
   against the four intervening successful publishers. The reviewed checkpoint and other successes
   from inactive F still complete before B lands. All F rows must precede the active caller rows in
   the census, including failures and skips.

   Require exact census, latest run and first-attempt agreement and the original live archive.
   Verify that F lacks every protected retry control. The observation-only archive can add ages,
   gaps and pending observations while preserving inherited state and the exact retry, ordinary
   subject and recovery ledgers. A native continuation marker or retained preparation state
   disqualifies the archive. Bind any triggering CI payload, scheduler cause or replacing request
   with separate evidence. A second late success, conflicting evidence or insufficient budget
   leaves native sends fenced.

   An outage before the exact observation root is authenticated may interrupt continuity.
   Bounded recovery can reopen at most two authenticated deferred visits. Exact publisher
   disagreement, including a timestamp mismatch, refuses recovery. Restored history can
   still leave a retry over budget or past expiry. Recovery neither refunds a charge nor
   refreshes or extends any approved window.

5. **Admit ordinary authority in a separate protected activation PR.** The signed activation B
   is F's direct first-parent successor, with unchanged listener and admission pins.
   First fix `automation/data/retry-prefix-epoch.json` and copy its complete contents into
   `epoch` in `automation/data/retry-native-policy.json`. The policy binds F and the observed
   IDs. The independent `automation/data/retry-native-approval.json` binds owner evidence,
   source inventory and the policy's exact digest. Then construct
   `automation/data/retry-native-observations.json` from the reviewed checkpoint, custody,
   held anchor and the known approval, epoch and listener workflow blob identities. Admit
   these records together on B. Their contents need neither B's own SHA nor a future ordinal.
   Keep the exact observation root within the protected writer interval.

   Leave `.github/dependency-native-retained-policy.json` absent. C checks the exact signed
   caller through authenticated observation proof or signed inventory before it probes
   retained work or follows a locator. Preparation independently checks its signed source
   for the regular active policy and requires the authenticated C caller SHA to equal the
   preparation caller SHA before recording a retained debit. A moved-base original
   without retained authority remains fenced. For the optional same-epoch admission, approve
   and commit the exact intended policy bytes as the regular
   `.github/dependency-native-retained-policy.staged.json` on B. The file is absent on F
   and remains fixed from B onward.

   Keep the supplier dormant while #362 can overlap and preserve existing npm maintenance.
   Verify its terminal disposition, whether a protected merge or a separately authorized
   retirement. Independently rule out overlapping Cargo work and outstanding old-topic
   operations that could reach the new opening. Closure alone gives no such proof.
   Any action on #362 requires separate authorization. Enable the dedicated supplier on B
   only after those checks. The approved interval pins `.github/renovate.json`.
   Authenticate the new PR identity, actual CI opening marker and original reader, exact graph
   and complete PR/source and queue history. A missing or ambiguous opening marker leaves the
   original ineligible. A branch spelling alone cannot establish a fresh opening.

6. **Qualify ordinary retry in the hosted service.** Confirm the real token's access to
   the plan log, provider attempt and Check metadata, full PR and queue history, exact returned
   preparation run and immutable archive. Verify effective rules and Required CI. Reserve a
   cold visit before dispatch, including all archive redirects, polling, prefix preflight,
   initial and final proof and the one send.
   Preflight consumes paid reads on the same live C client and refuses overlapping spend or
   exhausted capacity before dispatch. The native
   listener uses the existing 500-request, 480-second visit envelope with 32 requests and
   40 seconds reserved for service work. The separate preparation proof has a 120-request,
   60-second metadata envelope. A changed input, missing proof, expired window,
   unavailable provider view or insufficient budget defers the effect. A failed preparation
   stays fenced unless the exact closed first attempt can be positively verified as non-issuing
   under the immutable successful-preparation requirement. An uncertain dispatch cannot be
   repeated. A committed debit stays spent after a listener interruption, including after
   successful preparation.

7. **Admit retained recovery only if separately qualified.** On one later protected,
   signed commit G on B's first-parent line, add a regular active policy at
   `.github/dependency-native-retained-policy.json`. Its Git object must match the staged
   file exactly. Keep all other protected controls and the staged file fixed. Unstaged
   histories keep exact equality. Require the same approval, live epoch, preparation
   prefix, observation root and writer history. Account for in-flight work and old spend.
   Reject wrong modes, removal, replacement, rollback, ambiguous ancestry and a second
   transition.

   Verify G's exact protected PR landing through its commit-to-PR association and exact
   merged PR record. Charge two extra GETs on each staged retained acquisition and final
   reproof, in addition to the signed ancestry reads. The existing cold retained authority
   ceiling stays 67 requests. The final reproof must confirm G and its landing time again.
   Require the landing within the live epoch and strictly before the original opens.
   Require separately approved retained controls and applicable bypass proof before the
   opening. Verify live bypass visibility by default. Use the bounded BoxFerry pilot only
   when its separate enrollment qualifies. Each retained stage checks current protection.
   Keep retained dormant if the evidence, remaining time or priced capacity cannot support it.

   The staged send can reuse startup tree and blob identities within that scheduled visit
   for dispatch and authorization. Both phases still recheck local source and read live
   protected main. The source proof closes at the authorization source check or on earlier
   exit. The final retained reproof still reads the source tree, G's landing and all live
   route evidence.

Bounded startup restores reviewed observations within the existing request and time reserves.
It preserves ages, gaps, pending writers and known spend. The writer census and complete
preparation prefix still decide whether a send may proceed. Without an observation root the
listener uses stock restoration. Once a prior continuation is known, losing its root or marker
fences native sends. Invalid roots or unsupported callback sequences also defer the effect
while stock eligibility and receipt handling continue as available. An interrupted or unmarked
success can keep subsequent visits fenced. Review the actual publisher chronology and carried
archive before resuming. Re-adding the file alone establishes no continuity. A separately
corroborated pending callback fits the writer proof only within its explicit single-callback
bound. Unknown or additional pending writers defer the effect.

Set one upfront epoch of at most twelve days and a measured ordinal cap before the first opening.
For two weekly openings, allow time for both age holds, intervening visits and separate
protected dispositions before the earliest epoch, approval or archive expiry. A moved-base
second original needs all three retained stages within that same window. Fix capacity and its
maximum lookup cost upfront. The exact protected record must fit its byte ceiling with all
bridge rows and review evidence intact. A cancellation or failure uses an ordinal and leaves the original
unspent only when the protected prefix proves no debit. A successful preparation charge spends
that original's allowance permanently, including after a lost reply or C archive. The prefix
can still block a duplicate after that loss. Same-topic reuse also needs the authenticated
prior spend mirror, so losing it can fence a later opening without refunding the earlier one.

Use the native retry line in the service job summary to distinguish a known preparation run,
a charged allowance, an opener without confirmed acceptance, and an accepted request. The
general recovery fence still applies. An accepted request leaves CI and queue results to be
verified separately.

Record unattended ordinary receipt reuse after intervening visits and a genuine ordinary retry
after the age hold. Qualify moved-base recovery separately after G using a completed earlier
retained preparation and an exact historical receipt for the original reader. The earlier
retained preparation, eligibility receipt and debit-recording preparation each have their
own proof. If that visible receipt is missing, expired or unverifiable, leave the original
fenced without an automatic refresh.
Keep the exact original merge and independently confirm current main. A lagging retained PR base
must agree across the authenticated PR reads and lie on the protected first-parent interval.
In both cases record the separate protected queue result against current main. Preserve known
spends and unresolved historical restrictions throughout. The finite preparation window closes on expiry or exhausted
capacity. A new window requires separate review and accounted continuity.

### Bounded administrator-only retained pilot

Use this option only for the separately approved native retained-original route in BoxFerry.
Confirm the exact org ruleset 17023551 and repo ruleset 26438060 apply to protected `main`.
Obtain matching independent authenticated observations of each ruleset's identity, applicable
protection and complete visible bypass list. Preserve the observed administrator-only lists,
their identity and chronology in the reviewed evidence. Each list must contain exactly
`OrganizationAdmin` with actor ID `null` and `RepositoryRole` with integer ID 5, both in
`always` mode. Enrollment requires complete visible lists and matching observations. Obtain
the owner's explicit commitment to keep the reviewed administrator-only bypass assignments
fixed. Set the retained policy v1's optional `admin_bypass` object to the
`owner-reviewed-admin-only-v1` mode, the review's lowercase SHA-256 in `evidence`, and the
canonical UTC deadline in `expires`. The deadline cannot exceed either the common policy
expiry or the preparation epoch expiry. The preparation epoch lasts at most twelve days. Bind the review and the exact ruleset and administrator actor projection
through the common policy's `retained_admin_bypass_sha256` and its existing independent
approval. If using staged admission, include those exact retained bytes in the precommitted
policy. Complete the source, evidence and inactive protection checks before separate protected
admission. Collect hosted qualification evidence from the admitted pilot, including the actual
retained retry and its separate fresh protected queue validation.

Use the existing listener token and check the live effective rules and Required CI for
current `main` at each applicable retained stage. Read both active branch ruleset details
between two live effective-rule reads. Both rulesets must have the enrolled identities and
apply in both views. Use the approved actor facts only when an otherwise verified detail
response omits its actor field. A visible list must match the approved administrator-only
projection. Refuse on observable drift, an unknown ruleset, incomplete live protections,
an inconsistent list, stale or missing enrollment evidence or expiry.
The operator obtains administrative observations for the bounded approval. The service uses
no wider credential, broker or per-run administrative read.

Keep the exact PR, original tested graph, immutable reader, original CI attempt and
Required CI proof, completed retained receipt and one-use preparation debit. Obtain the
separate mandatory fresh protected queue validation against current main even when the
original retry passes. Leave ordinary same-base roles, legacy and default policy, and the
supplier and #362 requirements as specified above.

Retire the pilot before changing protection or a bypass assignment. Account for in-flight
sends and committed debits before changes take effect. For an unexpected protection or bypass
change, retire the pilot and reconcile outstanding work before a new reviewed enrollment.
The listener can refuse changes it observes. Hidden actor-list edits and changes to individual
membership or delegated access can leave visible metadata unchanged. Reassess membership
and delegation changes when they affect the approved automation boundary. Keep independent
sender coverage and downstream delivery checks in force.

## Activation and continuity

For the global version-2 cutover, coordinate publication to `automation-v1` before an ordinary immutable consumer pin update can land. The pin move alone can suspend previously healthy automatic retries by placing the listener in observation-only mode. This occurs before and independently of protected record activation. Review the producer distribution, previous authority and existing registration, privileged caller and tool changes, and preserved history before changing the writer. Existing normal checks remain in force. A green check from proposed CI alone does not establish that the previously trusted writer accepted its successor.

1. Through normal protected admission, move the default-branch listener, current-base admission authority and immutable reader to the same reviewed source in one protected freeze change. Keep the existing workflow registration. Freeze legacy effect writers and verify the exact merge and observation run. Confirm the full caller catalog and absence of additional writers. Verify that old reruns use higher attempt numbers and that the audited old sources refuse them before spending. Inherited historical effects and uncertainty remain accounted for. The existing job keeps its declared permissions. The no-record observer can publish eligibility statuses and upload its checkpoint but does not permit retries or rebase handoffs. An older pinned reader requires a receipt under its own authority or a fresh ordinary run.
2. After verifying the observation under the real listener token, admit the immutable version-2 `.github/dependency-eligibility-cutover.json` as a separate protected change. Along with repository and workflow IDs, it records the mode, exact freeze PR and SHA, the observer source, bounded lists of reviewed `writer_contracts` and `workflow_catalogs` fingerprints, the exact anchor and inherited denials. The writer fingerprint covers the complete canonical writer Python package, locked Python toolchain inputs, setup action and called writer workflow. The consumer catalog fingerprints every workflow and normalizes only the authorized listener pin slots. Include any coherently changed catalogs in the record before admission. The anchor identifies the run, run number, source, caller head and SHA-256 of its live state archive. Include independently verified ordinary spends and terminal recovery reservations from earlier history. Terminal entries lacking a PR number deny their whole known source head, and legacy label uncertainty can deny later label requests more broadly.
3. Use `first-enablement` only when review has excluded earlier writers and the authenticated observation is the registration's first run. Use `continuing` only with a positively reconciled legacy budget, its exact completed checkpoint, and a subsequent authenticated observation under the protected freeze. Reconcile all intervening executions and close legacy status writers as well as retry and label writers before admission. Reconcile history explicitly across earlier age-only transitions before selecting a continuing checkpoint. Missing or ambiguous old history keeps continuing activation on hold for all six consumers. Elapsed time leaves those fences in force.
4. The first execution at a reviewed compatible pin publishes observations and a continuing checkpoint. Each subsequent writer verifies a contiguous registered run sequence from the latest authoritative checkpoint. Saved pending identities remain independently checkable until each positively resolves. Incomplete or expired rolling evidence suspends effects. Reconciliation can restore a temporary proof failure only after complete evidence returns. A compatible rollback keeps the same record, evidence and budget, including when a live rolling checkpoint has superseded an expired original anchor. An unsupported writer or amendment requires a separate reviewed path. [GitHub context fields](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#github-context)

The ComposeLens #148 continuing test uses an illustrative, positively populated PR association with the recorded spend. The actual run `47868057665` and both attempt records now have an empty `pull_requests` association. Preserve the raw spend. Subject import requires the provider association before activation, and candidate hints cannot supply it. The pre-#244 cancellation also remains unresolved. The later observation that copied only ages did not reconcile that earlier effect history. [ComposeLens #148](https://github.com/Strukturpiloten/compose-lens/pull/148) · [ComposeLens #244](https://github.com/Strukturpiloten/compose-lens/pull/244)

This procedure uses the repository's existing protected source and Actions evidence. The runtime inspects at most 30 successful checkpoint candidates, 100 relevant workflow runs and 50 protected commits between verified writer boundaries. Normal scheduling gaps and temporary API failures can delay proof. A known pre-effect HTTP 503 after current-run authentication preserves an observation checkpoint when reconciliation can still read the protected history. A later visit verifies the full interval before any effects resume. If an execution was recorded as pending, its own observation can conservatively carry that identity forward. The next visit can clear it using the completed exact attempt and archive. Deletion or cancellation that leaves the budget unresolved preserves suspension. This version proves a finite set of preapproved writer and workflow fingerprints. Routine changes to the complete workflow catalog or the writer package can exceed that set and suspend effects even if the old catalog is later restored. A reviewed record maintenance path is required before sustained consumer rollout. The protected rollout review must independently account for the full workflow and external actor catalog and exclude rollback to a legacy writer that ignores the record. A real ordinary post-maturity retry and a separate green protected queue run remain required before accepting hosted operation.

The initial observation read inspects one page of at most 30 successful runs. It stops within 180 charged requests and a 120-second proof window, reserving time and requests for current queue and PR eligibility. Once the service verifies record absence, a known HTTP 503 allows one additional lookup. A separate bounded read checks actor metadata since the latest verified observation. Each additional lookup allows at most 12 requests and ten seconds. These visits carry existing fences and pending actor identities forward. Protected retry authority still requires the separate writer-interval proof.

Incomplete visits keep new observations and all verified age and spend evidence. A later healthy visit can combine those observations with the earliest verified first-seen dates and spends if the original evidence is still discoverable. Missing, inconsistent, truncated or expired history remains incomplete beyond the bounded window. The checkpoint retains up to 100 unresolved run IDs. If more are encountered, it records persistent overflow alongside the retained IDs and remains incomplete even if a later read resolves some of those IDs. This evidence supplies neither a new retry budget nor a checkpoint for activation.

When the metadata list cannot enumerate its interval, the checkpoint keeps the earliest uncovered time from the readable observations. A success-only listing or a newer producer floor cannot close that interval. The next bounded metadata read includes the retained time. The observer records coverage only when the bounded inventory identifies a contiguous sequence in the registered workflow, matches the exact running attempt, and binds the lower edge to an authenticated writer. An authenticated first writer can establish the start of the registration. Later observations can distinguish earlier obligations that are already covered. Missing detail remains attached to its exact run ID. A protected reconciliation can close the time interval if its exact authenticated anchor and complete writer sequence cover the entire obligation through the current run. Pending actors, unresolved IDs and overflow retain their separate checks. The listener can still publish current eligibility with an incomplete interval.

Scheduled discovery reads one complete live queue snapshot to filter stale CI rows where possible. Any candidate selected by that hint still receives the full queue proof and fresh verification before publication. Source markers and older synthetic heads can require the bounded fallback. Unavailable or incomplete queue metadata defers queue discovery explicitly while ordinary PR eligibility keeps its existing checks.
