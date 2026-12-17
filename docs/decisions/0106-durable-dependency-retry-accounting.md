# ADR 0106: Durable accounting before dependency retry dispatch

- Status: proposed. The protocol is disabled by default and requires separate qualification and activation.
- Date: 2026-12-17
- Related: [ADR 0095](0095-bounded-older-base-dependency-recovery.md),
  [ADR 0098](0098-preserved-original-dependency-recheck.md),
  [protected retry cutover](../development/dependency-retry-cutover.md),
  and issues [#629](https://github.com/Strukturpiloten/boxferry/issues/629),
  [#613](https://github.com/Strukturpiloten/boxferry/issues/613), and
  [#747](https://github.com/Strukturpiloten/boxferry/issues/747).

## Context

A serialized listener can lose a pending run to replacement, or stop after a retry request
reaches GitHub and before it publishes its final state. A later listener needs an accounting
decision that survives either interruption. Queue concurrency limits and final job artifacts
alone cannot supply it.

## Decision

For admitted ordinary and retained PR failed-jobs retries, the same trusted job that sends the
request must permanently charge the allowance before making the first request capable of causing
the retry. When activated for a route, this supersedes reliance on in-process spend and the
sender's final artifact for that route's new debit. ADRs 0095 and 0098 still govern candidate,
reader, preparation, original failure, provider and protection proof. Queue retries, Renovate
label handoffs and release actions are outside this accounting authority.

Three records carry different facts:

- The **eligibility receipt** comes from an authenticated completed successful publisher and
  binds the exact candidate, tested base, source, reader and scope. Original and current graph
  receipts still have separate roles.
- The **debit** consumes the allowance permanently, including when a confirmed charge never
  leads to a request. It cannot supply a receipt or the retained route's prior preparation.
- The **provider outcome** describes delivery. It may remain unknown after a verified debit.
  A timeout, cancellation or late reply cannot refund the debit or authorize replay.

Identify each provider slot by numeric repository, service run and attempt. Compare the entire
immutable scope, including the registered workflow, caller and implementation, at admission and
closure. Admit at most one sending job and live invocation per slot, and keep each invocation
credential bound to its original owner. In one ordered transaction, verify the scope is open,
the independently authenticated admission and history restrictions are current, and the request
fits the deadline and existing ceilings. Derive and charge all
applicable aliases together in the repository namespace. Ordinary and retained routes share
the original run, exact tested commit or commits, and PR/source exclusion keys. Distinct actions
may use distinct allowances within the existing limits. Routine advances in the accounting
checkpoint do not change the stable route binding. Changed admission or relevant exclusions
invalidate the affected proof.

Only the original live invocation may send once, after a timely committed-new reply and fresh
independent verification. The witness verifies the exact debit, current admission and sender,
and continuous accounting history from an independently retained checkpoint. Verify a fresh
response bound to each independent read. The approved deadline cannot outlast the admitted
job’s lease. Enforce the effective expiry at claim ordering, on receipt of the commit reply
and witness proof, and at the final send gate. A debit committed after a timely claim remains
spent when its reply is late. Preserve charges,
closures and unresolved obligations through retention or migration. Before sending,
consume the local one-use authorization, repeat the final route checks and confirm the proof
remains current. Recovered records account for spend without granting permission to send. Missing,
expired, conflicting or incomplete evidence defers the action. Fit cold accounting reads, the
charge, independent confirmation and final proof and send within existing request and time
bounds and work reserves. Preserve the existing queue priority and scan limits.

## Cancellation and supersession

An independent controller closes the exact authenticated service run and attempt in the same
transaction order as sending-job admission and charging. It can close a replaced run that never
received a job. A charge committed first remains spent even if its reply was lost. A closure
committed first prevents late admission and claims. Repeating closure recovers its original
identity. Independent verification must establish the complete ordered charge set and coverage
of every possible sender. An empty set settles the new debit obligation only within that coverage.
A closure cannot retract a request already capable of landing.

Use that proof only to settle the exact predecessor accounting obligation. Preserve existing
observations, spends, unresolved history and protected cutover requirements. Keep all inherited
uncertainty, including possible PR-wide label effects, source-wide overlaps and unidentifiable
attempts. A newer pin, date, epoch, attempt or PR head does not establish a clean history.
Require positive historical accounting or independent proof excluding every possible overlap
within the scope permitted by the protected cutover. Unknown scope stays fenced.

## Qualification and consequences

Require independent review of durable custody, writer isolation, verification and continuity
through restart or restoration, and bounded cold operation. Verify local interruption controls
before and after the charge, before dispatch, after simulated acceptance before reply and before
final persistence. Offline controls establish local behavior. Before activation, a separately
authorized hosted rehearsal with outbound effects disabled must demonstrate real pending-run
replacement with verified sender coverage and no possible unrecorded charge or action.

Complete the required local gates, protected producer admission and distribution, coherent
consumer adoption and separately authorized protected activation. Publishing or pinning source
leaves this protocol disabled. The 72-hour minimum, existing first-party exception, integrity
checks, first-seen observations, Required CI and release approvals remain in force. Hosted
acceptance still requires unattended ordinary receipt reuse after unrelated visits and a genuine
age-only hold expiring on the unchanged original graph under its exact reader. Use separate
allowances and fresh protected queue validation without a manual reset.

An early artifact and a separate effect job would require independently authenticated
prerequisite and dependency evidence through cancellation. Increasing queue capacity can reduce
replacement frequency. The same-job debit instead accepts the loss of an allowance when
delivery cannot be established, while preventing another protocol request for that allowance.
