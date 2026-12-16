# Diagnose dependency eligibility and Required CI

Start from the dependency waiter for the exact run and attempt. Compare its
tested commit, base and immutable reader with the listener's completed receipt.
The listener summary identifies the tested graph, receipt and recovery disposition. A REST PR association does not establish the
original event base, tested object or reader. Compare the genuine waiter and
Required CI for the exact run and attempt. The shared gate summary covers its
selected jobs, including supported PodmanLens native and Dev Container inputs.
Use separate logs for DockerLens's later native shell and KubernetesLens's independent gate. A green dependency result supplies dependency evidence only.

| Evidence                                                                | Operator decision                                                                                                                                                      |
| ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A returned receipt lists age holds and a recheck time                   | Wait for that graph's latest hold. The listener can re-evaluate metadata on a callback or schedule. Verify the resulting exact receipt.                                |
| The waiter timed out or the receipt was missing, untrusted or expired   | Look for a later successful listener and a complete receipt for the same tested commit, base and reader. The failed CI attempt still needs its own admissible outcome. |
| A current graph passed but the original CI used an older base or reader | Preserve the old run and its receipt. Prefer ordinary Renovate reconciliation for fresh current-base CI.                                                               |
| The listener reports suspended or refused recovery                      | Preserve the fence. Read the refusal and investigate only the missing proof. Ruleset bypass actors omitted from the listener's read remain unknown.                    |
| The aggregate shows a separate audit, integrity, API or native failure  | Resolve that failure. A passing age check cannot answer it.                                                                                                            |

The protected base's `.github/automation.json` selects the immutable admission
reader. That reader revision determines the default timeout and receipt scope
checks. Updating only the proposed workflow pin leaves the base-selected reader
in use.

The updated reader defaults to 120 seconds for hosted event-bound `pull_request`
and `merge_group` receipt waits inside the shared workflow's five-minute job.
That deadline covers the initial scope and repository reads, polling, artifact
download and verification. Nonhosted callers and other event types default to
90 seconds. Fresh binding uses its separate 90-second receipt window. Explicit
timeouts keep their existing bounds.

Compare the receipt-step deadline with the time when the publisher's whole run
was visible as completed and successful and the exact report was readable in its
live artifact. A success status with an empty report archive supplies no receipt.
A pass that becomes usable after the deadline cannot repair that attempt.

The updated reader requires a completed, unmarked `merge_group` receipt for a
hosted queue wait. A shared status that points to an ordinary or historical
report cannot satisfy the queue even when the reported commit and base match.
The waiter can accept a genuine queue receipt when it becomes visible on a
later poll.

## If ordinary reconciliation stalls

Before a separately authorized manual recovery, record the same-repository
Renovate PR, open source head, protected target, original run and attempt, actual
tested commit and its ordered parents, event base, immutable reader and exact
receipt. Check genuine Required CI and other selected jobs. Retain the graph's
dependency versions, sources and checksums, and verify there is no active
protected queue entry for the PR.

An original failed-jobs request after a receipt timeout is only relevant if the
same exact ordinary binding remains current, the receipt is now usable, and
repository policy and authorization permit that request. An old-base attempt
retains its original inputs. For delivery on a new base, a separately authorized
one-time normal Renovate refresh may obtain a new ordinary run on the bot branch.
Refresh can change the graph and introduce new holds. Read back the source
regeneration, signed candidate and parents, complete graph and exact receipt.
Require the new Required CI and a separate fresh protected queue check.

An unattended retry or fixed rebase handoff has separate protected proofs and
finite budgets. Metadata re-evaluation supplies no authorization. Preserve all
historical spends and unresolved observations, and keep human requests separate
from evidence of unattended recovery. See [retry cutover and continuity](dependency-retry-cutover.md)
and [older-base protections](../decisions/0095-bounded-older-base-dependency-recovery.md).
