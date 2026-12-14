# ADR 0105: Private locked Git API baseline for KubernetesLens

- Status: proposed implementation. The owner approved the exact private scope below.
- Date: 2026-12-13
- Extends [ADR 0093](0093-exact-candidate-cargo-tools.md) and [ADR 0096](0096-development-and-published-api-baselines.md) for [BoxFerry #735](https://github.com/Strukturpiloten/boxferry/issues/735).

## Context

The protected KubernetesLens baseline can compile its committed graph with the
original lock. The ordinary comparator's fresh baseline resolution rejects
versions subsequently yanked from crates.io. The repaired current input still
requires a fresh graph. The native comparator is responsible for both its
API verdict and any executable witness.

## Decision

Use the private native extension only for the existing Git development task
when its authenticated KubernetesLens baseline selects one of the two reviewed
broken commits and the matching locked graph. The existing selector identifies
the PR or queue base, push predecessor or trusted local Git base. The approved
case is one root library, resolver 3, Linux x86_64, Rust 1.98.1, all features
and the ordinary minor allowance. An error in this path fails the comparison.
The native comparator retains a true break as 100 and an infrastructure or
resolution failure as 101. Published and initial checks retain their routes,
and development cannot produce published API proof.

Select the upstream comparator version through the existing Cargo tool
declaration. Fetch the exact upstream archive, verify the revision, apply the
attributable native patch and direct-from-stock v2 lock delta, and require the
reviewed resulting lock and Linux graph. Bake no private build outputs into a
cache or product. Verify all selected registry archive checksums, preserve
notices privately, and run all four ordinary Cargo Deny categories on both
the build/runtime and test-inclusive closures.

The [private policy](../../automation/src/boxferry_ci/locked_semver_data/deny.toml)
is the authenticated BoxFerry product policy from
`aa08b34ecf542e56ffa87cac4e85c602d41c56f5:deny.toml` plus the six owner-approved
exact package versions and minimum additional license IDs. Offline checks
remove these six entries and require equality with product policy. The local
interface-1 export already carries the private policy under `automation/`.
Package specification equality alone ignores build metadata and does not
enforce the root, source or activated features. Verify literal lock records
and the reviewed target graph before applying this policy. The established
yank and duplicate-version warnings remain visible in the audit receipt.

Build the comparator per run in a private temporary directory and bind its
archive, patches, stock and selected locks, graph, compiler and executable
to a held receipt before running it. Recheck the receipt and actual bytes
after execution and require the native API and graph evidence. Verify current
placeholder features against the tested manifest's own all-features set.
After fresh resolution, use offline locked metadata for the exact generated
placeholder and Linux target. Check the activated graph against the unchanged
lock, verify the registry archive digests and keep its target graph digest.
Verify each native witness's exact projected lock and compiler rejection or
retained execution, and publish only verified counts. Commit the complete
private report before exposing a successful candidate output. The CLI owns
the paired result through its return boundary and revokes output if cancellation
interrupts the transaction before then. Publish only
the existing API outputs and structured identity or audit receipts. The
private source, compiler intermediates, binary, Cargo registry and advisory
copies are disposable.

## Prior-base admission and consumer transition

Land and admit the inert reader support after #757, without the two patch inputs,
the private executor or the shared API workflow change. Use the existing
protected admission process to establish that reader as the actual producer
base authority. The immutable reader closure includes the lock-delta helper.
The installed prior reader does not inventory package
versions inside patches, so an implementation PR cannot establish that
authority for its own first admission. Confirm the trusted base reader and
its pinned service on the exact next tested candidate before treating the
receipt as proof. An ordinary receipt from a reader that did not inspect the
private lock delta does not prove its age.

On the subsequent producer candidate, the trusted reader acquires the fixed
lock patch as inert data from both exact Git trees. It binds a regular
entry and returned bytes to the immutable blob and distinguishes proven
absence from missing or inconsistent content. It requires the reviewed patch hash and
checks the six introduced registry identities using the existing canonical
checksum and 72-hour checks. The build rechecks that these entries are the
actual direct-from-stock delta, including transitives. Changes to the pinned
lock patch require a renewed reviewed reader and full qualification. The
private build also reruns the ordinary age and integrity checks.

After protected producer admission, consumer adoption can advance the
existing immutable references and repaired Cargo inputs together. The
first PR and queue still take the age receipt from the installed prior
consumer producer. The proposed API job and the first main push use the
new executor for the old Git baseline. The existing local API task uses
the same selection. Keep the existing shared workflow caller inputs,
candidate output, protected policy and separate published proof. After #757,
keep its held `Context.binding_mode` and tested-parent proof when selecting
the private route. Reconcile the shared workflow, eligibility reader and
decision index on the actual protected base.

## Consequences and retirement

The ordinary path resumes when the selected protected baseline has moved
past the broken lock. The first repaired main-push comparison still needs
the special path because its predecessor has the broken lock. Keep it
available for that transition and any reviewed replay still required.
After successful protected main and local readback, retire the patch,
installer path and private policy through normal producer review once the
tracked consumers no longer require them. The later KubernetesLens Rust
upgrade should start from the healthy protected base and exercise the
ordinary API path.

Before adoption, run the exact producer and consumer checks. Confirm the
cold private build, audits, comparison and cleanup fit the existing
20-minute hosted job and complete local task budget. Private custody
does not establish protected admission or authorize distribution.

## Alternatives

Fresh baseline resolution loses the authenticated historical graph.
A lock substitution or fallback would lose the distinction between the
protected baseline and current-source compatibility. An installed shared
comparator would expand the owner-approved scope and tool distribution.
