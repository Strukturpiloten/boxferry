# Fresh PR binding producer and adoption contract

`fresh-pr-base-v1` implements [ADR 0104](../decisions/0104-fresh-pr-tested-base-binding.md).
It is a producer capability awaiting admission and consumer adoption. It supports
same-repository attempt-1 ordinary owned dependency PRs in BoxFerry, ComposeLens,
PodmanLens and QuadletLens targeting protected main. Unsupported callers and events refuse
the new mode; retain `event` for legacy, merge queue and complete validation.

## Immutable adoption slots

The [authored caller](../../automation/tests/fixtures/fresh-pr-caller.yml.txt) shows
the supported source, task, API, image, admission and genuine gate contract. Its
`ffffffff…` revision is an intentional fixture, never an approved automation SHA.
It omits product-specific jobs; adoption must retain every existing policy job,
threshold, architecture, native suite and aggregate dependency.

| Consumer slot                                     | Required value or behavior                                                                                                                                                                 |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Common/Rust presets and `.github/automation.json` | Same admitted full successor C; existing unique owners/grouping/approval rules                                                                                                             |
| `validation-plan` job                             | Exact immutable `shared-validation-plan.yml@C`, name `Validation plan`, explicit `automation_sha=C`, candidate `github.sha`, existing policy path                                          |
| Plan `policy_sha` input                           | Original event expression; fresh bootstrap independently replaces its selection with proven B and retains observed P                                                                       |
| Binding mode                                      | Plan requests `auto-pr-base-v1` for PRs, `event` otherwise; every dependent workflow/action consumes `needs.validation-plan.outputs.binding_mode`                                          |
| Plan outputs                                      | Resolved `binding_mode`, common `policy_sha`, `automation_sha=C`, `source_head_sha=H` for fresh binding, plan/profile and existing selection outputs                                       |
| Every shared task's `policy_sha`                  | `${{ needs.validation-plan.outputs.policy_sha }}`; no event-base reconstruction                                                                                                            |
| Every direct `shared-source` action               | Same candidate/C/common B, explicit mode and existing manifest policy path                                                                                                                 |
| `lockfile-release-age`                            | Exact immutable `shared-dependency-wait.yml@C`, name `Dependency eligibility`, depends on plan and genuine existing age selection; common B and explicit mode                              |
| API compatibility                                 | Same B for policy and development baseline; published release semantics unchanged                                                                                                          |
| Dev Container/image qualification                 | Common B in sources and both architecture jobs; keep original native selection/receipts                                                                                                    |
| Required CI                                       | Existing unconditional aggregate, all original needs; fail on a non-successful source plan before loading selected actions, then independently recompute the genuine gate under common B/X |
| Local helper/checkouts and explicit inputs        | Exact admitted C, with all annotated checkout refs and source input slots updated together                                                                                                 |
| Default-branch eligibility listener               | Same immutable C and ordinary requested/completed/schedule entry points; retain existing scopes and serialization                                                                          |

Source/reader jobs need their existing read scopes: contents and Actions, plus
statuses for the reader. Ordinary shared tasks retain contents read; source-only
verification does not request run/job metadata. No write permission or organization
scope is added. In fresh mode, selected code executes only after inline bootstrap admission.
Actual source-job/check provider proof runs only in the trusted service under its
existing `checks:read` scope; reader/source jobs add no check permission.
The shared task workflows keep the installed four-input `shared-source` action for
`event`. For fresh mode they first sparsely check out the action at the same immutable
revision into the workspace root, then check out that revision at `_automation` for
its implementation. Before dispatch, the workflow confirms that the selected
action bytes match and declare the fresh input. The fresh action verifies both
checkout revisions before running the source proof. This keeps local action metadata and runtime inputs aligned when
repository CI has an older installed action alongside candidate workflows.

The plan uploads its distinct locator before Python installation and never waits
for dependency eligibility, so an age hold does not suppress ordinary validation.
For PRs this also applies to the wrapper's default or explicit `event` mode;
registration alone never supplies a mode decision. A direct fresh reader retains
original P from its own event and requires its explicit common B to equal the
independently reread protected target. It never writes the plan's hint.

Initial adoption uses a normal current event base and existing old-authority
admission. After protected adoption, the immutable bootstrap inspects its actual
tested X before loading selected code. Exact `[P,H]` parents retain event mode,
including ordinary package, tool, runner, Action and Dev Container updates and
later attempts. Only a distinct first parent enters fresh proof: it must equal
current protected B, P must be its ancestor, and the same-repository owned source,
authority, unchanged workflow/policy closure and narrow dependency diff must pass.
Stale unsupported or ambiguous proof refuses without an event fallback. No title
selects authority. Fresh mode remains original-attempt only and authorizes no retry.

Both independent execution entry points use inline bytes checked against the
[canonical inert template](../../automation/bootstrap/fresh-source.py.txt).
Protected B admits the same immutable C for both. The template is never loaded
from an unadmitted checkout; checking generated bytes prevents two maintained
bootstrap implementations from drifting. The real four protected caller fixtures
retain every product job, external pin and aggregate dependency, including
BoxFerry's root candidate/history and distinct candidate-automation validation.

The added reusable references remain owned by native GitHub Actions extraction.
Explicit `automation_sha`, `automation-sha`, `AUTOMATION_SHA`, annotated checkout
refs and manifest/preset slots retain the shared common preset's unique regex
owners. The new producer workflows reuse existing exact checkout/upload Action
SHAs with release-tag comments; no new software/version/integrity exception is
introduced. The authored `.yml.txt` fixture is excluded from workflow extraction.
Source-slot replacement and existing seven-consumer parity tests must pass before
adoption. Roll back all affected slots coherently to a previously admitted source;
old readers never acquire fresh arguments retroactively.

## Evidence and limits

PodmanLens retains all twelve caller jobs and the active canonical policy's
supplemental native prerequisite. Forward `select_native_conformance` and
`select_api_release_type` from the actual planner step through the job outputs
and reusable workflow outputs. Preserve the local native job's exact candidate
selection, both `podman-6.1-rootful` and `podman-6.1-rootless` lanes, unconditional
cleanup, current-attempt evidence validation and genuine Required CI dependency.
An unchanged Fedora declaration requires the planned native skip; a changed native
input under ordinary PR/queue event mode selects qualification. A native-input
change cannot borrow the narrow stale lockfile proof. Missing or invalid native
evidence, either failed lane, failed cleanup or a different candidate blocks the
aggregate; complete/release semantics and the active policy cannot be disabled.

The fourth protected caller and native support fixtures record reviewed repository
1339989072, owner 239347111 and CI workflow 338173591 at protected main
`2aa6bc696ca7d72af35fe220643cbd19d80ba73e`. Their immutable source/hash/license
records are in the [fixture index](../../automation/tests/fixtures/fresh-pr-consumers/index.json).
The focused `test_fresh_podman.py` suite exercises the actual source, locator,
service, receipt reader, planner outputs and aggregate logic over local fixtures.
It also runs the unmodified protected native-evidence validator and aggregate
shell checks over authored receipts, without running any Podman/image suite.
These are source contract results; all four consumers still require separate
coherent immutable adoption and hosted PR/queue acceptance. The earlier approved
three-caller fingerprint and its integration gate are baseline evidence only
after this producer extension.

The service treats `dependency-fresh-binding-<run>-<attempt>` as an untrusted bounded
selection/locator. Missing selection defers rather than choosing an authority;
claimed event selection must prove exact `[P,H]`. Fresh selection independently
evaluates its named object and describes only an
`evaluated-git-object` proof. Its exact descriptor binds repository/workflow IDs,
source run/attempt, PR, X/B/H/tree, A=C, bootstrap/reader references, observed P and
observation time. The actual immutable reader alone compares X to its own
GitHub SHA and held checkout. Another same-tree object's receipt, a legacy
X/P/old-authority receipt, another run descriptor, unknown capability, expired
artifact or unsuccessful service cannot approve it. Fresh dependency statuses use
`Dependency eligibility / fresh <run>-1`, keeping two source runs on the same X
independent. Legacy latest-status semantics remain unchanged.

The plan uploads its locator immediately after the inline bootstrap, before source
checkout or tool installation. The requested listener waits at most 120 seconds
for it, and the reader
waits 90 seconds for a completed service artifact. Completion callbacks and the
existing schedule may evaluate later. Missing/late proof remains a visible hold;
there is no automatic new event or retry in this capability. Existing effects
retain their original provider/protection/checkpoint/budget requirements and
historical refusals, including unavailable ruleset bypass facts.

Scheduled discovery evaluates incrementally after live queue work, verifies
immutable C's closure once, and stops before starting another proof when request
or time reserves are low. Its cursor resumes unprocessed PRs; existing global
500-request/480-second budgets and durable observations remain unchanged.

The inline plan and reader confirm missing provider workflow registrations up to three times within a shared 15-second registration window. Every response must agree on the immutable run, attempt, workflow, repository and PR/source identities. Contradictions or malformed references cause immediate refusal. The plan’s exact updated emitter fingerprint joins the previously reviewed fingerprint for historical proof.

A failed-jobs rerun can retain its successful source plan and earlier ordinary
selection artifact. Reuse requires the exact completed earlier attempt, matching
immutable source-plan reference, successful source job and GitHub Actions check
provider, plus unchanged live X/B/H reproof. It supplies no execution attestation
to the service and never permits a later attempt to reuse a fresh binding.
Per-PR domain refusals preserve queued results and observations; budget exhaustion
leaves the cursor at the last processed candidate for the existing next schedule.

Focused local evidence uses authored inert transports, direct source/wait CLIs,
the actual callback/service entry point and contract fixtures. It does not prove
hosted workflow registration timing, live token visibility, a real new producer
receipt, genuine Required CI success or protected-queue acceptance. Complete gates
and independent review precede producer admission; immutable adoption and hosted
ordinary-PR plus fresh-queue validation follow separately. Keep #613 open for its
remaining original-run recovery and queue evidence.
