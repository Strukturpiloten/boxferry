# Architecture decision records

[ADR 0039](0039-independent-migration-scenarios.md) defines independent,
versioned migration-scenario expectations and separate observed evidence.

ADRs explain durable constraints and why they were chosen. Current work should start with the
active table; superseded records are history and are read only when that history matters.

## Proposed decisions

[ADR 0107](0107-native-dependency-retry-prefix.md) proposes GitHub-native preparation and
one-use accounting for a bounded BoxFerry dependency retry.

[ADR 0106](0106-durable-dependency-retry-accounting.md) proposes default-off same-job
accounting for dependency PR retries, with durable charges and verified writer closure.

[ADR 0104](0104-fresh-pr-tested-base-binding.md) adds explicit ordinary-PR source binding
for stale event bases, with independent service graph evaluation and immutable-job SHA proof.

[ADR 0102](0102-imageless-candidate-coverage-source.md) proposes the exact one-line
coverage version file for image-less callers, preserving existing image and SemVer selection.

[ADR 0098](0098-preserved-original-dependency-recheck.md) proposes original-graph dependency
rechecks followed by fresh protected queue validation, with exact static event exclusions.

[ADR 0095](0095-bounded-older-base-dependency-recovery.md) records bounded historical/current
dependency evaluation, exact-base readers, finite retry reservations and a fixed Renovate
handoff; consumer adoption and independent validation precede activation.

[ADR 0094](0094-official-devcontainer-feature-updates.md) records the limited official-generator
updater, complete Feature graph and native candidate qualification contract. Producer admission
can retain inactive code; its 2026-11-06 amendment retires local private-store controls
in favor of conventional VS Code and standard hosted runner storage. Consumer seed/adoption
and successful native/App qualification precede activation.

## Active decisions

[ADR 0103](0103-fedora45-same-tag-admission.md) waives age for an isolated
PodmanLens Fedora 45 base-image digest replacement after exact index and tag verification.

[ADR 0101](0101-retire-zero-age-delta-bootstrap.md) retires the two-repair proof from new shared
waiter revisions and retains exact-base service admission and historical evidence.

[ADR 0100](0100-git-worktree-source-identity.md) binds the complete Git runtime to
explicit mounted source/index identity and a verified standalone-clone fallback.

[ADR 0099](0099-candidate-coverage-tool-authority.md) selects one candidate-owned coverage
CLI/compiler pair for local, shared CI and image validation while preserving scoped updater holds.

[ADR 0105](0105-private-locked-git-api-baseline.md) scopes the private locked development
comparator to the reviewed KubernetesLens Git baseline and governs its admission and retirement.

[ADR 0096](0096-development-and-published-api-baselines.md) separates trusted development
API comparisons from published release compatibility and exact-candidate evidence.

[ADR 0093](0093-exact-candidate-cargo-tools.md) binds shared SemVer execution to the
candidate's declared Cargo tool and compiler, with standalone tool publication-age checks.

[ADR 0092](0092-shared-development-automation.md) defines BoxFerry-owned shared
CI/development tooling, exact caller/policy/automation identities, complete release
gates, and the narrow immutable infrastructure bootstrap exception. It partially
supersedes ADR 0056 for centralized Python, known mixed-impact unions, and trusted
base-to-tested-candidate comparison; policy/classifier/unknown changes remain full.

[ADR 0091](0091-trusted-main-paperless-custody-mechanism.md) owns the fixed
trusted-main six-volume custody mechanism, preserving product and application
acceptance boundaries and existing candidate admission.

[ADR 0086](0086-downloadable-cli-binaries.md) amends ADR 0024 with downloadable Linux and
macOS client binaries and their evidence boundaries.

[ADR 0082](0082-explicit-service-environment-deferral.md) defines opt-in direct references,
explicit service execution providers, disclosure and external-unverified prerequisites.

[ADR 0081](0081-quadlet-transport-bundles.md) defines bounded single-file Quadlet transport,
explicit byte-preserving extraction and report provenance.

[ADR 0080](0080-inert-vendor-metadata.md) defines inert typed vendor metadata and its reversible
Compose/Quadlet transport, ownership, finite bounds and privacy refusal.

[ADR 0079](0079-native-test-runtime-selection.md) selects matching GitHub outer
runtimes while preserving Podman-only local development; implementation is tracked
separately from native qualification.

[ADR 0077](0077-workspace-rust198-baseline.md) raises the workspace Rust baseline and updates
the diagnostic ZIP dependency without changing its privacy or writer-only boundaries.

| ADR                                                                   | Decision                                                                     |
| --------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| [0001](0001-project-boundaries-and-origin.md)                         | Repository boundaries, dependency direction, and from-scratch implementation |
| [0002](0002-public-library-facade.md)                                 | Public facade, reusable component crates, and CLI parity                     |
| [0004](0004-first-cli-feature-and-write-safety.md)                    | Useful default CLI with fail-closed, non-overwriting output                  |
| [0011](0011-neutral-service-group-relationships.md)                   | Structural service grouping without inferred runtime semantics               |
| [0013](0013-explicit-compose-provider-and-runtime.md)                 | Provider-aware embedded Compose targets                                      |
| [0018](0018-generic-cli-and-diagnostic-support-bundle.md)             | Generic CLI and privacy-safe local support bundle                            |
| [0019](0019-generic-cli-route-registry.md)                            | Extensible route registry                                                    |
| [0020](0020-rolling-compose-specification-cli-target.md)              | Rolling Compose target and detailed Quadlet diagnostics                      |
| [0021](0021-automatic-local-error-report-names.md)                    | Automatic local error-report names                                           |
| [0022](0022-sole-quadlet-parser-and-deterministic-test-contract.md)   | Quadlet parser and deterministic test ownership                              |
| [0024](0024-linux-cli-and-wsl-on-windows.md)                          | Linux CLI and WSL2 on Windows                                                |
| [0025](0025-empty-output-directories-and-final-human-status.md)       | Empty output directories and final status                                    |
| [0026](0026-typed-diagnostic-rule-catalogue.md)                       | Typed diagnostic rules and causal final status                               |
| [0027](0027-format-neutral-native-findings.md)                        | Format-neutral native findings                                               |
| [0028](0028-primary-remediation-guidance.md)                          | Structured primary remediation guidance                                      |
| [0029](0029-nested-input-output-cli-routes.md)                        | Nested input/output CLI routes                                               |
| [0031](0031-quadlet-systemd-environment-and-native-only-reporting.md) | Quadlet environment boundaries and native findings                           |
| [0032](0032-future-native-lens-boundaries.md)                         | Independent native Lens ownership                                            |
| [0033](0033-universal-neutral-model-pipeline.md)                      | Universal neutral pipeline and nonexecuting Podman-first direction           |
| [0034](0034-podman-lens-adapter-boundary.md)                          | PodmanLens adapter and inert output boundary                                 |
| [0035](0035-explicit-podman-command-artifact.md)                      | Explicit Podman command artifact and safety contract                         |
| [0037](0037-finite-podman-input-and-live-conformance.md)              | Finite legacy Podman input, diagnostic snapshots, and live conformance       |
| [0038](0038-bounded-human-diagnostic-presentation.md)                 | Bounded human diagnostics with complete structured evidence                  |
| [0040](0040-quadlet-native-value-decoder-boundary.md)                 | QuadletLens-owned native values and BoxFerry-owned neutral meaning           |
| [0041](0041-portable-intent-and-retained-native-evidence.md)          | Portable intent and provenance-bearing opaque native evidence                |
| [0042](0042-bounded-podman-creation-evidence-and-intent-promotion.md) | Bounded Podman creation evidence and explicit intent promotion               |
| [0043](0043-bounded-forgejo-live-application-acceptance.md)           | Bounded Forgejo rootful and rootless live application acceptance             |
| [0044](0044-bounded-paperless-document-processing-acceptance.md)      | Bounded Paperless document-processing live acceptance                        |

| [0045](0045-bounded-immich-media-processing-acceptance.md) | Bounded Immich CPU-only media-processing live acceptance |
| [0046](0046-bounded-podman-limitation-revalidation.md) | Same-run immutable Podman limitation revalidation and separate admission |
| [0047](0047-bounded-migration-readiness-tiers.md) | Offline, trusted-live, and exact-revision pre-release evidence gates |
| [0048](0048-bounded-observability-application-acceptance.md) | Bounded Prometheus, Loki, Grafana, and Alloy live acceptance |
| [0049](0049-bounded-supabase-application-acceptance.md) | Bounded eleven-service Supabase live application acceptance |
| [0050](0050-executable-post-migration-supabase-bootstrap.md) | Executable post-migration Supabase bootstrap ordering |
| [0051](0051-peer-network-supabase-readiness.md) | Peer-network Supabase readiness |
| [0052](0052-fresh-supabase-service-health-acceptance.md) | Fresh Supabase service-health acceptance |
| [0053](0053-connectable-postgrest-health-and-bounded-diagnostics.md) | Connectable PostgREST health and bounded diagnostics |
| [0054](0054-typed-podman-network-alias-promotion.md) | Explicit typed Podman network-alias promotion |
| [0055](0055-parallel-readiness-and-local-quality-feedback.md) | Parallel exact-SHA readiness and lightweight local quality feedback |
| [0056](0056-change-aware-development-validation.md) | Change-aware local and PR plans with a complete release override |
| [0057](0057-run-owned-podman-live-storage.md) | Exact run-owned outer Podman storage and fail-closed cleanup |
| [0058](0058-separate-sensitive-value-artifact-authorization.md) | Separate environment-value artifact authorization from Podman portability |
| [0059](0059-podman-cli-evidence-based-application-selection.md) | Evidence-based local Podman application selection and bounded chooser |
| [0060](0060-portable-podman-cli-import-policy.md) | Portable CLI reconstruction with separate source and target fidelity decisions |
| [0061](0061-compose-interpolation-input-authorization.md) | Compose interpolation implied by supplied values and explicit process fallback |
| [0062](0062-unambiguous-compose-cli-document-discovery.md) | Unambiguous current-directory Compose document discovery |
| [0063](0063-sole-quadlet-unit-application-identity.md) | Sole-unit Quadlet application identity and explicit names for document sets |
| [0066](0066-metadata-only-reviewed-pr-catalogue-admission.md) | Trusted reviewed-PR application diagnostics and metadata-only catalogue admission |
| [0067](0067-run-owned-host-archive-aliases.md) | Run-owned host archive aliases and unchanged nested fixture references |
| [0073](0073-compose-alias-sensitivity-and-export-refusal.md) | Scalar-specific Compose alias sensitivity and whole-candidate protected-alias export refusal |
| [0078](0078-trusted-docker-consumer-validation.md) | Proposed trusted exact-pair Docker volume-consumer diagnostic; production authorization pending |

## Superseded history

| ADR                                                         | Replaced decision                                                |
| ----------------------------------------------------------- | ---------------------------------------------------------------- |
| [0003](0003-explicit-runtime-observation-provenance.md)     | Runtime observation provenance                                   |
| [0005](0005-shared-runtime-observation-layer.md)            | Shared runtime observation layer                                 |
| [0006](0006-finite-podman-inspect-decoder.md)               | In-repository Podman inspection                                  |
| [0007](0007-finite-podman-relationship-expansion.md)        | In-repository Podman discovery                                   |
| [0008](0008-isolated-podman-runtime-conformance.md)         | In-repository Podman conformance                                 |
| [0009](0009-versioned-docker-inspection.md)                 | Docker inspection                                                |
| [0010](0010-isolated-docker-runtime-conformance.md)         | Docker conformance                                               |
| [0012](0012-explicit-runtime-lifecycle-resolution.md)       | Runtime lifecycle resolution                                     |
| [0014](0014-runtime-regular-health-observations.md)         | Runtime health observations                                      |
| [0015](0015-runtime-container-restart-policy.md)            | Runtime restart observations                                     |
| [0016](0016-runtime-metadata-label-reconstruction.md)       | Runtime label reconstruction                                     |
| [0017](0017-n-to-n-adapter-matrix.md)                       | Earlier adapter matrix                                           |
| [0023](0023-windows-local-time-zone-database.md)            | Native Windows time-zone database                                |
| [0030](0030-native-compose-same-format-canonicalization.md) | Same-format Compose shortcut                                     |
| [0036](0036-local-podman-cli-discovery-and-selectors.md)    | Mandatory Podman selector policy                                 |
| [0065](0065-trusted-reviewed-pr-application-validation.md)  | Byte-identical catalogue requirement for reviewed-PR diagnostics |
| [0097](0097-read-only-zero-age-delta-bootstrap.md)          | Two-repair bootstrap proof retired from new waiter revisions     |

## Status and changes

Records use `proposed`, `accepted`, `superseded`, or `rejected`. Add the next four-digit
record with context, decision, consequences, and alternatives. Never rewrite an accepted record to
hide a changed decision; add a record that explicitly supersedes it.
