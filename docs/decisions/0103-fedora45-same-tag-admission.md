# ADR 0103: Fedora 45 same-tag test image admission

- Status: Accepted with producer qualification and consumer adoption pending
- Date: 2026-12-15
- Related: [BoxFerry #743](https://github.com/Strukturpiloten/boxferry/issues/743),
  [PodmanLens #208](https://github.com/Strukturpiloten/podman-lens/issues/208)

## Context

Fedora supplies software patches through new digests of the Fedora 45 test image.
The registry lacks a reliable publication timestamp for the pin. The previous
policy recorded a fresh 72-hour observation hold for each new digest. PodmanLens
separately qualifies the tested image through native rootful and rootless execution.

## Decision

In ordinary PR and protected merge-group eligibility, waive the 72-hour hold
for an isolated replacement of the SHA-256 digest on `PODMAN_NATIVE_BASE_IMAGE`
in `Strukturpiloten/podman-lens`'s `scripts/native-runtime-pins.sh`.
The registry and tag remain `registry.fedoraproject.org/fedora:45`. Both declarations
must pass the existing inert parser. The trusted evaluator verifies the exact
base and tested Git trees, the unchanged regular file mode and every byte
outside the digest. Missing proof, a new declaration, another file or a companion
edit leaves normal eligibility in force. The rule is independent of author and
the first-party package exemption. Historical recovery retains normal age policy.

Each qualifying evaluation fetches the exact registry index by digest, verifies
its SHA-256, schema and descriptor identities, and requires one Linux amd64
manifest. It then reads the canonical `45` tag and hashes the returned index
body against the same digest. This proof runs on first-seen ledger hits too.
A mismatch, wrong architecture or unavailable registry proof blocks eligibility.
The receipt records the verified tag and digest, exact candidate/base identities
and first-seen timestamp. When the rule waives an otherwise active hold, the
result records `age_policy: podman-fedora-45-digest-only`. Existing acquisition
and observation limits, history and effect fences remain in force.

Normal protected automerge is approved for the exact change after coherent
consumer adoption. Required CI retains the [PodmanLens native gate](0092-shared-development-automation.md#conditional-podmanlens-native-qualification)
for the exact tested candidate, including rootful and rootless runs, architecture,
provenance and cleanup. Ordinary audit, aggregate and queue checks still apply.
The historical [PodmanLens #184](https://github.com/Strukturpiloten/podman-lens/pull/184)
hold and CI results retain their original authority.

## Adoption

Qualify and publish the producer through its normal protected workflow. Advance
the consumer's matched immutable references in separate protected adoption,
retaining its native policy. Verify the installed authority before evaluating
a fresh isolated digest proposal. A PR that changes the reader pins along with
the digest keeps the normal hold. Producer and consumer evidence each bind
the exact candidate and base.
