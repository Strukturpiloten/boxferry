# Development environment

Clone BoxFerry and use VS Code's **Dev Containers: Reopen in Container** with
its Dev Containers extension configured for your existing Podman connection,
preferably rootless. Use **Dev Containers: Rebuild Container** after changing
container tools. Rebuilds use normal Podman storage and caches; no separate
qualification command, private graphroot or mandatory host sudo is required.

BoxFerry's Cargo dependencies use published Lens crates. For optional multi-repository
work, keep sibling checkouts beside `boxferry`, configure their mounts explicitly,
and open `boxferry-lenses.code-workspace`.
After mount changes, use **Dev Containers: Rebuild and Reopen in Container**;
window reload cannot add mounts.

## Build the CLI

Cargo uses its default workspace target directory:

```console
cargo build --release --locked --package boxferry
./target/release/boxferry --version
```

After toolchain updates use **Dev Containers: Rebuild Container**. Existing terminals
may need `unset CARGO_TARGET_DIR`; local validation targets must stay in this worktree.

## Shared development tools

The [locked Python project](../automation/pyproject.toml) owns uv, Ruff and ty.
Coordinate its selected automation revision with consumers. Renovate owns Dev Container
image version/digest pairs, features, Cargo tools and downloaded-tool inventory;
[development policy](dependency-policy.md) defines integrity and exceptions.
The [shared inventory](../automation/tool-artifacts.json) and
[installer](../scripts/install-file-tools.sh) supply file tools. Rebuild after upgrades.
Git uses the same inventory's official source archive and admitted complete-prefix
installer; `gh` uses the locked feature. Rebuild after source changes. See
[Git worktree compatibility](development/git-worktree-compatibility.md) for relative metadata
mounts, exact source/index checks and the explicit standalone-clone fallback.
The C build preserves HTTPS trust, COPYING and source provenance. It omits optional
Rust compatibility hashing, GUI, translations and generated documentation. Native image and VS Code acceptance remain
separate from complete local gates.

### Locked Markdown and formatting tools

The [shared formatter guide](development/shared-formatters.md) covers BoxFerry's installed
runner, fresh Lens acquisition, caller rules, image execution, tests and update ownership.

The [Kubernetes installer](../scripts/install-kubernetes-tools.sh) supplies pinned kind,
kubectl, Helm and Kustomize. Its trusted checksum refresher verifies official metadata
and both architectures, then updates only eligible Renovate candidates. Required
integrity checks read exact tested Git blobs; the complete local gate checks the working
tree. [Provisioning](https://github.com/Strukturpiloten/boxferry/issues/445) and
[ARM64 evidence](https://github.com/Strukturpiloten/boxferry/issues/446) remain separate.

## Rust components

`rust-toolchain.toml` selects Rust, Clippy, rustfmt and LLVM coverage tools. If needed:

```console
rustup component add llvm-tools-preview
bash .devcontainer/verify-tools.sh
```

## Dev Container feature updates

The [canonical locked generator](../automation/devcontainer/) uses
`npm ci --ignore-scripts`. Feature proposals remain held under
[#563](https://github.com/Strukturpiloten/boxferry/issues/563) until CI image/tool,
VS Code reopen/rebuild and restricted-App/ordinary-CI qualification succeeds.
Ordinary shared-tooling adoption enables no image updater or schedule.

## Local verification

Run the applicable [changed-file checks](testing.md#local-validation-before-a-pull-request) after
the final edit, before each commit, and before opening or updating an ordinary PR.
Documentation-only changes can be checked with file-format tools and Git alone.

For optional repository-wide cleanup, use the matching VS Code task or run:

```console
./scripts/format-lint.sh --fix
```

The command runs no tests. Clippy defaults to two jobs. Set `BOXFERRY_LINT_JOBS=1` to reduce
contention. Use `--check` to avoid source formatting.

To run the optional complete local check, use:

```console
./scripts/check-all.sh --check
```

For a complete run, preserve [API baseline evidence](decisions/0096-development-and-published-api-baselines.md)
and `target/api-baseline-local.json`. Follow the
[Podman-only runtime policy](decisions/0079-native-test-runtime-selection.md) when running local
container checks. [Rollout #549](https://github.com/Strukturpiloten/boxferry/issues/549) still
requires per-repository acceptance.

## CI image qualification

The shared producer builds held candidates and runs safe tools as the configured
non-root user on fresh GitHub-hosted Linux x64 and ARM64 runners. It uses the
reviewed explicit Docker or rootful Podman backend with standard runner storage,
checks the actual store's filesystem against its disk budget, and cleans only
its exact owned containers and image tag. Runner disposal handles residual caches.
BoxFerry's CI workspace probes retain all seven real checkout revisions; ordinary
local setup does not require those checkouts or add an image build to the local gate.
The caller requires both native lanes while seeding the independently approved prior policy,
then permits only trusted planned skips. Required CI checks the current tested candidate receipt.
The image retains its selected shared-tool metadata for non-root version checks; rebuild it after
changing the shared automation manifest. Updater schedules remain held pending native and App evidence.

Image/updater activation still requires actual per-owner native image evidence,
VS Code reopen/rebuild acceptance and restricted-App/ordinary-CI qualification under
[#563](https://github.com/Strukturpiloten/boxferry/issues/563). Source admission is
not that evidence. [#578](https://github.com/Strukturpiloten/boxferry/issues/578)
supersedes the earlier local private-store/PID controls. Historical failed stores remain untouched.

## Issue-to-PR contribution workflow

The architect assigns routine checks, including check-mode formatting and linting, to the
[check-only verifier](../AGENTS.md#check-only-verification). The verifier shares evidence with
the implementation worker and architect. The implementation worker owns fixes and requests
fresh checks after edits. The architect reviews the diff and evidence.
The integration worker verifies the exact content and checks before
committing or pushing and follows the repository's merge safeguards for authorized merges.
The fail-closed `Required CI` check must pass on the reviewed candidate before merge.

## GitHub authentication and agents

Use the persistent Dev Container `gh` volume and workspace authentication task. Keep tokens out
of issues, command arguments, and Git configuration. Start a trusted Codex session from the
checkout with the chosen architect model and reasoning. Reload after [`.codex/`](../.codex/)
changes so the session can discover the profiles. Verify roles and available slots before
dispatch. Shell-runner tests require Linux. Model configuration checks are platform-independent.
