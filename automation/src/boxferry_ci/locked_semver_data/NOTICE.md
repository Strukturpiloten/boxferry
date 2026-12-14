# Upstream attribution for the private comparator

The patch contains context from [cargo-semver-checks at revision 4297e8b](https://github.com/obi1kenobi/cargo-semver-checks/tree/4297e8b5f6306531375ba2ba332171e5792b4c38).
Upstream copyright 2022–present Predrag Gruevski and Project Contributors.
The upstream README determines the present date from the latest repository
commit and identifies the Project Contributors as its commit authors and
committers. Upstream offers Apache-2.0 or MIT. The upstream context here uses
the included [MIT permission text](upstream-MIT.txt). BoxFerry's authored
modifications remain under the project's MPL-2.0 terms.

BoxFerry #735 modifies development Git baseline handling, including the native
lock, graph and witness checks. The separate v2 delta alters the authenticated
upstream lock used to build the private tool. The input hashes and revision
are verified by the private builder. The upstream and dependency notices
remain with the private extracted files during the build.

Only the exact private per-run use described in [ADR 0105](../../../../docs/decisions/0105-private-locked-git-api-baseline.md)
is in scope. Keep compiled outputs, upstream extraction, registry and
advisory caches, and the patched binary out of distributed products,
artifacts, cache exports and releases.
