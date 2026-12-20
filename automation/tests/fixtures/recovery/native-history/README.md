# Historical retry policy fixtures

The BoxFerry dependency-eligibility workflow `406525455` published the observation-only checkpoint at [50590256585/1](https://github.com/Strukturpiloten/boxferry/actions/runs/50590256585), ordinal 1769, on signed caller `976404efc183bcc4bf43c029d8a7d2af2412b058` with reader `ef1554bedf673b56e395b88a4876c0437cf9d0d6`. Artifact `17351736320` has ZIP SHA-256 `09aa52a763515de4cf3d996e2e4f83c47c844f43746d7aea893ad5f581ad3b32`. The fragment embeds the exact decoded `eligibility-state.json` member with SHA-256 `7b6f78d46f4867ac19ba71e6b53f38b80759fff5d6360291d982f3e536312be6`. The fragment and issuer assessments retain all 90 history rows, including unresolved scopes and protected denials. Their literal bytes are pinned in [SOURCE.SHA256SUMS](SOURCE.SHA256SUMS).

The same workflow's [49848205612/1](https://github.com/Strukturpiloten/boxferry/actions/runs/49848205612), ordinal 1528, used caller `27be1fa6d3a4a37acc1557cec100f0d6dd8980a5` and reader `a2b0a4b79ef890076a7868a3eca30ed2cf5d7dff`. The two JSON views reproduce all 18 fields used by the stock publisher comparator. They are public projections of the workflow run and exact first-attempt API responses. The assessment records the original response and assessment digests in `provenance`. The public assessment's canonical digest is `cadb6e0e5cf3db58417900244a5110e7ce9b6fd6434558a26f91097335488bbe`.

| Provider field | Run response           | Exact attempt response |
| -------------- | ---------------------- | ---------------------- |
| `created_at`   | `2026-12-16T16:36:27Z` | `2026-12-16T16:36:28Z` |
| `updated_at`   | `2026-12-16T16:38:26Z` | `2026-12-16T16:38:27Z` |

Both responses report `run_started_at` as `2026-12-16T16:36:27Z`. The comparator still refuses the publisher. The source assessment only excludes retry preparation, failed-jobs sending and rebase-label effects for this exact source and attempt. The unresolved chronology and downstream ref denial remain. The assessment provides no receipt or archive authority. Tests that require approval use separately modeled records.
