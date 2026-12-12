# Code Buster 1.0 upgrade rehearsal

This local rehearsal compared Homebrew 0.16.0 with a temporary 1.0.0-rc.1
build on Apple Silicon. The candidate used Rust 1.88 and the release lockfile.
Neither the candidate nor these figures represent a published release.

## External repositories

Both executables ran `cb review --no-cache --advisory --all-findings --format json`.
The two scans of each checkout reported identical source hashes, complete
manifests and valid schema 3 JSON. Counts are review signals. The comparison
does not measure recall or establish that every finding is correct.

| Checkout | Revision | Files | Actionable 0.16 → RC | Advisory 0.16 → RC |
| --- | --- | ---: | ---: | ---: |
| bevyengine/bevy | 41a1282 | 1,326 | 1,368 → 1,385 | 806 → 806 |
| django/django | d430084 | 1,122 | 88 → 88 | 584 → 783 |
| fatedier/frp | a2c975e | 267 | 5 → 5 | 166 → 166 |
| halo-dev/halo | f2bacb1 | 1,538 | 22 → 23 | 307 → 307 |
| jellyfin/jellyfin | 0503e92 | 1,905 | 374 → 374 | 894 → 894 |
| microsoft/markitdown | ed17895 | 55 | 10 → 10 | 70 → 86 |
| modelcontextprotocol/servers | c799c85 | 130 | 0 → 0 | 101 → 112 |
| nvm-sh/nvm | 74544c1 | 7 | 3 → 9 | 24 → 24 |

The additional 24 actionable findings comprise 17 Rust transmute calls,
five workflow script downloads, one workflow permissions finding and one
JavaScript hashing hotspot. All 226 additional advisories were from
`complex-function`. Teams with advisory budgets should review the difference
on their own checkout before changing the budget.

The initial scan misclassified a Vue Router composable as a React hook.
After the file-level evidence change, the repeated scan removed that finding.
The remaining hashing hotspot uses MD5 for a build asset filename. Its
non-security purpose is visible at a separate call site, outside the rule's
same-line exclusions. Treat it as a triage example when evaluating CI gates.

## Local performance

Each cell shows 0.16.0 → candidate. Times are medians of three CLI scans
per cache state. Peak resident memory is the maximum across the runs.
Each scan pair produced identical findings for its engine and checkout.
The small timing differences on this machine are within a few milliseconds
on warm scans. These samples do not establish a performance guarantee.

| Repository | Empty cache (ms) | Warm cache (ms) | Peak RSS (MiB) |
| --- | ---: | ---: | ---: |
| Code Buster | 1843.9 → 1841.7 | 588.0 → 587.1 | 122.4 → 122.9 |
| Django | 1527.0 → 1516.7 | 331.1 → 331.7 | 186.5 → 184.4 |
| Bevy | 5882.1 → 5861.3 | 836.0 → 838.3 | 383.0 → 390.6 |

## Scope of verification

The macOS build ran natively. Local Rust checks also targeted
`x86_64-unknown-linux-gnu` and `x86_64-pc-windows-msvc` using the installed
stable toolchain. These checks cover compilation only. Confirm the hosted
matrix and the extracted archives before publishing. See the
[verification instructions](../CONTRIBUTING.md#performance-and-report-contracts)
for the benchmark and report checks.
