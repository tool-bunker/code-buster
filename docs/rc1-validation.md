# Code Buster RC1 stabilization report

**Recommendation: ship a second candidate before 1.0.0.** The published
1.0.0-rc.1 and 0.16.0 binaries both crashed on a Lua dependency graph.
The local patch completed the same checkout and removed three high-confidence
React false positives. The published tag remains unchanged.

[Per-repository revisions, counts and median timings](rc1-corpus.csv)

## Results

The corpus includes 64 public repositories across 17 detected language
categories. The published binaries completed the same 63 projects, with
identical source hashes, file counts and line counts for each comparison.

| Measure on the 63 common projects | 0.16.0 | Published RC1 | Local patch |
| --- | ---: | ---: | ---: |
| Selected files | 6,986 | 6,986 | 6,986 |
| Code lines | 1,315,030 | 1,315,030 | 1,315,030 |
| Actionable | 1,116 | 1,123 | 1,120 |
| Advisory | 33,127 | 32,652 | 32,652 |

The patched build also reviewed the 59 Lua files and 14,404 code lines in
`nvim-telescope/telescope.nvim`. Its 17 actionable and 116 advisory results
are excluded from the comparison above. The CSV uses local scope for that
one row and leaves unavailable published results blank.

## Findings worth reviewing

- **Lua crash.** Masking a multibyte character in a comment or string with
  one space shortened the source. Reading a subsequent import at the
  original byte offset could panic or misclassify it. The patch preserves
  byte lengths and verifies that a deferred import remains reachable
  without becoming a load-time cycle edge.
- **JSX framework attribution.** Two mapped option lists in TanStack Query
  were SolidJS components. The React key check now uses explicit SolidJS
  imports as contrary evidence when a static React import is absent.
  Compiler-only runtime selection remains unresolved.
- **Conditional hooks.** React Hook Form's destructured `formState` property
  matched the prefix `for`. The check now requires an actual control header.
- **Retained review signals.** The added findings include a workflow write
  permission, process environment mutation, invalid skill YAML, a TLS
  configuration and a C command call. These constructs were present.
  Whether each needs a change depends on its context.
- **Advisory precision.** The Nim `nim-prefer-let` heuristic can miss
  mutation through output parameters, including calls to `parseUntil`
  and `normalizePathEnd`. Review these before changing declarations.
  Pico CSS alone produced 20,661 advisories across its stylesheets,
  so aggregate counts are sensitive to source composition.

No other project changed its finding evidence between RC1 and the local
patch on the common set. Manual review covered actionable differences
and selected advisories. This sample cannot establish overall precision,
recall or stability on other platforms.

## Baseline migration

For each common project, generate a fresh 0.16.0 ledger, run RC1
`baseline stats`, then repeat RC1 review with that ledger. All 36,149 active
rows were accounted for. RC1 matched 33,966 and reported 2,183 stale across
18 projects. The remaining review findings agreed with the unsuppressed
report after filtering by the old fingerprints. No matched finding leaked
through. Multiple ledger rows can share a fingerprint.

| Stale entries | Explanation |
| ---: | --- |
| 1,906 | Nim `unused-generic-parameter` entries appeared only in the old baseline, outside its normal review output. |
| 181 | Complexity findings changed or disappeared. 167 had a finding at the same path and line with updated measurements. |
| 90 | Nim return, binding and constant advice changed. |
| 2 | One static HTML literal stopped triggering. One JSX sink at the same location acquired a different message and fingerprint. |
| 4 | Three regex findings and one Wren print finding disappeared. |

**Upgrade caution.** The ledger format remains readable, but a finding can
resurface when its canonical message changes. Keep the original ledger,
run `cb baseline stats` and review resurfacing items before pruning or
regenerating. Check the JSX message change and the measurement-dependent
complexity identities before finalizing the 1.x fingerprint contract.
No old decisions were automatically transferred to changed identities.

## Reviewing the RC2 migration

RC2 reproduced the patched findings and metrics on all 64 checkouts with
cold and warm caches. On the 63 checkouts where 0.16.0 could generate a
ledger, RC2 proposed 167 complexity updates and one JSX update. It left
2,015 stale entries for review. Each original ledger remained byte-for-byte
unchanged. For each proposed ledger, the remaining findings matched the
unfiltered results after removing exactly the accepted fingerprints.

Use RC2 on the source revision and configuration that produced your 0.16.0
ledger. Choose a new output path. The command refuses to overwrite a file.

```sh
cb baseline migrate --baseline old.json --output proposed.json --no-cache
diff -u old.json proposed.json
cb baseline stats --output proposed.json --no-cache
cb review --baseline proposed.json --no-cache
```

Only active schema 2 decisions with an unambiguous match at the same path,
line and rule are eligible. RC2 recognizes changes to numeric scores for
the same named function (`complex-function` version 15) and the specific
change from the generic HTML sink message to the JSX warning
(`ts-inner-html` version 7). It leaves moved, duplicate, expired and
unmatched entries alone. Each changed entry retains its source fingerprint
and records the previous fingerprint, message and rule version in history.

Check each proposed change before adopting the copy. A matching name and
line cannot establish that the code is unchanged. Reassess higher complexity
scores and verify how the JSX input is sanitized. Keep the original ledger
if you need to revisit a decision. Regular reviews still use exact fingerprints.

## Method and performance

Use the CSV revisions in separate clean checkouts. On Apple Silicon macOS,
compare the Homebrew 0.16.0 executable and the checksum-verified GitHub
macOS RC1 archive from commit `8ea7256cb9ed4461f2cc3fb0fe0b0551deebb259`.
The local verification build used Rust 1.88 in release mode with the same
package version plus the unreleased changes. No third-party project was
built or executed.

```sh
cb review --root "$checkout" --format json --all-findings --verbose --advisory --cache-dir "$cache"
cb baseline --root "$checkout" --no-cache --output "$ledger"
cb baseline stats --root "$checkout" --no-cache --output "$ledger"
cb review --root "$checkout" --format json --all-findings --verbose --advisory --no-cache --baseline "$ledger"
```

For each published binary, measure three pairs of consecutive reviews,
alternating which binary runs first. Give each pair its own empty analysis
cache. Keep the OS file cache intact. Measure CLI wall time including startup
and JSON serialization. Confirm both graph and finding cache hits on the second
run and compare scope, counts, metrics and detailed findings across runs.
Check report and ledger schemas. For the local patch, run one cold and warm
pair per checkout to check correctness separately from timing.

The median per-project change was +0.3% for both cold and warm scans.
Two cold medians exceeded the 10% investigation threshold. In 11 fresh
pairs each, `sharkdp/bat` went from 274.0 to 257.9 ms and `wg/wrk` from
119.4 to 121.4 ms. Neither slowdown reproduced above 10%. The CSV retains
the original three-pair medians. These timings describe one host.
