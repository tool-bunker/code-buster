# Contributing to Code Buster

Contributions should keep rule behavior precise, deterministic, and easy to review.

AI-assisted contributions are welcome. You are responsible for the changes you
submit: review the diff, explain why the change is needed, and verify it before
opening a pull request.

## Development setup

Code Buster requires Rust 1.88 or newer.

```sh
cargo build --locked
cargo run -- version
```

## Project layout

- File roles and scope overrides: `src/engine/discovery/classification.rs`
- Rule pack scheduling and shared resources: `src/engine/execution_plan.rs`
- Finding order and duplicate handling: `src/engine/finding_order.rs`
- Language analyzers: `src/languages/<language>/`
- Repository-wide analyzers: `src/rules/`
- Auto-discovered execution packs: `src/rule_packs/`
- Canonical rule definitions: `rules/catalog/<language>/<rule-id>.json`
- CLI argument contract: `src/app/cli.rs` (`clap` declarations)
- CLI validation and option conversion: `src/app/cli/validation.rs` and `src/app/cli/options.rs`
- Pull request base resolution: `src/app/cli/revisions.rs`
- CLI routing and exit codes: `src/app/dispatch.rs` and `src/app/mod.rs`
- CLI command implementations: `src/app/commands/`
- Integration tests: `tests/`
- GitHub Action: root `action.yml`, implementation and Node tests under `action/`

For C#, Java, Python, Rust and TypeScript, start in
`src/languages/<language>/rules.rs` to see the scan order and shared per-file
state. Put detectors in the relevant
module under `rules/` and point each catalog entry at the file that emits its
rule ID. Keep cross-family tests in `rules/tests.rs` and focused cases under
`rules/tests/` or beside the detector. Cross-language clean code checks follow the
same layout in `src/rules/clean_code.rs` and `src/rules/clean_code/`.

Rust's `regex_contracts/` modules share one parsed source and binding index.
Keep local checks for guarded panic calls in `panic_guards/`. For dependency
edges, start in `src/graph/dependency.rs` and follow the language resolver in
`dependency/`. For duplicate detection, `src/rules/duplication.rs` matches
windows and selects spans. The modules under `duplication/` handle source
normalization, exclusions and repeated conditions.

The default advisory limits are 2,000 physical lines per file and 200 per
function. See [size and dependency advisories](README.md#size-and-dependency-advisories)
for overrides and the evidence required by `dependency-hotspot`.

The repository's own `code-buster.toml` checks dependencies between the app,
reporting, engine, graph and model layers. Keep shared scan data in
`src/model/analysis.rs` so graph construction can consume it without calling
discovery. The app owns command dispatch and output selection. Cache keys
belong to the engine, and reporting owns file output.

Run `target/release/cb review --no-cache --all-findings --advisory` after
building the release binary. This includes the GitHub Action and release
tools. Use `--include-tests` separately since compatibility fixtures contain
deliberate findings. Review imports through aliases manually when changing
layer boundaries, since the Rust graph cannot resolve every re-export.

`build.rs` discovers every JSON file below `rules/catalog/` and every Rust file below `src/rule_packs/`. It validates and sorts both registries before generating build artifacts under `target/`; never edit those artifacts.

Declare new options once on `ParsedArguments`; do not add a parallel argument
scanner. A bare `cb` invocation is `summary`: it reports actionable findings
in detail and summarizes count-mode advisory findings unless `--advisory` or
`--all-findings` is supplied. The default text report keeps scope and stage
timings behind `--verbose`; machine-readable report contracts are unchanged.

`src/app/commands/summary.rs` coordinates the shared analysis pipeline.
In `summary/`, `preparation.rs` keeps the selected report scope separate
from the full project used for changed-file analysis. Discovery builds both
inventories in one walk, keeping coverage, diagnostics and language detection
specific to each scope. Only the full project can infer test-only data from
references. `metadata.rs` collects
auxiliary and base-revision inputs. `execution.rs` reuses the engine's graph
and findings caches and runs rules on a findings miss. `report.rs` imports
SARIF, filters the review scope and applies finding controls on every run,
including cache hits.

Shared summary analysis uses the delayed progress renderer in
`src/reporting/progress.rs`. Progress is written to stderr only after 180 ms and
is cleared before the final report. It is disabled for redirected streams,
machine formats, `--ci`, `--output`, `CI`, `NO_COLOR`, and `TERM=dumb`.
Human-readable reports use ANSI color only when stdout is interactive.

Command handlers return `CommandResult`. Use `Outcome::for_issues` for
`--fail-on-issues` and return `CliError` for diagnostics. The app writes the
diagnostic once and selects the exit code. Use `CliError::WithUsage` when an
argument error needs the short usage hint. Help and shell completions share
the command names in `src/app/cli/help.rs`.

Report-producing commands share `src/reporting/report.rs::write_report`: `--output`
selects a file-only sink, preserves the renderer's bytes and final newline, and
leaves stdout empty. Relative report paths resolve from the invocation directory,
not `--root`; the parent directory must already exist. Save and flush the report
before deciding finding or quality-gate exit status, and propagate write errors
through the normal stderr/error exit path. This applies to summary/review (including
plan/actions), quality views, duplication, dead, graph, inspect views, rules, doctor,
and `config --files`. Baseline ledger paths, fix/init mutations, configuration
inspection/migration, completions, and updater output have separate contracts.

Human-only finding wording belongs in `src/reporting/finding_message.rs`, shared
by terminal and Markdown reports. Keep canonical finding messages unchanged
unless intentionally changing the machine contract: they participate in finding
identity and persistent controls. Recognize the emitter's message shape before
reformatting it; unfamiliar or imported messages must retain their original
information. Supporting evidence belongs behind `--verbose`, not in the headline.

`dead-export` and `re-export` are command-scoped rules: `cb dead` invokes `src/graph/export_analysis.rs`. They must not run in the default summary pack because explicit dead-code analysis can be substantially noisier than the default review surface.

## GitHub Action

The root metadata runs `action/index.mjs` on Node.js 24, without npm runtime
dependencies. The optional engine version defaults to this checkout's literal
Cargo package version; an explicit `executable` uses that native binary instead.
The Action shares Code Buster release tags and has no separate version series.

From the repository root:

```sh
npm --prefix action run check
npm --prefix action test
```

Native CI calls `uses: ./` with each just-built executable. Action download
smokes explicitly select an already published engine, so source verification
never needs the next release's artifacts before publication. See
[`action/README.md`](action/README.md) for behavior and permissions.

## Rule development

See the [rule development guide](docs/rule-development.md) for catalog entries,
execution packs, language support, precision tests and performance invariants.
Start with a failing example and a plausible safe counterpart.

## Verification

Run the narrowest affected test while developing. Before committing:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --all-features --locked
cargo package --allow-dirty --locked
cargo build --release --locked
./target/release/cb version
./target/release/cb summary --advisory --no-cache --format json
python3 -B tool/check_self.py target/release/cb
```

For a disk-constrained local test run, omit debug symbols and incremental
build state for that invocation. Recompiling changed crates can take longer.
This leaves the release profile and existing build artifacts alone.

```sh
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test --all-targets --all-features --locked
```

The self-check runs uncached review, summary, dead code, duplication and
structure scans. Each must finish with files analyzed and zero findings,
including advisories. It also runs review and dead code with tests included.
Only the test-inclusive review expects findings. Three compatibility fixture
findings must match by rule, path, line and mode. Inspect any change to those
fixtures before updating the expectations in `tool/check_self.py`.
Native CI reuses the Action's review JSON and uploads the additional reports
in the same artifact.

Executable-path fixtures should hard-link the Cargo-built binary rather than copy
it immediately before execution. Create their temporary directory beside the
binary so the link stays on the same filesystem. This avoids Linux `ETXTBSY`
failures during parallel process launches without retries or test serialization.

For performance-sensitive changes, run `cb summary --profile` on the affected
real repository and compare the slowest rule packs and shared analysis stages.
The profiler bypasses analysis caches automatically. Verify exact finding
parity unless behavior intentionally changed.

### Performance and report contracts

Run `python3 tool/benchmark.py . --runs 5` after building the release binary.
For comparisons, pass the same checkout and use `--binary` to select each
executable. Each pair starts with a new analysis cache and reuses it once.
This measures CLI wall time including startup and JSON serialization. The OS
file cache stays intact. The benchmark checks both cache hits and finding
parity and reports the peak child RSS on macOS and Linux. Compare medians on
the same idle host. Linux CI saves the samples as a workflow artifact.

The [JSON schemas](schemas/) describe emitted summary and review reports,
verbose source metrics and freshly generated ledgers. In an isolated Python
environment, install `jsonschema==4.23.0` and run
`python3 tool/check_contracts.py target/release/cb`. Additional positional
arguments can be paths to saved JSON reports. References resolve locally.
The check also compares NDJSON records with JSON and verifies the old ledger.
The CLI suite checks all 600 IDs in the 0.16.0 default catalog.

## Compatibility policy for 1.x

The following are stable within the 1.x series:

- Documented command and option names, config keys and their meanings, and
  exit-status semantics. New commands, options, and config keys may be added.
- Documented machine-report schemas and field semantics, including JSON and
  NDJSON schema 3, source metrics schema 1, and the run manifest. Consumers
  should tolerate additive fields and reject unsupported schema versions.
- Existing rule IDs, their use in configuration and suppressions, and the
  ledger schema used by `cb baseline`. Preserve the fingerprint of the same
  finding at the same path, or provide an explicit, reviewed migration.
  Canonical finding messages currently form part of that identity; change
  display-only wording in the formatter instead.
- Documented GitHub Action input and output contracts, and the exported
  `code_buster::run` Rust entry point. Analyzer internals are not a library API.

Finding counts, evidence locations, and human-readable output can change as
detection improves. Explain material changes to default actionable results in
release notes. Local analysis caches are disposable and may be invalidated.

The [0.16.0 fixture](tests/fixtures/compatibility/v0.16.0) preserves the
configuration from `cb init` and the ledger from `cb baseline` on its Dart
source. Keep these files unchanged when testing a new engine. Run
`cargo test --locked --test cli baseline_upgrades` to check suppression,
statistics and fingerprints. Add a separate directory for each new reference
version.

Before each 1.x release, review the upgrade notes. Verify the Action, supported native
installation paths, and downstream report consumers against the exact release
artifacts before claiming compatibility.

## Preparing a release

Add user-visible changes under `## Unreleased`, then prepare the Cargo package
version, lockfile, same-repository integration Action tag, and changelog heading together:

```sh
./tool/prepare-release.sh 1.0.0
```

Before pushing, repeat verification with the toolchain pinned in
`.github/workflows/release.yml`, currently Rust 1.88.0. Use `cargo +1.88.0`
for the Clippy, test, build, and package commands above; a clean run on a newer
local toolchain does not guarantee that the release toolchain accepts the code.

The script requires Python 3 and is idempotent for an already-prepared version.
It does not create a tag, push commits, or publish a release. Run the
verification commands above, commit the prepared sources, and dispatch the
release workflow from `main`. The workflow builds and smokes every native
artifact before publishing the crate through crates.io Trusted Publishing, then
publishes the GitHub release.

### Recovering an interrupted release

If the crate was published and only the GitHub release failed, retry the failed
job in the original run first. To start a new run at the same commit, dispatch
the workflow from `main` with the original version and enable **resume**.
The workflow checks the tag, rebuilds the package with the pinned toolchain,
and compares it byte for byte with the published crate. A missing archive,
different commit or content mismatch stops recovery. Leave **resume** off for
normal publication.

Release candidates appear as GitHub prereleases. The workflow still publishes
their versioned crates. Include the changes from the candidate in the final
release notes when preparing the stable version.
