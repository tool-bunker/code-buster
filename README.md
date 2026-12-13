<div align="center">
  <img src="assets/branding/code-buster.svg" width="240" alt="Code Buster app icon">
  <h1>Code Buster</h1>
  <p>Repository-aware static analysis for AI-assisted development.</p>
  <p>
    <a href="https://toolbunker.dev/codebuster/">Overview</a>
    ·
    <a href="https://toolbunker.dev/codebuster/docs/getting-started/installation">Install</a>
    ·
    <a href="https://toolbunker.dev/codebuster/docs/">Docs</a>
    ·
    <a href="CONTRIBUTING.md">Contribute</a>
  </p>
</div>

Code Buster gives developers and coding agents deterministic feedback about a
repository. It runs locally, does not upload source code, and does not call an
AI provider.

<p align="center">
  <img src="assets/media/code-buster-demo.gif" width="900" alt="Code Buster analyzing a repository">
</p>

## Install

On Apple Silicon macOS:

```sh
brew install tool-bunker/tap/code-buster
```

With Rust 1.88 or newer:

```sh
cargo install code-buster --locked
```

The [installation guide](https://toolbunker.dev/codebuster/docs/getting-started/installation)
also covers native macOS, Linux, and Windows installers.

## Run

From a repository root:

```sh
cb
```

Useful focused commands:

```sh
cb review --pr
cb quality --structure
cb duplication
cb graph
cb update
```

To focus on one rule, use its exact ID, for example
`cb review --only rust-dbg-macro --advisory`. Run `cb rules` to list built-in
IDs. An unknown ID exits with status 2 before writing a report.

Use `cb inspect src/main.rs` to see how CB classifies a source path.
If several `[classification]` patterns match, `generated` takes priority
over `production`, which takes priority over `test`.

Configuration is optional. Run `cb init` for a commented starter configuration,
or choose an opinionated profile such as `cb init rust`, `cb init bevy`,
`cb init python`, or `cb init typescript`.

To keep selected GitHub Actions checks blocking, declare their workflow
path and job ID in `code-buster.toml`. Use `step` to select an explicit step ID
instead of the whole job:

```toml
[[github_actions.must_pass]]
workflow = ".github/workflows/ci.yml"
job = "build"
step = "verify-artifacts"
```

`cb review --pr` reads these declarations from the merge base. It reports
an existing gate that changes from unset or `false` to literal `true` for
`continue-on-error`. New declarations take effect once they are on the
base branch. The rule does not evaluate expressions or inspect branch protection.

## What it finds

Code Buster combines file-level rules with repository-wide analysis:

- dependency cycles and architecture violations;
- production dependencies on test code;
- duplicated and unreachable code;
- complexity growth and maintenance hotspots;
- correctness, security, accessibility, and performance risks;
- repository structure and framework drift.

Findings include evidence and remediation guidance. They are review signals,
not proof that code is wrong.

## Where it fits

Code Buster complements compilers, type checkers, linters, tests, formatters,
and specialist security scanners. Use it for the repository-level and
cross-file context those tools often do not cover.

It supports Rust, JavaScript, TypeScript, Python, Dart, Java, C#, C and C++,
Go, Shell, and other languages. See the
[language matrix](https://toolbunker.dev/codebuster/docs/reference/languages)
for current coverage.

## Upgrading

Pin the engine version in CI. Before upgrading a blocking check, compare
`cb review --advisory --format json` on the same revision with both versions.
Check `cb baseline stats` before updating an existing baseline. Each active
ledger entry counts once, even when it has both a fingerprint and a message.

Starting with 1.0.0, you can preview the migration of 0.16.0
complexity and JSX fingerprints on the same source revision. Use the same
analysis configuration as the original scan and a new output file.

```sh
cb baseline migrate --baseline .code-buster-baseline --output proposed.json
cb baseline stats --output proposed.json
git diff --no-index .code-buster-baseline proposed.json
```

Review each change before adopting the proposed ledger, especially increased
complexity scores and HTML sinks. The command keeps unresolved rows and
never replaces an existing file. Normal scans continue to use exact matches.
See the [migration criteria](docs/rc1-validation.md#reviewing-the-rc2-migration).

See the [changelog](CHANGELOG.md) for changes to findings and the
[1.x compatibility policy](CONTRIBUTING.md#compatibility-policy-for-1x)
for the CLI, configuration, reports and GitHub Action.

## Documentation

- [Quickstart](https://toolbunker.dev/codebuster/docs/getting-started/quickstart)
- [Commands](https://toolbunker.dev/codebuster/docs/reference/commands)
- [Configuration](https://toolbunker.dev/codebuster/docs/guides/configuration)
- [Reports](https://toolbunker.dev/codebuster/docs/reference/reports)
- [Integrations](https://toolbunker.dev/codebuster/docs/guides/integrations)

## GitHub Action

The repository's root `action.yml` provides review summaries and JSON/SARIF
artifacts. See [Action usage](action/README.md) for inputs, finding gates, and
permissions. The Action is available from `v0.15.0`; pin a release tag or
immutable commit for CI.

## Development

```sh
cargo build --release --locked
./target/release/cb version
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) for project structure, verification,
and release instructions.
