# Security assurance case

## Scope

Code Buster is an offline CLI that reads a repository, invokes Git with fixed argument vectors, stores a local content-addressed cache, optionally writes reports/baselines, and applies a small set of explicitly requested safe fixes. It does not send source code over the network or execute analyzed project code.

## Trust boundaries

| Boundary | Trust | Primary controls |
|---|---|---|
| Repository files → parser/rules | Untrusted | bounded file discovery, generated/binary filtering, no project-code execution, deterministic parsers |
| CLI arguments → filesystem/Git | Untrusted | option parsing, rejection of option-like Git refs, argument-vector subprocesses without a shell |
| Configuration → regex/globs | Semi-trusted | schema/type validation, known-key validation, constrained rule contracts |
| Cache/baseline → analysis | Semi-trusted | content/config/version cache keys, corrupt-cache rejection, stable fingerprints |
| Findings → file writes | Untrusted metadata | writes use configured local destinations; safe fixes only support known transformations |
| Build → installed artifact | Trusted release boundary | Cargo lockfile, RustSec audit, strict Clippy, CI on three operating systems, and release rehearsal |

## Threats and controls

### Command injection

Code Buster invokes Git through direct process argument arrays and never interpolates repository text into a shell command. Changed-base values beginning with `-` are rejected before Git invocation. Tests cover option-like refs.

### Hostile source text

Analysis never imports, compiles, evaluates, or executes project code. Language adapters operate on source text, bounded lexical indexes, and deterministic parsers. Generated, minified, vendored, and auxiliary sources are classified before normal production analysis. Rule implementations must avoid super-linear unbounded matching; repository-local benchmarks and focused pathological fixtures detect major regressions.

### Path traversal and symlinks

Discovery does not follow directory symlinks. `cb fix` and the default baseline
revalidate their destinations against the canonical repository root. Explicit
report and baseline output paths may point outside the root; their parent
directories are resolved before writing. These writes reject final symlinks and
other nonregular entries and replace the destination from a temporary file in
the same directory, rather than truncating an inode that may be shared by
hard links. These path checks are not a sandbox against concurrent filesystem
changes by another process.

### Regex denial of service

Built-in regexes are fixed by the application. User pattern rules are trusted repository policy, but malformed expressions are rejected. Real-repository performance ceilings and adversarial regex tests guard known expensive detector patterns. A future rule timeout should isolate user-provided regex execution.

### Cache poisoning

Cache keys include source hashes, effective configuration, command kind, tool cache version, and formatter configuration. Corrupt entries are ignored. Cache content is treated as local optimization, not executable data.

### Baseline suppression abuse

Baselines match finding fingerprints without altering discovery or rule execution.
Triage entries support a status, reason, owner, expiry, and recorded rule version.
Review baseline changes as policy changes; canonical finding messages contribute
to the existing fingerprint.

### Unsafe fixes

Fixes are opt-in, support dry-run previews, preserve multiline literal contents and line-ending state, and are limited to transformations with regression tests. Code Buster does not automatically apply arbitrary suggested patches.

### Secrets and telemetry

Code Buster has no LLM provider, telemetry exporter, or source upload path. It does not require API credentials. Reports may contain snippets and paths, so users must treat exported reports according to repository confidentiality.

## Fail-safe behavior

- Unknown commands, languages, formats, and invalid configuration fail explicitly.
- Reports distinguish an empty full scan from a complete Git-scoped scan with no selected source files.
- Generated and auxiliary code do not enter production quality by default.
- Corrupt caches are ignored rather than trusted.
- A failed Git scope emits a diagnostic and fails instead of producing an empty analysis report.
- `cb review --ci` saves partial reports for inspection but returns nonzero. The GitHub Action also rejects partial reports.
- The finding gate uses effective actionable mode, not severity. Advisories alone do not fail it.

## Automated verification

| Control | Verification |
|---|---|
| Static correctness | `cargo clippy --all-targets --all-features --locked -- -D warnings` |
| Regression suite | `cargo test --all-targets --all-features --locked` |
| Formatting | `cargo fmt --all -- --check` |
| Contract stability | CLI, configuration, rule-catalog, and report-schema tests |
| Dependency safety | RustSec audit in CI with a committed Cargo lockfile |
| Package contents | `cargo package --locked` and release rehearsal from a Git archive |
| Cross-platform compilation | GitHub Actions Linux, macOS, Windows matrix |
| Self-hosting | Code Buster production self-analysis with reviewed complexity findings and zero processing diagnostics |

## Open hardening work

1. Review the remaining write-capable commands and options separately, and consider directory-handle-based confinement for hostile concurrent filesystem changes.
2. Add bounded execution for project-provided regex rules.
3. Add explicit dependency-license policy alongside RustSec advisory checks.
4. Archive signed provenance alongside release artifacts and checksums.

## Security reporting

Do not disclose suspected vulnerabilities in public issues before maintainers have had an opportunity to assess them. Use the repository's private security-advisory channel when available and include the affected command, platform, minimal reproduction, and impact.
