# Changelog

## Unreleased

- Python file encoding checks now evaluate each open call separately,
  recognize direct binary-mode guards and skip immediate close probes.
- Java XML checks recognize final factory fields configured in a single
  constructor before use. Incomplete settings and later changes still warn.

- JavaScript and TypeScript secret checks ignore HTML attributes inside
  nested templates. TypeScript also skips labels assigned to a typed
  formatting token used only as a formatter argument.

- AI execution checks now follow a simple model return through a named
  Python, JavaScript or TypeScript import, including aliases. Findings show
  the provider and caller even when only the provider changed.

- JSX HTML checks follow complete DOMPurify results through default imports
  and exports, including simple synchronous wrappers and re-exports. They
  also recognize fixed multiline strings assigned to local constants.
  Raw fallbacks and dynamic interpolations still need review.

## 1.3.0

- Prompt construction checks in Python, JavaScript, and TypeScript now
  follow multiline expressions and show evidence through the input line.
  They distinguish executable input from literal placeholders, comments,
  and separate statements. JavaScript and TypeScript prompt override checks
  ignore comments and regular expressions.

- `ai-model-output-to-execution` now checks command arguments across lines
  and ignores references in comments, plain strings, and separate statements
  in Python, JavaScript, TypeScript, Dart, and Java. It also tracks direct
  reassignments so a fixed replacement can stop a finding and a later
  model call gets its own source location. When a command uses a direct
  copy of the output, the finding includes the copy in its code flow.
  The 12-line search window starts at the original assignment.

- Exact duplication checks skip unique windows before comparing repeated
  blocks. Comment checks reuse counts for unchanged files and recompute
  the repository median after edits.

- Cached reviews reuse clean results for unchanged files in the generic,
  Rust, complexity, clean-code, local dead-code, regex, and AI security
  packs. Cross-file checks still run after edits.

- Focused generic and YAGNI reviews skip unrelated checks. Changed reviews
  skip unchanged files for the seven file-local generic checks. Rust generic
  checks reuse masked source while retaining cross-file call evidence.

- Focused clean-code and Rust reviews skip unrelated checks. Selecting
  `large-file` or `goto-statement` skips function extraction. Rust performance
  and complexity checks reuse the same masked source for each function.
- Changed reviews check the function body as well as the declaration
  for `complex-function` and `changed-complexity-regression`. The report
  includes the function’s end line.
- Changed-line reviews catch files that cross the configured size limit
  when lines are added away from the top of the file.
- Reviews show an edited duplicate block, repeated condition or C# `goto`
  statement even when the first occurrence is outside the diff. Each
  group still produces one finding.

## 1.2.1

- Dart logging, process and path checks distinguish actual argument values
  from comments, raw strings, escaped dollar signs and literal examples.
  They still check both simple and braced string interpolation.
- Dart SQL checks skip bound parameter values and direct callbacks passed to
  methods such as `execute`. They still flag dynamic SQL in query text and
  named fragments such as `where` and `orderBy`.
- Shell reviews skip fixed optional flags such as `${verbose:+--verbose}`
  under ordinary word splitting. A standalone `# shellcheck disable=SC2086`
  applies to the next simple command. Later unsafe expansions and recursive
  deletion checks remain eligible for review.
- JavaScript and TypeScript reviews reuse assignment and declaration
  lookups in files with repeated JSON parsing or JSX HTML insertion.
- JSX HTML reviews follow complete DOMPurify results through simple
  synchronous helper chains, named imports and re-exports, local constants
  and React `useMemo` callbacks. Raw fallbacks and concatenations remain reportable.
- JSX HTML checks preserve source positions after non-ASCII text and
  recognize fixed HTML fields in simple lists of literal records.
- JavaScript and TypeScript reviews explain why JSON decoding can throw
  before an enclosing `parse` or `safeParse` call. Storage advice skips
  direct returns through recognized Zod schemas in a simple try/catch.
  It also recognizes manual checks on scalar values, every array item
  and individual fields returned from an object.
- Python dependency paths follow absolute imports into `src` packages and
  re-exports through `__init__.py`. CB leaves duplicate workspace package
  names unresolved when the importer has no matching local package.
- TypeScript reviews distinguish explicit `any` aliases from import renames
  and calls to functions named `any`. Non-null checks cover conditions,
  callbacks, indexed access and line endings. They skip simple early-return
  guards, immediate reads of checked values and bounded reads from
  string parameters. They also recognize direct lookups after matching
  membership checks on typed maps with non-null values.
  They distinguish TSX prose and template text from
  executable expressions.
- JavaScript and TypeScript loop reviews recognize fixed-size batches joined
  with `Promise.all` or `Promise.allSettled` over a named `chunk` import.
  Other awaits in the same loop remain eligible for review.
- JSON parsing advice distinguishes the built-in parser from similarly named
  methods and checks recovery across multiple calls on one line. CB reuses
  the file's masked source when checking try/catch blocks.
- Storage advice follows direct `localStorage` input across lines. Verbose
  and JSON reports explain when a parse reads storage or a loop waits for
  a group of promises.

## 1.2.0

### Reviewing unused exports

- Run `cb dead --only dead-export --verbose` to see why CB flagged a
  symbol and which uses it may have missed. JSON reports include the same
  explanation in `why`. Findings on package entry points also identify the
  import path and link the owning manifest.
- In private JavaScript and TypeScript packages, CB follows literal
  namespace reads through simple `const` aliases and relative `export *`
  chains. Declaring the same unused name in two modules no longer hides it.
- CB recognizes named imports from excluded JS/TS tests. Automatic
  language selection also checks Astro scripts and frontmatter and leading
  named imports in MDX. These references do not increase production file
  or line counts.
- CB recognizes Next.js, React Router, TanStack Router and TanStack Start
  entry points in the owning package. It follows Drizzle schema registration
  through namespace imports and re-exports while checking unrelated helpers.
- CB skips generated Supabase types when a package script writes directly
  to a literal TypeScript path. Runtime exports in that file remain eligible.

### TypeScript workspaces

- CB follows explicit workspace dependencies through exact package exports,
  wildcard subpaths and conditional exports with one runtime target.
  It respects blocked subpaths.
- When `rootDir` and `outDir` identify one selected source, CB traces
  compiled exports and relative re-exports back to TypeScript. The
  finding links the relevant `tsconfig.json`.
- Import resolution supports exact and prefix aliases. CB follows
  repository-local `extends` chains and arrays for aliases and output
  settings. Changes to inherited settings invalidate cached results.
- Large projects benefit from fewer repeated manifest searches and faster
  identifier counting in `cb dead`.

### Changes to scan results

- Production scans now include Next.js API handlers under URL segments
  such as `run-tests`. Explicit classification overrides still apply.
- `cb review --advisory` now reports synchronous Node filesystem calls in
  async JavaScript and TypeScript code. The check recognizes default imports
  and ignores import examples in strings.
- Flutter build checks skip state updates and controller creation inside
  inline event handlers. Direct calls and builder callbacks remain eligible.

### Upgrading from 1.1.0

Existing configuration, report schemas and finding identities remain
compatible. Review new advisories and changes in scan scope before updating
baselines.

## 1.1.0

### Highlights

- Review tests for missing verification, weakened assertions and newly
  disabled checks. Use `--include-tests` to include test files.
- Check dependency declarations in private packages with `cb dead`.
  Use `cb review --advisory` to find unused private helpers.
- Review file and function size, dependency hotspots and long import
  chains with `cb review --advisory`.

### Detection improvements

- Ignore blank Python `print()` calls in exception handlers. Recognize
  resources stored on an instance through a method that returns its input.
- Recognize bounded JavaScript and TypeScript batches when a map callback
  returns a call with the current item in an options object.

- Apply Rust panic checks consistently to inline and separately declared
  test modules. Keep checking modules shared with production code.
- Skip Python documentation, embedded scripts and incomplete multiline
  conditions when identifying repeated single-line predicates.

- Recognize generated Javadoc pages, stock stylesheets and navigation
  scripts, plus Dokka HTML. Keep authored pages with examples of generator
  comments in scope.
- Ignore imports from Jest and Vitest configuration files and Rust modules
  gated internally by `#![cfg(test)]` when checking production dependencies.
- Distinguish Python `requests` calls from similarly named mappings and
  recognize cleanup through a saved, invoked `close` method.

- Measure Go generic functions and methods with multiline signatures. Skip
  bodyless declarations so they cannot take credit for the next function's
  branches or length. Ignore identifiers such as `while` and `catch` in Go.

- Count Python decisions in f-string fields and after floor division.
  Distinguish pattern matching from names such as `match` and `case`. Keep continued
  expressions and comments between statements inside function boundaries
  and exclude trailing blank lines from function length.

- Keep JSX conditions with their enclosing function and count block arrow
  default expressions with the callback. Ignore `case` in prose when it
  lacks a switch label.

- Measure TypeScript functions and methods through their actual bodies when
  signatures contain nested object types, generic returns or callback
  parameters. Nested functions now own their decisions in these cases.

- Ignore control words in JSX prose when they lack a JavaScript control
  header. Skip array membership checks on the current loop item while
  retaining repeated scans of shared arrays in nested loops.

- Keep nested templates, JSX closing tags and apostrophes in JSX text
  from merging JavaScript and TypeScript functions across lines. Ignore
  template text and regex literals in complexity scores,
  and measure generic callbacks separately. Changed-code reviews no longer
  charge nested block callbacks, optional chains or nullish defaults to
  the enclosing function.

- Ignore JavaScript, TypeScript and Java comments in near-duplicate
  comparisons. Exclude standalone Java `@Override` markers and empty
  anonymous callbacks. Count adjacent Java string literals joined by `+`
  as one value. Java method detection now skips examples in
  comments and text blocks and ignores braces in literals.

- Exclude standalone Python function docstrings from the minimum length
  and similarity score for normalized and semantic near-duplicate checks.
  Keep unindented text inside multiline Python strings from cutting
  function spans short.

- Ignore trailing blank lines when checking the near-duplicate function
  length threshold. In semantic mode, distinguish Python mapping lookups
  from HTTP calls, include literal Go route group prefixes and reduce
  SQL matches in prose. Count shared contract locations once when
  functions are nested.

- Exclude JavaScript and TypeScript member names such as `promise.catch()`
  and `Symbol.for()` from branch counts in reviews and changed-code checks.
- Keep shared binding imports in Svelte scripts from inflating
  exact duplicate blocks.

- Reduce development dependency warnings for Vite diagnostics replaced by
  empty modules in default builds and Alchemy deployment settings. Keep
  production dependency checks active for literal npm package entry points.

- Reduce development dependency warnings for browser code bundled by Vite
  and static SvelteKit builds while retaining visible server imports.

- Keep npm build, test, lint and typecheck scripts and their direct tooling
  helpers out of production dependency warnings when CB sees no runtime use.

- Check the nearest locked npm workspace installation for undeclared
  imports. Local links now take precedence over hoisted packages.

- Recognize YAML parsers loaded indirectly by npm `config` in unused and
  test-only dependency checks for private JavaScript and TypeScript packages.

- Account for dependencies used by generated Wayland interfaces, clients
  and servers in Rust unused and test-only dependency checks.

- Recognize configured npm plugins and locked peers of runtime imports
  when checking for unused and test-only dependencies in private packages.
- Exclude npm benchmarks and test helpers imported by tests from production
  dependency warnings unless a non-test import or configured entry point
  establishes production use.

- Keep TypeScript declaration files out of dead-export candidates and
  recognize literal bracket lookups on resolved JavaScript and TypeScript
  module bindings, including registered callbacks and provider factories.
- Count leading TypeScript triple-slash type references in unused and
  test-only npm dependency checks without adding runtime imports.

- Count nested Python handlers separately for complexity and keep calls
  inside one-line Python helpers out of the enclosing function's
  responsibility checks. Function length still includes nested code.
- Ignore JavaScript and TypeScript configuration keys such as `catch:`
  when measuring complexity and changes in complexity.

- Keep JavaScript and TypeScript callbacks that check a property and call
  different operations out of the same near-duplicate group.

- Exclude Python declaration stubs from near-duplicate groups and distinguish
  simple try/catch wrappers that call different operations in normalized
  and semantic duplication modes.

- Keep whole-line Python module imports and JavaScript or TypeScript binding
  imports out of exact duplicate blocks. Preserve repeated executable code
  and side-effect-only JavaScript imports.
- Require explicit construction with `new` for `single-product-factory` in
  Java, C#, JavaScript and TypeScript so static calls do not inflate YAGNI
  findings.

- Add seven advisory checks for selected test files across Rust, Go, Java,
  Python, JavaScript, TypeScript and Dart. Framework coverage varies.
  Check for constant and self-comparing assertions, swallowed failures,
  empty tests and direct mock return checks. Git comparisons also identify
  newly disabled tests and exact expectations reduced to presence checks.
  Use `cb review --changed --include-tests --advisory` for local edits.
  Inline Rust tests participate only when tests are included, even on cache hits.
  Recognize intentional equality checks, runner fixtures, Spring Boot startup
  tests, pytest-bdd bindings and nested Python helpers. Test-quality findings
  no longer contribute to `yagni-concentration`.

- Treat literal-only `concat!` patterns like other fixed Rust regexes in
  the `unwrap` and `expect` checks. Dynamic patterns remain reportable.

- Keep CSS token suggestions local to their declaration block unless the
  token is shared on `:root` or `html`. Group identical evidence on one line.

- Count Svelte and Vue script imports when checking unused exports in
  private packages. Recognize SvelteKit route exports and keep application
  playground routes and components in the scan.
- Group re-exports by file in `cb dead`, preserving additional locations.
  Discarded test assets no longer mark a dead-code scan partial when they
  contain invalid UTF-8.
- Follow reusable Dart test suites under `lib` to their helpers. Continue
  treating standalone test entry points as test code.
- Reduce false alarms for Go template selectors, sample passwords in
  JavaScript payload builders, replaced Thymeleaf fragments and forms
  that cancel submission in Svelte or an inline listener.
  Recognize direct Go credential names and JavaScript `apiKey` assignments.
- Fix `cb dead` reporting re-exports inside comments and multiline strings.
  Detect multiline and type-only TypeScript re-exports.
- Respect file classification when checking for private production helpers
  used only by tests and Rust panic paths in test support code.
- Continue scanning when temporary directories disappear while counting
  excluded files during a concurrent build.

- Add `undeclared-dependency` to `cb dead`. It highlights production
  imports of undeclared npm or Dart packages when a lockfile shows how
  they could resolve, including hoisted npm workspace dependencies.

- Add the `dev-dependency-in-production` advisory to `cb dead` for private
  npm, Cargo and Dart packages. It groups production imports by development
  dependency and lists the importing files.

- Distinguish runtime dependencies imported only by test files from unused
  dependencies in private npm, Cargo and Dart packages. The new
  `test-only-dependency` advisory links each declaration to its test files.

- Improve `cb dead` for private Rust and JavaScript-family packages. Ignore
  declarations in comments and strings, recognize JSDoc type references
  and refresh cached findings when package manifests change.
- Check private JavaScript and TypeScript apps for unreachable modules
  under configured entry points. Add the `unused-dependency` advisory
  for private npm packages, Rust crates and Dart packages. Count Cargo
  aliases and conditional Dart imports.

- Group near-duplicate functions into one finding per reference function
  with direct matches linked. Normalized and semantic scans can report
  fewer actionable findings. Changed-line reviews point to an edited
  member. Skip redundant comparisons and stop when the similarity threshold
  is out of reach.

- Detect consistent parameter and local renames in normalized and semantic
  function comparisons. Group repeated validation conditions that check
  the same members on differently named objects in one file.

- Extend advisory checks to two-operation interfaces with one stateless
  implementation, classes that forward all three or four public methods to
  one field, and single-use Rust and Go factories that only fill matching
  struct fields.

- Extend conditional simplification and dead-code checks to C#, Dart and
  C++. Keep Dart's existing actionable unreachable-statement rule.
- Add the `test-only-private-function` advisory for Rust inline tests and
  selected Go test files. Report the first test reference and distinguish
  those helpers from unused functions.

- Extend five control-flow advisories to Rust, Go and Java. Check literal
  unreachable branches in Java, private Java methods, private Rust free
  functions and unexported Go functions across selected package files.

- Add `redundant-boolean-expression`, `else-after-return` and `collapsible-if`
  advisories for JavaScript, TypeScript and Python. Each rule groups repeated
  evidence within a file.

- Add three advisory rules. `unused-private-method` checks explicit private
  methods in JavaScript and TypeScript. `unreachable-statement` and
  `identical-branches` check those languages and Python for code after a
  return and matching conditional bodies.

- Add advisory checks for unused file-local functions and unreachable branches
  guarded by literal booleans. Extend `single-use-trivial-wrapper` to named
  JavaScript and TypeScript block arrows and check for additional references
  such as exports and callbacks.

- Extend responsibility advisories to Python functions, named JavaScript and
  TypeScript block arrows, and multiline declarations. Keep nested named
  helpers separate in Python and JavaScript/TypeScript. Ignore routine logging
  and browser property reads when counting external systems.
- Add three advisory rules. `long-dependency-chain` traces linear import paths,
  `unstable-dependency` checks dependency direction and
  `mixed-file-responsibilities` identifies separate groups of functions
  working with different external systems. The file check looks for three
  systems with two functions each or two systems with four functions each.
- Exclude Rust-style qualified file and directory variants from filesystem
  evidence. Ignore C# enum member declarations when resolving type references
  and recognize short names of local classes deriving directly from Attribute.
  This can change dependency, cycle, architecture and dead-file findings.
- Treat licensed, versioned CSS bundles consisting entirely of icon mappings
  as vendored in discovery and `cb inspect`. Use `--include-vendored` or a
  production override to include them.
- Flag files over 2,000 lines and functions over 200 lines as advisories by
  default. Zero disables either limit. Explicit function limits retain their
  existing actionable default. `cb config` shows both effective limits.
- Count physical lines consistently with or without a final newline. Use
  `cb baseline migrate` to review affected size fingerprints.
- Add the `dependency-hotspot` advisory for files with complex logic, at
  least five importers and eight local dependencies. Go counts packages.
- Ignore braces and control flow in Go comments and strings when measuring
  functions. This can change complexity and function length findings.
- Include exported JavaScript and TypeScript arrow declarations in function
  spans, and measure Dart functions before whitespace normalization.
- Explain the specific risks and next steps for oversized files, TODO and
  FIXME comments, self-comparisons, redundant boolean branches, large inline
  collections and C# goto statements.

### Dependency graphs and cache

- Prevent stack overflows when checking deep file, architecture, Java package
  and Dart package graphs for cycles. Java imports now resolve against the
  longest matching package prefix.
- Point file cycles at the first import in the reported chain. JSON traces
  include each dependency and its line. For JavaScript, TypeScript and Lua,
  cycle traces use the first load-time import even if a deferred import of
  the same file appears earlier.
- Point layer cycles at the reference that closes the cycle. JSON traces show
  one representative dependency per hop. Existing layer-cycle baseline
  fingerprints remain valid.
- Point `architecture-forbidden-dependency` and Dart MVVM violations at the
  first resolved reference to each forbidden file.
- Ignore Dart directive examples in block comments and multiline strings
  when resolving dependencies and displaying graph labels.
- Ignore Java and C# type names in comments and string literals when building
  dependency graphs. C# interpolation expressions still count. These changes
  can affect cycle and dead-file findings.
- Reduce memory and disk usage by sharing file paths in dependency graphs
  and storing each path once in the graph cache. Older graphs rebuild on
  first use.
- Remove cached graphs and findings unused for 30 days, including in custom
  cache directories. Large cleanups run in batches across cached scans.
  `--no-cache` skips cleanup.

## 1.0.2

- Report `production-imports-test-code` at the first resolved import of each
  excluded file, even when a comment or unrelated identifier mentions the
  filename earlier.

- Resolve each Python import in comma-separated and parenthesized lists,
  including aliases and relative imports. This can reveal cycles and make
  previously unreachable files reachable. Nim graph labels and dependencies
  now share parsing for grouped imports, aliases and `include` directives.
  CB rebuilds cached graphs and findings on the first scan after upgrading.
- Fix `cb graph` so Dart imports and exports no longer add a spurious `;`
  target in text and JSON. Mermaid file diagrams now link resolved files
  and omit unresolved imports instead of drawing arrows to `null`.
- Use the dependency parsers for `cb graph` text and JSON labels. Include
  conditional Dart imports, C++ `#import`, and JavaScript runtime imports
  such as `require()`. Exclude exported string values, TypeScript type-only
  imports, and Python imports in docstrings, functions, classes and
  `TYPE_CHECKING` blocks.
- Speed up cached scans on ARM64 processors with SHA-256 acceleration.
  The hashing change preserves report hashes and baseline fingerprints.
- Fix `--only large-file` so it reports files above the configured
  `[analysis].max_file_lines` limit just as a full scan does.
- Make `cb inspect` follow discovery’s case-sensitive filename checks and
  classification overrides. When patterns overlap, generated takes precedence
  over production, and production takes precedence over test.
- Plan rule packs and shared analysis once per scan. Focused scans skip the
  Dart index when no selected pack targets Dart.

## 1.0.1

- Fix Go dependency edges from comments and string examples. Importing a
  production package with excluded test helpers no longer triggers
  `production-imports-test-code`. Imports of excluded-only packages still
  report the import path's line.
- Speed up exact duplicate detection by hashing each normalized line once.
  Rust complexity analysis skips unnecessary test and macro scans.
- Reuse Rust string masks and comment scans across rules. Process comment
  advice one file at a time to reduce peak memory use.
- Reject unknown `--only` rule IDs with exit status 2 and suggest a close
  match when available. Configured pattern IDs and namespaced imports with
  `--ingest-sarif` remain valid.
- Skip unrelated Rust checks during focused scans and defer panic analysis
  until a matching call needs it.
- Reuse per-file source line counts in cached verbose JSON and NDJSON
  summaries and reviews. The report schemas and scoring inputs are unchanged.
- Speed up discovery in repositories with large excluded directories by
  indexing file extensions once per scan, reusing directory listings and
  sharing excluded directories across workers. Coverage stays current on
  cache hits.

## 1.0.0

Code Buster 1.0 is the first stable release. It ships the RC3 analyzer
unchanged. The [1.x compatibility policy](https://github.com/tool-bunker/code-buster/blob/v1.0.0/CONTRIBUTING.md#compatibility-policy-for-1x)
covers documented CLI options, configuration, exit codes, report schemas,
rule IDs and baseline ledgers. Findings can change as detection improves.

Install with `cargo install code-buster --locked --version '=1.0.0'` or pin
`tool-bunker/code-buster@v1.0.0` in GitHub Actions.

### Upgrading from 0.16.0

- Keep your configuration and schema 2 ledger. Run `cb baseline stats`
  before regenerating it. Each active entry now counts once, so totals
  may decrease even when suppression is unchanged.
- To review changed complexity and JSX fingerprints, run
  `cb baseline migrate --baseline old.json --output proposed.json` on
  the original source revision. Compare the files before adopting the
  copy. The command keeps decision history and refuses to overwrite a file.
  See the [migration criteria](https://github.com/tool-bunker/code-buster/blob/v1.0.0/docs/rc1-validation.md#reviewing-the-rc2-migration).
- Review advisory budgets before enabling blocking checks. The default
  mode changed from `report` to `count` for `java-empty-catch`,
  `py-exception-swallowed`, `py-raise-destroys-traceback`, `py-resource-not-closed`,
  `py-subprocess-no-timeout`, `py-unbounded-retry-loop`, `py-unsafe-archive-extract`,
  `shell-ignored-command-failure`, `shell-unquoted-expansion`,
  `spring-async-self-invocation` and `spring-transactional-self-invocation`.
  Inspect effective modes with `cb rules --format json`.
- `cb review --ci` fails on partial analysis after saving the report.
  Git scope errors now fail explicitly. A verified empty change scope
  remains a successful scan.

### Highlights

- Published [JSON schemas](https://github.com/tool-bunker/code-buster/tree/v1.0.0/schemas)
  for schema 3 reports, source metrics and baseline ledgers.
- Added React hook, list key and interval cleanup checks. Reduced false
  positives in SolidJS components and destructured React properties.
- Added security and reliability checks for C, C++, Go, Java, JavaScript,
  TypeScript, Rust and GitHub Actions. Added checks for missing reusable
  workflows, unknown inline suppression IDs and invalid Agent Skills metadata.
- Improved complexity analysis, unused generic parameter checks and
  language-specific fixes. Preserved UTF-8 offsets in Lua dependency scans
  and stopped linking external Rust imports to unrelated nested modules.
- Hardened file replacement for reports, ledgers and fixes. Updated the
  minimum `serde_json` version and the locked `rustix` dependency.

## 1.0.0-rc.3

This third candidate improves Rust dependency analysis. To try the packaged
CLI after publication, run `cargo install code-buster --locked --version '=1.0.0-rc.3'`
or pin `tool-bunker/code-buster@v1.0.0-rc.3` in a test workflow.

- Rust dependency graphs no longer link bare external imports to unrelated
  nested modules with the same name. This avoids spurious architecture
  violations and cycles. Explicit crate-relative imports and local module
  declarations still contribute edges. Aliases and re-exports may remain
  unresolved.
- Code Buster now reviews its own GitHub Action and release tools alongside
  the Rust implementation. Its architecture checks cover the app, reporting,
  engine, graph and model layers. These settings apply to this repository
  only.
- Refactored the language analyzers and removed inline complexity
  suppressions from Code Buster without changing the default thresholds.
- Updated the locked `rustix` dependency to 1.1.6.

## 1.0.0-rc.2

This second candidate addresses a crash and three false positives found in
[64 public repositories](https://github.com/tool-bunker/code-buster/blob/v1.0.0-rc.2/docs/rc1-validation.md).
Install with `cargo install code-buster --locked --version '=1.0.0-rc.2'`
or pin `tool-bunker/code-buster@v1.0.0-rc.2` in a test workflow.

### Baseline upgrades

- Use `cb baseline migrate --baseline old.json --output proposed.json` on
  the original source revision to review eligible 0.16.0 complexity and JSX
  fingerprint changes. The command preserves triage metadata and records
  the prior identity in history. Review the diff before adopting the copy.
- RC1 fingerprints continue to work unchanged. Baseline migration is optional.
  No findings are automatically accepted during regular scans.

### Fixed

- Preserve UTF-8 byte offsets when checking Lua and Luau load-time dependencies. A comment or string containing multibyte characters could cause a crash or misclassify a later import.
- Ignore SolidJS components without a React import when checking mapped JSX for missing React keys.
- Require a control-flow keyword followed by a parenthesis before reporting conditional React hooks. This avoids treating destructured properties such as `formState` as loops.

## 1.0.0-rc.1

This is the first release candidate for Code Buster 1.0. To try it alongside
your existing installation, use a separate installation directory.

```sh
cargo install code-buster --locked --version '=1.0.0-rc.1' --root ./cb-rc
./cb-rc/bin/cb version
```

For GitHub Actions, pin `tool-bunker/code-buster@v1.0.0-rc.1` in a test workflow.
Compare reports on the same revision before enabling blocking checks.

### Upgrade notes

- Existing 0.16.0 configuration and schema 2 ledgers can be used directly.
  Run `cb baseline stats` before regenerating a ledger. The corrected totals
  may be lower even when the underlying findings are unchanged.
- The default catalog mode changes from `report` to `count` for
  `java-empty-catch`, `py-exception-swallowed`, `py-raise-destroys-traceback`,
  `py-resource-not-closed`, `py-subprocess-no-timeout`, `py-unbounded-retry-loop`,
  `py-unsafe-archive-extract`, `shell-ignored-command-failure`, `shell-unquoted-expansion`,
  `spring-async-self-invocation` and `spring-transactional-self-invocation`.
  Review effective modes with `cb rules --format json` under your project configuration.
- The [upgrade rehearsal](docs/release-validation.md) found additional
  complexity advisories on Python and JavaScript projects. Check advisory
  budgets before upgrading.

### Added

- Publish JSON schemas for summary and review reports, source metrics and baseline ledgers.
- Add dedicated React framework checks for asynchronous effects, hooks in control flow, and missing list keys.
- Report browser intervals started in React effects without cleanup for the same handle. This rule is advisory by default.
- Add C and C++ security checks (`c-format-string-nonliteral`, `cpp-command-execution`, and `cpp-hardcoded-secret`) and run `cpp-unsafe-c-string` across pure C and Objective-C files while preserving C++-only modernization dialect gating.
- Add Go concurrency, performance, and security checks (`go-waitgroup-add-in-goroutine`, `go-regexp-compile-in-loop`, `go-hardcoded-secret`, and `go-math-rand-security`).
- Add Node.js / JavaScript / TypeScript security checks (`js-insecure-tls`, `js-weak-crypto`, and `js-path-traversal`), Rust safety/security checks (`rust-insecure-tls`, `rust-env-mutation`, and `rust-transmute`), Java security checks (`java-command-execution`, `java-insecure-tls`, and `java-xxe`), and GitHub Actions workflow hardening checks (`github-actions-excessive-permissions` and `github-actions-unverified-script-download`).
- Report unused type parameters in private Rust functions and unexported Nim procs and funcs when their declaration and body can be established.
- Validate required Agent Skills `SKILL.md` frontmatter in recognized skill roots, including skill-only repositories.
- Report unknown inline suppression IDs in Rust, JavaScript, TypeScript, and Python without mistaking colon-delimited reasons for rule IDs.
- Report missing same-repository reusable workflows in GitHub Actions, including deletions that break unchanged callers during PR review.
- Let `cb review --pr` detect newly soft-failed GitHub Actions jobs and steps declared under `github_actions.must_pass` in the base revision.
- Add a contribution note to `cb --help` welcoming false-positive reports, feature ideas, and AI-assisted contributions.

### Changed

- Simplify internal review reporting, source discovery, and rule-analysis control flow after reviewing Code Buster's own advisories. Keep existing rule thresholds and finding policy.
- Share JavaScript masking and Svelte expression-boundary scanning, including nested template literals and comment spans. Use one statement-emission path for shell pipeline analysis.
- Separate ASP.NET field ownership from request-type evidence and scan TypeScript progress-message prose without interpreting it as evidence.
- Share shell quote and escape handling between declaration argument scanning and command-substitution detection. Validate declaration separators in one forward pass.
- Reuse shell quote and escape scanning for pipeline variable reads, and separate Python scope transitions from escaped binding collection.
- Separate Svelte input identity and accessible-name evidence, keeping custom rendering opaque and preserving labels that follow their inputs.
- Separate Rust file-write recognition, loop ownership, and payload checks while preserving grouped buffering advice.
- Simplify command dispatch and analyzer evidence flow across the remaining self-review complexity findings without changing review thresholds.

### Fixed

- Require file-level React evidence before treating custom `use*` calls in plain scripts as conditional React hooks. This avoids flagging unrelated composables such as Vue Router’s `useRoute`.
- Count each active ledger entry once in `cb baseline stats`. Either its
  fingerprint or its finding identity can match. Suppression behavior is unchanged.
- Require `serde_json` 1.0.157 or newer for builds and runtime to address RUSTSEC-2026-0649, RUSTSEC-2026-0650, and RUSTSEC-2026-0659.
- Do not treat braces glued to shell arguments, such as `{local`, as grouped declaration commands.
- Fail explicitly when Git change scope cannot be determined. Report a verified empty change scope separately from a failed scan, and make `cb review --ci` fail on partial analysis after saving the report.
- Replace report, baseline, and fix destinations without truncating symlink targets or other hard links to the old file.
- Use the same rule modes and language selection in `cb rules` as in analysis, and list shared checks in every applicable language without listing TypeScript-only checks for JavaScript. Rule explanations describe the evidence without assigning a finding confidence in advance.
- Run `unused-generic-parameter` through the shared findings pipeline instead of a baseline-only scan, preserving legacy Nim fingerprints for findings that still match.
- Track indentation-based nesting depth and `#` comments in `complexity.rs` for Python, Nim, and Mojo.
- Recognize Rust declarative tuple maps without changing their complexity metrics. Do not count higher-ranked lifetime binders as runtime loops.
- Require the selected ASP.NET endpoint receiver's own initializer to establish inferred builder provenance; do not borrow a same-named binding from a sibling scope.
- Keep Rust file-buffering advice tied to the referenced path root: respect a local `std` shadow without discarding evidence for unrelated generic parameters.
- Check delimiters in supported regex constructor literals without treating quoted examples, source escapes, or dialect-sensitive syntax as proof of an invalid pattern.
- Honor `.editorconfig` and language-default indentation in `cb fix`, preserve Go tabs, and leave Nim import targets unchanged. `nim-std-import` remains available for review.
- Include `.mts` and `.cts` in inline SQL analysis. JavaScript and TypeScript checks require actual concatenation or interpolation in the same SQL expression, not quoted examples or unrelated work on the same line.
- Mask Wren comments and recognize nearby-line `null` guards, honor Nim custom finding severity overrides, tighten `nim-return-instead-of-result`, `nim-could-be-const`, and `nim-prefer-let` precision, and repair rule catalog titles, suggestions, pack routing, limitations, and directory placements.
- Match Svelte interval cleanup to its own lifecycle callback and handle, rather than accepting an unrelated `clearInterval` elsewhere in the component.
- Recognize safe Java XML factory configuration only when it protects the factory being configured. Recommend parser-specific hardening settings.
- Report each line containing an unsafe JSX HTML sink under `ts-inner-html`, without letting a sanitized neighbor or partial sanitizer expression exempt it.
- Keep `dead-file` limited to supported language scopes. Rust and JavaScript/TypeScript dependency graphs remain available without suggesting file deletion based on unresolved module or entry-point references.

## 0.16.0

### Added

- Detect shell declarations that hide command-substitution failures, with one representative finding per file.
- Detect Go value receivers that copy locally declared structs containing standard `sync.Mutex` or `sync.RWMutex` value fields, including aliased imports and unambiguous same-package declarations.
- Detect direct returns of builtin `open` file handles from their own `with` blocks. Preserve valid context-manager yields, returned contents, nested-function boundaries, shadowed constructors and rebound handles.
- Detect shell pipeline loops whose variable updates are lost before a later parent-shell read, while respecting supported shell semantics and Bash `lastpipe` configuration.
- Detect returned Python callback lists that capture a changing loop binding, preserving explicit value captures and excluding ambiguous ownership or rebinding.
- Detect discarded ASP.NET Core background tasks that capture source-proven request state or injected database contexts, and constructors that cache `IHttpContextAccessor.HttpContext`.
- Add advisory-only Rust guidance for repeated small writes to a proven `std::fs::File`, excluding buffered writers, unknown bulk buffers and explicit per-iteration flush or sync boundaries.

### Changed

- Simplify internal scope, binding, resource-ownership and manifest analysis after reviewing Code Buster's own advisories. Preserve detector evidence, finding order and public command behavior without changing thresholds or adding suppressions.
- Separate Maven XML token reading from element-tree construction using borrowed tokens, preserving conservative parsing and module ownership without adding dependencies or entity expansion.
- Reuse per-component Svelte scope and native-label evidence during delegated input naming, separating graph traversal from call-site proof without relaxing consumer, shadow or rendering checks.
- Update the locked transitive `pin-project-lite` dependency from the yanked 0.2.17 release to 0.2.19.

### Fixed

- Keep JavaScript module references within real directives and executable template expressions. Retain lazy imports for reachability without treating them as eager initialization-cycle edges.
- Keep source scans bounded on deeply nested JavaScript/Rust syntax and Python inline-suite expressions, and preserve UTF-8 in unfinished JavaScript comments.
- Preserve request-capture evidence in C# property patterns, Go lock-import evidence through comments, and Python inline early-exit boundaries. Respect shell parameter expansions, escaped lastpipe options and nested substitution quotes.
- Preserve Svelte input-label findings after nested template interpolation, require matching explicit native-label targets, and reject conflicting projected target IDs.
- Preserve generated stylesheet classification after an initial CSS charset declaration without treating notices inside authored CSS bodies as generated headers.
- Preserve UTF-8 byte offsets in shell quote masking so quoted non-ASCII text cannot misalign later declaration or recursive-removal evidence.
- Keep handwritten generator code in normal scans when it emits generated-file notices inside its body. Textual generated-file markers must belong to the leading comment header; preserve actual generated headers and structural generator evidence.
- Recognize labels supplied by a directly imported ui-sdk `FieldLabel` and `Input` under the same Svelte `Field`. Keep unlabelled native inputs and SDK controls without a proven label reportable.
- Distinguish Svelte static imports and CSS styles from script literals, and distinguish explicitly readonly numeric data tables from mutable or computed collections.
- Recognize standalone `box-sizing: border-box` resets from whole CSS blocks, including single-line blocks, without excluding unrelated universal-selector declarations.
- Recognize bounded, joined JavaScript/TypeScript batches and ordered file delivery loops whose errors report the committed prefix. Keep advice for loops without those guarantees.
- Preserve numeric-table exclusions through comments and TypeScript Svelte scripts without treating quoted values or computed entries as numeric data.
- Keep Svelte component identities distinct from native elements and respect lexical shadows, dynamic labels and SDK-managed accessible names. Explicit SDK control IDs and label targets do not by themselves remove the field's accessible name; hidden labels still supply text through the SDK's `aria-labelledby` connection.
- Preserve async-loop advice for out-of-scope batch widths, unrelated item expressions, nested argument entries that do not directly pass the loop item, and conditional error propagation; ignore comments when checking committed-prefix references.
- Classify conventional JavaScript/TypeScript `.e2e.*` files as tests by default, while preserving production lookalikes and explicit test inclusion.
- Keep awaits inside expression-bodied JavaScript/TypeScript callbacks out of their enclosing loop's sequential-work evidence. Preserve direct awaited callback calls, immediately invoked arrows, awaits in an enclosing ternary's alternate, and finite loops inside nested block callbacks.
- Treat exact `__test__` directories as test support alongside `__tests__`, without excluding similarly named production files or disabling explicit test inclusion.
- Recognize native labels supplied by source-proven local Svelte wrappers and matching default-slot ID bindings. Preserve advice for missing or empty label text, mismatched targets, shadowed imports and unresolved rendering contracts.
- Resolve local Svelte label providers through configuration-backed component imports, including internal package aliases and statically established SvelteKit library directories. Parse configuration without executing it, and include configuration changes in cached finding inputs.
- Recognize caller-labelled delegated native controls only after proving stable public ID forwarding and names at every observed resolved consumer. Preserve producer advice for missing or mismatched names, shadowed identities, re-exports and indirect module uses; an ID alone does not establish a label.
- Preserve literal dynamic JavaScript imports and multiline import/re-export references in shared module extraction, while excluding type-only directives and quoted examples.
- Preserve source-proven Svelte labels when sibling option lists or other non-control markup repeat. Keep repeated controls, repeated wrappers and unknown dynamic rendering reportable.
- Preserve caller-labelled Svelte controls through conditional forwarding. Distinguish mutually exclusive branches from duplicate IDs, and exclude callers only when stable literal props prove the reported control cannot render; keep active unnamed, dynamic, bound, spread and repeated cases reportable.
- Recognize nonempty literal `title` fallback names on native HTML/Svelte inputs and default native-backed SDK inputs. Keep missing, blank, encoded-whitespace and unknown dynamic titles reportable, without borrowing names from surrounding components or title-like data attributes.
- Preserve source-proven Svelte label associations through local transparent slot containers and beside control-free loading/icon components. Keep advice for opaque, conditional, repeated, target-changing or dynamically rendered content, without recognizing components by name alone.

## 0.15.0

### Added

- Detect Spring projects from Maven and Gradle metadata and add five Java checks: invalid `@Async` return types, parameters on `@Scheduled` methods, asynchronous lifecycle initialization, and same-class calls bypassing transactional or asynchronous proxy advice. Self-invocation findings are advisory by default; explicit module-scoped AspectJ configuration disables the corresponding proxy checks.

- Add a GitHub Action with checksum-verified native engine installation, JSON/SARIF artifacts, finding gates, and native source self-review. It shares Code Buster release tags; no separate repository or Action version is required.

### Fixed

- Preserve Java source byte offsets through Unicode comments and literals, preventing scan failures and keeping loop-pattern evidence aligned. Ignore quoted code examples when checking empty Java catches.
- Recognize Spring Boot auto-configuration bean factories, including return types from other packages. Avoid redundant transactional self-invocation advice when the caller already supplies matching non-boundary propagation settings; retain `REQUIRES_NEW` and `NESTED` boundary warnings.
- Locate shared OOP feature-envy advisories at the method declaration instead of the class header, preserving distinct overloads and preventing duplicate-looking or accidentally collapsed findings.
- Tighten shared OOP advisory evidence: do not count explicit overrides or pure Java constructor forwarding as independent parameter clumps, mistake own-type copies for feature envy, or count qualified type references and completed builder chains as object navigation. Template-workflow candidates now use four to ten outer calls, excluding nested argument calls and control conditions from the step count while preserving call differences in the comparison.
- Avoid shared OOP feature-envy advice on whole-method Java builder projections that only read parameter bean properties; retain advice for other calls, mutation and extra work. Do not inflate parameter clumps with constructors that only forward existing arguments plus fixed boolean/null defaults.
- Exclude Java package/import directives from duplicated-code evidence while preserving runtime bodies. Avoid broad-catch advice for unchanged exception rethrows after logging-only observation, and recognize completed construction chains from project-declared Java builder-returning factories without exempting unknown fluent APIs.
- Exclude trivial annotated Java override getters from duplicated-behavior evidence without hiding computed results, side effects or unannotated methods. Keep method boundaries intact so filtering cannot join separate runtime fragments into artificial duplicate blocks.
- Recognize Java Future results passed as multiline call arguments or returned by expression-bodied list-stream mappings. Preserve discarded-task advice for `forEach` consumers, block-bodied mappings and unresolved custom pipelines.
- Detect simple Java string prepending in loops alongside append accumulation. Qualify loop-performance remediation so intermediate String reads, bounded lookups, collection updates and mutable hash/equality state are not lost through blanket StringBuilder or HashSet replacements.
- Keep Python byte and raw-byte accumulators out of string-concatenation advice, preserving genuine text accumulation and separate immutable-sequence checks.
- Recognize C# exception filters restricted to explicit exception types, including multiline `or` and `||` forms. Keep broad catches, negative filters, unresolved aliases and custom predicates reportable.
- Exclude conventional `testData`/`test_data` directories and proven test-only JavaScript/TypeScript literal sample modules from default production scans. Preserve shared/runtime data, unknown module loaders, explicit production overrides, `--include-tests`, `--all` and accurate `cb inspect` classifications.
- Recognize empty newline and simple literal-only writes into local Rust Strings initialized directly by standard `format!`, while preserving advice for fallible writers, custom formatters and unresolved or shadowed bindings.
- Recognize JSON syntax recovery in direct guarded callers of private synchronous JavaScript/TypeScript parser helpers. Keep deferred, exported, aliased and unhandled callers reportable, and stop treating schema-related variable names alone as proof of safe parsing.
- Recognize multiline JavaScript/TypeScript timer promises and cooperative `setImmediate` yields as intentional loop waits. Preserve advice for real work, shadowed schedulers and chained callbacks, and stop exempting unrelated calls merely because their line mentions `setTimeout`.
- Recognize source-proven JavaScript/TypeScript timer helpers, including local abort-aware waits, and joined shared-cursor worker pools as intentional sequential contexts. Preserve advice for helpers that perform other work, escaped callbacks, conflicting bindings and unjoined or mismatched pools.
- Avoid JavaScript/TypeScript loop-parallelization advice for source-proven terminal success paths: straight-line calls ending in an unconditional return, or an unlabeled break in a single-loop function. Preserve advice for conditional exits, nested-loop or switch breaks, `finally` overrides and unsupported control flow.
- Recognize JavaScript/TypeScript delivery loops that expose a source-proven completed-prefix count on a propagated error. Preserve advice for unrelated counters, shadows, deferred callbacks, nested loops, early exits and unknown queue-admission state instead of exempting whole queue or delivery modules.
- Recognize JavaScript/TypeScript promise-stabilization barriers that await a local snapshot and recheck whether the current barrier changed. Keep mismatched getters, escaped bindings, extra work and neighboring independent loops reportable.
- Treat bare JavaScript/TypeScript `for (;;)` service loops like `while (true)` when reviewing sequential awaits, including polling, lock acquisition and shared-buffer streaming. Preserve advice for finite nested loops and neighboring work; do not infer this classification for initialized or updating `for` headers.
- Keep JavaScript/TypeScript regex literals opaque to comment and string scanning, so quote characters and comment-shaped regex text cannot hide later runtime calls. Reuse the shared regex boundary scanner, retain executable template expressions, and avoid allocating a character vector for string masking.

## 0.14.6

### Changed

- Simplify inspection-result routing, legacy configuration-key migration, Python exception and quote handling, and MVVM/Dart path qualification without changing public behavior. Avoid cloning grouped localization evidence and redundant lexical/visibility checks.

### Fixed

- Honor `--output` across finding and repository reports, including JSON/SARIF review reports and focused views. Write only to the requested file (relative to the invocation directory), preserve report bytes and finding/quality-gate exit statuses after saving, and fail clearly on report-write errors.
- Preserve nested and multiline generic class-header state when detecting public mutable fields. Do not confuse type-constraint properties or function-type arrows with the actual class body.
- Require Python subprocess exit-handling and timeout keywords to belong to the actual call, rather than quoted arguments, nested calls, or surrounding expressions. Preserve unchecked-result precedence and per-file timeout grouping.
- Require executable Python monkey-patch and class-scope COM evidence for naming exemptions; documentation, string literals, method-local variables, and similarly prefixed attributes no longer establish those contracts.
- Recognize triple-quoted role keys and values in Python message mappings when reviewing prompt-override instructions, without treating detector tables as active prompts.
- Preserve scalar rule severities named `lang` or `languages` during legacy configuration migration; language-list conversion applies only at the root.
- Recognize fail-fast fixture and generated-output JSON parsing in proven JavaScript/TypeScript test harness modules, including module-scope helpers. Keep normal runtime parsing, local-storage, and security checks active.
- Respect component- and source-derived test naming contracts instead of comparing those tests with utility-module peers. Recognize feature-named component tests through real relative imports while preserving unrelated outliers and rejecting quoted, missing, or unresolved import evidence.
- Stop recommending PostgreSQL-only `CREATE INDEX CONCURRENTLY` for SQLite and unspecified SQL dialects. Require a PostgreSQL path or explicit `postgres`/`postgresql` language selection, preserve recognized non-PostgreSQL exclusions, and retain general SQL checks.

## 0.14.5

### Changed

- Speed up Python analysis by reusing scanner and declaration facts, avoiding repeated regex work, and analyzing files on bounded workers while preserving deterministic finding order.
- Speed up Rust function, panic and regex-capture analysis with reusable file-local indexes and fewer repeated source scans, including code-line counting for verbose reports.
- Reduce allocations and repeated source masking across duplication, clean-code, generic, Python and Dart checks while preserving finding locations, grouping and fingerprints.
- Skip unnecessary dependency-graph, source-mask and custom-pattern work in focused scans without changing source coverage or report and cache formats.

### Fixed

- Reduce Python credential hotspots for symbolic environment-name references, standard password/OTP autocomplete tokens, and explicit no-key-required placeholders. Recognize explicit safe ruamel.yaml round-trip loaders without borrowing safety after receiver or constructor reassignment.
- Keep commented and quoted CORS/JWT examples out of FastAPI security findings, recognize explicit JWT algorithm keywords across comments and fixed policies passed through proven fresh local keyword dictionaries, and accept bare dictionary response annotations. Preserve warnings for mutated, shadowed, dynamically configured, and signature-disabled decoders.
- Distinguish Python prompt-override literals from documentation and injection-detector tables, while retaining neighboring scalar prompts and explicit multiline prompt/message constructions.
- Keep nested Dart block-comment contents out of large-number advice through the matching outer closing delimiter. Preserve real numeric findings before and after comments, quoted delimiters, per-file state and other languages' comment semantics; invalidate cached findings for the corrected rule.

## 0.14.4

### Changed

- Lead text and Markdown complexity findings with the control-flow concern instead of raw counters. Show cyclomatic and cognitive measurements with their configured limits only under `--verbose`, dimmed in terminal output, while preserving machine-readable findings, fingerprints, and localization grouping.
- Give file/function length, duplicate-block, Dart serialization, YAGNI concentration, and Python/Nim broad-exception findings descriptive human-facing headlines. Keep counts, limits, duplicate fingerprints, field lists, and rule breakdowns in verbose supporting detail without changing machine messages, evidence, or finding identity.

### Fixed

- Recognize established namespaced Rust test harnesses and explicit test-support features without excluding unknown feature alternatives or production entrypoints.
- Exclude licensed bundled TypeScript standard libraries, readable CommonJS dependency bundles, llparse-generated C, and conventional integration/unit corpora under testing-support packages from default production analysis, while preserving explicit scope overrides.
- Stop reporting space-padded inline test regions as long lines, inheriting unrelated web-formatter widths for native/non-web source, and treating ordinary byte-literal prefixes as self-comparisons.
- Honor attached Rust panic contracts, structurally scoped multiline lint allowances with reasons, and SAFETY comments on containing expressions. Retain dynamic failures when an arbitrary expectation message is the only claimed invariant.
- Distinguish synchronous lock guards from copied or extracted values, avoid treating nested-future awaits as suspension of an outer guard, and report nested async blocking calls once.
- Keep Rust use trees, record bodies, TypeScript declaration-only collections, and ambient TypeScript parameter contracts out of unrelated runtime-data advisories; inspect subsequent collection literals when a preceding array type shares the line.
- Resolve Python script entrypoints through the most-specific declared setuptools package-directory mapping. Accept exported Rust procedural test-attribute implementations and workflow tooling without hiding ordinary runtime imports of test helpers.
- Resolve child declarations from a named Rust module's own directory rather than an unrelated sibling file, while preserving `mod.rs` and custom crate-entry layouts.
- Tighten GitHub Actions analysis around actual run scalars, complete typed/hash expressions, metadata-only checkout inspection, and clean checkout replacement. Continue reporting string/choice inputs and mixed untrusted expressions rather than assuming their names or UI options make shell interpolation safe.
- Exclude underscore-separated compiler test corpora, Rust `tests_*.rs` modules, and `ui/` cases with matching compiler-diagnostic golden files from production scans, while retaining ordinary application UI and explicit scope overrides.
- Extend Rust panic proofs to uninvalidated Result guards, unconditional failure returns, singleton/nonempty collections, fresh iterators, and guarded match arms. Honor scoped lint expectations and explicit unsafe-documentation policies through unambiguous module declarations.
- Distinguish documented direct Box/Rc/Arc ownership transfers and unrelated custom APIs from arbitrary raw-pointer reconstruction; preserve unsafe rationale across supported multiline expressions without borrowing unrelated comments or function contracts.
- Honor Deno lint directives and explicit JSON/JSONC rule settings for console logging, `any`, and non-null assertions. Keep regex/template text out of runtime evidence, and avoid parallelization advice for service loops, asynchronous streams, and proven imported event waits.
- Keep raw/multiline strings, template text, licenses, specifications, rationale, and documented examples out of misleading comment advisories. Preserve comment-density thresholds and genuine disabled-code/narration findings.
- Avoid conflating duration units, arithmetic, comments, and named constants in repeated-policy advice. Refine external-boundary evidence, callable TypeScript declarations, and imported Python helper naming without hiding actual mutable state or mixed responsibilities.
- Correct Rust complexity accounting for `match` arms, control-flow nesting, multiline boolean chains, and imported or aliased quoting macros. Keep strict literal/constant lookup maps out of refactoring advice without altering their measured metrics; retain executable branches and unresolved custom macro syntax.
- Exclude declarative Rust duplication, ambient TypeScript overload bodies, and explicit Rust benchmark-support regions from unrelated runtime advice. Keep executable duplicated algorithms and unknown feature alternatives reportable.
- Resolve Cargo publication policy through the owning workspace, including explicit member overrides, before checking public error APIs and private dependency consistency.
- Distinguish Rust trait implementations from `for ... in` loops, recognize supported imported blocking-pool closures, and avoid charging nested synchronous declarations to their enclosing async function.
- Track JavaScript string accumulators by lexical binding and loop lifetime instead of borrowing unrelated same-name initializers. Clarify that awaiting already-started promises does not serialize their execution and that `Promise.all` does not bound concurrency.
- Keep identifier digits and embedded multiline-string data out of numeric readability advice. Preserve UTF-8 and escaped character-literal boundaries, and avoid a panic when a quote character reaches credential-string inspection.
- Recognize proven single-arm Rust quote-forwarding macros and explicit sibling imports or aliases when measuring generator complexity. Mask only the exclusively quoted payload; preserve evaluated arguments, generator branches, shadowing, and unresolved macro behavior.
- Extend Rust panic proofs to short-circuit Option presence, same-loop terminal guards, and direct same-scope `Some` assignments without accepting intervening mutation or unknown control flow.
- Accept fresh same-owner raw-pointer roundtrips through compiler-checked trait-object unsizing while retaining arbitrary layout casts and unknown ownership reconstruction.
- Distinguish documented mathematical formulas, illustrative alternatives, annotation prose, and causal or failure constraints from disabled code and implementation narration.
- Keep enclosing Rust generic parameters out of claims that a helper is instantiated with only one concrete type.
- Recognize multiline Python exception diagnostics sent explicitly to stderr without borrowing nested or following calls' arguments. Avoid repeated-membership advice for a list freshly rebuilt for one check per outer iteration.
- Exclude conventional `compile_fail`/`compile-fail` corpora from default production analysis, preserving explicit source-role overrides and test inclusion. Avoid stable-MSRV advice for explicitly declared compiler-private plugins with matching unconditional crate-root feature evidence.
- Stop reading digits in Rust duration-constructor and policy-identifier names as repeated numeric policy values. Compare equivalent Cargo caret requirements such as `1`, `1.0`, and `^1.0.0` consistently without conflating different minimum versions or zero-major compatibility ranges.
- Recognize attached multiline Rust invariant comments, uninvalidated `let Some` collection guards, and nonempty fresh `split`/`rsplit` tails before panic calls. Honor SAFETY rationale attached to containing macro expressions without borrowing comments from completed statements or neighboring macros.
- Honor attached literal Rust `doc`-attribute panic contracts and recognize exact missing-Option initialization and nonempty `while`-body element access, while preserving warnings after mutation or unknown control flow. Keep explanatory comment paragraphs together across whitespace-only lines and recognize explicit “this allows/enables us to” rationale without borrowing explanations across executable or quoted statements.

## 0.14.3

### Added

- Include effective `report`/`count` modes in JSON and NDJSON findings, preserving command-specific rule-group routing and configuration precedence independently of severity.
- Add opt-in `sourceMetrics` to verbose JSON reports and NDJSON summary records, with language-aware code-line totals for every selected file, canonical Rust/Python inline-test masking, embedded-code support, and native Nim/Wren counting. Ordinary scans do not perform line counting.

### Fixed

- Build Linux release artifacts on Ubuntu 24.04 to preserve the glibc 2.39 minimum instead of inheriting newer requirements when GitHub upgrades `ubuntu-latest`.

## 0.14.2

### Fixed

- Reduce OpenJDK-scale corpus noise by excluding bundled native dependencies, Java serialization hooks, lexical token labels, non-secret compound key identifiers, database-free query DSLs, documentation examples, observed futures and independently retained submitted `FutureTask` handles, static `innerHTML` templates backed by immutable local strings, static final array data, paired NaN comparisons, and unresolved cross-package factory product identities.
- Exclude escaped HTML examples and Javadoc package fragments from document checks, recognize redirect pages and transferred Java resources, classify bundled Highlight.js and Pandoc-generated documents outside production analysis, leave idiomatic C cleanup gotos out of the actionable C# goto rule, keep intent-dependent empty Java catches and architectural dependency cycles advisory by default, compare localized Java resources and native headers only with matching peers, and omit Shell/HTML license comments from duplication windows.
- Recognize complete embedded C/C++ toolchain library layouts as vendored source and exclude intentional `isfinite` self-comparison idioms.
- Reduce Python corpus noise by masking embedded class-level test fixtures, treating `devscripts` as tooling for test-support imports, accepting SQL identifiers selected exclusively from literal choices, and allowing reviewed bare exception handlers that perform cleanup before an unconditional rethrow.
- Reduce QEMU-scale C/C++ corpus noise by excluding leading GNU GPL and LGPL license blocks from comment-density analysis and resolving GNU-attributed function declarations to their actual symbol names.
- Reduce yt-dlp advisory false positives by distinguishing dictionary and key-value lookups from ORM model retrieval in loop-query checks, and requiring standard-library logging provenance before recommending deferred debug or info message formatting.
- Distinguish fresh interactive Python input-validation retries from autonomous failure retries, retain potentially nonterminating future-timeout polling advice, and clarify weak-hash hotspots so non-security identifiers and fixed provider protocols are not presented as automatically replaceable cryptography.
- Reduce AnyPS5 corpus false positives by distinguishing runtime byte-range clearing from matching whole-object C++ zeroing, excluding C++ lambda captures and CSS blocks from inline-collection advice, and accepting complete expressions for trusted base-repository default-branch metadata in GitHub Actions without accepting mixed or pull-request-head expressions.
- Recognize Python descriptor-backed attribute names, abstain from optional-parameter and callback omission claims when callers unpack unknown arguments, exclude standalone `test_*.py` files from production scope unless requested, and stop treating whitespace in ordinary subprocess argument values as malformed executable names.
- Group C++ cast and mutable-reference review advice by rule and file while retaining every distinct evidence line; handle per-parameter constness, nested template qualifiers, pointer constness, multiline signatures, and raw-string or continued-comment boundaries more precisely.
- Reduce Rust panic false positives for dominating `else if` Option guards, guarded character iteration, nonempty `char` case mappings, and unambiguous NUL-free `CString` literals or root string constants, including multiline method chains; preserve findings for invalidated guards and unresolved inputs.
- Recognize checked-in SourceHut task scripts for Cargo formatting, lint, audit, lockfile, and workspace CI policy checks, without treating descriptive YAML text as executed commands; include these manifests in metadata discovery and cache invalidation.
- Measure nested Rust functions and visitor methods independently, exclude proven `quote!` token templates from runtime complexity, and distinguish empty closure delimiters from boolean OR without discarding executable closure branches.
- Recognize unquoted shell argument forwarding through `$@`, `$*`, `${@}`, and `${*}`, including recursive-removal risks, while preserving quoting and nonsplitting-context exclusions and per-file advisory grouping.
- Recognize standalone, same-scope Rust `is_none()` early-return guards before `unwrap` and `expect`, including borrowed access and exact shadow-binding initializers, while retaining warnings for mutated, non-dominating, and unresolved values.
- Exclude structured leading shell environment and usage contracts from comment-density advice without excluding unstructured narration or comments after the first command.


## 0.14.1

### Fixed

- Reduce corpus false positives by preserving raw source for whitespace checks around masked Rust test regions, accepting statically infallible positive `NonZero` and empty `CString` construction, recognizing attached `SAFETY` rationale comments with or without a colon, and excluding mechanical shell-completion dispatch from duplication advice.
- Reduce C++ corpus noise by recognizing conventional `3rdparty` dependency directories, excluding braced C++ data initializers from large-inline-list advice, preserving apostrophe-grouped decimal literals, accepting guaranteed workflow-run commit hashes and placeholder names confined to tiny local spans, and grouping repeated macro-constant evidence per file.
- Reduce Typst corpus noise by recognizing custom Rust `expect` calls, nearby unsafe setup rationales and paired `Send`/`Sync` contracts, casted comparisons, CSS wide-gamut and gradient fallbacks, cosmetic text-decoration transitions, and implementation comments that explain ordering or external specifications.

## 0.14.0

### Added

- Add conservative repository-policy checks for explicitly weakened TypeScript compiler safety, declared type checking omitted from direct CI, expired feature flags, invalid rollout percentages, stale literal CODEOWNERS paths, incompatible private npm workspace dependency or TypeScript compiler majors, and Node.js, Python, Java, or Rust toolchain pins outside root manifest constraints.
- Add language-aware `cb init` policies for standard source layouts, including a Bevy profile that keeps the Cargo source boundary and relies on manifest detection for Bevy-specific rules; plain `cb init` now includes inactive examples for the main configuration sections, and `cb --help` lists every available profile.
- Add first-class shell analysis for `.sh`, Bash, Zsh, Ksh, and extensionless POSIX-shell shebangs, with focused checks for downloaded-code execution, dynamic `eval`, dangerous recursive removal, predictable temporary files, secret process arguments, unquoted expansion, and discarded command failures.

### Fixed

- Reduce Shell corpus noise by preserving multiline quote state, excluding conditional, arithmetic, password-prompt, account-lock, redirection, static single-quoted `eval`, and quoted command-substitution contexts, distinguishing Shell parameter-removal, path, and URL syntax from comments, keeping conventional expansion and best-effort-command advice non-actionable by default, honoring braced EditorConfig path policies, and omitting inapplicable numeric-grouping or visual-data duplication advice.
- Reduce corpus false positives by accepting intentional test-support entry points, generated package executables, literal JavaScript command-template bindings, symbolic Rust labels, and conventional delegated Rust lint commands.
- Reduce corpus false positives by excluding `cfg(test)` macro definitions from Rust production findings, honoring inline Python function-naming suppressions, recognizing locally stringified JSON values across intervening statements, accepting explicit delay waits in JavaScript/TypeScript loops, and treating single-word lowercase filenames as valid members of lowercase naming families.
- Make `cb update` detect and update Homebrew, crates.io Cargo, verified native-installer, and local-source installations instead of only reinstalling the build-time source path.
- Reduce TypeScript corpus noise by honoring nearest Biome rule opt-outs, recognizing package-script entry points, grouping repeated console calls and localization complexity, comparing localization duplication independently, and excluding internal script types, direct behavior aliases, enum members, comment-corrupted class scopes, and object-projection methods from unrelated advisories.
- Further reduce TypeScript advisory noise by grouping repeated `any`, non-null assertion, and loop-concatenation evidence per file, accepting explicit backoff waits, matching PascalCase files to their exported declarations, and excluding conventional writable Error metadata from public-state advice.
- Honor reviewed ESLint `no-console` suppressions, exclude runtime-frozen script instances from writable-state advice, and stop interpreting generic type arguments in TypeScript class declarations as public fields.
- Improve large TypeScript monorepo precision by recognizing fixture and testkit sources, case-insensitive vendored directories, separating peer naming by file role, grouping loop-await evidence, preserving factory-defined class scope, accepting generated package outputs and tooling fixture imports, matching CSS tokens by semantic property family, and excluding guaranteed numeric pull-request identifiers plus SQLite `WITHOUT ROWID` migrations from unrelated findings.
- Reduce Rust advisory noise by parsing zero-hash raw strings correctly, preserving test-scope exclusion, recognizing guarded Option and collection access, infallible String formatting, literal parsing, documented panic contracts and impossible-state panics, and excluding trait-forwarding duplication plus multi-line rationale comments.
- Reduce Vite corpus noise by grouping fixed-pixel font evidence per file, requiring substantive comment volume before density advice, excluding control-flow blocks and regular-expression execution from mixed-boundary inference, recognizing decorator-managed reactive state, and accepting static HTML templates that interpolate imported image assets.
- Reduce FastAPI corpus noise by excluding Python comments and multiline strings from complexity signals and grouping repeated runtime assertions, unbounded subprocess calls, and eager logging-format evidence per file.
- Further reduce FastAPI corpus noise by excluding Python function and annotation-only declarations from duplication windows, grouping repeated broad-exception, blank-target, and vendor-prefixed motion evidence, recognizing observe-and-rethrow exception boundaries, and treating Python import cycles as runtime-dependent warnings.


## 0.13.0

### Added

- Add conservative Python checks for unawaited local coroutines, swallowed exceptions, unclosed resources, control flow in `finally`, unsafe archive extraction, predictable security tokens, database work in loops, subprocesses without timeouts, unbounded retries, traceback-resetting raises, sensitive-data logging, and provider-side mock targets.
- Add Python performance checks for eager `any` and `all` comprehensions, repeated list searches, sequence rebuilding, quadratic list flattening, NumPy array growth, and eager debug or info log formatting.
- Add manifest-scoped Bevy checks for conflicting ECS access, commands issued after despawn, discarded asset handles, dynamic font atlas growth, and per-frame asset creation.
- Add web checks for broad and layout-triggering CSS transitions, suppressed keyboard focus indicators, unmuted autoplay video, and unnamed inline graphics.
- Add `cb review --pr` to resolve the pull-request merge base from the CI target branch, `origin/HEAD`, or conventional main branches.

### Changed

- Replace the FastAPI-only database-session and query-in-loop findings with generic `py-resource-not-closed` and `py-query-in-loop` coverage so Python projects receive one finding per issue.
- Index candidate generic references in one source pass and expose individual YAGNI checks in `--profile`, avoiding a full-project rescan for every generic candidate.
- Pre-index Rust function-local collection, map, and string declarations once for loop and allocation checks, and expose individual Rust checks in `--profile` instead of repeatedly scanning every extracted function for each source file.
- Redesign `cb --help` with grouped commands and options, practical examples, and terminal-aware color.
- Analyze plain CSS inside Svelte style blocks for transition and focus findings while preserving source line numbers.

### Fixed

- Reduce new web-rule noise by matching replacement focus styles across CSS blocks, ignoring non-focusable anchors and pointer-only focus suppression, parsing Svelte expression attributes safely, and accepting forwarded graphic attributes or labelled interactive ancestors.

## 0.12.0

### Added

- Detect repeated Python list front removal, index-driven Rust UTF-8 character traversal, growing Node.js buffer concatenation, and constant JavaScript Intl formatter construction inside loops.
- Flag private Rust and C++ generics whose resolved project uses all select one concrete type, while abstaining on inferred, public, header, overloaded, or externally referenced contracts.
- Detect JavaScript loops that repeatedly copy a growing array through spread or concat, and repeated locale formatting with stable locale options that can reuse an `Intl` formatter.

### Fixed

- Exclude generated amalgamated source bundles and C++ placement-new expressions from ownership findings, and keep C++ operator overloads out of single-use wrapper findings.
- Recognize standard C# generated-file headers, exclude C# preprocessor labels and non-public type state, treat Java tool trees as command-line programs, and stop parsing hexadecimal or binary literals as ungrouped decimal numbers.
- Treat JMH and documentation source trees as examples, exclude standard Java package and module metadata files from peer naming findings, ignore mutable fields inside non-public Java types, and accept C# runtime types in using-alias directives.
- Recognize anchored and self-closing C# generated-file comments without mistaking source-generator string templates for generated source.
- Recognize CamelCase test-support and `qa` source trees, Java main entry points, explicit console utilities, and compound tool trees; accept PascalCase compound partial-file names; and exclude Java string operators inside literals or boolean String-method comparisons plus symbolic token and configuration labels from advisory findings.
- Group repeated commented-out-code findings to one representative per file, exclude dense protocol enum value catalogs from digit-grouping advice, and keep C# operator declarations out of public mutable-state findings.
- Group public mutable-state findings per type and recognize intentionally mutable configuration models; scope CSS token comparisons to compatible properties within module asset roots and restore CSS punctuation normalization; and exclude Java option, query, metadata, and status labels from secret findings.
- Exclude args4j-bound Java command fields from public mutable-state advice, Java command-line stack traces and conventional stacktrace-routing helpers, generic C# event handlers from async-void advice, and completed-task result extraction; recognize label attributes on customized built-in HTML inputs.
- Reduce Python false positives by recognizing packaged pytest utilities, TYPE_CHECKING import preambles, inherited and visitor method names, multiline control-flow headers, nested synchronous functions, retained asyncio tasks, non-file `open` methods, reviewed broad exceptions, and non-literal credential-like arguments.
- Reduce advisory noise by classifying Python `conftest.py`, profiling trees, and auto-generated Python tables correctly; honor reviewed Python suppressions and package facades; exclude protocol dunders, homonymous methods, module-main demos, trivial sentinels and unit conversions, unrestricted whole-value regexes, shell command strings, and Python comment text from unrelated findings.
- Recognize `testing.py`, `testutils.py`, OpenAPI-codegen directories and explicit generated-code headers; accept curated Python package facades, exported test-support APIs, and test command entry points; ignore comprehension iteration as list membership, UI and documentation metadata or embedded examples as secrets, non-database `.get()` calls in loops, verified multiline JWT decoding, Python comment comparisons, and self-inequality NaN checks; and scope repeated policy literals to sibling files while excluding comments and generic clamp calls.
- Ignore Python `debug=True` keyword arguments outside application run calls, honor S608 review directives across continued SQL expressions, accept broad exception handlers that immediately translate or rethrow failures, classify bundled `externals` dependencies as vendored, and require dynamic SQL strings to begin with a SQL statement.
- Classify built `doc/html` and `docs/_build` output as generated, recognize root `t/` trees and `pytest.py` modules as test support, and treat `thirdparty`, `thirdparty_files`, `_vendor`, and `_vendored` directories as vendored.

## 0.11.0

### Added

- Publish Code Buster releases to crates.io through short-lived GitHub OIDC credentials so Rust users can install the `cb` executable with `cargo install code-buster --locked`.
- Add conservative loop-cost and async-blocking performance rules for Rust, Python, JavaScript/TypeScript, Java, and C#, including constant regex construction, linear collection membership, and immutable string accumulation.
- Add conservative correctness and reliability checks for Go error ordering, C# lock identity, Python task and subprocess handling, Rust locks across await, and ignored Java futures.
- Detect repeated front removal from JavaScript arrays, Rust vectors, and Dart lists, indexed LinkedList access in Java loops, and std::endl flushing in C++ loops.
- Detect accumulating JavaScript reducer spreads, filtered single-match selection, repeated array front insertion, duplicate Rust map lookups, temporary formatting allocations, and repeated Vec front insertion.

### Improved

- Classify Python blocking async calls, C# synchronous task waits and loop concatenation, and JavaScript/TypeScript sequential loop awaits under performance with actionable guidance and explicit limitations.
- Reclassify mutable Python defaults as correctness findings and broad exception, async-void, HttpClient lifetime, and floating-promise findings as reliability concerns.

### Fixed

- Exclude singularly named example packages, standalone HTML example documents, and version-stamped third-party web assets from production analysis.
- Keep duplicate code, CSS declaration, and CSS design-token comparisons inside each standalone scaffold template instead of comparing independent generated projects.
- Ignore documented placeholder declarations, scope local placeholder-use counts to their enclosing block, and accept explicitly mutable container types.
- Recognize conventional Rust `asyncify` offload wrappers and CI checks delegated through Clippy-named Make targets or pre-commit Make hooks.
- Avoid partial same-value matches inside larger expressions, recognize `isnan` self-comparisons, and emit one ungrouped-large-number finding per line.
- Exclude interface and implementation signature repetition from data-clump findings and accept unambiguous `DateTimeOffset.Now` timestamps.
- Limit TypeScript-only syntax checks to TypeScript files, ignore regular-expression punctuation in non-null assertion analysis, and exclude documented examples and mathematical notation from commented-out-code findings.
- Exclude declaration prose, C# expression-bodied properties and events, and Dart operators from public mutable-state findings; ignore documentation strings, inline annotations, directives, decorative separators, and additional license headers in duplication and comment-density analysis.
- Treat package and file names ending in `_tests` as test support, and limit reduced-motion findings to spatial transitions rather than cosmetic color, shadow, or opacity changes.

## 0.10.0

### Added

- Detect untrusted GitHub Actions expressions interpolated directly into shell commands, and report mutable external action references once per workflow instead of once per use.
- Add repository checks for production imports of test-only code and missing literal Cargo, package.json, and pyproject local references.
- Detect privileged `pull_request_target` jobs that execute checked-out pull-request head code.
- Detect dynamic Node.js child-process shell commands and async `forEach` callbacks that cannot be awaited by their caller.

### Improved

- Publish each reviewed changelog section directly in its GitHub release instead of replacing the release notes with an autogenerated comparison link.
- Reuse one streamed source fingerprint across graph and finding caches, hash changed-analysis overlays without cloning source maps, discover formatter configuration once per directory, and retain cache reuse when malformed source bytes are decoded deterministically.
- Skip source masking and execution-plan construction on finding-cache hits, index suppression directives once per source, and avoid baseline fingerprints when no baseline is configured.
- Discover framework profiles, language versions, and auxiliary manifests in one repository metadata pass, then reuse its sorted directory entries during source discovery instead of walking the tree separately for each consumer.
- Reuse each selected source read for generated-content detection and UTF decoding instead of reopening and copying source files during preparation.
- Build YAGNI reference and call evidence in one identifier pass, avoiding a redundant full scan of every extracted function.
- Reduce full-repository rule work by scanning TODO and FIXME comments together, skipping Python import masking outside imports, borrowing unchanged string masks, and hash-indexing duplicate windows.
- Consolidate overlapping top-level commands into focused `review`, `quality`, `inspect`, `rules`, and `config` views, reducing the public command surface from 31 commands to 16 without retaining legacy aliases.
- Keep JavaScript dependency edges out of comments and string literals, and retain classified test-only targets in the cached graph without exposing them as analyzed production nodes.
- Count a consecutive logical operator chain once in cognitive complexity while retaining per-branch cyclomatic accounting, and require reviewed local rationale for cohesive parser and traversal exceptions.
- Refactor shared report rendering, style configuration discovery, path classification, and Cargo manifest reference analysis surfaced by cb's own advisory scan.
- Update the README and reusable GitHub integration release pins together when preparing a version.

### Fixed

- Upgrade `time` to 0.3.47 to resolve RUSTSEC-2026-0009, and keep release verification portable across Windows, macOS, and Linux.
- Pass release inputs through the step environment before shell use and protect checksum generation from filenames interpreted as command options.
- Exclude playgrounds, benchmark files, hidden fixture manifests, Rust `#[cfg(test)]` modules, and external-crate name collisions from production dependency findings while preserving explicitly included source scopes.
- Recognize immutable literal command aliases and fail-closed anchored allowlist guards when checking Node.js child-process shell commands.
- Exclude testing and fixture support packages, end-to-end test trees, affixed benchmark directories, and `feature = "test"` items from default production analysis.
- Distinguish mutable statics from `'static mut` references, accept explicit `expect` invariant messages and typed non-string workflow inputs, and keep Rust workspace dependency resolution inside the owning crate.
- Make mixed known and extension rule ordering a total order so large reports cannot panic during sorting.
- Pin every external GitHub Action to an immutable commit while retaining readable release-version comments.
- Stop treating numeric Rust type suffixes such as `f64` and `u64` as repeated policy values.
- Restrict Rust object-soup parameter clumps to loose scalar values, excluding existing aggregate types, finding accumulators, and Finding factories.
- Keep CI and release artifact smoke checks aligned with the consolidated `config --files` command.

## 0.9.0

### Changed

- Ship Code Buster 0.9 with the `cb` executable, `code-buster.toml` configuration, deterministic offline analysis, complete command surface, and text and machine-readable report formats.
- Move canonical rule metadata into validated JSON definitions and discover execution packs from their source files so contributors do not maintain parallel registries.
- Build, test, audit, package, and release Code Buster through Cargo on Linux, macOS, and Windows.

### Added

- Add delayed interactive analysis progress, terminal colors, a structured summary, and verbose scope and stage timing diagnostics without contaminating redirected or machine-readable output.
- Add Cargo workspace, Rust public API, dependency, unsafe, panic, conversion, reproducibility, and security policy rules with conservative project and source-role handling.
- Add persistent external analysis caching, focused execution plans, grouped advisory findings, release rehearsal, and cross-platform native artifacts.
- Add one-command release preparation that updates Cargo metadata and promotes `Unreleased` changelog notes without tagging or publishing.
- Add an opt-in uncached rule execution profiler with slowest-first terminal output, structured microsecond measurements, and honest separation of rule packs, shared analysis, and independently measurable checks.
- Add conservative project-level object-soup rules for repeated loose parameter groups in Python and Rust.
- Classify repeated fixed Python dictionary shapes and Rust dynamic-map shapes under precise dedicated rule IDs instead of treating every map shape as object soup.

### Improved

- Refine multi-language rule precision, test and generated-source classification, finding grouping, YAGNI concentration, dependency analysis, and performance across large real-world repositories.
- Set the minimum supported Rust version to 1.88, validate release documentation in CI, and pin the starter GitHub integration to the release tag.
- Exclude Rust trait methods and recognized JNI, N-API, op2, PyO3, wasm-bindgen, and exported ABI functions from object-soup parameter-clump findings because their signatures are fixed by contracts, while still analyzing their dynamic-map usage.
- Exclude declaration-only Python signatures and compiler-lowering callbacks from object-soup parameter clumps while preserving findings for ordinary decorated functions.
- Ignore function-like text inside Python docstrings and follow bracketed multiline return annotations so documentation examples and declaration stubs do not influence function-based findings.
- Exclude standard Python overload, override, abstract-method, pass-only, and `NotImplementedError` hook signatures from object-soup evidence.
- Classify packaged `tests_common` trees as tests, skip test-only auxiliary manifests, and tolerate malformed UTF-8 in selected project metadata.
- Refresh the README animation with the Rust 0.9 zero-argument `cb` flow, progress spinner, colored structured summary, and a reproducible Pillow renderer.
- Select the `code-buster` package explicitly in tagged Cargo installation examples so fixture manifests do not make repository installation ambiguous.

## 0.8.1

### Improved

- Simplify repository source-role classification without changing precedence, and replace provably safe null assertions with explicit invariant checks.
- Add focused change-review findings for stale contract references, untested high-risk behavior, and new implementations duplicating unchanged repository behavior.
- Recognize `node-fetch` and `abort-controller` as redundant native capabilities only when `package.json` declares Node.js 18 or newer.
- Exclude standalone `#[test]` Rust functions from production findings and reject multiline method chains as trivial forwarding wrappers.
- Require call-shaped evidence for mixed boundary responsibilities and avoid treating explanatory member-access prose as commented-out code.

## 0.8.0

### Added

- Add Rust rules for undocumented unsafe blocks, mutable statics, raw ownership reconstruction, manual `Send` and `Sync` implementations, panic-capable exported FFI functions, blocking calls in async code, unbounded channels, and unpinned Cargo Git dependencies.

### Improved

- Parse Rust comments, literals, attributes, functions, and block ranges once for language rules and adapters, including nested comments and raw strings.
- Require an actual command-string switch before reporting Rust shell execution.
- Detect Cargo workspaces as Rust projects and record their declared `rust-version`.
- Recognize multiline Rust `SAFETY` rationales, mask raw strings in generic advisories, and classify conventional `benches` and test-helper sources outside production analysis.
- Classify conventional `test_suite` trees as tests, avoid Rust path fragments in same-value comparisons, and distinguish Rust macro interpolation and documented code examples from disabled source comments.
- Reduce large Python repository analysis times by sharing one coordinated rule pass and indexing monkey-patch replacement names once per file.
- Index function calls and references once for repository-wide YAGNI rules instead of rescanning every function for every private candidate.
- Precompute comment syntax by file while scanning comment-density evidence instead of rebuilding path expressions for every source character.
- Plan focused language analysis before indexing so `--only` scans skip unrelated rules, function extraction, and dependency graph construction.
- Reuse complete command findings before language parsing on warm cached runs while retaining content-hash invalidation and parser diagnostics on uncached inputs.
- Discover sources and nested `.gitignore` files in one traversal, reuse normalized path policies, and index selected languages by extension.
- Share one deterministic Python source index across coordinated rules, function extraction, and dependency graph construction.
- Precompute generic string-masked source lines once for repository rules instead of rescanning each file in every clean-code rule.
- Partition active, actionable, and advisory findings in one pass, reuse language indexes for summaries, and avoid rebuilding already enriched findings during report rendering.

## 0.7.5

### Improved

- Reduce large JavaScript and TypeScript repository analysis times by bounding function discovery, precomputing lexical context, prefiltering inline SQL candidates, and sharing comment scans.

## 0.7.4

### Added

- Add per-stage and per-rule-family timings to verbose run manifests.

### Improved

- Generate the embedded CLI and SARIF tool version from `pubspec.yaml` so release updates have one canonical version source.
- Plan focused commands and `--only` selections before rule execution, cache independent and per-source finding families, and reuse masked function sources across repository-wide YAGNI analyses.

## 0.7.3

### Added

- Detect Svelte projects and report async `onMount` cleanup, leaked global listeners and intervals, dynamic `{@html}` trust boundaries, unkeyed animation blocks, and browser globals in module scripts.
- Detect PixiJS projects and report PixiJS v8 migration hazards, unawaited application initialization, numeric ticker-delta assumptions, ticker listener lifecycle gaps, and display-object allocation inside frame loops.
- Add focused-change advisories for repeated caller-side guards around a shared project function and newly added single-use dependencies whose exact capability is already native.
- Detect Go derived contexts whose cancel function is discarded or never used.
- Detect Go SQL row iteration that omits the terminal `Rows.Err()` check.
- Detect JavaScript and TypeScript timers that execute string or template-literal source text.

### Improved

- Consolidate consecutive single-use forwarding functions into one maximal-chain finding across C++, C#, Dart, Go, Java, JavaScript, TypeScript, Python, and Rust.
- Keep individual YAGNI findings while adding file-level guidance when at least three findings from two rule families indicate concentrated speculative design.
- Analyze TypeScript correctness and security rules in one shared lexical pass instead of remasking every source for each registered rule.
- Remove the obsolete repository-hosted product site and recording sources now that canonical documentation and installer scripts are owned by `toolbunker.dev`.
- Round the README rule count to `450+` so routine rule additions do not require documentation churn.

## 0.7.2

### Added

- Detect single-use private functions that only forward unchanged arguments to one local target, while excluding reused wrappers, transformations, validation, overrides, comments, and string references.
- Detect private parameters that receive the same simple constant at three or more visible call sites, while excluding public APIs, overrides, varying or dynamic arguments, optional parameters, ambiguous names, and incomplete reference evidence.
- Detect optional callback customization hooks on private functions when three or more visible callers all use the fallback path, while excluding public APIs, overrides, supplied hooks, non-callback options, ambiguous names, and incomplete reference evidence.
- Detect used optional parameters on private functions when three or more visible callers always omit them, while excluding public APIs, overrides, supplied options, callback hooks, unused parameters, ambiguous names, and incomplete reference evidence.
- Detect private one-caller factories that only construct one fixed product with unchanged arguments, while excluding reused factories, transformations, lifecycle, validation, selection, decoration, and public composition boundaries.
- Detect configuration options supplied through inline objects by every visible caller but never read by the private implementation, while excluding dynamic, forwarded, destructured, computed, public, and incompletely resolved configuration.
- Validate the new YAGNI rules through C++, C#, Go, Java, TypeScript, Python, and Rust adapters, with language-aware visibility and parameter parsing and explicit metadata language contracts.

### Improved

- Store analysis caches in the operating system's user-cache directory instead of modifying analyzed repositories, with `--no-cache` for one-off runs and `--cache-dir` for explicit persistence.
- Move the canonical product, documentation, and native installer URLs to `toolbunker.dev/codebuster`.
- Treat nested Dart libraries outside `lib/src` as public package entry points so exported provider libraries and their implementations are not reported as dead files.
- Classify conventional `vendored` directories as third-party source and top-level `templates` trees as example scaffolds.
- Avoid sensitive-logging findings for non-secret object metadata and accept owned Dart sinks closed through a local alias.
- Exclude multiline function and constructor parameters from cross-language public mutable-state findings.


## 0.7.1

### Improved

- Reuse compiled regular expressions across analysis passes and refine repeated-traversal, public-state, policy-literal, and peer-file naming advisories to remove self-analysis noise.
- Describe single-use contracts explicitly as speculative extension points so coding agents can recognize premature abstraction.
- Add a shared semantic diff model and advisory checks for broad refactors, style drift, untested behavior changes, speculative option bundles, and declaration-heavy abstractions.
- Detect newly unused private declarations, single-caller forwarding wrappers, and disconnected symbol churn in focused diffs.
- Flag newly added APIs with three or more Boolean options before opaque mode combinations spread to callers.
- Accept standard universal-selector border-box resets while retaining CSS universal-selector findings for broad matching rules.
- Treat scalar processing and explicit data projections as ownership boundaries rather than feature envy, and keep parsed TOML, JSON, and SARIF values behind typed object boundaries.
- Replace avoidable null assertions across source discovery, CLI gates and graphs, reporting, plugins, analysis pipelines, metadata registries, result buckets, duplication indices, language adapters, and rule packs with checked values; centralize mandatory map lookups and numbered or named regular-expression captures behind invariant-reporting accessors; and recognize map lookups proven by matching key iteration or `containsKey` control flow.
- Tighten project-wide advisory precision by requiring cross-file policy evidence, excluding generic counters and private implementation models, recognizing projection factories, and excluding analyzer, rule-pack, visitor, rule-registration, and finding-emission infrastructure from domain-design heuristics.
- Add repository-local agent guidance and a rule-development skill covering semantic evidence, precision safeguards, cache-version contracts, regression design, verification, and user ownership of committed changes.
- Move canonical user documentation to `toolbunker.dev`, refresh the README around focused findings for developers and AI agents, and remove the duplicate repository documentation tree.


## 0.7.0


### Added

- Separate framework rule overlays from source-language registries, with detected Flutter and React profiles and framework-aware rule metadata.
- Detect one-method C#, Dart, Java, and TypeScript abstractions with one stateless implementation constructed once.
- Add conservative clean-code checks for public mutable state, commented-out code, placeholder names, mixed boundary responsibilities, repeated policy literals, local file naming outliers, changed public APIs without related tests, and changed-function complexity regressions.
- Add Flutter profile checks for immutable widget constructors, lazy lists, image caching, widget keys, build purity, async context safety, controller ownership, localization, assets, form validation, BLoC side effects, widget injection, and adaptive controls.
- Detect FastAPI projects and add 25 conservative checks for route contracts, authentication, transport security, request logging, database lifecycle, query bounds, background work, settings, module cohesion, and changed-route integration tests.

### Improved

- Preserve Dart production reachability through generated routers and other generated dependency bridges without analyzing generated files for findings.
- Honor root-anchored `.gitignore` patterns and retain Dart source under command-oriented `cmd/commands/build` directories.
- Require explicit untrusted-input provenance for Dart path-traversal hotspots instead of treating generic filename parameters as attacker-controlled.
- Recognize generated-by headers paired with “do not modify” provenance, including Drift versioned-schema outputs.
- Avoid listener-lifecycle advisories for collection values owned and disposed by Flutter hooks.
- Detect C# archive extraction paths derived from `ZipArchiveEntry.FullName` without a containment check, including local extraction wrappers.
- Recognize public Python packages in nested workspace `src` layouts when computing dead-file reachability.
- Parse PEP 695 generic function declarations without treating type parameters as part of the function name.
- Treat `None`, `null`, and `undefined` string sentinels as placeholders rather than hardcoded Python credentials.
- Accept deliberately class-qualified Python function names when the function is installed as a local monkey-patch replacement.
- Recognize top-level PEP 420 namespace packages as public Python dependency roots.
- Classify `tests-unit` directories as tests and `*_examples` directories as examples.
- Honor explicit Pylint and Ruff suppressions for equivalent Python style rules.
- Honor matching inline `# noqa` directives for Python import-placement findings.
- Avoid digit-grouping suggestions for SQL, where underscore-separated numeric literals are not portable.
- Exclude predominantly literal SQL `VALUES` data and archived SQL snapshots from duplicate-code findings.
- Infer neutral SQL files as MySQL only from repeated sibling syntax, while preserving explicitly named PostgreSQL files.
- Track Go loop scopes across nested blocks without reporting defers scoped by an immediately invoked function.
- Require explicit `net/http` client type evidence before treating generic Go `Do` methods as HTTP responses.
- Exclude leading license headers and dependency manifests from implementation comment-density findings.
- Avoid Go defer-in-loop findings when an unconditional return, break, continue, or goto prevents the next iteration.
- Exclude duplicated Go implementations selected by complementary single-tag build constraints.
- Require `os.O_CREATE` before treating a Go `OpenFile` mode as an effective creation permission.
- Recognize HTTP response bodies closed by a typed local helper.
- Ignore Java `serialVersionUID` values in digit-grouping advice because they are opaque serialization identifiers, not human-readable quantities.
- Avoid TypeScript security findings for `Function` constructors and `innerHTML` ternaries whose inputs are entirely static string literals.
- Exclude conventional JavaScript and TypeScript `.backup` source copies from production analysis.
- Recognize conventional JavaScript and TypeScript tooling directories at any workspace depth when evaluating console output and metadata parsing.
- Avoid AI prompt-injection hotspots for explicitly defensive quoted examples and for unrelated properties such as session message counts.
- Treat conventional development, playground, and benchmark trees as JavaScript/TypeScript tooling, and accept static HTML passed through explicit Trusted Types wrappers.
- Exclude conventional `.gen` JavaScript and TypeScript outputs, including generated TanStack Router route trees, from production findings.
- Recognize substantial formatted Babel JavaScript bundles from their emitted helper set, including ESM and CommonJS outputs.
- Allow intentional console output in executable Node.js entrypoints identified by their shebang.

## 0.6.0

### Added

- Add conservative C# advisories for data clumps, interface segregation pressure, refused inheritance, and middle-man delegation.
- Extend C# OOP analysis with strategy dispatch, state behavior, feature envy, service-locator, observer-notification, and message-chain advisories.
- Complete C# OOP parity with dominant-boundary bypass, repeated adapter-mapping, and sibling template-workflow advisories.
- Add conservative Java data-clump and middle-man delegation advisories.
- Detect Java interface-segregation pressure and rejected superclass operations.
- Add Java strategy-dispatch, state-behavior, feature-envy, and message-chain advisories.
- Detect distributed Java service-locator dependencies and repeated observer broadcasts.
- Complete Java OOP parity with dominant-boundary bypass, repeated constructor mapping, and sibling workflow advisories.
- Add the complete conservative TypeScript OOP advisory pack for design, behavior, collaboration, boundaries, and workflows.

### Improved

- Reduce Java noise for deliberately ignored empty catches, externally defined annotated signatures, and forwarding constructors.
- Ignore Java `ObjectInputStream` imports until production code actually uses the deserialization type.
- Exclude control-flow calls such as returned decorator callbacks from TypeScript data-clump declarations.
- Analyze TypeScript arrow-property methods across the OOP advisory pack.

## 0.5.0

### Added

- Detect direct Dart implementation access that bypasses a dominant factory, facade, repository, or proxy boundary.
- Identify repeated Dart parameter groups and repeated callable variant dispatch as value-object and strategy candidates.
- Detect Dart interface-segregation pressure and repeated mutable lifecycle-state behavior.
- Detect repeated Dart object translations and near-identical sibling override workflows as adapter and template-method candidates.
- Detect Dart feature envy and distributed service-locator dependencies as responsibility and dependency-ownership advisories.
- Detect repeated Dart observer broadcasts and deep collaboration message chains.
- Detect rejected Dart superclass operations and predominantly forwarding middle-man classes.

## 0.4.0

### Added

- Add Odin discovery, local package graphs, procedure extraction, and focused correctness and memory-safety rules.
- Detect uniform repeated Flutter `SizedBox` gaps that can use `Row.spacing` or `Column.spacing`.
- Detect Python Requests calls that explicitly disable TLS certificate verification.

### Improved

- Resolve every branch of conditional Dart imports and exports so platform-specific implementations remain reachable in dependency graphs.
- Classify conventional Dart protobuf outputs as generated source.
- Require an established Flutter shared component to dominate direct framework-control usage before reporting bypasses.
- Recognize `*-examples` directories as example source.
- Improve Python import graphs, package reachability, type-only imports, symbolic secret assignments, and explicitly non-security hash usage.
- Execute registered Go findings in repository results, recognize conventional `testenv` packages, detect modern world-writable file modes, and avoid treating non-shell `-c` invocations as shell injection boundaries.
- Exclude Go declaration and interface documentation from implementation-comment density advisories.

## 0.3.0

- Add checksum-verified native installers and a channel-aware `cb update` command.
- Add Rust module graphs and focused correctness, safety, security, and test-boundary analysis.
- Add Mojo import graphs, function extraction, current-syntax migration checks, and raises-contract analysis.
- Resolve Dart multi-package workspace imports and remove large false dead-file floods.
- Add repeated runtime-bootstrap detection for Dart, Cargo, Go, .NET, Maven, and Gradle tests.
- Reuse one compiled Code Buster executable across process-based tests and CI verification.
- Complete real-world C#, Java, and TypeScript validation across 45 external repositories.
- Improve C#, Java, Rust, and TypeScript precision for test code, secrets, cryptography, SQL, interop, generated sources, and conditional compilation.
- Make advisory analysis honor C# namespace policy and exclude API documentation from implementation-comment density.
- Mark C#, Java, and JavaScript/TypeScript real-world validation as five out of five.

## 0.2.0

- Add project-level Flutter, HTML, and CSS UI consistency analysis.
- Detect established Flutter component bypasses and repeated design implementations.
- Add focused Java reliability, performance, and maintainability rules.
- Add scan-friendly color output for Git history hotspots.
- Replace the generated documentation site with canonical GitHub Markdown and a static project homepage.
- Add reproducible Terminalizer demonstrations and zero-build GitHub Pages deployment.

## 0.1.0

- Introduce the `cb` command-line interface for deterministic repository analysis.
- Add architecture, dependency, duplication, complexity, security, style, and quality analysis.
- Support Dart, C++, C#, Go, Java, JavaScript, Lua, Nim, Python, SQL, and Wren projects.
- Add configurable rule policies, baselines, caching, safe fixes, and machine-readable reports.
- Provide GitHub Actions, Gradle, Maven, and Visual Studio Code integrations.
