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

CB recognizes generated Javadoc pages by the generator comment at the
start of the document head and stock stylesheets by their paired Javadoc
and document-style comments. CB also checks for the classic Javadoc
method-table script and the combination of path, theme and source-set
markers in Dokka HTML. The production test-import check also
recognizes Jest and Vitest configuration files and Rust modules with
a leading `#![cfg(test)]` gate.

CB treats a standalone CSS icon table as vendored when it has a versioned
copyright and license notice with an HTTPS link and at least 128 glyph
mappings. Adding ordinary style rules keeps the sheet in scope. Use
`--include-vendored` or a `classification.production` override to review it.

### Reviewing tests

Run `cb review --include-tests --advisory` to inspect selected test files.
Use `cb review --changed --include-tests --advisory` to compare local edits
with HEAD. These seven checks are advisory by default. They do not count
toward `yagni-concentration`, even in files that also contain production code.

| Test framework | Assertions checked | Newly skipped tests |
| --- | --- | --- |
| Rust, including inline tests | `assert!`, `assert_eq!` and their debug forms | `#[ignore]` |
| Go | Testify `assert` and `require` equality and boolean checks | A leading unconditional `Skip`, `Skipf` or `SkipNow` on the test parameter |
| Java | JUnit `assertEquals`, `assertTrue`, `assertFalse` | `@Disabled`, `@Ignore` |
| Python | `assert True` and unittest equality and boolean checks | Direct `pytest.mark.skip` and `unittest.skip` decorators |
| JavaScript and TypeScript | Jest-style matchers and Node `assert` | `.skip`, `xit`, `xtest` |
| Dart | `expect` | No skip detection |

- `test-constant-assertion` and `test-self-comparison` flag simple passing
  literal comparisons and repeated names. Ordinary Python `assert x == x`
  remains covered by `operation-on-same-value`.
- `test-swallowed-failure` looks for a leading expectation with an empty
  catch in Dart, JavaScript and TypeScript, or a Python assertion followed
  by `except AssertionError` with only `pass`.
- `test-mocks-subject` checks direct comparisons against the value just
  configured on a Jest, Vitest or Python mock.
- `test-without-verification` checks empty test bodies, including Python
  `pass` and `...`, in the first five rows above. Helper calls and smoke
  tests can provide meaningful coverage.
- With a Git base, `test-newly-disabled` checks the transitions above.
  `test-assertion-weakened` checks a lone exact integer or boolean comparison
  replaced by `toBeDefined()`, `is not None` or `assertNotNull()` on the same
  name in JavaScript/TypeScript, Python or Java respectively. Both require
  a unique matching test name in the same file at both revisions.

The constant, self-comparison and empty-body checks skip embedded runner
fixtures and TypeScript type tests. Named equality tests can check reflexivity
deliberately. Empty-body checks also recognize Spring Boot context startup,
pytest-bdd scenario bindings and nested Python helpers.

These checks recognize common direct syntax. Custom wrappers, conditional
skips and suite-level configuration can fall outside their scope. Rust
checks target functions with `#[test]`, `#[tokio::test]` or
`#[async_std::test]`. Ordinary production assertions stay out of scope.

### Size and dependency advisories

Use `cb review --changed --advisory` to catch a file that grows past
the configured limit, even when the edit is at the bottom. The finding
stays on line 1. CB compares the base file with the same limit, so an
unrelated edit below line 1 in an already oversized file stays quiet.
The same comparison applies to `--changed-base` and `--pr`.

Changed reviews use the extracted function range for complexity findings.
An edit inside an already complex function can surface `complex-function`.
Use `--only changed-complexity-regression` to focus on named functions
whose measured complexity increased by at least four points to ten or more.

For duplicate blocks, near-duplicate functions, repeated conditions and
C# `goto` statements, a changed occurrence can represent the group.
The other locations remain available in `related_files` in JSON reports.

Run `cb review --advisory` to see files over 2,000 lines and functions over
200 lines. Counts include comments and blank lines. A final LF or CRLF
terminates the last line without adding another. To change either threshold,
set `max_file_lines` or `max_function_lines` under `[analysis]`. Zero disables
the corresponding check. Explicit function limits retain their existing
actionable behavior. To customize the limit and keep it advisory, use

```toml
[analysis]
max_function_lines = 150

[rules.mode]
long-function = "count"
```

For complexity, CB measures nested Python functions and block-bodied
JavaScript and TypeScript callbacks separately. A nested handler's branches
count once, while its lines still count toward the enclosing function's
length. Python counts decisions in f-string replacement fields and after
floor division (`//`). A `match` statement contributes to cognitive complexity and
its `case` arms to cyclomatic complexity. Using either word as a name
does not add a decision. Python function lengths exclude trailing blank separators.

Go measures named functions and methods with bodies, including generic
functions. A declaration implemented outside Go has no body to measure.
Cyclomatic complexity counts `if`, `for`, non-default `case` clauses,
`&&` and `||`. Decisions in function literals count toward the enclosing
function.

JavaScript and TypeScript configuration keys such as `if:` and
`catch:`, as well as member names in `promise.catch()` and `Symbol.for()`,
do not count as branches, including in changed-code comparisons.
CB ignores regular expression literals and template text while counting
decisions inside template interpolations. For TypeScript functions and
methods, CB skips object and generic return types when locating the body.
This keeps decisions in nested callbacks separate from the enclosing score.
In JavaScript and TypeScript, decisions in block arrow parameter defaults
belong to the callback. A parenthesized JSX initializer keeps its own
decisions even when it contains a callback.

When comparing named functions against a base revision, CB excludes
nested block callbacks, optional
chains and nullish defaults from the enclosing function’s score. Ternary
conditions still count in that comparison. Words such as `for` and `if`
in JSX text only count when they resemble control headers. CB counts
`case` only when it resembles a label inside a switch body.

The JavaScript and TypeScript array membership rule skips calls such as
`row.tags.includes(key)` in a simple `for (const row of rows)` loop. Inside
a nested loop over keys or a callback such as `keys.some(key =>
row.tags.includes(key))`, the same array can be scanned repeatedly and
the rule can still report it.

Run `cb review --only dependency-hotspot --advisory` to find complex logic
in highly connected files. A file must have at least five direct importers,
eight local dependencies and a function above a configured complexity
threshold. Go counts distinct packages in both directions. Each advisory
points to the first qualifying function and lists up to eight example
dependencies. Review the file's responsibilities before deciding to split it.

Three more advisories help review module boundaries. Run
`cb review --advisory --only long-dependency-chain` or substitute another ID.

| Rule | Evidence |
| --- | --- |
| `long-dependency-chain` | At least eight consecutive dependencies. Each intermediate file has exactly one importer and one dependency. |
| `unstable-dependency` | A file with at least five importers and at most two dependencies is the only importer of a file with at least eight dependencies. |
| `mixed-file-responsibilities` | One file has at least three external systems with two dedicated functions each, or two systems with four each. |

The first two use resolved load-time dependencies among selected files and
skip Go package imports. Rust edges require an explicit `use` at the recorded
location. Instability here describes the direction of dependencies.
CB does not measure change frequency. A deliberate facade or pipeline may be worth
keeping.

The two responsibility checks use named functions of at least eight lines.
They recognize Python functions and methods, including `async def`, and
JavaScript and TypeScript functions and named block arrows. Nested named
helpers in those languages are analyzed separately, including one-line
Python helpers. Inline JavaScript and TypeScript callbacks count
toward their enclosing function. Other supported brace-delimited languages
allow up to 32 lines from the start of the parameter list to the opening brace.

`mixed-boundary-responsibility` looks for three or more systems in one
function. Explicit telemetry calls can count here. Routine logging does
not count. The file-level check skips telemetry and looks for separate
groups of functions. Both checks skip common orchestrators.

### Private packages and entry points

Run `cb dead --advisory` for private package checks. Use `--include-tests`
to distinguish helpers used only by tests from exports with no visible uses.

- `re-export` identifies explicit forwarding through Rust `pub use`, Dart
  `export` and JavaScript or TypeScript re-exports, including multiline and
  type-only forms. It reports one finding per file and lists additional
  locations in `related_files`. Review whether the facade provides a
  deliberate API boundary.
- `dead-export` checks named Rust exports in crates with `publish = false`
  and named JavaScript and TypeScript exports in packages with
  `"private": true`. It counts identifiers in selected code and recognizes
  JavaScript template interpolation and JSDoc `typeof` references.
  Named imports in Svelte scripts count as uses. With automatic language
  selection, CB also reads eligible Vue scripts, leading named imports
  in MDX and named imports in Astro frontmatter and scripts. Named imports
  from excluded JS/TS tests can also establish use. These extra references
  do not increase selected file or line counts. MDX, Astro and test imports
  support relative paths and single-target exact or prefix mappings such as
  `"@/*": ["./src/*"]` in the nearest tsconfig or jsconfig.
  CB checks the nearest package for framework dependencies. It recognizes
  standard SvelteKit and TanStack file routes under `src/routes`, React Router
  root and server entry hooks, and Next.js App Router, Pages Router, metadata,
  middleware, proxy, instrumentation and MDX entry points.
  TanStack Start's `getRouter` in `src/router` counts when the module calls
  `createRouter`. Next.js API handlers under URL segments ending in `-tests`
  stay in production scans unless explicitly classified otherwise.
  CB skips type and interface declarations when a script in the owning
  package redirects `supabase gen types typescript` to that literal file.
  For literal namespace reads and named imports from tests, MDX and Astro,
  CB follows `package.json` exports when a dependency uses `workspace:*`, `workspace:^` or `workspace:~` and the package
  name is unique. Local path aliases take precedence. Exact subpaths override
  single-wildcard patterns, including explicit `null` exclusions. CB follows
  conditional exports when runtime branches agree on one file, ignoring
  separate `types` declarations. Conflicting branches and fallback arrays
  remain unresolved. Findings on resolved entry points identify the package
  import and link the manifest so you can check consumers before removal.
  For compiled exports, CB uses explicit `rootDir` and `outDir` in the
  package's own `tsconfig.json` to map emitted files back to selected
  TypeScript sources. For example, `dist/ui.js` can resolve to `src/ui.ts`.
  Relative `extends` paths and arrays can inherit settings from JSON files
  inside the scan root. Later bases override earlier ones, and the child
  overrides its bases. Relative paths start at the defining config, while
  `${configDir}` refers to the child directory. CB skips compiled mappings
  for unresolved bases, cycles, chains over 32 config visits, explicit
  `files` lists, mixed JS builds and builds without per-file JS output.
  Package-name bases and ambiguous source mappings remain unresolved.
  Findings based on this mapping also link the TypeScript configuration.
  Use `cb dead --only dead-export --verbose` to see why each symbol was
  flagged and which uses CB may have missed. JSON includes this explanation
  in each finding's `why` field.
  Default exports can be imported under another name and are skipped.
  TypeScript declaration files can supply references. CB skips their
  declarations as dead-export candidates. A lookup like `hooks["start"]`
  counts when `hooks` is a namespace import from a resolved relative module
  or a simple `const` bound to `await import(...)` or `require(...)`.
  CB follows simple `const` aliases and relative `export *` chains for
  these lookups. Passing a schema namespace directly to `drizzle()` also
  counts as a use of tables and relations created with Drizzle's named
  factory imports. Other helpers and types remain eligible for review.
  Another private JS or TS module declaring the same name
  does not establish a use. Other identifier matching remains conservative
  across files. Check computed keys, shadowing and external consumers before
  deleting an export.
- `dead-file` also checks private JavaScript and TypeScript apps when you set
  `entry_points = ["src/main.ts"]` under `[files]` in `code-buster.toml`.
  List every runtime entry. CB follows resolved imports, re-exports and
  literal dynamic imports. It skips uncertain graphs and packages with
  manifest entry points. Unreachable files are reported once per file.
- `unused-dependency` checks direct runtime dependencies in private npm
  packages, Rust crates with `publish = false` and Dart packages with
  `publish_to: none`. CB needs to see at least one declared dependency in
  use in the selected files. Findings point to the manifest declaration.
  npm type imports and subpaths count. Leading TypeScript directives such
  as `/// <reference types="pkg" />` count as compile-time usage in both
  production and test files. Both npm dependency checks recognize explicit
  plugin lists in Prettier, Babel and PostCSS settings in `package.json`,
  including Babel presets. They also recognize peers of directly imported
  runtime dependencies in npm lockfiles v2 and v3, including optional peers.
  CB checks the nearest locked installation first in workspaces.
  When application code loads the npm package `config`, CB counts the
  declared `yaml` parser or, if absent, `js-yaml` for `.yml` and `.yaml`
  files named `default`, `production`, `local` or `custom-environment-variables`
  under that package’s `config/` directory. This check uses file presence.
  Custom directories and runtime parser overrides may change what loads.
  Cargo checks non-optional registry versions using local crate names,
  including aliases. For qualified `wayland-scanner` calls, both dependency
  checks account for `wayland-backend` in generated interfaces and possible
  `bitflags` usage in generated client or server code. CB does not read the
  protocol XML, so an unused `bitflags` dependency can go unreported when
  the protocol has no bitfields. Generator calls in tests alone do not
  establish a test-only import. Dart checks version constraints and counts
  conditional imports and exports.
- `test-only-dependency` reports a runtime dependency imported only by
  test files. Run `cb dead --advisory --only test-only-dependency` to see
  the manifest entry and importing files. Both dependency checks consult
  discovered test imports by default. `--include-tests` also includes those
  files in the main scan. Embedded tests follow their containing file.
  Check generated code, plugins and shared test helpers before moving a
  dependency to development dependencies or removing it.
- `dev-dependency-in-production` flags production imports of packages
  declared only as development dependencies. It lists importing files at
  the manifest entry. CB checks common npm application paths, Rust imports
  under `src/` and Dart directives under `lib/` and `bin/`. Explicit
  TypeScript type imports and recognized Rust test scopes are excluded.
  For both production import checks, CB excludes npm benchmark modules
  and common test helpers directly imported by tests. CB also recognizes
  npm build, test, lint and typecheck scripts that invoke `node`, `tsx`,
  `ts-node` or `bun` directly in tooling directories such as `scripts/`.
  This covers their direct imports of other tooling files. A visible
  runtime import or explicit entry point keeps a shared helper in scope,
  including literal targets in `main`, `module`, `bin` and `exports`.
  For development dependencies, CB recognizes conventional Vite browser
  builds with a selected Vite config and a module entry in `index.html`.
  It follows relative imports, including helpers imported by Vue components
  directly referenced from the browser graph. For SvelteKit, CB checks for
  the static adapter and `ssr = false` in the root layout before treating
  routes and libraries as client code. Visible server and shared imports
  remain eligible, and undeclared imports are still checked.
  CB also recognizes Vite aliases that select diagnostics during `serve`
  and an empty module for a default build. An explicit environment flag
  may still enable diagnostics. For direct `alchemy deploy` scripts, CB
  recognizes a single named import used only in the stack’s `secrets` list.
  A worker or server that imports the same helper keeps the warning.
  CB cannot evaluate arbitrary shell commands, aliases or bundler settings.
  Check the deployment before moving a dependency. A server package may
  have consumers outside the bundle being built.
- `undeclared-dependency` flags a production import when the private
  package relies on an installed dependency it does not declare. CB checks
  npm lockfiles (versions 2 and 3) and transitive entries in a local
  `pubspec.lock`. For locked npm workspaces, CB checks the nearest
  installation from the importing package up to the lockfile root.
  A local link or incomplete entry takes precedence over a hoisted copy.
  CB reports the first import and links the owning manifest
  and other importing files. Check aliases and lockfile freshness before
  adding a dependency. Without a supported lockfile this check stays silent.

### Python packages and re-exports

Use `cb inspect --path app/main.py src/hooks/registry.py` to check how
a caller reaches a registration helper. For example,
`from hooks import register` can lead through `src/hooks/__init__.py` to a relative import
of `register` from `.registry`. The graph follows the imports even when
the caller uses the imported name only as a decorator.

Repository-root modules take precedence. CB also checks the top-level
`src/` directory and nested workspace packages with an `__init__.py`.
When several workspace packages share a name, CB requires a matching
package in the importer's own source directory. CB does not execute
decorators, inspect installed distributions or evaluate custom import hooks.

### TypeScript assertions and explicit types

Use `cb review --only ts-any --advisory` to review uses of `any`, including
simple type aliases. A rename such as `import { check as any }` is a value
binding. The same spelling in `input as any` bypasses type checking.

Use `cb review --only ts-non-null-assertion --advisory` to check assumptions
such as `callback!()` and `values![index]`. CB skips direct reads immediately
after a check such as `if (!value) return` or inside `if (rows[i] != null) {`.
For a nearby `string` parameter, CB also recognizes literal length checks
and simple forward loops from zero to the string length. An array can
contain holes or null elements even within its bounds, so CB still reports
reads guarded only by array length.

For a typed map such as `new Map<string, number>()`, CB skips an immediate
`counts.get(key)!` inside `if (counts.has(key)) {`. It also recognizes a
return on a missing key, initialization of a missing array bucket, and
iteration over `counts.keys()`. These checks require the same map and
identifier key. CB keeps the advisory for nullable or unknown value types,
deferred reads and intervening mutations.

### Resource ownership and async loops

- `py-resource-not-closed` recognizes an instance field assignment through
  a method in the same class when the method returns its first argument
  unchanged. Check cleanup on error paths separately.
- `py-logging-exception` ignores a blank `print()` in an exception handler.
  A message sent to standard output can still trigger the rule.
- `ts-await-in-loop` recognizes fixed-size batches joined with `Promise.all`
  when the loop stride matches the slice width. A map callback can return
  a call that passes the item directly in an options field. A detached
  call or a mismatched slice width still warrants review.
  CB also recognizes a named `chunk` import when a loop splits a list
  into fixed-size groups and immediately awaits `Promise.all` or
  `Promise.allSettled` over an async map of that group. Check the helper's
  actual behavior before assuming it limits concurrency.

### JSX HTML review

`ts-inner-html` reports raw HTML sinks for review. In simple JSX lists,
CB recognizes a string field such as `row.html` when every record in a
single-use local array defines it as a literal. Spreads, aliases and
mutations keep the warning. For HTML supplied through props or generated
at build time, check how the producer escapes or sanitizes it.

For JSX, CB recognizes a complete `DOMPurify.sanitize(input)` result,
including a local constant or a simple synchronous wrapper. A direct named
import such as `import { render as clean } from "./html"` can resolve to
a chain of wrappers in selected files. Each helper must return the entire
result of the next call. CB follows named re-exports and a file containing
only one `export * from "./source"` statement. Cycles, ambiguous exports,
and missing modules keep the warning.

CB also checks React `useMemo` callbacks
that return the sanitized value or a literal fallback. Expressions such as
`clean(input) || input` and `clean(input) + suffix` still warrant review.
CB does not evaluate sanitizer configuration or dynamic imports.

### JavaScript and TypeScript JSON recovery

Run `cb review --advisory --verbose --only ts-json-parse-unsafe` to check
where malformed JSON could throw. A schema validator runs after parsing,
so inspect where the caller catches syntax errors. CB recognizes common
try/catch patterns and some private synchronous helpers.

The separate `ts-localstorage-json` advisory checks direct reads such as
`JSON.parse(localStorage.getItem("prefs"))`. Even if a catch block handles
malformed JSON, a value stored by an older release may need migration.
CB recognizes a direct return such as
`return prefs.parse(JSON.parse(localStorage.getItem("prefs")))` inside
a simple try/catch when `prefs` is a stable module-level schema such as
`const prefs = z.object({ theme: z.string() })` with `import { z } from "zod"`.
The same applies to `safeParse`. Without a catch, malformed input can throw
before either method runs. A TypeScript cast alone leaves the advisory in place.

CB also recognizes simple manual checks inside a try/catch. For example,
after `const ids = JSON.parse(localStorage.getItem("ids") ?? "null")`,
`return Array.isArray(ids) && ids.every(id => typeof id === "string") ? ids : []`
checks both the container and its elements. For objects, check that the value
is a non-null object and exclude arrays. CB recognizes a returned scalar
field or a new object built from individually checked scalar fields.
Returning the entire parsed object can pass unchecked fields to the caller.

### Dead code and forwarding wrappers

Use `cb review --advisory` to see these checks. Add `--only <rule-id>` to
inspect one rule at a time.

- `unused-private-function` checks local JavaScript and TypeScript module
  functions, static C and C++ functions, private Rust free functions,
  unexported Go functions and private top-level Dart functions. C++ checks
  skip files with unresolved quoted headers. Dart checks skip libraries with
  parts. Go references count across selected files in the same directory.
  Rust skips external submodules, literal `include!` fragments and intentionally
  unused underscore-prefixed helpers. Check excluded tests, generated bindings
  and dynamic entry points before removing code.
- `test-only-private-function` identifies private helpers whose only visible
  references come from Rust inline tests or selected Go test files. Use
  `cb review --advisory --include-tests --only test-only-private-function`
  to include Go tests. The finding points to the first test reference.
  Without test sources, a Go helper may appear unused in the production scan.
  Helpers defined in test files are already test support. For Rust,
  `rust-unwrap`, `rust-expect` and `rust-panic-macro` also treat those files
  like inline test scopes. The same applies to a separate Rust module
  declared directly under `#[cfg(test)]`. A runtime declaration of the same
  module keeps it eligible. CB resolves conventional module paths only.
  Explicit production overrides remain eligible.
- `repeated-condition` groups complete single-line checks in the same file.
  It ignores Python strings and comments when looking for control flow and
  skips incomplete conditions such as an open parenthesis across lines.
- `unused-private-method` checks JavaScript and TypeScript `#methods` and
  explicit `private` methods in TypeScript, Java and C#, plus private Dart
  methods. It skips partial C# types, Dart libraries with parts, constructors,
  annotated hooks and Java serialization callbacks.
- `unreachable-statement` looks for a statement after a standalone return
  at the same indentation in Python, JavaScript, TypeScript, Rust, Go, Java,
  C# and C++. Dart uses its existing `dart-unreachable-statement` rule.
  The return must end in a semicolon outside Python and Go.
- `identical-branches` compares the original bodies of simple `if` and `else`
  pairs in those languages and Dart, preserving literal values. It checks braced
  blocks and single-statement Python branches.
- `unreachable-branch` checks literal false conditions and plain `else` blocks
  after literal true conditions in those same languages. It requires braces
  outside Python and skips Python import-only guards. It does not evaluate flags.
- `single-use-trivial-wrapper` also checks underscore-prefixed JavaScript and
  TypeScript block arrows that return a local call with unchanged arguments.
  Exported wrappers and wrappers with additional references are skipped.

### Simplifying conditionals

These advisory rules check simple identifier conditions in JavaScript,
TypeScript, Python, Rust, Go, Java, Dart, C# and C++. They group repeated
examples by file.

- `redundant-boolean-expression` finds opposite boolean literals returned by
  an `if` and `else` pair, including Rust tail expressions. It also checks
  conditional returns in JavaScript, TypeScript, Java, Python, Dart, C# and
  C++. Preserve the boolean result
  when simplifying. For example, `return value ? true : false;` can become
  `return Boolean(value);`.
- `else-after-return` checks for a single unconditional return followed by
  an `else` that starts with a call or assignment. It skips paired returns.
- `collapsible-if` looks for an outer guard containing only another guard.
  Neither guard can have an alternative branch. Keep the original evaluation
  order if you combine the conditions.

### Finding duplicated validation logic

Run `cb duplication --advisory` to see repeated conditions. Three single-line
guards in one file can form one advisory even when the object name changes.
For example, `user.active && user.verified && user.limit > 0` matches the same
checks on `account`. A different limit or a mix of objects keeps them separate.

For exact blocks, whole-line Python module imports and static JavaScript or
TypeScript binding imports separate the code on either side. This includes
imports inside top-level Svelte script blocks. These imports cannot
push a short match over the minimum length. Dynamic imports, side-effect
imports such as `import "./setup"`, local Python imports and lines that
also execute code stay in the comparison.

To compare functions as well, set `duplication_mode = "normalized"` under
`[analysis]` in `code-buster.toml`. The default is `"exact"`. Normalized and
semantic modes can flag functions that differ only by a consistent parameter
or local variable rename. CB reports each group once, with
links to all functions that directly match the reference at 86% similarity
or higher. The percentage for a group reflects its least similar match.
A linked function can start another group when it matches additional code.
Changed-line reviews point to a matching function in the diff.

Trailing blank lines do not count toward the seven-line minimum for
near-duplicate functions. CB ignores comments in JavaScript, TypeScript
and Java, along with standalone Java `@Override` markers. It skips simple
anonymous Java callbacks made up entirely of empty overrides. Calls inside
callbacks and other annotations still contribute to the comparison.
Splitting a Java string into several literals joined by `+` does not add
operations to the similarity score.

In Python, CB excludes a standalone leading
docstring from both the line count and the similarity score. Strings used
in assignments or returned by a function still count. CB also skips Python
stubs such as a method whose body is only `...`.

For simple `try`/`catch` wrappers that return one call and fall back to
`null`, `false` or `undefined`, CB checks that the called names match.
For example, `return read(key)` and `return decode(key)` do not become
duplicates just because both catch blocks return `null`. The same call-name
check applies to anonymous JavaScript and TypeScript arrow callbacks that
read a property into a local, check it and make a single simple call.

Semantic mode also compares external contracts. For Python, a slash-prefixed
key in `mapping.get()` needs HTTP evidence such as a known client name or
an awaited call. In Go, CB includes literal route prefixes from direct
`router.Group()` assignments. It also checks the text after SQL table names
to avoid reading instructions in help text as inserts or deletes.

Each actionable group counts once for `--fail-on-issues`. Check that the implementations
should evolve together before extracting a shared function.

### Reviewing small abstractions

Run `cb review --advisory --only oop-single-use-abstraction` to look for
interfaces with one or two small operations, a single stateless implementation
and one visible construction. Check for external consumers, dependency
injection and test seams before removing a contract.

Two related advisories can help with the same review. Pass either ID to
`--only` to inspect it separately.

- `oop-middle-man-delegation` flags a class with three or four public instance
  methods when every method forwards unchanged to one field and the class has
  no other methods besides constructors. For five or more public instance
  methods, the threshold is 80% forwarding to the same field.
- `single-product-factory` now also checks private Rust functions and
  unexported Go functions with a single visible call in the same file.
  A direct struct literal must pass each parameter to its matching field
  unchanged. Check whether the factory protects a construction boundary
  before inlining it. In Java, C#, JavaScript and TypeScript, the rule
  requires an explicit `new` expression. A call such as `Registry.create(x)`
  can select an implementation or return a cached instance.

### Cache and configuration

After an edit, CB can skip file-local checks that previously found nothing
in an unchanged file. This applies to the generic, Rust, complexity,
clean-code, local dead-code, regex, and AI security packs. CB still checks
project-wide relationships and reruns files with findings.

Each pack stores up to 100,000 fingerprints in one snapshot. Comment checks
also cache file paths and counts for up to 100,000 files in a separate
snapshot capped at 16 MiB. CB recalculates the comment-density median for
the current project and compares duplicate blocks across all selected files.

A report's `findingsHit` indicates reuse of the complete result, so it stays false
for partial reuse. Focused `--only` reviews and uncached scans bypass
the snapshots.

CB starts a daily cleanup during cached scans, including when you use a custom
`--cache-dir`. It removes graphs and findings unused for 30 days. Each scan
removes up to 32 files and checks a 20 ms budget between files. Validating a
large file can take longer. Cleanup resumes on the next cached scan until
the pass is complete. Use `--no-cache` to skip reads, writes, and cleanup.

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

You can preview migration of 0.16.0 complexity and JSX fingerprints and
size findings affected by the trailing newline correction. Use the same
source revision and analysis configuration as the original scan and a new
output file.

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
