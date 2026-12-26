mod membership;

use super::super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn honors_deno_file_and_balanced_node_directives_without_leaking() {
    let sources = BTreeMap::from([
        (
            "src/scoped.ts".to_owned(),
            "// deno-lint-ignore no-explicit-any\n\
                 const reviewed = call(\n\
                   input as any,\n\
                 );\n\
                 const unreviewed: any = input;\n\
                 // deno-lint-ignore no-console\n\
                 if (debug) {\n\
                   console.log(input);\n\
                 }\n\
                 console.log(input);\n\
                 // deno-lint-ignore no-non-null-assertion\n\
                 consume(input!.value);\n\
                 consume(other!.value);\n"
                .to_owned(),
        ),
        (
            "src/reviewed.ts".to_owned(),
            "// deno-lint-ignore-file no-explicit-any no-console\n\
                 const value: any = input;\n\
                 console.log(value);\n\
                 value!.save();\n\
                 eval(input);\n"
                .to_owned(),
        ),
        (
            "src/unrelated.ts".to_owned(),
            "// deno-lint-ignore-file no-var\nconst value: any = input;\n".to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "ts-any" | "ts-console" | "ts-non-null-assertion" | "ts-eval"
            )
        })
        .map(|finding| {
            (
                finding.path,
                finding.code,
                finding.line,
                finding.related_files,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            (
                "src/reviewed.ts".to_owned(),
                "ts-non-null-assertion".to_owned(),
                4,
                vec![]
            ),
            (
                "src/reviewed.ts".to_owned(),
                "ts-eval".to_owned(),
                5,
                vec![]
            ),
            ("src/scoped.ts".to_owned(), "ts-any".to_owned(), 5, vec![]),
            (
                "src/scoped.ts".to_owned(),
                "ts-console".to_owned(),
                10,
                vec![]
            ),
            (
                "src/scoped.ts".to_owned(),
                "ts-non-null-assertion".to_owned(),
                13,
                vec![]
            ),
            (
                "src/unrelated.ts".to_owned(),
                "ts-any".to_owned(),
                2,
                vec![]
            ),
        ]
    );
}

#[test]
fn rejects_directive_text_in_literals_and_misplaced_deno_file_directives() {
    let sources = BTreeMap::from([(
        "src/app.ts".to_owned(),
        "const text = '// deno-lint-ignore-file no-console';\n\
             const template = `// eslint-disable no-console`;\n\
             const regex = /console.log(input);eval(input)/;\n\
             // deno-lint-ignore-file no-console\n\
             console.log(input);\n\
             const typed: anything = input;\n\
             const cast = input as anyValue;\n\
             const actual: any = input;\n\
             // deno-lint-ignore no-console-extra\n\
             console.log(other);\n\
             eval(input);\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let findings = analyze(&context);
    let console = findings
        .iter()
        .find(|finding| finding.code == "ts-console")
        .unwrap();
    assert_eq!(console.line, 5);
    assert_eq!(console.related_files, ["src/app.ts:10"]);
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.code == "ts-any")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [8]
    );
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.code == "ts-eval")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [11]
    );
}

#[test]
fn honors_nearest_deno_rule_policy_and_explicit_enabling_over_biome() {
    let sources = BTreeMap::from([
        (
            "src/reviewed.ts".to_owned(),
            "const value: any = input;\nconsole.log(value);\nvalue!.save();".to_owned(),
        ),
        (
            "strict/app.ts".to_owned(),
            "const value: any = input;\nconsole.log(value);\nvalue!.save();".to_owned(),
        ),
    ]);
    let auxiliary = BTreeMap::from([
            ("biome.json".to_owned(), r#"{"linter":{"rules":{"suspicious":{"noExplicitAny":"off"}}}}"#.to_owned()),
            ("deno.jsonc".to_owned(), r#"{"lint":{"rules":{"exclude":["no-explicit-any","no-console","no-non-null-assertion"]}}}"#.to_owned()),
            ("strict/deno.json".to_owned(), r#"{"lint":{"rules":{"include":["no-explicit-any","no-console","no-non-null-assertion"]}}}"#.to_owned()),
            ("strict/biome.json".to_owned(), r#"{"linter":{"rules":{"suspicious":{"noExplicitAny":"off"}}}}"#.to_owned()),
        ]);
    let base = BTreeMap::new();
    let changed = BTreeSet::new();
    let context =
        SourceAnalysisContext::with_auxiliary(&sources, &base, &changed, false, &auxiliary);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .map(|finding| (finding.path, finding.code))
            .collect::<Vec<_>>(),
        [
            ("strict/app.ts".to_owned(), "ts-any".to_owned()),
            ("strict/app.ts".to_owned(), "ts-console".to_owned()),
            (
                "strict/app.ts".to_owned(),
                "ts-non-null-assertion".to_owned()
            ),
        ]
    );
}

#[test]
fn groups_repeated_style_and_loop_evidence_by_file() {
    let sources = BTreeMap::from([
        (
            "src/model.ts".to_owned(),
            "let first: any;\nlet second: any;\nfirst!.save();\nsecond!.save();\n".to_owned(),
        ),
        (
            "src/format.ts".to_owned(),
            "let output = '';\nfor (const value of values) {\n\
  output += value;\n\
  output += ',';\n\
}\n"
            .to_owned(),
        ),
        (
            "src/process.ts".to_owned(),
            "for (const value of values) {\n  await persist(value);\n  await notify(value);\n}\n"
                .to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let findings = analyze(&context);

    let grouped = |code| {
        findings
            .iter()
            .find(|finding| finding.code == code)
            .expect("grouped finding must remain visible")
    };
    assert_eq!(grouped("ts-any").related_files, ["src/model.ts:2"]);
    assert_eq!(
        grouped("ts-non-null-assertion").related_files,
        ["src/model.ts:4"]
    );
    assert_eq!(
        grouped("js-string-concat-in-loop").related_files,
        ["src/format.ts:4"]
    );
    assert_eq!(
        grouped("ts-await-in-loop").related_files,
        ["src/process.ts:3"]
    );
}

#[test]
fn limits_typescript_syntax_rules_and_ignores_regex_literals() {
    let sources = BTreeMap::from([
        (
            "src/rules.js".to_owned(),
            "const lookbehind = /(?<!,)/u;\nconst punctuation = /[~!]/u;".to_owned(),
        ),
        (
            "src/rules.ts".to_owned(),
            "const shebang = /^#!.*/;\n\
const punctuation = /[~!]/u;\n\
const safe = !/^(?:https?:)?\\/\\//.test(filename);\n\
const value: any = load();\n\
const definite = value!.name;\n"
                .to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| matches!(finding.code.as_str(), "ts-any" | "ts-non-null-assertion"))
            .map(|finding| (finding.code, finding.path, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("ts-any".to_owned(), "src/rules.ts".to_owned(), 4),
            (
                "ts-non-null-assertion".to_owned(),
                "src/rules.ts".to_owned(),
                5
            ),
        ]
    );
}

#[test]
fn honors_nearest_biome_style_rule_policy() {
    let sources = BTreeMap::from([
        (
            "src/permissive.ts".to_owned(),
            "const value: any = load();\nconst definite = value!.name;\nconsole.log(value);\n"
                .to_owned(),
        ),
        (
            "packages/strict/src/strict.ts".to_owned(),
            "const value: any = load();\nconst definite = value!.name;\n".to_owned(),
        ),
    ]);
    let auxiliary = BTreeMap::from([
        (
            "biome.jsonc".to_owned(),
            r#"{
                  // The project intentionally permits these TypeScript constructs.
                  "linter": {
                    "rules": {
                      "suspicious": { "noExplicitAny": "off" },
                      "style": { "noNonNullAssertion": { "level": "off" } }
                    }
                  }
                }"#
            .to_owned(),
        ),
        (
            "packages/strict/biome.json".to_owned(),
            r#"{
                  "linter": {
                    "rules": {
                      "suspicious": { "noExplicitAny": "error" },
                      "style": { "noNonNullAssertion": true }
                    }
                  }
                }"#
            .to_owned(),
        ),
    ]);
    let base = BTreeMap::new();
    let changed = BTreeSet::new();
    let context =
        SourceAnalysisContext::with_auxiliary(&sources, &base, &changed, false, &auxiliary);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| matches!(
                finding.code.as_str(),
                "ts-any" | "ts-non-null-assertion" | "ts-console"
            ))
            .map(|finding| (finding.code, finding.path))
            .collect::<Vec<_>>(),
        vec![
            (
                "ts-any".to_owned(),
                "packages/strict/src/strict.ts".to_owned()
            ),
            (
                "ts-non-null-assertion".to_owned(),
                "packages/strict/src/strict.ts".to_owned()
            ),
            ("ts-console".to_owned(), "src/permissive.ts".to_owned()),
        ]
    );
}

#[test]
fn malformed_biome_policy_fails_closed() {
    let sources = BTreeMap::from([(
        "src/rules.ts".to_owned(),
        "const value: any = load();\nconst definite = value!.name;\n".to_owned(),
    )]);
    let auxiliary = BTreeMap::from([(
        "biome.jsonc".to_owned(),
        "{\"linter\":{\"rules\":".to_owned(),
    )]);
    let base = BTreeMap::new();
    let changed = BTreeSet::new();
    let context =
        SourceAnalysisContext::with_auxiliary(&sources, &base, &changed, false, &auxiliary);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| matches!(finding.code.as_str(), "ts-any" | "ts-non-null-assertion"))
            .count(),
        2
    );
}

#[test]
fn treats_package_script_entrypoints_as_command_line_programs() {
    let sources = BTreeMap::from([
        (
            "runner.ts".to_owned(),
            "console.log('root command output');".to_owned(),
        ),
        (
            "packages/tool/run.mts".to_owned(),
            "console.log('package command output');".to_owned(),
        ),
        (
            "src/server.ts".to_owned(),
            "console.log('accidental server output');".to_owned(),
        ),
    ]);
    let auxiliary = BTreeMap::from([
        (
            "package.json".to_owned(),
            r#"{"scripts":{"run":"node runner.ts"}}"#.to_owned(),
        ),
        (
            "packages/tool/package.json".to_owned(),
            r#"{"scripts":{"run":"tool ./run.mts"}}"#.to_owned(),
        ),
    ]);
    let base = BTreeMap::new();
    let changed = BTreeSet::new();
    let context =
        SourceAnalysisContext::with_auxiliary(&sources, &base, &changed, false, &auxiliary);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "ts-console")
            .map(|finding| finding.path)
            .collect::<Vec<_>>(),
        ["src/server.ts"]
    );
}

#[test]
fn groups_console_calls_within_peer_module_variants() {
    let sources = BTreeMap::from([
        (
            "src/index.ts".to_owned(),
            "console.log('one');\nconsole.log('two');".to_owned(),
        ),
        (
            "src/index.mts".to_owned(),
            "console.log('three');".to_owned(),
        ),
        (
            "src/service.ts".to_owned(),
            "console.log('separate');".to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let findings = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "ts-console")
        .collect::<Vec<_>>();

    assert_eq!(findings.len(), 2);
    let grouped = findings
        .iter()
        .find(|finding| finding.path.starts_with("src/index."))
        .expect("peer module console calls must stay visible");
    assert_eq!(grouped.related_files.len(), 2);
    assert_eq!(grouped.message, "3 console calls left in code");
}

#[test]
fn honors_reviewed_eslint_console_suppressions() {
    let sources = BTreeMap::from([
        (
            "src/debug.js".to_owned(),
            "/* eslint-disable no-console -- diagnostic section */\n\
console.log('reviewed');\n\
/* eslint-enable no-console */\n\
console.log('unexpected');\n"
                .to_owned(),
        ),
        (
            "src/logging.js".to_owned(),
            "/* eslint no-console: \"off\" -- logging adapter */\nconsole.log(value);\n".to_owned(),
        ),
        (
            "src/timing.js".to_owned(),
            "console.log(table); // eslint-disable-line no-console -- diagnostic output\n"
                .to_owned(),
        ),
        (
            "src/service.js".to_owned(),
            "// eslint-disable-next-line no-console -- reviewed startup output\n\
console.log('started');\n\
console.log('unexpected');\n"
                .to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "ts-console")
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>(),
        [
            ("src/debug.js".to_owned(), 4),
            ("src/service.js".to_owned(), 3),
        ]
    );
}

fn type_style_lines(source: &str, code: &str) -> Vec<usize> {
    let sources = BTreeMap::from([("src/model.ts".to_owned(), source.to_owned())]);
    let mut lines = Vec::new();
    for f in analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|f| f.code == code)
    {
        lines.push(f.line);
        for related in f.related_files {
            lines.push(related.rsplit_once(':').unwrap().1.parse().unwrap());
        }
    }
    lines
}

#[test]
fn distinguishes_type_positions_from_identifiers_named_any() {
    let source = r#"import {
  check as any,
} from './values';
export { helper as any };
const filter = { check: any(values) };
const compare = count < any;
type Item = any;
const one: any = read();
const result = input as any;
const list: Array<any> = [];
const other: any$Result = read();
const text = 'type Data = any'; // x as any
const mixed = { a: any(v), b: v as any };"#;
    assert_eq!(type_style_lines(source, "ts-any"), [7, 8, 9, 10, 13]);
}

#[test]
fn checks_postfix_assertions_without_exempting_entire_conditions() {
    let source = r#"if (item!.ready) run();
handler!();
return!(done);
const first = items![0];
if (enabled) consume(next!);
if (!parent) return
let size =
  read(parent!);
if (input == null) return;
use(input!);
if (!input) return;
use(other.input!);
if (!input) return;
input = next; use(input!);
if (!input) return;
defer(() => input!.value);
if (!input) return;
use(input!, other!);
if (input !== null) run();
const sample = 'unsafe!.call()'; // other!()
if (enabled)
  if (!input) return
consume(input!);
"#;
    assert_eq!(
        type_style_lines(source, "ts-non-null-assertion"),
        [1, 2, 4, 5, 12, 14, 16, 18, 23]
    );
}

#[test]
fn tsx_prose_and_interpolations_keep_distinct_assertion_evidence() {
    let source = r#"const message = <section>
Welcome!
<strong>{name}</strong> good to see you!
Hello {name}!
Hello!, everyone
Don't continue without checking!
<Child title={user!.name} />
{items![0]}
{value!}
</section>
const result = input!
consume(
  input!, next
);
"#;
    let sources = BTreeMap::from([("src/greeting.tsx".to_owned(), source.to_owned())]);
    let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
    let finding = findings
        .iter()
        .find(|f| f.code == "ts-non-null-assertion")
        .unwrap();
    assert_eq!(finding.line, 7);
    assert_eq!(
        finding.related_files,
        [
            "src/greeting.tsx:8",
            "src/greeting.tsx:9",
            "src/greeting.tsx:11",
            "src/greeting.tsx:13"
        ]
    );
}

#[test]
fn nested_template_literals_preserve_only_executable_type_evidence() {
    let source = r#"const message = `prefix ${value.replace(/'/g, `'`)} end`;
const text = `id=$!; example: any`;
const label = `name=${lookup!()}`;
const nested = `outer ${`inner ${input as any}`}`;
const escaped = `\${fake!.name} as any`;"#;
    assert_eq!(type_style_lines(source, "ts-non-null-assertion"), [3]);
    assert_eq!(type_style_lines(source, "ts-any"), [4]);
}

#[test]
fn narrows_only_the_checked_value_at_the_start_of_a_branch() {
    let source = r#"if (item != null) {
  return item!.name;
}
if (rows[i]) {
  const row = rows[i]!;
}
if (rows[0] == null) return null;
use(rows[0]!);
if (!x) {
  return;
}
use(x!);
if (x !== null) {
  use(x!);
}
if (rows[i]) {
  use(rows[j]!);
}
if (rows[i]) {
  use(other.rows[i]!);
}
if (x) {
  schedule(() => x!.id);
}
if (x) {
  mutate();
  use(x!);
}
if (x) {
  use(x!, y!);
}
if (!x) return run();
use(x!);
if (x) {
  use(obj.x!);
}
if (x) {
  const value = await load() || x!;
}
if (!rows[i]) return;
use(rows[i++]!);
while (running)
  if (!item) return;
use(item!);
if (!parent) return
const size =
  parseFloat(getComputedStyle(parent!).width);
if (!returned) return
use(returned!);
if (x) {
  use(x!, unsafe!);
}
"#;
    assert_eq!(
        type_style_lines(source, "ts-non-null-assertion"),
        [14, 17, 20, 23, 27, 30, 35, 38, 41, 44, 51]
    );
}

#[test]
fn bounds_require_a_string_and_the_exact_index() {
    let source = r#"function tokenize(input: string): string[] {
  const words: string[] = []
  let buf = ''
  // Iterate UTF-16 code units.
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i]!
  }
}
function first(s: string) {
  if (s.length > 0) {
    return s[0]!
  }
}
function second(s: string) {
  if (s.length >= 2) {
    return s[1]!
  }
}
function read(s: string) {
  if (s.length >= 1) {
    return s[1]!
  }
}
function other(s: string) {
  for (let i = 0; i < other.length; i++) {
    use(s[i]!)
  }
}
function bad(s: string) {
  for (let i = 0; i <= s.length; i++) {
    use(s[i]!)
  }
}
function holes(s: string[]) {
  for (let i = 0; i < s.length; i++) {
    use(s[i]!)
  }
}
function nullable(s: (string | null)[]) {
  if (s.length > 0) {
    return s[0]!
  }
}
function delayed(s: string) {
  for (let i = 0; i < s.length; i++) {
    pending.push(() => s[i]!)
  }
}
function mismatch(s: string) {
  for (let i = 0; j < s.length; i++) {
    return s[i]!
  }
}
function shadow(s: string) {
  const cb = (s: string[]) => {
    if (s.length > 0) {
      return s[0]!
    }
  }
}"#;
    assert_eq!(
        type_style_lines(source, "ts-non-null-assertion"),
        [21, 26, 31, 36, 41, 46, 51, 57]
    );
}
