mod manual;

use super::super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn accepts_parse_of_a_locally_stringified_variable_after_intervening_statements() {
    let sources = BTreeMap::from([(
        "src/clone.ts".to_owned(),
        "const serialized = JSON.stringify(value);\n\
if (serialized.length > 0) {\n\
  JSON.parse(serialized);\n\
}\n\
let reassigned = JSON.stringify(value);\n\
reassigned = payload;\n\
JSON.parse(reassigned);\n\
const outer = JSON.stringify(value);\n\
function decode(outer: string) {\n\
  return JSON.parse(outer);\n\
}\n"
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "ts-json-parse-unsafe")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![7, 10]);
}

#[test]
fn exempts_json_fixture_helpers_and_generated_output_in_registered_test_modules() {
    let sources = BTreeMap::from([
        (
            "src/fixtures.test.ts".to_owned(),
            "import { describe, expect, test } from 'vitest';\n\
                 import { readFileSync } from 'node:fs';\n\
                 const loadFixture = (filename: string) => JSON.parse(\n\
                   readFileSync(resolve(fixtureRoot, filename), 'utf8'),\n\
                 );\n\
                 describe('fixtures', () => {\n\
                   test('loads committed documents', () => {\n\
                     const document = JSON.parse(\n\
                       readFileSync(resolve(fixtureRoot, 'project.json'), 'utf8'),\n\
                     );\n\
                     expect(document).toEqual(loadFixture('project.json'));\n\
                   });\n\
                 });\n"
                .to_owned(),
        ),
        (
            "src/persistence.test.ts".to_owned(),
            "import { describe, expect, it } from 'vitest';\n\
                 describe('persisted output', () => {\n\
                   it('retains fields', async () => {\n\
                     await store.save(documents);\n\
                     expect(JSON.parse(directory.files.get('project.json') ?? '{}'))\n\
                       .toMatchObject({ future: { retained: true } });\n\
                   });\n\
                 });\n"
                .to_owned(),
        ),
        (
            "src/generator.test.ts".to_owned(),
            "import { describe, expect, it } from 'vitest';\n\
                 import parityJson from './parity.json?raw';\n\
                 const parity = () => JSON.parse(parityJson);\n\
                 describe('generated output', () => {\n\
                   it.each([0, 1])('retains fixture %s', () => {\n\
                     const documents = JSON.parse(parityJson).documents;\n\
                     expect(documents).toEqual(parity().documents);\n\
                   });\n\
                   it('emits a manifest', async () => {\n\
                     const plan = await generate();\n\
                     const manifest = JSON.parse(new TextDecoder().decode(plan.files[1].bytes));\n\
                     expect(manifest.regions).toEqual(expectedRegions);\n\
                   });\n\
                 });\n"
                .to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert!(
        analyze(&context)
            .into_iter()
            .all(|finding| finding.code != "ts-json-parse-unsafe")
    );
}

#[test]
fn recognizes_multiline_aliased_named_test_runner_registrations() {
    for runner in ["vitest", "@jest/globals", "node:test", "bun:test"] {
        let sources = BTreeMap::from([(
            "src/decode.test.ts".to_owned(),
            format!(
                "import {{\n  test as check,\n}} from '{runner}';\n\
                     function fixture() {{ return JSON.parse(output); }}\n\
                     check(\n\
                       'generated output',\n\
                       async function () {{\n\
                         const document = JSON.parse(\n\
                           generatedOutput,\n\
                         );\n\
                         consume(document, fixture());\n\
                       }},\n\
                     );\n"
            ),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);
        assert!(
            analyze(&context)
                .into_iter()
                .all(|finding| finding.code != "ts-json-parse-unsafe"),
            "{runner}"
        );
    }
}

#[test]
fn retains_json_advice_without_a_stable_executable_test_harness_registration() {
    for (path, prefix) in [
        (
            "src/runtime.ts",
            "import { test } from 'vitest';\ntest('suite', () => {});",
        ),
        ("src/no_runner.test.ts", "describe('suite', () => {});"),
        ("src/unused.test.ts", "import { test } from 'vitest';"),
        ("src/assertion.test.ts", "import { expect } from 'vitest';"),
        (
            "src/local.test.ts",
            "import { test } from './test';\ntest('suite', () => {});",
        ),
        (
            "src/quoted.test.ts",
            "import { test } from 'vitest';\nconst sample = `test('suite', () => {});`;",
        ),
        (
            "src/comment.test.ts",
            "import { test } from 'vitest';\n/* test(\n 'suite', () => {}\n); */",
        ),
        (
            "src/fake_import.test.ts",
            "const sample = \"import { test } from 'vitest';\";\nfunction test(name, body) { body(); }\ntest('suite', () => {});",
        ),
        (
            "src/comment_import.test.ts",
            "// import { test } from 'vitest';\nfunction test(name, body) { body(); }\ntest('suite', () => {});",
        ),
        (
            "src/shadow.test.ts",
            "import { test } from 'vitest';\nfunction run(test) { test('suite', () => {}); }",
        ),
        (
            "src/reassigned.test.ts",
            "import { test } from 'vitest';\ntest('suite', () => {});\ntest = customRunner;",
        ),
        (
            "src/quoted_callback.test.ts",
            "import { test } from 'vitest';\ntest('suite', '() => {}');",
        ),
        (
            "src/type_import.test.ts",
            "import type { test } from 'vitest';\ntest('suite', () => {});",
        ),
        ("fixtures/runtime.ts", "const fixture = output;"),
    ] {
        let source = format!("{prefix}\nconst document = JSON.parse(payload);\n");
        let expected_line = prefix.lines().count() + 1;
        let sources = BTreeMap::from([(path.to_owned(), source)]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let findings = analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "ts-json-parse-unsafe")
            .collect::<Vec<_>>();
        assert_eq!(findings.len(), 1, "{path}");
        assert_eq!(findings[0].path, path);
        assert_eq!(findings[0].line, expected_line);
        assert_eq!(findings[0].end_line, expected_line);
        assert_eq!(findings[0].confidence, "medium");
    }
}

#[test]
fn preserves_localstorage_and_security_findings_in_test_harness_modules() {
    let sources = BTreeMap::from([(
        "src/security.test.ts".to_owned(),
        "import { test } from 'vitest';\n\
             test('exercise runtime sinks', () => {\n\
               const document = JSON.parse(localStorage.value);\n\
               eval(input);\n\
               element.innerHTML = input;\n\
               const password = 'actual-secret';\n\
             });\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .map(|finding| (finding.code, finding.line))
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            ("ts-localstorage-json".to_owned(), 3),
            ("ts-eval".to_owned(), 4),
            ("ts-inner-html".to_owned(), 5),
            ("ts-hardcoded-secret".to_owned(), 6),
        ])
    );
}

fn json_advice(source: &str) -> Vec<(String, usize)> {
    let sources = BTreeMap::from([("src/prefs.ts".to_owned(), source.to_owned())]);
    analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|f| {
            matches!(
                f.code.as_str(),
                "ts-localstorage-json" | "ts-json-parse-unsafe"
            )
        })
        .map(|f| (f.code, f.line))
        .collect()
}

#[test]
fn guarded_storage_returns_require_a_bound_runtime_schema() {
    for method in ["parse", "safeParse"] {
        let source = format!(
            r#"import {{ z as check }} from "zod";
const prefs = check.object({{
  title: check.string(),
}});
function read() {{
  try {{
    return prefs.{method}(
      JSON.parse(window.localStorage.getItem('préfs') ?? 'null'),
    );
  }} catch {{ return null; }}
}}
try {{ JSON.parse(localStorage.unchecked); }} catch {{}}"#
        );
        for text in [source.clone(), source.replace('\n', "\r\n")] {
            assert_eq!(
                json_advice(&text),
                [("ts-localstorage-json".to_owned(), 12)]
            );
        }
    }
}

#[test]
fn schema_calls_cannot_recover_malformed_json_or_validate_sibling_reads() {
    let source = r#"import { z } from 'zod';
const prefs = z.strictObject({ name: z.string() });
const result = prefs.safeParse(JSON.parse(localStorage.state));
function read() {
  try { return prefs.parse(JSON.parse(localStorage.a)); } catch {} try { JSON.parse(localStorage.b); } catch {}
}"#;
    let findings = json_advice(source);
    assert_eq!(findings.len(), 3);
    assert!(findings.contains(&("ts-json-parse-unsafe".to_owned(), 3)));
    assert!(findings.contains(&("ts-localstorage-json".to_owned(), 3)));
    assert!(findings.contains(&("ts-localstorage-json".to_owned(), 5)));
}

#[test]
fn unknown_or_bypassed_validators_keep_storage_advice() {
    let source = r#"import { z } from 'zod';
const prefs = z.object({ name: z.string() });
function read() {
  try { return prefs.parse(JSON.parse(localStorage.value)); } catch { return null; }
}"#;
    assert!(json_advice(source).is_empty());
    for variant in [
        source.replace("'zod'", "'custom'"),
        source.replace("import", "// import"),
        source.replace(
            "import { z } from 'zod';",
            "const s = `import { z } from 'zod';`;",
        ),
        source.replace("read()", "read(prefs)"),
        source.replace("const prefs", "const z = fake; const prefs"),
        source.replace("const prefs", "let prefs"),
        source.replace("const prefs", "z.object = fake;\nconst prefs"),
        source.replace("z.object", "z.any"),
        source.replace("z.object", "z.unknown"),
        source.replace("});", "}).or(z.any());"),
        source.replace("return prefs", "return () => prefs"),
        source.replace("return prefs", "return other"),
        source.replace("JSON.parse(", "fallback || JSON.parse("),
        source.replace("localStorage.value)", "localStorage.value).field"),
        source.replace("return null;", "throw error;"),
        source.replace("return prefs", "prefs.parse = fake; return prefs"),
    ] {
        assert!(
            json_advice(&variant)
                .iter()
                .any(|(code, _)| code == "ts-localstorage-json"),
            "{variant}"
        );
    }
}

#[test]
fn accepts_semicolon_free_scalar_schema_and_rejects_chained_bypass() {
    let source = "import { z } from 'zod'\nconst theme = z.string()\nfunction load() {\ntry { return theme.parse(JSON.parse(localStorage.theme)) } catch { return null }\n}";
    assert!(json_advice(source).is_empty());
    let bypass = source.replace("z.string()", "z.string()\n.or(z.any())");
    assert_eq!(
        json_advice(&bypass),
        [("ts-localstorage-json".to_owned(), 5)]
    );
}

#[test]
fn repeated_parses_keep_the_last_assignment_and_function_boundary() {
    let source = r#"const a = JSON.stringify(input);
let b = raw; b = JSON.stringify(other);
JSON.parse(a); JSON.parse(b);
b = JSON.stringify(input); b = raw;
JSON.parse(a); JSON.parse(b);
state.data = JSON.stringify(a);
JSON.parse(state.data);
const fn = () => {
    JSON.parse(a);
    const a = JSON.stringify(next);
    JSON.parse(a);
    a = raw;
    JSON.parse(a);
};
JSON.parse(state.data);
JSON.parse(payload);
"#;
    let lines = json_advice(source)
        .into_iter()
        .map(|(_, line)| line)
        .collect::<Vec<_>>();
    assert_eq!(lines, [5, 9, 13, 15, 16]);
}
