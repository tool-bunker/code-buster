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
