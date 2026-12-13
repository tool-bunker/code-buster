use super::analyze;
use super::json_parsing::is_parse_of_stringified_variable;
use super::masking::without_string_literal_text;
use super::syntax::is_static_string_literal;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::{BTreeMap, BTreeSet};

mod async_usage;
mod json_parsing;
mod masking;
mod performance;
mod security;
mod style;

#[test]
fn nested_argument_lists_preserve_quotes_and_stop_at_the_call_boundary() {
    assert_eq!(
        super::syntax::call_arguments(r#"f("a,b", [g(1,2), {x:`λ,λ`}], 'end',).next()"#, 1),
        Some(vec![r#""a,b""#, "[g(1,2), {x:`λ,λ`}]", "'end'"])
    );
    assert_eq!(super::syntax::call_arguments("f(nested()", 1), None);
    assert_eq!(
        super::syntax::split_top_level("'a,b', [x,y],"),
        Some(vec!["'a,b'", "[x,y]"])
    );
    for malformed in ["'unfinished", "x, [", "x, ]", "x, (", "x, }"] {
        assert_eq!(super::syntax::split_top_level(malformed), None);
    }
}

#[test]
fn preserves_execution_inside_template_interpolations_and_masks_fake_array_evidence() {
    let sources = BTreeMap::from([(
        "src/templates.ts".to_owned(),
        "const text = `literal eval(input) ${eval(input)} tail`;\n\
             const nested = `tail ${`inner ${console.log(input)}`} done`;\n\
             const sample = 'const fake = []';\n\
             const real: string[] = [];\n\
             for (const item of items) {\n\
               if (fake.includes(item)) consume(item);\n\
               if (real.includes(item)) consume(item);\n\
               const fakeMatch = /real.includes(item)/;\n\
               const fakeConsole = /console.log(input)/;\n\
               const fakeEval = /eval(input)/;\n\
             }\n"
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| matches!(
                finding.code.as_str(),
                "ts-eval" | "ts-console" | "js-linear-membership-in-loop"
            ))
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        [
            ("ts-eval".to_owned(), 1),
            ("ts-console".to_owned(), 2),
            ("js-linear-membership-in-loop".to_owned(), 7),
        ]
    );
}

#[test]
fn reports_all_javascript_and_typescript_source_rules() {
    let sources = BTreeMap::from([(
        "main.ts".to_owned(),
        "import { R_OK, W_OK } from 'node:fs';\n\
const value: any = JSON.parse(input);\n\
console.log(value);\n\
debugger;\n\
eval(input);\n\
element.innerHTML = input;\n\
fetch('/api');\n\
const password = \"secret\";\n\
for (const item of items) {\n\
  await save(item);\n\
}\n\
const definite = value!.name;\n\
const cached = JSON.parse(localStorage.value);\n\
setTimeout(\"runTask()\", 10);\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let findings = analyze(&context);

    assert_eq!(
        findings
            .iter()
            .map(|finding| finding.code.clone())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "js-node-fs-constant-import".to_owned(),
            "ts-any".to_owned(),
            "ts-await-in-loop".to_owned(),
            "ts-console".to_owned(),
            "ts-debugger".to_owned(),
            "ts-eval".to_owned(),
            "ts-floating-promise".to_owned(),
            "ts-hardcoded-secret".to_owned(),
            "ts-inner-html".to_owned(),
            "ts-json-parse-unsafe".to_owned(),
            "ts-localstorage-json".to_owned(),
            "ts-non-null-assertion".to_owned(),
            "ts-string-timer-code-execution".to_owned(),
        ])
    );
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.line, finding.end_line))
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            ("js-node-fs-constant-import", 1, 0),
            ("ts-any", 2, 2),
            ("ts-json-parse-unsafe", 2, 2),
            ("ts-console", 3, 3),
            ("ts-debugger", 4, 4),
            ("ts-eval", 5, 5),
            ("ts-inner-html", 6, 6),
            ("ts-floating-promise", 7, 7),
            ("ts-hardcoded-secret", 8, 8),
            ("ts-await-in-loop", 10, 10),
            ("ts-non-null-assertion", 12, 12),
            ("ts-json-parse-unsafe", 13, 13),
            ("ts-localstorage-json", 13, 13),
            ("ts-string-timer-code-execution", 14, 14),
        ])
    );
}

#[test]
fn applies_javascript_source_and_sink_exclusions() {
    let sources = BTreeMap::from([
        (
            "scripts/release.js".to_owned(),
            "console.log('released');\nJSON.parse(metadata);".to_owned(),
        ),
        (
            "src/cli.ts".to_owned(),
            "#!/usr/bin/env node\nconsole.log('ready');".to_owned(),
        ),
        (
            "src/app.ts".to_owned(),
            "console.log('unexpected');\n\
element.innerHTML = '<strong>safe</strong>';\n\
element.innerHTML = renderedHtml;\n\
const token = `${session.id}`;\n\
const apiToken = `literal-token`;\n\
setTimeout(runTask, 10);\n\
scheduler.setTimeout(\"not a global timer\", 10);\n\
service.eval(input);\n\
function eval(input: string) { return input; }\n\
JSON.parse(JSON.stringify(value));\n\
try { JSON.parse(payload); } catch (error) { recover(error); }\n"
                .to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let findings = analyze(&context)
        .into_iter()
        .map(|finding| (finding.code, finding.path, finding.line))
        .collect::<BTreeSet<_>>();

    assert_eq!(
        findings,
        BTreeSet::from([
            ("ts-console".to_owned(), "src/app.ts".to_owned(), 1,),
            ("ts-inner-html".to_owned(), "src/app.ts".to_owned(), 3,),
            ("ts-hardcoded-secret".to_owned(), "src/app.ts".to_owned(), 5,),
        ])
    );
}

#[test]
fn string_masking_preserves_nested_template_expressions() {
    let source = "const hidden = \"eval(secret)\";\n\
const nested = `ignored ${eval(input) + `inner ${danger}`} tail`;\n";
    let masked = without_string_literal_text(source);

    assert_eq!(masked.len(), source.len());
    assert_eq!(masked.matches("eval(").count(), 1);
    assert!(masked.contains("eval(input)"));
    assert!(masked.contains("danger"));
    for hidden in ["secret", "ignored", "inner", "tail"] {
        assert!(!masked.contains(hidden), "literal text leaked: {hidden}");
    }
}

#[test]
fn malformed_source_and_capture_candidates_fail_closed() {
    let sources = BTreeMap::from([(
        "src/malformed.ts".to_owned(),
        "import { R_OK from 'node:fs';\n\
const password = \"unterminated;\n\
const token = `unterminated;\n\
JSON.parse();\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert!(analyze(&context).into_iter().all(|finding| {
        !matches!(
            finding.code.as_str(),
            "js-node-fs-constant-import" | "ts-hardcoded-secret" | "ts-json-parse-unsafe"
        )
    }));
    assert!(!is_parse_of_stringified_variable(&[], 0));
    assert!(!is_parse_of_stringified_variable(
        &["JSON.parse(payload)"],
        1
    ));
    assert!(!is_static_string_literal(""));
    assert!(!is_static_string_literal("\""));
}
