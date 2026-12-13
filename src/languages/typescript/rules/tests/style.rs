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
