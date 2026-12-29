use super::{
    dart::dart_forwarding_constructor_lines, earliest, exact_group_count, mostly_literal_data,
};
use std::collections::{BTreeMap, BTreeSet};

use crate::findings::Finding;
use crate::source_analysis_context::SourceAnalysisContext;

fn exact_findings(sources: &BTreeMap<String, String>, min_lines: i64) -> Vec<Finding> {
    super::exact_findings(&SourceAnalysisContext::unmasked(sources), min_lines)
}

fn repeated_condition_findings(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    super::conditions::repeated_condition_findings(&SourceAnalysisContext::unmasked(sources))
}

#[test]
fn rolling_hash_matches_independent_windows_across_overflow_and_repeated_lines() {
    let hashes = [u64::MAX, 0, 7, 7, u64::MAX, 0, 7, 7, 8];
    for width in 3..=hashes.len() {
        let expected = hashes
            .windows(width)
            .map(|slice| super::window_hashes(slice, width).next().unwrap());
        assert!(super::window_hashes(&hashes, width).eq(expected));
    }
}

#[test]
fn empty_duplicate_group_has_no_representative() {
    assert!(earliest(&[]).is_none());
}

#[test]
fn counts_maximal_non_overlapping_duplicate_groups() {
    let block = "one();\ntwo();\nthree();\nfour();\n";
    let sources = BTreeMap::from([
        ("a.rs".to_owned(), block.to_owned()),
        ("b.rs".to_owned(), block.to_owned()),
    ]);
    assert_eq!(exact_group_count(&sources, 3), 1);
}

#[test]
fn retains_separate_duplicate_groups_across_many_distinct_windows() {
    let head = "prepare_head(state);\nvalidate_head(state);\npersist_head(state);\n";
    let tail = "prepare_tail(state);\nvalidate_tail(state);\npersist_tail(state);\n";
    let left = (0..256)
        .map(|index| format!("left_{index}(state);\n"))
        .collect::<String>();
    let right = (0..256)
        .map(|index| format!("right_{index}(state);\n"))
        .collect::<String>();
    let sources = BTreeMap::from([
        ("a.ts".to_owned(), format!("{head}{left}{tail}")),
        (
            "b.ts".to_owned(),
            format!("boundary_b();\n{head}{right}{tail}finish_b();\n"),
        ),
    ]);

    let findings = exact_findings(&sources, 3);
    assert_eq!(exact_group_count(&sources, 3), 2);
    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding.code.as_str(),
                finding.path.as_str(),
                finding.line,
                finding.end_line,
                finding.related_files.clone(),
            ))
            .collect::<Vec<_>>(),
        vec![
            ("duplicate-block", "a.ts", 1, 3, vec!["b.ts:2-4".to_owned()]),
            (
                "duplicate-block",
                "a.ts",
                260,
                262,
                vec!["b.ts:261-263".to_owned()],
            ),
        ]
    );
}

#[test]
fn preserves_unicode_whitespace_exclusions_and_crlf_duplicate_boundaries() {
    let block = "usingValue(input, state);\nnamespaceValue(ready, state);\npersist(café, state);";
    for whitespace in [
        " ", "  ", "\t", "\u{b}", "\u{c}", "\r", "\u{85}", "\u{a0}", "\u{1680}", "\u{2000}",
        "\u{2001}", "\u{2002}", "\u{2003}", "\u{2004}", "\u{2005}", "\u{2006}", "\u{2007}",
        "\u{2008}", "\u{2009}", "\u{200a}", "\u{2028}", "\u{2029}", "\u{202f}", "\u{205f}",
        "\u{3000}", " \t ",
    ] {
        let body = block
            .replace(", ", &format!(",{whitespace}"))
            .lines()
            .map(|line| format!("\u{3000}{line} \t"))
            .collect::<Vec<_>>()
            .join("\r\n");
        let sources = BTreeMap::from([
            ("a.cs".to_owned(), block.to_owned()),
            (
                "b.cs".to_owned(),
                format!(
                    "\u{2003}using{whitespace}Example; \r\n\tnamespace{whitespace}Example;\r\n{body}\r\n"
                ),
            ),
        ]);

        let findings = exact_findings(&sources, 3);
        assert_eq!(exact_group_count(&sources, 3), 1, "{whitespace:?}");
        assert_eq!(findings.len(), 1, "{whitespace:?}");
        assert_eq!(findings[0].path, "a.cs");
        assert_eq!((findings[0].line, findings[0].end_line), (1, 3));
        assert_eq!(findings[0].related_files, ["b.cs:3-5"]);
        assert_eq!(
            findings[0].snippet,
            block
                .lines()
                .map(|line| format!("    {line}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert_eq!(
            findings[0]
                .message
                .rsplit_once("fingerprint=")
                .map(|(_, fingerprint)| fingerprint),
            Some("C70697C24AA4")
        );
    }

    for non_whitespace in ["\u{1c}", "\u{200b}", "\u{feff}"] {
        let sources = BTreeMap::from([
            ("a.cs".to_owned(), block.to_owned()),
            ("b.cs".to_owned(), block.replace(' ', non_whitespace)),
        ]);
        assert!(exact_findings(&sources, 3).is_empty(), "{non_whitespace:?}");
    }
}

#[test]
fn preserves_continued_comment_trimming_and_duplicate_fingerprints() {
    for (extension, source, block, expected_fingerprint) in [
        (
            "ts",
            "/* first\r\ncontinued\r\n*/\tprepare();\r\nvalidate(); /* inline */\r\npersist(); /* tail\r\ncontinued\r\n*/\r\n",
            "prepare();\nvalidate();\npersist();",
            "341985A06217",
        ),
        (
            "html",
            "<!-- first\r\ncontinued\r\n-->\t<prepare />\r\n<validate /><!-- one --><!-- two -->\r\n<persist /><!-- tail\r\ncontinued\r\n-->\r\n",
            "<prepare />\n<validate />\n<persist />",
            "6ACD60F4278D",
        ),
        (
            "lua",
            "--[=[ first\r\ncontinued\r\n]=]\tprepare()\r\nval--[[inline]]idate()\r\npersist()--[==[ tail\r\ncontinued\r\n]==]\r\n",
            "prepare()\nvalidate()\npersist()",
            "3B31962CEA58",
        ),
    ] {
        let sources = BTreeMap::from([
            (format!("a.{extension}"), source.to_owned()),
            (format!("b.{extension}"), format!("\n{block}\n")),
        ]);

        let findings = exact_findings(&sources, 3);
        assert_eq!(exact_group_count(&sources, 3), 1, "{extension}");
        assert_eq!(findings.len(), 1, "{extension}");
        assert_eq!(findings[0].path, format!("a.{extension}"));
        assert_eq!((findings[0].line, findings[0].end_line), (3, 5));
        assert_eq!(findings[0].related_files, [format!("b.{extension}:2-4")]);
        assert_eq!(
            findings[0]
                .message
                .rsplit_once("fingerprint=")
                .map(|(_, fingerprint)| fingerprint),
            Some(expected_fingerprint)
        );
    }
}

#[test]
fn preserves_rust_exclusions_inside_continued_comments() {
    let block = "prepare();\nvalidate();\npersist();";
    let sources = BTreeMap::from([
            (
                "a.rs".to_owned(),
                "prepare(); /* first\r\nusing\u{b}Example;\r\nnamespace\u{2003}Example;\r\n#nullable hidden\r\n{}\r\n\u{3000}\r\n*/ validate();\r\npersist();\r\n".to_owned(),
            ),
            ("b.rs".to_owned(), format!("\n{block}\n")),
        ]);

    let findings = exact_findings(&sources, 3);
    assert_eq!(exact_group_count(&sources, 3), 1);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "a.rs");
    assert_eq!((findings[0].line, findings[0].end_line), (1, 8));
    assert_eq!(findings[0].related_files, ["b.rs:2-4"]);
    assert_eq!(
        findings[0]
            .message
            .rsplit_once("fingerprint=")
            .map(|(_, fingerprint)| fingerprint),
        Some("E246C8538386")
    );
}

#[test]
fn matches_normalized_text_across_lua_aliases_but_not_other_languages() {
    let block = "prepare()\nvalidate()\npersist()\n";
    let sources = BTreeMap::from([
        ("a.lua".to_owned(), format!("-- leading comment\n{block}")),
        (
            "b.luau".to_owned(),
            "\n-- another comment\n\n prepare() \n\tvalidate()\npersist()\n".to_owned(),
        ),
        ("c.py".to_owned(), block.to_owned()),
        (
            "d.lua".to_owned(),
            "prepare()\nvalidate()\nfinish()\n".to_owned(),
        ),
    ]);

    let findings = exact_findings(&sources, 3);
    assert_eq!(exact_group_count(&sources, 3), 1);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "duplicate-block");
    assert_eq!(findings[0].path, "a.lua");
    assert_eq!((findings[0].line, findings[0].end_line), (2, 4));
    assert_eq!(findings[0].related_files, ["b.luau:4-6"]);
    assert_eq!(
        findings[0].snippet,
        "    prepare()\n    validate()\n    persist()"
    );
    assert_eq!(
        findings[0].message,
        "duplicate block of 3 lines fingerprint=3B31962CEA58"
    );
}

#[test]
fn matches_normalized_text_with_different_declaration_metadata() {
    let fields = "    first: Prepared,\n    second: Checked,\n    third: Saved,\n";
    let sources = BTreeMap::from([
        (
            "a.rs".to_owned(),
            format!("fn envelope() -> Envelope {{\n    Envelope {{\n{fields}    }}\n}}\n"),
        ),
        (
            "z.rs".to_owned(),
            format!("struct Envelope {{\n{fields}}}\n"),
        ),
    ]);

    let findings = exact_findings(&sources, 3);
    assert_eq!(exact_group_count(&sources, 3), 1);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "a.rs");
    assert_eq!((findings[0].line, findings[0].end_line), (3, 5));
    assert_eq!(findings[0].related_files, ["z.rs:2-4"]);
}

#[test]
fn ignores_shell_and_html_comment_headers() {
    let shell_license =
        "#!/bin/sh\n# shared license one\n# shared license two\n# shared license three\n";
    let shell_sources = BTreeMap::from([
        (
            "first".to_owned(),
            format!("{shell_license}first_command\n"),
        ),
        (
            "second".to_owned(),
            format!("{shell_license}second_command\n"),
        ),
    ]);
    assert!(exact_findings(&shell_sources, 3).is_empty());

    let html_license = "<!--\nshared license one\nshared license two\nshared license three\n-->\n";
    let html_sources = BTreeMap::from([
        (
            "first.html".to_owned(),
            format!("{html_license}<main>first</main>\n"),
        ),
        (
            "second.html".to_owned(),
            format!("{html_license}<main>second</main>\n"),
        ),
    ]);
    assert!(exact_findings(&html_sources, 3).is_empty());
}

#[test]
fn ignores_repeated_python_docstrings() {
    let documentation = (0..16)
        .map(|line| format!("Shared API documentation line {line}."))
        .collect::<Vec<_>>()
        .join("\n");
    let sources = BTreeMap::from([
        (
            "alpha.py".to_owned(),
            format!(
                "def alpha():\n    \"\"\"{documentation}\n    \"\"\"\n    return alpha_value\n"
            ),
        ),
        (
            "beta.py".to_owned(),
            format!("def beta():\n    \"\"\"{documentation}\n    \"\"\"\n    return beta_value\n"),
        ),
    ]);

    assert!(exact_findings(&sources, 5).is_empty());
}

#[test]
fn excludes_python_declarations_but_preserves_duplicated_bodies() {
    let signature = "    first: int,\n    second: str,\n    third: float,\n    fourth: bool,\n";
    let distinct = BTreeMap::from([
        (
            "alpha.py".to_owned(),
            format!("def alpha(\n{signature}):\n    return first\n"),
        ),
        (
            "beta.py".to_owned(),
            format!("def beta(\n{signature}):\n    return second\n"),
        ),
    ]);
    assert!(exact_findings(&distinct, 3).is_empty());

    let declarations = "    name: str\n    email: str\n    role: str\n    active: bool\n";
    let declared_shapes = BTreeMap::from([
        (
            "protocol.py".to_owned(),
            format!("class UserContract(Protocol):\n{declarations}"),
        ),
        (
            "model.py".to_owned(),
            format!("class User:\n{declarations}"),
        ),
    ]);
    assert!(exact_findings(&declared_shapes, 3).is_empty());

    let body = "    prepared = normalize(first)\n    checked = validate(prepared)\n    saved = persist(checked)\n    return saved\n";
    let duplicated = BTreeMap::from([
        (
            "alpha.py".to_owned(),
            format!("def alpha(\n{signature}):\n{body}"),
        ),
        (
            "beta.py".to_owned(),
            format!("def beta(\n{signature}):\n{body}"),
        ),
    ]);
    assert_eq!(exact_findings(&duplicated, 3).len(), 1);
}

#[test]
fn keeps_standalone_scaffold_templates_in_separate_duplicate_domains() {
    let block = "one();\ntwo();\nthree();\nfour();\n";
    let sources = BTreeMap::from([
        (
            "packages/create-app/template-react/src/main.ts".to_owned(),
            block.to_owned(),
        ),
        (
            "packages/create-app/template-react-ts/src/main.ts".to_owned(),
            block.to_owned(),
        ),
    ]);

    assert_eq!(exact_group_count(&sources, 3), 0);
}

#[test]
fn compares_localization_implementations_independently() {
    let block = "match issue.kind {\n  Missing => message(\"missing\"),\n  Invalid => message(\"invalid\"),\n}\n";
    let sources = BTreeMap::from([
        ("src/locales/en.rs".to_owned(), block.to_owned()),
        ("src/locales/sv.rs".to_owned(), block.to_owned()),
    ]);

    assert_eq!(exact_group_count(&sources, 3), 0);
    let ordinary = BTreeMap::from([
        ("src/en.rs".to_owned(), block.to_owned()),
        ("src/sv.rs".to_owned(), block.to_owned()),
    ]);
    assert_eq!(exact_group_count(&ordinary, 3), 1);
}

#[test]
fn ignores_rust_trait_delegation_boilerplate() {
    let forwarded = "fn matched(&mut self, value: usize) {\n    (**self).matched(value)\n}\nfn context(&mut self, value: usize) {\n    (**self).context(value)\n}\nfn finish(&mut self) {\n    (**self).finish()\n}\n";
    let sources = BTreeMap::from([
        (
            "borrowed.rs".to_owned(),
            format!("impl<T: Sink> Sink for &mut T {{\n{forwarded}}}\n"),
        ),
        (
            "boxed.rs".to_owned(),
            format!("impl<T: Sink> Sink for Box<T> {{\n{forwarded}}}\n"),
        ),
    ]);

    assert!(exact_findings(&sources, 3).is_empty());
}

#[test]
fn ignores_repeated_non_alphanumeric_art_data() {
    let block = "@\n@\n@\n@\n@\n@\n@\n@\n@\n@\n";
    let sources = BTreeMap::from([
        ("first-banner.sh".to_owned(), block.to_owned()),
        ("second-banner.sh".to_owned(), block.to_owned()),
    ]);

    assert!(mostly_literal_data(&["@"; 10]));
    assert!(exact_findings(&sources, 10).is_empty());
}

#[test]
fn reports_maximal_duplicate_span_with_related_location() {
    let sources = BTreeMap::from([
        (
            "a.rs".to_owned(),
            "before_a();\none();\ntwo();\nthree();\nfour();\nafter_a();".to_owned(),
        ),
        (
            "b.rs".to_owned(),
            "before_b();\none();\ntwo();\nthree();\nfour();\nafter_b();".to_owned(),
        ),
    ]);

    let findings = exact_findings(&sources, 3);

    assert_eq!(findings.len(), 1);
    assert_eq!(
        (
            findings[0].path.as_str(),
            findings[0].line,
            findings[0].end_line
        ),
        ("a.rs", 2, 5)
    );
    assert_eq!(findings[0].related_files, ["b.rs:2-5"]);
    assert!(
        findings[0]
            .message
            .starts_with("duplicate block of 4 lines")
    );
}

#[test]
fn limits_maximal_extension_to_text_shared_by_every_occurrence() {
    let shared = "one();\ntwo();\nthree();\n";
    let sources = BTreeMap::from([
        (
            "a.rs".to_owned(),
            format!("before_a();\n{shared}shared_tail();\n"),
        ),
        (
            "b.rs".to_owned(),
            format!("before_b();\n{shared}shared_tail();\n"),
        ),
        (
            "c.rs".to_owned(),
            format!("before_c();\n{shared}different_tail();\n"),
        ),
    ]);

    let findings = exact_findings(&sources, 3);
    assert_eq!(exact_group_count(&sources, 3), 1);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "a.rs");
    assert_eq!((findings[0].line, findings[0].end_line), (2, 4));
    assert_eq!(findings[0].related_files, ["b.rs:2-4", "c.rs:2-4"]);
}

#[test]
fn excludes_rust_test_blocks_with_raw_string_braces() {
    let source = r##"#[cfg(test)]
mod tests {
 const DOC: &str = r#"}"#;
 fn first() {
  one();
  two();
  three();
 }
 fn second() {
  one();
  two();
  three();
 }
}
"##;
    let sources = BTreeMap::from([("lib.rs".to_owned(), source.to_owned())]);
    assert_eq!(exact_group_count(&sources, 3), 0);
}

#[test]
fn ignores_rust_multiline_string_content_in_duplicate_windows() {
    let source = r####"
fn first() -> &'static str {
    r#"
shared documentation line one
shared documentation line two
shared documentation line three
"#
}
fn second() -> &'static str {
    r#"
shared documentation line one
shared documentation line two
shared documentation line three
"#
}
"####;
    let sources = BTreeMap::from([("lib.rs".to_owned(), source.to_owned())]);

    assert_eq!(exact_group_count(&sources, 3), 0);
}

#[test]
fn ignores_non_constructor_declarations_with_reversed_parentheses() {
    let lines = [
        "class Result {}",
        "Result get value => previous)",
        "    ? Result(",
        "        buildValue;",
        "class ActivityNotifier {}",
        "final provider = Factory(",
        "  ActivityNotifier.new,",
        ");",
    ];

    assert_eq!(
        dart_forwarding_constructor_lines(&lines, "lib/result.dart"),
        BTreeSet::new()
    );
}
#[test]
fn distinguishes_forwarding_declarations_from_calls_and_tearoffs() {
    let lines = [
        "class CounterDisplay extends Widget {",
        "  void build() {",
        "    const CounterDisplay(),",
        "    register(CounterDisplay.new);",
        "  }",
        "  const CounterDisplay({super.key});",
        "}",
    ];

    assert_eq!(
        dart_forwarding_constructor_lines(&lines, "lib/widget.dart"),
        BTreeSet::from([6])
    );
}
#[test]
fn ignores_mechanical_shell_completion_duplication() {
    let source = r#"_tool() {
    COMPREPLY=()
    current="${COMP_WORDS[COMP_CWORD]}"
    if [[ ${current} == -* || ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "${options}" -- "${current}") )
        return 0
    fi
    if [[ ${current} == -* || ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "${options}" -- "${current}") )
        return 0
    fi
    if [[ ${current} == -* || ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "${options}" -- "${current}") )
        return 0
    fi
}"#;
    let sources = BTreeMap::from([("extra/completions/tool.bash".to_owned(), source.to_owned())]);

    assert!(exact_findings(&sources, 3).is_empty());
    assert!(repeated_condition_findings(&sources).is_empty());
}

#[test]
fn repeated_conditions_ignore_lexical_scanner_mechanics() {
    let source = r#"fn scan_first(bytes: &[u8], mut index: usize) {
    while index < bytes.len() && bytes[index] != b'\n' { index += 1; }
}
fn scan_second(bytes: &[u8], mut index: usize) {
    while index < bytes.len() && bytes[index] != b'\n' { index += 1; }
}
fn scan_third(bytes: &[u8], mut index: usize) {
    while index < bytes.len() && bytes[index] != b'\n' { index += 1; }
}
fn first(user: User) {
    if user.is_active() && user.has_permission() { run(); }
}
fn second(user: User) {
    if user.is_active() && user.has_permission() { run(); }
}
fn third(user: User) {
    if user.is_active() && user.has_permission() { run(); }
}"#;
    let findings = repeated_condition_findings(&BTreeMap::from([(
        "src/lib.rs".to_owned(),
        source.to_owned(),
    )]));

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "repeated-condition");
    assert_eq!(findings[0].line, 11);
}

#[test]
fn excludes_rust_schema_and_constructor_parameter_contracts() {
    let fields = "    cache: Arc<Cache>,\n    resolver: Arc<Resolver>,\n    progress: Progress,\n    loader: Option<Loader>,\n";
    let sources = BTreeMap::from([(
        "graph.rs".to_owned(),
        format!(
            "pub struct Builder {{\n{fields}}}\nimpl Builder {{\n    pub fn new(\n{fields}    ) -> Self {{\n        Self {{ cache, resolver, progress, loader }}\n    }}\n}}\n"
        ),
    )]);
    assert!(exact_findings(&sources, 3).is_empty());

    let schema = "#[derive(Debug, Clone)]\n#[serde(rename_all = \"camelCase\")]\npub struct Coverage {\n    pub start: usize,\n    pub end: usize,\n    pub count: i64,\n}\n";
    let sources = BTreeMap::from([
        ("cli.rs".to_owned(), schema.to_owned()),
        ("runtime.rs".to_owned(), schema.to_owned()),
    ]);
    assert!(exact_findings(&sources, 3).is_empty());
}

#[test]
fn shared_script_imports_do_not_pad_or_bridge_repeated_logic() {
    for (ext, imports) in [
        (
            "py",
            "from app import (\n    clean,\n    validate,\n)\nimport store\n",
        ),
        (
            "ts",
            "import type {\n  Input,\n  Result,\n} from './types';\nimport { clean } from './tools';\n",
        ),
        (
            "jsx",
            "import React from 'react'\nimport {\n   clean,\n   validate\n} from 'helpers'\n",
        ),
    ] {
        for newline in ["\n", "\r\n"] {
            let sources = |tail: &str| {
                ["a", "b"]
                    .map(|name| {
                        (
                            format!("{name}.{ext}"),
                            format!("read()\n{imports}{tail}").replace('\n', newline),
                        )
                    })
                    .into_iter()
                    .collect::<BTreeMap<_, _>>()
            };
            assert!(
                exact_findings(&sources("clean()\nsave()\n"), 3).is_empty(),
                "{ext}"
            );
            let hits = exact_findings(&sources("clean()\nvalidate()\nsave()\n"), 3);
            assert_eq!(hits.len(), 1, "{ext}");
            assert_eq!(hits[0].line, imports.lines().count() + 2);
            assert_eq!(hits[0].end_line, hits[0].line + 2);
        }
    }
}

#[test]
fn dynamic_imports_and_runtime_code_remain_comparable() {
    for (ext, block) in [
        (
            "ts",
            "import('./start');\nimport('./load');\nimport('./finish');\n",
        ),
        (
            "js",
            "import 'prepare';\nimport 'connect';\nimport 'run';\n",
        ),
        (
            "js",
            "import { start } from 'boot'; start();\nload();\nfinish();\n",
        ),
        ("py", "import app; app.start()\nload()\nfinish()\n"),
        ("py", "    import app\n    app.start()\n    finish()\n"),
        (
            "ts",
            "const sample = `\nimport { a } from './a';\nimport { b } from './b';\nimport { c } from './c';\n`;\n",
        ),
    ] {
        let sources = BTreeMap::from([
            (format!("one.{ext}"), block.to_owned()),
            (format!("two.{ext}"), block.to_owned()),
        ]);
        assert_eq!(exact_group_count(&sources, 3), 1, "{block}");
    }
}

#[test]
fn excludes_java_directives_but_preserves_runtime_duplication() {
    let header = "package app;\nimport java.util.List;\nimport java.util.Map;\nimport static\n    java.util.Collections\n    .emptyList;\n";
    let sources = BTreeMap::from([
        (
            "First.java".to_owned(),
            format!("{header}class First {{}}\n"),
        ),
        (
            "Second.java".to_owned(),
            format!("{header}class Second {{}}\n"),
        ),
    ]);
    assert!(exact_findings(&sources, 3).is_empty());

    let body = "prepare();\nvalidate();\npersist();\n";
    let sources = BTreeMap::from([
        (
            "First.java".to_owned(),
            format!("{header}class First {{\n void first() {{\n{body} }}\n}}\n"),
        ),
        (
            "Second.java".to_owned(),
            format!("{header}class Second {{\n void second() {{\n{body} }}\n}}\n"),
        ),
    ]);
    let findings = exact_findings(&sources, 3);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "First.java");
    assert_eq!(findings[0].line, 9);
    assert_eq!(findings[0].confidence, "high");
    assert_eq!(findings[0].related_files, ["Second.java:9-11"]);
}

#[test]
fn preserves_java_runtime_on_a_directive_line() {
    let body = "import external.Type; class Common { void run() { prepare();\nvalidate();\npersist();\n}\n}\n";
    let sources = BTreeMap::from([
        (
            "first/Common.java".to_owned(),
            format!("package first;\n{body}"),
        ),
        (
            "second/Common.java".to_owned(),
            format!("package second;\n{body}"),
        ),
    ]);
    let findings = exact_findings(&sources, 3);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "first/Common.java");
    assert_eq!(findings[0].line, 2);
    assert_eq!(findings[0].related_files, ["second/Common.java:2-4"]);
}

#[test]
fn excludes_java_override_getter_contracts_but_keeps_behavior() {
    let getters = "@Override\npublic Producer<Envelope<Wire>> getFirst() {\n return first;\n}\n@Override\npublic Producer<Envelope<Wire>> getSecond() {\n return this.second;\n}\n@java.lang.Override\npublic final Producer<Envelope<Wire>> getThird() {\n return third;\n}\n@Override\npublic Producer<Envelope<Wire>> getFourth() {\n return fourth;\n}\n";
    let unsupported = "@Override\npublic Producer<Envelope<Wire>> getMissing() {\n throw new UnsupportedOperationException();\n}\n";
    let sources_for = |methods: &str| {
        BTreeMap::from([
            (
                "First.java".to_owned(),
                format!("class First implements Contract {{\n{methods}{unsupported}}}\n"),
            ),
            (
                "Second.java".to_owned(),
                format!("class Second implements Contract {{\n{methods}{unsupported}}}\n"),
            ),
        ])
    };
    assert!(exact_findings(&sources_for(getters), 15).is_empty());

    let computed = getters
        .replace("return ", "return resolve(")
        .replace(';', ");");
    let observed = getters.replace(" return ", " audit();\n return ");
    for methods in [&computed, &observed] {
        let findings = exact_findings(&sources_for(methods), 15);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "First.java");
        assert_eq!(findings[0].line, 2);
        assert_eq!(findings[0].confidence, "high");
    }

    let unannotated = getters
        .replace("@Override\n", "")
        .replace("@java.lang.Override\n", "");
    let findings = exact_findings(&sources_for(&unannotated), 6);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "First.java");
}

#[test]
fn does_not_join_runtime_fragments_across_excluded_java_accessors() {
    let source = |name: &str, field: &str| {
        format!(
            "class {name} implements Contract {{ Object {field};\n{{\n prepare();\n validate();\n}}\n@Override\npublic Object getValue() {{\n return {field};\n}}\n{{\n persist();\n finish();\n}}\n}}\n"
        )
    };
    let sources = BTreeMap::from([
        ("First.java".to_owned(), source("First", "first")),
        ("Second.java".to_owned(), source("Second", "second")),
    ]);
    assert!(exact_findings(&sources, 3).is_empty());
}

#[test]
fn preserves_runtime_sharing_a_java_accessor_line() {
    let body = "class Common implements Contract { Object value;\n@Override public Object getValue() { return value; } void run() { prepare();\nvalidate();\npersist();\n}\n}\n";
    let sources = BTreeMap::from([
        (
            "first/Common.java".to_owned(),
            format!("package first;\n{body}"),
        ),
        (
            "second/Common.java".to_owned(),
            format!("package second;\n{body}"),
        ),
    ]);
    let findings = exact_findings(&sources, 3);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "first/Common.java");
    assert_eq!(findings[0].line, 2);
}

#[test]
fn excludes_rust_import_and_attribute_only_spans() {
    let metadata = "#![forbid(unsafe_code)]\n#![no_std]\nuse math::{\n    Vec3,\n    Vec4,\n};\n#[cfg(feature = \"reflect\")]\nuse reflect::prelude::*;\n#[derive(Debug, Clone)]\n#[cfg_attr(\n    feature = \"reflect\",\n    derive(Reflect),\n)]\nextern crate alloc;\n";
    let sources = BTreeMap::from([
        (
            "first.rs".to_owned(),
            format!("{metadata}pub struct First;\n"),
        ),
        (
            "second.rs".to_owned(),
            format!("{metadata}pub struct Second;\n"),
        ),
    ]);
    assert!(exact_findings(&sources, 3).is_empty());
}

#[test]
fn preserves_rust_algorithm_bodies_across_trait_contracts() {
    let methods = "#[inline]\nfn interpolate(a: &Self, b: &Self, t: f32) -> Self {\n    a.slerp(*b, t)\n}\n#[inline]\nfn blend(inputs: impl Iterator<Item = BlendInput<Self>>) -> Self {\n    let mut value = Self::IDENTITY;\n    for BlendInput {\n        weight,\n        value: incoming_value,\n        additive,\n    } in inputs\n    {\n        if additive {\n            value = Self::slerp(Self::IDENTITY, incoming_value, weight) * value;\n        } else {\n            value = Self::interpolate(&value, &incoming_value, weight);\n        }\n    }\n    value\n}\n";
    let sources = BTreeMap::from([(
        "animation.rs".to_owned(),
        format!(
            "impl Animatable for Quat {{\n{methods}}}\nimpl Animatable for Rot2 {{\n{methods}}}\n"
        ),
    )]);
    let findings = exact_findings(&sources, 15);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "duplicate-block");
    assert_eq!(findings[0].path, "animation.rs");
    assert_eq!(findings[0].line, 2);
    assert_eq!(findings[0].confidence, "high");
    assert_eq!(findings[0].related_files.len(), 1);
}

#[test]
fn excludes_ambient_modules_but_preserves_typescript_runtime_logic() {
    let declarations = "interface Contract {\n  read(value: string): void;\n  write(value: string): void;\n  close(): void;\n}\n";
    for suffix in [".d.ts", ".d.mts", ".d.cts"] {
        let sources = BTreeMap::from([
            (format!("first{suffix}"), declarations.to_owned()),
            (format!("second{suffix}"), declarations.to_owned()),
        ]);
        assert!(exact_findings(&sources, 3).is_empty());
    }
    let runtime = format!(
        "{declarations}function execute(value: string) {{\n  const ready = normalize(value);\n  const checked = validate(ready);\n  return persist(checked);\n}}\n"
    );
    let sources = BTreeMap::from([
        ("first.ts".to_owned(), runtime.clone()),
        ("second.ts".to_owned(), runtime),
    ]);
    assert_eq!(exact_findings(&sources, 3).len(), 1);
}

#[test]
fn distinguishes_static_enum_membership_tables_from_algorithm_arms() {
    let labels = "match self {\n    Self::Alpha\n    | Self::Beta\n    | Self::Gamma\n    | Self::Delta => true,\n";
    let sources = BTreeMap::from([(
        "models.rs".to_owned(),
        format!(
            "fn supports_tools(&self) -> bool {{\n{labels}    _ => false,\n}}\n}}\nfn supports_images(&self) -> bool {{\n{labels}    _ => self.fallback(),\n}}\n}}\n"
        ),
    )]);
    assert!(exact_findings(&sources, 3).is_empty());

    let algorithm = "match input {\n    State::Ready => prepare(input),\n    State::Pending => schedule(input),\n    State::Failed => retry(input),\n}\nfinish(input);\n";
    let sources = BTreeMap::from([
        ("first.rs".to_owned(), algorithm.to_owned()),
        ("second.rs".to_owned(), algorithm.to_owned()),
    ]);
    assert_eq!(exact_findings(&sources, 3).len(), 1);
}

#[test]
fn keeps_callback_algorithms_comparable() {
    let body = "    let source = resolve(input.source_path).await;\n    let destination = resolve(input.destination_path).await;\n    let escapes = collect_symlink_escapes(source, destination);\n    if !escapes.is_empty() {\n        authorize(escapes).await?;\n    }\n    validate_sensitive_settings(source, destination).await?;\n";
    let sources = BTreeMap::from([
        (
            "copy.rs".to_owned(),
            format!("cx.spawn(async move |cx| {{\n{body}    copy(source, destination);\n}});\n"),
        ),
        (
            "move.rs".to_owned(),
            format!("cx.spawn(async move |cx| {{\n{body}    rename(source, destination);\n}});\n"),
        ),
    ]);
    assert_eq!(exact_findings(&sources, 3).len(), 1);
}

#[test]
fn repeated_conditions_exclude_rust_literal_comments_and_test_support() {
    let condition = "    if size.width <= 0 || size.height <= 0 {\n        return;\n    }\n";
    let source = format!(
        "fn production() {{\n{condition}}}\n#[cfg(any(test, feature = \"test-support\"))]\nfn support_one() {{\n{condition}}}\n#[cfg(test)]\nfn support_two() {{\n{condition}}}\nconst DOCUMENT: &str = r#\"\n{condition}{condition}{condition}\"#;\n/*\n{condition}{condition}{condition}*/\n"
    );
    let sources = BTreeMap::from([("renderer.rs".to_owned(), source)]);
    assert!(repeated_condition_findings(&sources).is_empty());
    let source = format!(
        "fn first() {{\n{condition}}}\nfn second() {{\n{condition}}}\nfn third() {{\n{condition}}}\n"
    );
    let findings =
        repeated_condition_findings(&BTreeMap::from([("renderer.rs".to_owned(), source)]));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "repeated-condition");
    assert_eq!(findings[0].path, "renderer.rs");
    assert_eq!(findings[0].line, 2);
    assert_eq!(findings[0].related_files.len(), 2);
}

#[test]
fn retains_duplicate_group_and_location_caps() {
    let mut sources = BTreeMap::new();
    for index in 0..55 {
        let block = format!("prepare_{index}();\nvalidate_{index}();\npersist_{index}();\n");
        sources.insert(format!("{index:02}_a.rs"), block.clone());
        sources.insert(format!("{index:02}_b.rs"), block);
    }
    assert_eq!(exact_group_count(&sources, 3), 50);
    let findings = exact_findings(&sources, 3);
    assert_eq!(findings.len(), 50);
    for (index, finding) in findings.iter().enumerate() {
        assert_eq!(finding.path, format!("{index:02}_a.rs"));
        assert_eq!((finding.line, finding.end_line), (1, 3));
        assert_eq!(finding.related_files, [format!("{index:02}_b.rs:1-3")]);
    }

    // A wrapping byte counter would mistake 257 copies for a singleton.
    let sources = (0..257)
        .map(|index| {
            (
                format!("{index:03}.rs"),
                "prepare();\nvalidate();\npersist();\n".to_owned(),
            )
        })
        .collect();
    let findings = exact_findings(&sources, 3);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].related_files.len(), 31);
    assert_eq!(
        findings[0].related_files,
        (1..32)
            .map(|index| format!("{index:03}.rs:1-3"))
            .collect::<Vec<_>>()
    );
}

#[test]
fn svelte_binding_imports_separate_runtime_blocks_only_inside_scripts() {
    let imports = "  import {\n    clean,\n    save\n  } from './tools';\n";
    for newline in ["\n", "\r\n"] {
        let sources = ["a", "b"].map(|name| {
                let body = format!(
                    "<script module>\n{imports}</script>\n<script lang=\"ts\">\n{name}();\n{imports}clean();\nsave();\nfinish();\n</script>\n<pre id=\"{name}\">\n{imports}</pre>"
                );
                (format!("{name}.svelte"), body.replace('\n', newline))
            });
        let hits = exact_findings(&BTreeMap::from(sources), 3);
        let spans = hits
            .iter()
            .map(|hit| (hit.line, hit.end_line))
            .collect::<Vec<_>>();
        assert_eq!(spans, [(13, 16), (18, 22)]);
    }
}

#[test]
fn repeated_conditions_require_complete_executable_predicates() {
    let python = "if record.count > minimum and record.status == 'active':\n    run()\n";
    let partial = "if count > minimum and (\n    enabled):\n    run()\n";
    let java = "if (size > minimum && (ready || active)\n    && enabled) { run(); }\n";
    let source = format!(
        "text = '''\n{}'''\n{}{}{}",
        python.repeat(3),
        partial.repeat(3),
        "if enabled: # a > b and count == threshold\n    pass\n".repeat(3),
        python.repeat(3)
    );
    for newline in ["\n", "\r\n"] {
        let findings = repeated_condition_findings(&BTreeMap::from([
            ("app.py".to_owned(), source.replace('\n', newline)),
            ("Job.java".to_owned(), java.repeat(3).replace('\n', newline)),
        ]));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "app.py");
        assert_eq!(findings[0].line, 24);
        assert_eq!(findings[0].related_files, ["app.py:26", "app.py:28"]);
    }
}
