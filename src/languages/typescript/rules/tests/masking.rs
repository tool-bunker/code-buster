use super::super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::BTreeMap;

#[test]
fn preserves_queue_calls_after_quoted_regex_patterns() {
    let sources = BTreeMap::from([(
        "src/queue.ts".to_owned(),
        r#"const tokens = /"([^"]*)"|'([^']*)'|(\S+)/g;
function drain(entry: string) {
  const queue = [entry];
  while (queue.length > 0) {
    consume(queue.shift());
  }
}
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "js-array-shift-in-loop")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![5]
    );
}

#[test]
fn preserves_queue_calls_after_regex_delimiters_and_unicode() {
    for pattern in [
        r#"const pattern = /["'`/]/g;"#,
        r#"const pattern = /["']\/\*\/\//g;"#,
        r#"const label = "é"; const pattern = /["'é]/u;"#,
        r#"const pattern = /["']"#,
    ] {
        let sources = BTreeMap::from([(
            "src/queue.ts".to_owned(),
            format!(
                "{pattern}\n\
                     function drain(queue: string[]) {{\n\
                       while (queue.length > 0) {{\n\
                         queue.unshift(queue.shift());\n\
                       }}\n\
                     }}"
            ),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);
        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| {
                    matches!(
                        finding.code.as_str(),
                        "js-array-shift-in-loop" | "js-array-unshift-in-loop"
                    )
                })
                .map(|finding| (finding.code, finding.line))
                .collect::<Vec<_>>(),
            vec![
                ("js-array-shift-in-loop".to_owned(), 4),
                ("js-array-unshift-in-loop".to_owned(), 4),
            ],
            "{pattern}"
        );
    }
}

#[test]
fn ignores_queue_examples_in_regex_strings_and_comments() {
    let sources = BTreeMap::from([(
        "src/queue.ts".to_owned(),
        r#"function inspect(queue: string[], left: number, right: number) {
  while (queue.length > 0) {
    const pattern = /["'`/]|queue\.shift\(\)|queue\.unshift\(/g;
    const quoted = "/[\"']/ queue.shift() queue.unshift(value)";
    const template = `queue.shift() queue.unshift(value)`;
    // /" queue.shift() queue.unshift(value)
    /* /' queue.shift() queue.unshift(value) */
    consume(left / right);
  }
  consume(queue.shift());
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "js-array-shift-in-loop" | "js-array-unshift-in-loop"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![]
    );
}

#[test]
fn preserves_queue_calls_in_template_expressions_after_regex_literals() {
    let sources = BTreeMap::from([(
        "src/queue.ts".to_owned(),
        r#"const pattern = /["']/g;
function drain(queue: string[]) {
  while (queue.length > 0) {
    consume(`value: ${queue.shift()}`);
    consume(`value: ${/["']/.test("item") ? queue.unshift("item") : 0}`);
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "js-array-shift-in-loop" | "js-array-unshift-in-loop"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("js-array-shift-in-loop".to_owned(), 4),
            ("js-array-unshift-in-loop".to_owned(), 5),
        ]
    );
}

#[test]
fn preserves_membership_calls_after_nested_templates_and_comments() {
    let sources = BTreeMap::from([(
        "src/membership.ts".to_owned(),
        r#"function contains(items: string[], values: string[]) {
  for (const value of values) {
    const text = `outer ${flag ? `inner's` : ""} tail`;
    /** Explain the lookup. */
    /* items.includes(example) */
    consume(items.includes(value));
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "js-linear-membership-in-loop")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![6]
    );
}
