use super::super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn reports_accumulating_buffers_and_constant_intl_formatters_inside_loops() {
    let sources = BTreeMap::from([(
        "src/format.ts".to_owned(),
        r#"function format(chunks: Buffer[]) {
  let buffer = Buffer.alloc(0);
  for (const chunk of chunks) {
    buffer = Buffer.concat([
      buffer,
      chunk,
    ]);
    const date = new Intl.DateTimeFormat(
      "en-US",
      { dateStyle: "medium" },
    );
    const number = new Intl.NumberFormat();
    consume(date, number);
  }
  return buffer;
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
                    "js-buffer-concat-in-loop" | "js-intl-formatter-in-loop"
                )
            })
            .map(|finding| (finding.code, finding.path, finding.line, finding.confidence))
            .collect::<Vec<_>>(),
        vec![
            (
                "js-buffer-concat-in-loop".to_owned(),
                "src/format.ts".to_owned(),
                4,
                "high".to_owned(),
            ),
            (
                "js-intl-formatter-in-loop".to_owned(),
                "src/format.ts".to_owned(),
                8,
                "high".to_owned(),
            ),
            (
                "js-intl-formatter-in-loop".to_owned(),
                "src/format.ts".to_owned(),
                12,
                "high".to_owned(),
            ),
        ]
    );
}

#[test]
fn accepts_non_accumulating_buffers_and_dynamic_or_reused_intl_formatters() {
    let sources = BTreeMap::from([(
        "src/safe-format.ts".to_owned(),
        r#"const stable = new Intl.DateTimeFormat("en-US");
function format(chunks: Buffer[], locale: string, options: Intl.NumberFormatOptions) {
  let buffer = Buffer.alloc(0);
  for (const chunk of chunks) {
    consume(Buffer.concat([chunk]));
    buffer = Buffer.concat([chunk]);
    const localized = new Intl.DateTimeFormat(locale);
    const configured = new Intl.NumberFormat("en-US", options);
    // buffer = Buffer.concat([buffer, chunk]);
    const example = 'new Intl.Collator()';
    consume(localized, configured);
  }
  buffer = Buffer.concat([buffer, Buffer.from("done")]);
  return buffer;
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "js-buffer-concat-in-loop" | "js-intl-formatter-in-loop"
            )
        })
        .collect::<Vec<_>>();
    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}

#[test]
fn reports_javascript_loop_and_async_performance_patterns() {
    let sources = BTreeMap::from([(
        "src/performance.ts".to_owned(),
        "import { readFileSync as readNow } from 'node:fs';\n\
+import * as fs from 'node:fs';\n\
+async function scan(blocked: string[], values: string[]) {\n\
+  let output: string = '';\n\
+  for (const value of values) {\n\
+    const matcher = new RegExp('^[a-z]+$');\n\
+    if (blocked.includes(value)) output += value;\n\
+    readNow(value);\n\
+    fs.statSync(value);\n\
+  }\n\
+}\n"
            .replace("\n+", "\n"),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "js-regexp-created-in-loop"
                        | "js-linear-membership-in-loop"
                        | "js-string-concat-in-loop"
                        | "js-sync-io-in-async"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("js-regexp-created-in-loop".to_owned(), 6),
            ("js-linear-membership-in-loop".to_owned(), 7),
            ("js-string-concat-in-loop".to_owned(), 7),
            ("js-sync-io-in-async".to_owned(), 8),
            ("js-sync-io-in-async".to_owned(), 9),
        ]
    );
}

#[test]
fn accepts_javascript_performance_safe_variants() {
    let sources = BTreeMap::from([(
        "src/safe-performance.ts".to_owned(),
        "import { readFileSync, promises as fs } from 'node:fs';\n\
+const stable = new RegExp('^[a-z]+$');\n\
+async function scan(pattern: string, allowed: Set<string>, values: string[]) {\n\
+  const output: string[] = [];\n\
+  for (const value of values) {\n\
+    const dynamic = new RegExp(pattern);\n\
+    if (allowed.has(value)) output.push(value);\n\
+    await fs.readFile(value);\n\
+    function deferred() { return readFileSync(value); }\n\
+  }\n\
+  return output.join('');\n\
+}\n\
+// new RegExp('commented')\n\
+const example = \"new RegExp('literal')\";\n"
            .replace("\n+", "\n"),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "js-regexp-created-in-loop"
                    | "js-linear-membership-in-loop"
                    | "js-string-concat-in-loop"
                    | "js-sync-io-in-async"
            )
        })
        .collect::<Vec<_>>();
    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}

#[test]
fn reports_array_shift_used_as_a_loop_queue() {
    let sources = BTreeMap::from([(
        "src/queue.ts".to_owned(),
        r#"function drain(queue: string[]) {
  while (queue.length > 0) {
    consume(queue.shift());
  }
}

function once(queue: string[]) {
  consume(queue.shift());
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "js-array-shift-in-loop")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![3]
    );
}

#[test]
fn reports_accumulating_spread_front_insertion_and_filtered_first_match() {
    let sources = BTreeMap::from([(
        "src/performance.ts".to_owned(),
        r#"function index(values: string[], queue: string[]) {
  const byValue = values.reduce((acc, value) => ({ ...acc, [value]: true }), {});
  const copied = values.reduce(
    (acc, value) => {
      return [...acc, value];
    },
    [],
  );
  const first = values.filter((value) => value.length > 2)[0];
  const last = values.filter(Boolean).at(-1);
  for (const value of values) {
    queue.unshift(value);
  }
  queue.unshift("once");
  return { byValue, copied, first, last };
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
                    "js-accumulating-spread" | "js-array-unshift-in-loop" | "js-filter-first-match"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("js-accumulating-spread".to_owned(), 2),
            ("js-accumulating-spread".to_owned(), 5),
            ("js-filter-first-match".to_owned(), 9),
            ("js-filter-first-match".to_owned(), 10),
            ("js-array-unshift-in-loop".to_owned(), 12),
        ]
    );
}

#[test]
fn accepts_non_accumulating_reducers_non_arrays_and_one_off_unshift() {
    let sources = BTreeMap::from([(
        "src/safe-performance.ts".to_owned(),
        r#"function summarize(values: string[], custom: Filterable) {
  const count = values.reduce((acc, value) => acc + value.length, 0);
  const copied = values.reduce((acc, value) => [...value, acc], []);
  const selected = custom.filter(Boolean)[0];
  values.unshift("once");
  return { count, copied, selected };
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "js-accumulating-spread" | "js-array-unshift-in-loop" | "js-filter-first-match"
            )
        })
        .collect::<Vec<_>>();
    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}

#[test]
fn reports_growing_array_copies_and_repeated_locale_formatting() {
    let sources = BTreeMap::from([(
        "src/render.ts".to_owned(),
        r#"function render(values: string[], dates: Date[]) {
  let spreadOutput: string[] = [];
  let concatOutput: string[] = [];
  for (const value of values) {
    spreadOutput = [...spreadOutput, value];
    concatOutput = concatOutput.concat(value);
  }
  for (const date of dates) {
    labels.push(date.toLocaleDateString("en-US", { year: "numeric" }));
  }
  return { spreadOutput, concatOutput };
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| matches!(
                finding.code.as_str(),
                "js-growing-array-copy-in-loop" | "js-locale-format-in-loop"
            ))
            .map(|finding| (finding.code, finding.line))
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            ("js-growing-array-copy-in-loop".to_owned(), 5),
            ("js-growing-array-copy-in-loop".to_owned(), 6),
            ("js-locale-format-in-loop".to_owned(), 9),
        ])
    );
}

#[test]
fn accepts_local_arrays_pushes_cached_formatters_and_dynamic_locales() {
    let sources = BTreeMap::from([(
        "src/render.ts".to_owned(),
        r#"function render(values: string[], dates: Date[], locale: string, options: object) {
  const output: string[] = [];
  const formatter = new Intl.DateTimeFormat("en-US", { year: "numeric" });
  for (const value of values) {
    output.push(value);
    let local: string[] = [];
    local = [...local, value];
  }
  for (const date of dates) {
    labels.push(formatter.format(date));
    labels.push(date.toLocaleDateString(locale, options));
  }
  return [...output];
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "js-growing-array-copy-in-loop" | "js-locale-format-in-loop"
            )
        })
        .collect::<Vec<_>>();
    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}

#[test]
fn reports_only_string_bindings_that_survive_the_repeating_loop() {
    let sources = BTreeMap::from([(
        "src/format.ts".to_owned(),
        r#"function format(rows: string[][]) {
  let output = `rows:`;
  for (const values of rows) {
    let row: string = "";
    for (const value of values) {
      output += value;
      row += value;
    }
    output += row;
  }
  function append(values: string[]) {
    for (const value of values) {
      output += value;
    }
  }
  return output;
}
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "js-string-concat-in-loop")
        .map(|finding| {
            (
                finding.path,
                finding.line,
                finding.confidence,
                finding.related_files,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![(
            "src/format.ts".to_owned(),
            6,
            "medium".to_owned(),
            vec![
                "src/format.ts:7".to_owned(),
                "src/format.ts:9".to_owned(),
                "src/format.ts:13".to_owned(),
            ],
        )]
    );
}

#[test]
fn accepts_loop_local_strings_and_unrelated_or_shadowed_bindings() {
    let sources = BTreeMap::from([(
        "src/parse.ts".to_owned(),
        r#"function parse(values: string[]) {
  for (const value of values) {
    let parameterValue: string | null = null;
    parameterValue = value;
    if (value.endsWith("\\")) parameterValue += "\\";
  }
}
function text() {
  let total = "";
  return total;
}
function count(values: number[]) {
  let total = 0;
  for (const value of values) {
    total += value;
  }
}
let output = "";
function shadowed(
  output: number,
  values: number[],
) {
  for (const value of values) {
    output += value;
  }
}
for (const value of values) {
  let output = 0;
  output += value;
  target.output += value;
  // let total = ""; total += value;
  const example = "let total = ''; total += value;";
  const pattern = /let total = ""; total += value;/;
  function deferred() {
    output += value;
  }
}
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert!(
        analyze(&context)
            .into_iter()
            .all(|finding| finding.code != "js-string-concat-in-loop")
    );
}

#[test]
fn membership_distinguishes_iteration_fields_from_shared_arrays() {
    let source = r#"const tags = [];
const allowed = [];
async function scan(rows) {
  for await (const row of rows)
  {
    if (row.tags.includes(key)) continue;
    if (row.meta.tags.indexOf(key) >= 0) continue;
    if (row.tags.includes(key) || allowed.includes(key)) log();
    for (const key of keys) {
      if (row.tags.includes(key)) log();
    }
    // allowed.includes(key)
    log("allowed.includes(key)");
    if (tags.includes(key)) log();
    keys.filter(key => row.tags.includes(key));
    keys.some(key =>
      row.tags.indexOf(key) >= 0);
    keys.map(key => key.id); row.tags.includes(key);
  }
}"#;
    for path in ["src/list.js", "src/list.ts"] {
        let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let lines = analyze(&context)
            .into_iter()
            .filter(|f| f.code == "js-linear-membership-in-loop")
            .map(|f| f.line)
            .collect::<Vec<_>>();
        assert_eq!(lines, [8, 10, 14, 15, 17]);
    }
}
