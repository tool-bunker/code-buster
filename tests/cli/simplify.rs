use super::*;

fn assert_spans(
    root: &TempDirectory,
    rule: &str,
    path: &str,
    line: usize,
    end: usize,
    related: serde_json::Value,
) {
    let r = review(root, &["--only", rule, "--no-cache", "--fail-on-issues"]);
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    let f = &r["findings"][0];
    assert_eq!(f["code"], rule);
    assert_eq!(f["path"], path);
    assert_eq!(f["line"], line);
    assert_eq!(f["end_line"], end);
    assert_eq!(f["confidence"], "medium");
    assert_eq!(f["related_files"], related, "{f}");
}

#[test]
fn boolean_returns_require_opposite_language_literals() {
    let root = TempDirectory::new("boolean-returns");
    root.write(
        "src/demo.ts",
        br#"export function choose(flag: boolean) {
  if (
    flag
  ) { return true; } else { return false; }
}
function invert(flag: boolean) {
  return flag ? false : true;
}
function keep(flag: boolean) {
  if (flag) { return True; } else { return False; }
  if (flag) { return "true"; } else { return "false"; }
  if (flag) { return true; } else { return true; }
  return flag ? true : fallback;
}
// return flag ? false : true;
"#,
    );
    root.write(
        "tests/demo.test.ts",
        b"function test() {\nreturn flag ? true : false;\n}",
    );
    assert_spans(
        &root,
        "redundant-boolean-expression",
        "src/demo.ts",
        2,
        4,
        json!(["src/demo.ts:7"]),
    );
    assert_eq!(
        review(&root, &["--only", "else-after-return"])["findings"],
        json!([])
    );
}

#[test]
fn guard_requires_single_return_and_plain_else_work() {
    let root = TempDirectory::new("guard-return");
    root.write(
        "src/demo.js",
        br#"function run(ok) {
  if (!ok) {
    return;
  } else {
    work();
  }
  if (ok) { log(); return; } else { cleanup(); }
  if (ok) { return; } else if (ready) { run(); }
  if (ok) { return 1; } else { return (2); }
  if (ok) { return; } else { const result = run(); }
  if (ok) { return; } else { state.active = true; }
}
"#,
    );
    assert_spans(
        &root,
        "else-after-return",
        "src/demo.js",
        2,
        6,
        json!(["src/demo.js:11"]),
    );
    root.write(
        "code-buster.toml",
        b"[rules.mode]\nelse-after-return='off'\n",
    );
    assert_eq!(
        review(&root, &["--only", "else-after-return", "--no-cache"])["findings"],
        json!([])
    );
}

#[test]
fn nested_guard_excludes_alternatives_and_sibling_statements() {
    let root = TempDirectory::new("nested-guard");
    root.write(
        "src/demo.ts",
        br#"if (enabled) {
  // only work when ready
  if (ready) { run(); }
}
if (a) { if (b) { work(); } } else { stop(); }
if (a) { if (b) { work(); } else { stop(); } }
if (a) { if (b) { work(); } cleanup(); }
if (a) { prepare(); if (b) { work(); } }
if (a) { if (b) { /* empty */ } }
const example = "if (a) { if (b) { work(); } }";
"#,
    );
    assert_spans(&root, "collapsible-if", "src/demo.ts", 1, 4, json!([]));
}

#[test]
fn python_simplifications_follow_indentation() {
    let root = TempDirectory::new("simplify-python");
    let source = r#"def choose(flag):
    if flag:
        return False
    else:
        return True
def run(ok):
    if not ok:
        return
    else:
        work()
    if enabled:
        if ready:
            work()
    if ok:
        if ready:
            work()
        cleanup()
    if ok:
        if ready:
            work()
    elif other:
        cleanup()
    return True if ok else False
"#;
    root.write("src/demo.py", source.replace('\n', "\r\n").as_bytes());
    assert_spans(
        &root,
        "redundant-boolean-expression",
        "src/demo.py",
        2,
        5,
        json!(["src/demo.py:23"]),
    );
    assert_spans(&root, "else-after-return", "src/demo.py", 7, 10, json!([]));
    assert_spans(&root, "collapsible-if", "src/demo.py", 11, 13, json!([]));
}
