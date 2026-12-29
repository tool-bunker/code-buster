use super::*;
use serde_json::{Value, json};

fn baseline(root: &TempDirectory) {
    git(&root.path, &["init", "-q"]);
    git(&root.path, &["add", "."]);
    commit_review_fixture(&root.path);
}

fn findings(root: &TempDirectory, rule: &str, scope: &[&str]) -> Value {
    let mut args = vec!["--advisory", "--verbose", "--format=json", "--only", rule];
    args.extend_from_slice(scope);
    let output = run_root_command("review", &root.path, &args);
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    report["findings"].clone()
}

#[test]
fn file_limit_crossing_survives_changed_line_filtering() {
    let root = TempDirectory::new("file-limit-crossing");
    let source = "fn read() {}\r\n".to_owned() + &"// context\r\n".repeat(1999);
    root.write("src/lib.rs", source.as_bytes());
    baseline(&root);
    root.write("src/lib.rs", format!("{source}fn write() {{}}").as_bytes());
    let full = findings(&root, "large-file", &[]);
    assert_eq!(full.as_array().unwrap().len(), 1);
    assert_eq!(full[0]["message"], "2001 lines > 2000");
    for scope in [
        &["--changed", "--no-cache", "--fail-on-issues"][..],
        &["--changed-base", "HEAD", "--changed-lines"],
        &["--changed"],
    ] {
        assert_eq!(findings(&root, "large-file", scope), full);
    }
}

#[test]
fn unchanged_file_debt_stays_out_of_unrelated_edits() {
    let root = TempDirectory::new("file-limit-existing");
    root.write("code-buster.toml", b"[analysis]\nmax_file_lines = 2\n");
    root.write("old.py", b"a=1\nb=2\nc=3\n");
    root.write("new.py", b"a=1\nb=2\n");
    baseline(&root);
    root.write("old.py", b"a=1\nb=2\nc=4\n");
    root.write("new.py", b"a=1\nb=4\n");
    assert_eq!(findings(&root, "large-file", &["--changed"]), json!([]));
    root.write("new.py", b"a=1\nb=4\nc=3\n");
    git(&root.path, &["add", "new.py"]);
    let hits = findings(&root, "large-file", &["--changed"]);
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(hits[0]["path"], "new.py");
}

#[test]
fn changed_block_keeps_the_unchanged_reference() {
    let root = TempDirectory::new("changed-block");
    root.write(
        "code-buster.toml",
        b"[analysis]\nduplication_min_lines = 3\n",
    );
    let source =
        b"pub fn shared() {\n    let value = load();\n    save(value);\n    finish(value);\n}\n";
    root.write("src/a.rs", source);
    root.write("src/b.rs", source);
    baseline(&root);
    let mut edited = source.to_vec();
    edited.extend_from_slice(b"// unrelated edit\n");
    root.write("src/b.rs", &edited);
    assert_eq!(
        findings(&root, "duplicate-block", &["--changed"]),
        json!([])
    );
    root.write("src/b.rs", &[b"// header\n".as_slice(), source].concat());
    assert_eq!(
        findings(&root, "duplicate-block", &["--changed"]),
        json!([])
    );
    root.write("src/b.rs", b"pub fn other() {}\n");
    git(&root.path, &["add", "src/b.rs"]);
    commit_review_fixture(&root.path);
    root.write("src/b.rs", source);
    let hits = findings(&root, "duplicate-block", &["--changed"]);
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(hits[0]["path"], "src/b.rs");
    assert_eq!(hits[0]["related_files"], json!(["src/a.rs:1-4"]));
    assert_eq!(
        findings(&root, "duplicate-block", &[])[0]["path"],
        "src/a.rs"
    );
}

#[test]
fn later_single_line_occurrences_represent_the_group_once() {
    let root = TempDirectory::new("changed-occurrences");
    let condition = "    if size.width <= 0 || size.height <= 0 {\n        return;\n    }\n";
    let first = format!("fn first() {{\n{condition}}}\nfn second() {{\n{condition}}}\n");
    root.write("src/lib.rs", first.as_bytes());
    root.write(
        "Run.cs",
        b"class Run { void F(bool ready, bool stop) {\nif (ready)\ngoto done;\ndone: return; } }\n",
    );
    baseline(&root);
    root.write(
        "src/lib.rs",
        format!(
            "{first}fn third() {{\n{}}}\n",
            condition.replace("size.", "box_size.")
        )
        .as_bytes(),
    );
    root.write(
        "Run.cs",
        b"class Run { void F(bool ready, bool stop) {
if (ready)
goto done;
if (stop)
goto done;
done: return; } }
",
    );
    for (rule, line, original) in [
        ("goto-statement", 5, "Run.cs:3"),
        ("repeated-condition", 12, "src/lib.rs:2"),
    ] {
        assert_eq!(
            findings(&root, rule, &[]).as_array().unwrap().len(),
            1,
            "{rule}"
        );
        let hits = findings(&root, rule, &["--changed"]);
        assert_eq!(hits.as_array().unwrap().len(), 1, "{rule}");
        assert_eq!(hits[0]["line"], line);
        if rule == "repeated-condition" {
            assert_eq!(
                hits[0]["snippet"],
                "box_size.width <= 0 || box_size.height <= 0"
            );
        }
        assert!(
            hits[0]["related_files"]
                .as_array()
                .unwrap()
                .contains(&json!(original))
        );
    }
}

#[test]
fn body_edits_reach_complexity_rules_without_a_header_change() {
    let root = TempDirectory::new("changed-complexity-body");
    let cases = [
        (
            "src/check.rs",
            "fn check(n: usize) {",
            "    if n == 1 { return; }",
        ),
        (
            "src/check.ts",
            "function check(n: number) {",
            "    if (n === 1) return;",
        ),
    ];
    let write_functions = |edited: bool| {
        for (path, header, statement) in cases {
            let body = (1..=12)
                .map(|i| format!("{}\n", statement.replace('1', &i.to_string())))
                .collect::<String>();
            let other = header.replace("check", "other");
            let check_body = if edited { body.as_str() } else { "" };
            let source = format!("{header}\n{check_body}}}\n{other}\n{body}}}\n");
            root.write(path, source.as_bytes());
        }
    };
    write_functions(false);
    baseline(&root);
    write_functions(true);
    for rule in ["complex-function", "changed-complexity-regression"] {
        let hits = findings(&root, rule, &["--changed"]);
        assert_eq!(hits.as_array().unwrap().len(), 2, "{rule}: {hits}");
        for (path, _, _) in cases {
            let hit = hits
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["path"] == path)
                .unwrap();
            assert_eq!(hit["line"], 1);
            assert_eq!(hit["end_line"], 14);
            assert!(hit["message"].as_str().unwrap().starts_with("check "));
        }
    }
}
