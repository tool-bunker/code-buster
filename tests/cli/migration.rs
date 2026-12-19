use super::*;
use serde_json::{Value, json};

fn fixture() -> (TempDirectory, Value) {
    let root = TempDirectory::new("cb-migration");
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/compatibility/migration-v0.16.0");
    for name in ["app.py", "view.tsx", "code-buster.toml"] {
        root.write(name, &fs::read(source.join(name)).unwrap());
    }
    let old = serde_json::from_slice(&fs::read(source.join("ledger.json")).unwrap()).unwrap();
    (root, old)
}

fn migrate(root: &TempDirectory, input: &str, output: &str) -> Output {
    run_root_view(
        "baseline",
        &root.path,
        &["migrate"],
        &[
            "--baseline",
            root.path.join(input).to_str().unwrap(),
            "--output",
            root.path.join(output).to_str().unwrap(),
            "--no-cache",
        ],
    )
}

fn read(root: &TempDirectory, name: &str) -> Value {
    serde_json::from_slice(&fs::read(root.path.join(name)).unwrap()).unwrap()
}

#[test]
fn migration_preserves_decisions_and_requires_review_of_a_separate_ledger() {
    let (root, mut old) = fixture();
    old["entries"][0]["owner"] = json!("team");
    old["entries"][0]["status"] = json!("wont-fix");
    let before = serde_json::to_vec(&old).unwrap();
    root.write("before.json", &before);
    let output = migrate(&root, "before.json", "after.json");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(root.path.join("before.json")).unwrap(), before);
    let new = read(&root, "after.json");
    assert_eq!(new["entries"].as_array().unwrap().len(), 2);
    for (i, id) in ["6CD4C64D0FA5", "1251F8A8BF8C"].iter().enumerate() {
        let row = &new["entries"][i];
        let previous = &old["entries"][i];
        assert_eq!(row["fingerprint"], *id);
        assert_eq!(
            row["history"][1]["previous_fingerprint"],
            previous["fingerprint"]
        );
        assert_eq!(row["history"][1]["previous_message"], previous["message"]);
        for key in ["status", "reason", "owner", "expiry", "source_fingerprint"] {
            assert_eq!(row[key], previous[key]);
        }
    }
    for (file, count) in [("before.json", 2), ("after.json", 0)] {
        let report = run_summary(
            &root.path,
            &[
                "--baseline",
                root.path.join(file).to_str().unwrap(),
                "--format",
                "json",
                "--advisory",
                "--all-findings",
                "--no-cache",
            ],
        );
        assert!(report.status.success(), "{report:?}");
        let report: Value = serde_json::from_slice(&report.stdout).unwrap();
        assert_eq!(report["detailedFindingCount"], count);
    }
    assert!(migrate(&root, "after.json", "repeat.json").status.success());
    assert_eq!(read(&root, "repeat.json"), new);
}

#[test]
fn migration_leaves_ambiguous_moved_and_inactive_entries_untouched() {
    let (root, mut old) = fixture();
    let rows = old["entries"].as_array_mut().unwrap();
    rows.push(rows[1].clone());
    root.write("old.json", &serde_json::to_vec(&old).unwrap());
    root.write("app.py",b"\ndef process(items):\n    for item in items:\n        if item:\n            if item.value:\n                print(item)\n");
    assert!(migrate(&root, "old.json", "moved.json").status.success());
    assert_eq!(read(&root, "moved.json"), old);

    let (root, mut old) = fixture();
    old["entries"][0]["expiry"] = json!("2000-01-01");
    old["entries"][1]["status"] = json!("open");
    root.write("old.json", &serde_json::to_vec(&old).unwrap());
    assert!(migrate(&root, "old.json", "inactive.json").status.success());
    assert_eq!(read(&root, "inactive.json"), old);
}

#[test]
fn migration_never_clobbers_a_ledger_or_accepts_invalid_input() {
    let (root, old) = fixture();
    root.write("old.json", &serde_json::to_vec(&old).unwrap());
    root.write("existing.json", b"keep");
    for (input, output) in [
        ("old.json", "old.json"),
        ("old.json", "existing.json"),
        ("existing.json", "invalid.json"),
    ] {
        assert!(!migrate(&root, input, output).status.success());
    }
    assert_eq!(read(&root, "old.json"), old);
    assert_eq!(fs::read(root.path.join("existing.json")).unwrap(), b"keep");
    assert!(!root.path.join("invalid.json").exists());
}

#[test]
fn migration_only_corrects_size_decisions_with_a_real_trailing_newline() {
    let root = TempDirectory::new("cb-size-migration");
    root.write(
        "code-buster.toml",
        b"[analysis]\nmax_file_lines = 2\nmax_function_lines = 2\n",
    );
    root.write("app.py", b"def run():\n    step()\n    finish()\n");
    root.write("src/lib.rs", b"fn one() {}\nfn two() {}\nfn three() {}");
    let old = json!({"schemaVersion":2,"kind":"code-buster-triage-ledger","entries":[
        {"code":"long-function","path":"app.py","line":1,"end_line":4,"message":"run has 4 lines (threshold 2)","rule_version":1,"status":"accepted","history":[],"fingerprint":"6A91F5041D9D"},
        {"code":"large-file","path":"app.py","line":1,"end_line":1,"message":"4 lines > 2","rule_version":2,"status":"accepted","history":[],"fingerprint":"82093050AC66"},
        {"code":"large-file","path":"src/lib.rs","line":1,"end_line":1,"message":"4 lines > 2","rule_version":2,"status":"accepted","history":[],"fingerprint":"900DE057C2C5"}
    ]});
    root.write("before.json", &serde_json::to_vec(&old).unwrap());
    assert!(migrate(&root, "before.json", "after.json").status.success());
    let new = read(&root, "after.json");
    assert_eq!(
        new["entries"][0]["message"],
        "run has 3 lines (threshold 2)"
    );
    assert_eq!(new["entries"][0]["end_line"], 3);
    assert_eq!(new["entries"][1]["message"], "3 lines > 2");
    assert_eq!(new["entries"][2], old["entries"][2]);
}
