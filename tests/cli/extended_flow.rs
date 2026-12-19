use super::*;

fn one(root: &TempDirectory, rule: &str, path: &str, line: usize) -> Value {
    let r = review(root, &["--only", rule, "--no-cache", "--fail-on-issues"]);
    assert_eq!(r["advisorySummary"]["total"], 1, "{path} {rule}: {r}");
    let f = &r["findings"][0];
    assert_eq!(f["path"], path);
    assert_eq!(f["code"], rule);
    assert_eq!(f["line"], line, "{f}");
    assert_eq!(f["confidence"], "medium");
    assert_eq!(f["related_files"], json!([]), "{f}");
    f.clone()
}

#[test]
fn conditional_checks_preserve_utf8_and_ignore_disabled_code() {
    for (path, prefix) in [
        (
            "src/demo.cpp",
            "#if 0\nif (false) { work(); }\n#endif\nconst char* text = R\"(é if (false) { work(); })\";",
        ),
        (
            "src/Demo.cs",
            "class Demo {\nvoid Run() {\n// if (false) { work(); }\nvar text = @\"é if (false) { work(); }\";",
        ),
        (
            "src/demo.dart",
            "void run() {\n/* if (false) { work(); } */\n// comment\nvar text = '''é if (false) { work(); }''';",
        ),
    ] {
        let root = TempDirectory::new("extended-flow");
        let body = r#"if (ok) { return true; } else { return false; }
if (ready) { if (ok) { run(); } }
if (ok) { return; } else { run(); }
if (ready) { send("å"); } else { send("b"); }
if (ready) { send("λ"); } else { send("λ"); }
if (false) { work(); }
return;
stale();
"#;
        let source = format!("{prefix}\n{body}");
        root.write(path, source.replace('\n', "\r\n").as_bytes());
        for (rule, line) in [
            ("redundant-boolean-expression", 5),
            ("collapsible-if", 6),
            ("else-after-return", 7),
            ("identical-branches", 9),
            ("unreachable-branch", 10),
        ] {
            one(&root, rule, path, line);
        }
        if path.ends_with(".dart") {
            assert_eq!(
                review(&root, &["--only", "unreachable-statement", "--no-cache"])["findings"],
                json!([])
            );
        } else {
            one(&root, "unreachable-statement", path, 12);
        }
    }
}

#[test]
fn private_declarations_respect_cross_file_and_implicit_entry_points() {
    let root = TempDirectory::new("cs-methods");
    root.write(
        "src/Demo.cs",
        b"class Demo {
    private void Stale() {}
    private void Active() {}
    public void Run() { Register(Active); }
    private static void Main() {}
    [Hook]
    private void OnStart() {}
}",
    );
    root.write(
        "src/Other.cs",
        b"partial class Other {\n private void Shared() {}\n}",
    );
    one(&root, "unused-private-method", "src/Demo.cs", 2);
    let root = TempDirectory::new("dart-members");
    root.write(
        "lib/demo.dart",
        br#"void _stale() {}
int _live() => 1;
String value() => '${_live()}';
class Cache {
  void _unused() {}
}
"#,
    );
    root.write("lib/parent.dart", b"part 'child.dart';\nvoid _shared() {}");
    one(&root, "unused-private-function", "lib/demo.dart", 1);
    one(&root, "unused-private-method", "lib/demo.dart", 5);
    let root = TempDirectory::new("cpp-functions");
    root.write("src/demo.cpp",b"static void stale() {}\nstatic void active() {}\nauto callback = &active;\nclass Owner {\nstatic void method() {}\n};");
    root.write("src/demo.hpp", b"static void in_header() {}");
    one(&root, "unused-private-function", "src/demo.cpp", 1);
}

#[test]
fn go_test_references_require_selected_tests_and_no_production_call() {
    let root = TempDirectory::new("go-test-callers");
    root.write(
        "src/demo.go",
        b"package demo\nfunc helper() {}\nfunc unused() {}\n",
    );
    root.write(
        "src/demo_test.go",
        b"package demo\n// unused()\nfunc TestA() { helper(); helper(); other.unused() }\n",
    );
    let args = [
        "--only",
        "test-only-private-function",
        "--include-tests",
        "--fail-on-issues",
    ];
    assert_eq!(
        review(&root, &["--only", "test-only-private-function"])["findings"],
        json!([])
    );
    let r = review(&root, &args);
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    let f = &r["findings"][0];
    assert_eq!(f["path"], "src/demo.go");
    assert_eq!(f["line"], 2);
    assert_eq!(f["related_files"], json!(["src/demo_test.go:3"]));
    let r = review(
        &root,
        &["--only", "unused-private-function", "--include-tests"],
    );
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    assert_eq!(r["findings"][0]["line"], 3);
    root.write("src/use.go", b"package demo\nfunc Run() { helper() }\n");
    assert_eq!(review(&root, &args)["findings"], json!([]));
}

#[test]
fn rust_inline_test_calls_distinguish_unused_helpers() {
    let root = TempDirectory::new("rust-test-callers");
    root.write(
        "src/lib.rs",
        br#"fn helper() {}
fn unused() {}
#[cfg(test)]
mod tests {
    #[test]
    fn run() { super::helper(); let _s = "unused()"; }
}
"#,
    );
    let r = review(
        &root,
        &["--only", "test-only-private-function", "--no-cache"],
    );
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    assert_eq!(r["findings"][0]["related_files"], json!(["src/lib.rs:6"]));
    one(&root, "unused-private-function", "src/lib.rs", 2);
}

#[test]
fn conditional_compilation_and_generated_callbacks_are_not_dead_code() {
    let root = TempDirectory::new("conditional-compilation");
    root.write(
        "src/demo.cpp",
        br#"#include "generated.h"
static int callback() {
#if defined(USE_FAST)
  return fast();
#else
  return slow();
#endif
}
"#,
    );
    root.write(
        "src/timer.cpp",
        b"static const Timer timer(10, [](auto) { tick(); });",
    );
    root.write(
        "src/Guard.cs",
        b"if (ok) {\n if (check()) { run(); }\n if (ready) { finish(); }\n}",
    );
    for rule in [
        "unreachable-statement",
        "unused-private-function",
        "collapsible-if",
    ] {
        assert_eq!(
            review(&root, &["--only", rule, "--no-cache"])["findings"],
            json!([]),
            "{rule}"
        );
    }
    root.write(
        "src/generated.h",
        b"// Ordinary header with no references.\n",
    );
    one(&root, "unused-private-function", "src/demo.cpp", 2);
}

#[test]
fn rust_test_support_uses_discovery_roles_and_production_overrides() {
    let root = TempDirectory::new("rust-test-support");
    let source = br#"fn helper(value: Option<i32>) {
    value.unwrap();
    value.expect("expected value");
    panic!("failed");
}
#[test]
fn run() { helper(None); }
"#;
    for path in [
        "src/lib.rs",
        "tests/check.rs",
        "checks/support.rs",
        "tests/runtime.rs",
    ] {
        root.write(path, source);
    }
    root.write(
        "code-buster.toml",
        b"[classification]\ntest=['checks/**']\nproduction=['tests/runtime.rs']",
    );
    for rule in [
        "test-only-private-function",
        "rust-unwrap",
        "rust-expect",
        "rust-panic-macro",
    ] {
        let result = review(&root, &["--only", rule, "--include-tests", "--no-cache"]);
        let paths = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["path"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(paths, ["src/lib.rs", "tests/runtime.rs"], "{rule} {result}");
    }
}

#[test]
fn rust_panic_checks_respect_out_of_line_test_gates() {
    let root = TempDirectory::new("rust-module-gates");
    root.write(
        "src/lib.rs",
        b"#[cfg(test)]\npub mod helper;\nmod runtime;\n",
    );
    for path in ["src/helper.rs", "src/runtime.rs"] {
        root.write(path, b"pub fn run(n: Option<u32>) -> u32 { n.unwrap() }\n");
    }
    let result = review(&root, &["--only", "rust-unwrap", "--no-cache"]);
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["path"], "src/runtime.rs");
}
