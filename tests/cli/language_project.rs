#[test]
fn unsupported_config_files_formats_fail() {
    let output = run(&["config", "--files", "--format", "markdown"]);

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .expect("stderr must be UTF-8")
            .contains("config --files supports text and json formats")
    );
}

#[test]
fn summary_reports_complete_regex_rule_family() {
    let root = TempDirectory::new("cbr-regex-rules");
    root.write("code-buster.toml", b"languages = [\"dart\"]\n");
    root.write(
        "patterns.dart",
        br#"final invalid = RegExp(r'[');
final literal = RegExp('x');
final first = RegExp('[A-z]+');
final second = RegExp('[A-z]+');
if (RegExp('ordinary').hasMatch(input)) {}
final RegExpMatch? ordinaryMatch = RegExp('ordinary').firstMatch(input);
final validationEmail = RegExp('.*(a+)+|');
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let regex_codes = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter_map(|finding| finding["code"].as_str())
        .filter(|code| code.starts_with("regex-"))
        .collect::<std::collections::BTreeSet<_>>();

    assert_eq!(
        regex_codes,
        std::collections::BTreeSet::from([
            "regex-a-z-range",
            "regex-catastrophic-backtracking-risk",
            "regex-empty-alternative",
            "regex-invalid",
            "regex-leading-dot-star",
            "regex-repeated-compile",
            "regex-single-literal",
            "regex-unanchored-validation",
        ])
    );
}

#[test]
fn regex_constructor_validation_distinguishes_literals_from_source_text() {
    let root = TempDirectory::new("cbr-regex-constructor-scope");
    for (path, source) in [
        (
            "patterns.ts",
            r#"const example = "new RegExp('(')";
const multiline = `
new RegExp('(')
`;
const member = custom.RegExp('(');
const helper = makeRegExp('(');
const otherLanguage = re.compile('(');
const literalParen = new RegExp("\\(");
const unicodeEscape = new RegExp("\u005c(");
const invalid = /* é */ new RegExp("\\\\(");
"#,
        ),
        (
            "patterns.py",
            r#"import re
sample = """
re.compile('[')
/*
"""
valid_class = re.compile(r"[^])]")
valid_comment = re.compile(r"(?x)word # (")
# re.compile('[')
invalid = re.compile(r"[abc")
"#,
        ),
        (
            "Patterns.java",
            r#"import java.util.regex.Pattern;
class Patterns {
    String example = """
        Pattern.compile("(")
        """;
    Pattern quoted = Pattern.compile("\\Q(\\E");
    Pattern invalid = java.util.regex.Pattern.compile("(abc");
}
"#,
        ),
        (
            "patterns.go",
            r#"package patterns
import "regexp"
const example = `
regexp.Compile("[")
/*
`
var valid = regexp.MustCompile(`[[:alpha:](]`)
var invalid = regexp.MustCompile(`(abc`)
"#,
        ),
        (
            "patterns.rs",
            r##"use regex::Regex;
const SAMPLE: &str = r#"
Regex::new("[")
"#;
fn patterns() {
    let valid = Regex::new("\\(");
    let invalid = regex::Regex::new(r"(abc");
}
"##,
        ),
    ] {
        root.write(path, source.as_bytes());
    }

    let output = run_summary(
        &root.path,
        &[
            "--format",
            "json",
            "--only",
            "regex-invalid",
            "--no-cache",
            "--advisory",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut locations = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            (
                finding["path"].as_str().unwrap(),
                finding["line"].as_u64().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    locations.sort_unstable();
    assert_eq!(
        locations,
        [
            ("Patterns.java", 7),
            ("patterns.go", 8),
            ("patterns.py", 9),
            ("patterns.rs", 7),
            ("patterns.ts", 10),
        ]
    );
}

#[test]
fn inline_sql_checks_runtime_construction_in_typescript_module_variants() {
    let root = TempDirectory::new("cbr-inline-sql-module-variants");
    for (path, source) in [
        (
            "queries.mts",
            r#"// db.query("SELECT name FROM users WHERE id = " + userId);
const example = 'db.query("SELECT name FROM users WHERE id = " + userId)';
const literalSql = "SELECT name FROM users WHERE id = ${userId}";
const escapedSql = `SELECT name FROM users WHERE id = \${userId}`;
const staticSql = 'SELECT name FROM users WHERE id = ?'; const label = "row " + userId;
document.querySelector("SELECT name FROM users WHERE id = " + userId);
db.query("SELECT name FROM users WHERE id = ?", [userId]);
db.query(sql`SELECT name FROM users WHERE id = ${userId}`);
db.query(`SELECT name FROM users WHERE id = ${userId}`);
const sqlQuery = "SELECT name FROM users WHERE id = " + userId;
"#,
        ),
        (
            "queries.cts",
            r#"/* multiline example:
db.exec(`DELETE FROM sessions WHERE key = ${sessionKey}`);
*/
const buildExample = `
  const query = "DELETE FROM sessions WHERE key = " + sessionKey;
`;
db.exec(
  "DELETE FROM sessions WHERE key = " + sessionKey,
);
const query = prefix + "DELETE FROM sessions WHERE expired = true";
"#,
        ),
        (
            "queries.rs",
            r#"fn lookup() {
    let query = "SELECT name FROM users WHERE id = '${database_variable}'";
    let query = r"SELECT name FROM users WHERE id = '${database_variable}'";
}
"#,
        ),
    ] {
        root.write(path, source.as_bytes());
    }

    let output = run_summary(
        &root.path,
        &[
            "--format",
            "json",
            "--only",
            "sql-inline-string-concat",
            "--no-cache",
            "--advisory",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let locations = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            (
                finding["path"].as_str().unwrap(),
                finding["line"].as_u64().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        locations,
        [
            ("queries.cts", 8),
            ("queries.cts", 10),
            ("queries.mts", 9),
            ("queries.mts", 10),
        ]
    );
}

#[test]
fn summary_applies_project_pattern_rules_to_code_only() {
    let root = TempDirectory::new("cbr-pattern-rules");
    root.write(
        "code-buster.toml",
        br#"languages = ["dart"]

[rules]
patterns = ['no-debug|warn|debugCall\(|debug call committed|Remove it.|allowed|remove call|reliability']
"#,
    );
    root.write(
        "lib/main.dart",
        br#"void main() {
  debugCall(value);
  // debugCall(comment);
  final text = "debugCall(string)";
  debugCall(allowed);
}
"#,
    );

    let focused = run_summary(&root.path, &["--only", "no-debug", "--format", "json"]);
    assert!(focused.status.success());
    let selected: serde_json::Value = serde_json::from_slice(&focused.stdout).unwrap();
    assert_eq!(selected["findings"][0]["code"], "no-debug");
    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    assert_eq!(report["actionableFindingCount"], 1);
    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter(|finding| finding["code"] == "no-debug")
        .collect::<Vec<_>>();

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["line"], 2);
    assert_eq!(findings[0]["end_line"], 0);
    assert_eq!(findings[0]["severity"], "warn");
    assert_eq!(findings[0]["message"], "debug call committed");
    assert_eq!(findings[0]["confidence"], "medium");
    assert_eq!(
        findings[0]["why"],
        "This finding was produced by a project-defined pattern rule in category `reliability`."
    );
    assert_eq!(findings[0]["suggestion"], "Remove it. Fix: remove call");
}

#[test]
fn summary_manifest_uses_the_stable_cb_config_hash_contract() {
    let root = TempDirectory::new("cb-config-hash");
    root.write(
        "code-buster.toml",
        b"lang = \"dart\"\n\n[severity]\nz-rule = \"warn\"\na-rule = \"info\"\n",
    );
    root.write("lib/main.dart", b"void main() {}\n");

    let output = run_summary(&root.path, &["--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");

    let first = report["manifest"]["configHash"]
        .as_str()
        .expect("config hash must be a string")
        .to_owned();
    let repeated = run_summary(&root.path, &["--format", "json", "--no-cache"]);
    let repeated: serde_json::Value =
        serde_json::from_slice(&repeated.stdout).expect("repeated summary must emit JSON");
    assert_eq!(repeated["manifest"]["configHash"], first);

    root.write(
        "code-buster.toml",
        b"lang = \"dart\"\n\n[severity]\nz-rule = \"warn\"\na-rule = \"warn\"\n",
    );
    let changed = run_summary(&root.path, &["--format", "json", "--no-cache"]);
    let changed: serde_json::Value =
        serde_json::from_slice(&changed.stdout).expect("changed summary must emit JSON");
    assert_ne!(changed["manifest"]["configHash"], first);
}

#[test]
fn summary_reports_single_use_trivial_wrapper() {
    let root = TempDirectory::new("cbr-trivial-wrapper");
    root.write(
        "src/lib.rs",
        br#"fn normalize(input: &str) -> String {
    input.trim().to_owned()
}

fn normalize_name(input: &str) -> String {
    normalize(input)
}

pub fn display_name(value: &str) -> String {
    normalize_name(value)
}
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter(|finding| finding["code"] == "single-use-trivial-wrapper")
        .collect::<Vec<_>>();

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["path"], "src/lib.rs");
    assert_eq!(findings[0]["line"], 5);
    assert_eq!(findings[0]["end_line"], 8);
    assert_eq!(
        findings[0]["message"],
        "`normalize_name` has one caller and only forwards unchanged arguments to `normalize`"
    );
}

#[test]
fn summary_ignores_cpp_operator_overload_wrappers() {
    let root = TempDirectory::new("cb-cpp-operator-wrapper");
    root.write(
        "src/approx.cpp",
        br#"class Approx {
public:
    explicit Approx(double value);
};

Approx::Approx(double value) {}

namespace literals {
Approx operator ""_a(long double value) {
    return Approx(value);
}

Approx operator ""_a(unsigned long long value) {
    return Approx(value);
}
}
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");

    assert!(
        report["findings"]
            .as_array()
            .expect("findings must be an array")
            .iter()
            .all(|finding| finding["code"] != "single-use-trivial-wrapper")
    );
}

#[test]
fn summary_groups_concentrated_yagni_findings_by_file() {
    let root = TempDirectory::new("cbr-yagni-concentration");
    root.write("code-buster.toml", b"languages = [\"rust\"]\n");
    root.write(
        "src/lib.rs",
        br#"fn normalize(input: &str) -> String {
    input.trim().to_owned()
}

fn normalize_name(input: &str) -> String {
    normalize(input)
}

pub fn display_name(value: &str) -> String {
    normalize_name(value)
}

fn encode(input: &str) -> String {
    input.to_owned()
}

fn encode_name(input: &str) -> String {
    encode(input)
}

pub fn encoded_name(value: &str) -> String {
    encode_name(value)
}

fn new_raw(value: i32, err: Option<&str>) -> i32 {
    let _observed = err;
    value
}

fn first() -> i32 { new_raw(1, None) }
fn second() -> i32 { new_raw(2, None) }
fn third() -> i32 { new_raw(3, None) }
"#,
    );

    let output = run_summary(
        &root.path,
        &["--format", "json", "--advisory", "--all-findings"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array");
    let concentration = findings
        .iter()
        .find(|finding| finding["code"] == "yagni-concentration")
        .expect("concentrated YAGNI evidence must produce holistic guidance");

    assert_eq!(concentration["path"], "src/lib.rs");
    assert_eq!(concentration["line"], 5);
    assert_eq!(
        concentration["message"],
        "3 YAGNI findings from 2 rule families are concentrated in this file: constant-argument-parameter, single-use-trivial-wrapper"
    );
    assert_eq!(concentration["confidence"], "medium");
    assert_eq!(
        concentration["suggestion"],
        "Start from the actual callers and required behavior, then remove unused variation and collapse one-use layers together; retain boundaries that own policy, validation, lifecycle, or an external contract."
    );
}

#[test]
fn summary_reports_repository_wide_yagni_rules() {
    let root = TempDirectory::new("cbr-yagni-repository-rules");
    root.write(
        "code-buster.toml",
        br#"languages = ["dart"]

[rules.mode]
single-product-factory = "report"
unused-customization-hook = "report"
unused-optional-parameter = "report"
unused-configuration-option = "report"
yagni-concentration = "report"
"#,
    );
    root.write(
        "lib/example.dart",
        br#"class Renderer {
  Renderer(int scale);
}

class RenderOptions {
  const RenderOptions({required this.cache, required this.trace});
  final bool cache;
  final bool trace;
}

Renderer _createRenderer(int scale) => Renderer(scale);

int _render(int value, RenderOptions options, {int Function(int)? customize, bool validate = true}) {
  final rendered = customize?.call(value) ?? value;
  if (validate && options.cache) return rendered;
  return 0;
}

int _configure(int value, RenderOptions options) {
  return options.cache ? value : 0;
}

Renderer makeRenderer() => _createRenderer(2);
int first() => _render(1, const RenderOptions(cache: true, trace: false));
int second() => _render(2, const RenderOptions(cache: false, trace: true));
int third() => _render(3, const RenderOptions(cache: true, trace: true));
int configFirst() => _configure(1, const RenderOptions(cache: true, trace: false));
int configSecond() => _configure(2, const RenderOptions(cache: false, trace: true));
int configThird() => _configure(3, const RenderOptions(cache: true, trace: true));
"#,
    );

    let output = run_summary(
        &root.path,
        &["--format", "json", "--no-cache", "--all-findings"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array");
    let selected = serde_json::Value::Array(
        findings
            .iter()
            .filter(|finding| {
                matches!(
                    finding["code"].as_str(),
                    Some(
                        "single-product-factory"
                            | "unused-customization-hook"
                            | "unused-optional-parameter"
                            | "unused-configuration-option"
                            | "yagni-concentration"
                    )
                )
            })
            .map(|finding| {
                serde_json::json!({
                    "code": finding["code"],
                    "path": finding["path"],
                    "line": finding["line"],
                    "end_line": finding["end_line"],
                    "message": finding["message"],
                })
            })
            .collect::<Vec<_>>(),
    );

    assert_eq!(
        selected,
        serde_json::json!([
            {
                "code": "single-product-factory",
                "path": "lib/example.dart",
                "line": 11,
                "end_line": 11,
                "message": "`_createRenderer` has one caller and only constructs `Renderer` with unchanged arguments"
            },
            {
                "code": "unused-customization-hook",
                "path": "lib/example.dart",
                "line": 13,
                "end_line": 13,
                "message": "`_render` exposes optional customization hook `customize`, but none of its 3 visible callers supplies it"
            },
            {
                "code": "unused-optional-parameter",
                "path": "lib/example.dart",
                "line": 13,
                "end_line": 13,
                "message": "`_render` exposes optional parameter `validate`, but none of its 3 visible callers supplies it"
            },
            {
                "code": "unused-configuration-option",
                "path": "lib/example.dart",
                "line": 19,
                "end_line": 19,
                "message": "`_configure` receives configuration option `trace` from all 3 visible callers but never reads it"
            },
            {
                "code": "yagni-concentration",
                "path": "lib/example.dart",
                "line": 11,
                "end_line": 0,
                "message": "4 YAGNI findings from 4 rule families are concentrated in this file: single-product-factory, unused-configuration-option, unused-customization-hook, unused-optional-parameter"
            }
        ])
    );
}

#[test]
fn summary_reports_files_above_the_configured_line_limit() {
    let root = TempDirectory::new("cbr-large-file");
    root.write(
        "code-buster.toml",
        b"languages = [\"rust\"]\n[analysis]\nmax_file_lines = 3\n[rules.mode]\nlarge-file = \"report\"\n",
    );
    root.write(
        "src/lib.rs",
        b"pub fn first() {}\npub fn second() {}\npub fn third() {}\n",
    );

    let at_limit = run_summary(&root.path, &["--format", "json", "--no-cache"]);
    assert_eq!(at_limit.status.code(), Some(0));
    let at_limit_report: serde_json::Value =
        serde_json::from_slice(&at_limit.stdout).expect("summary must emit JSON");
    assert!(
        at_limit_report["findings"]
            .as_array()
            .expect("findings must be an array")
            .iter()
            .all(|finding| finding["code"] != "large-file")
    );

    root.write(
        "code-buster.toml",
        b"languages = [\"rust\"]\n[analysis]\nmax_file_lines = 2\n[rules.mode]\nlarge-file = \"report\"\n",
    );
    let over_limit = run_summary(&root.path, &["--format", "json", "--no-cache"]);
    assert_eq!(over_limit.status.code(), Some(0));
    assert!(over_limit.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&over_limit.stdout).expect("summary must emit JSON");
    let finding = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .find(|finding| finding["code"] == "large-file")
        .expect("file above the configured limit must be reported");

    assert_eq!(finding["path"], "src/lib.rs");
    assert_eq!(finding["line"], 1);
    assert_eq!(finding["end_line"], 1);
    assert_eq!(finding["message"], "3 lines > 2");
    assert_eq!(finding["confidence"], "high");
    assert_eq!(
        finding["suggestion"],
        "Split the file along cohesive module responsibilities."
    );

    let focused = run_summary(
        &root.path,
        &["--only", "large-file", "--format", "json", "--no-cache"],
    );
    assert!(focused.status.success());
    let focused_report: serde_json::Value =
        serde_json::from_slice(&focused.stdout).expect("focused summary must emit JSON");
    assert_eq!(focused_report["findings"], serde_json::json!([finding]));
}

#[test]
fn summary_reports_distributed_python_and_rust_object_soup() {
    let root = TempDirectory::new("cbr-object-soup");
    root.write(
        "code-buster.toml",
        b"languages = [\"python\", \"rust\"]\n",
    );
    root.write(
        "python/user.py",
        b"def display(user: dict[str, object]):\n    return user[\"id\"], user[\"email\"], user[\"role\"], user[\"active\"]\n\ndef authorize(user):\n    return user.get(\"id\"), user.get(\"email\"), user.get(\"role\"), user.get(\"active\")\n\ndef render_profile(name: str, email: str, role: str, active: bool):\n    return name, email, role, active\n\ndef validate_profile(active: bool, role: str, email: str, name: str):\n    return active, role, email, name\n",
    );
    root.write(
        "python/audit.py",
        b"def audit(user: dict):\n    return user[\"id\"], user[\"email\"], user[\"role\"], user[\"active\"]\n\ndef audit_profile(name: str, email: str, role: str, active: bool):\n    return name, email, role, active\n",
    );
    root.write(
        "tests/test_users.py",
        b"def test_user(user):\n    return user[\"id\"], user[\"email\"], user[\"role\"], user[\"active\"]\n",
    );
    root.write(
        "src/user.rs",
        br#"fn display(user: &HashMap<String, Value>) {
    let _ = (&user["id"], &user["email"], &user["role"], &user["active"]);
}
fn authorize(user: &HashMap<String, Value>) {
    let _ = (user.get("id"), user.get("email"), user.get("role"), user.get("active"));
}
fn render_profile(name: &str, email: &str, role: &str, active: bool) {
    let _ = (name, email, role, active);
}
fn validate_profile(active: bool, role: &str, email: &str, name: &str) {
    let _ = (active, role, email, name);
}
"#,
    );
    root.write(
        "src/audit.rs",
        br#"fn audit(user: &BTreeMap<String, serde_json::Value>) {
    let _ = (&user["id"], &user["email"], &user["role"], &user["active"]);
}
fn audit_profile(name: &str, email: &str, role: &str, active: bool) {
    let _ = (name, email, role, active);
}
"#,
    );

    let output = run_summary(
        &root.path,
        &["--format", "json", "--no-cache", "--advisory", "--all-findings"],
    );

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array");
    let finding = |code: &str| {
        findings
            .iter()
            .find(|finding| finding["code"] == code)
            .unwrap_or_else(|| panic!("{code} must be reported"))
    };

    assert_eq!(
        findings
            .iter()
            .filter(|finding| {
                matches!(
                    finding["code"].as_str(),
                    Some(
                        "py-object-soup"
                            | "py-repeated-dictionary-shape"
                            | "rust-object-soup"
                            | "rust-repeated-dynamic-map-shape"
                    )
                )
            })
            .count(),
        4
    );
    for code in [
        "py-object-soup",
        "py-repeated-dictionary-shape",
        "rust-object-soup",
        "rust-repeated-dynamic-map-shape",
    ] {
        assert_eq!(finding(code)["confidence"], "medium");
        assert_eq!(
            finding(code)["related_files"].as_array().unwrap().len(),
            2
        );
    }
    assert_eq!(finding("py-object-soup")["path"], "python/audit.py");
    assert_eq!(
        finding("py-repeated-dictionary-shape")["path"],
        "python/audit.py"
    );
    assert_eq!(finding("rust-object-soup")["path"], "src/audit.rs");
    assert_eq!(
        finding("rust-repeated-dynamic-map-shape")["path"],
        "src/audit.rs"
    );
}

#[test]
fn go_test_dependencies_require_an_excluded_package_and_point_to_the_import() {
    let root = TempDirectory::new("cb-go-test-import");
    root.write("go.mod", b"module example.org/app\n");
    root.write("api.go", b"package app\nfunc Open() {}\n");
    root.write("test_helpers.go", b"package app\nfunc Mock() {}\n");
    root.write("tests/data.go", b"package tests\nfunc Data() {}\n");
    root.write("doc.go", b"/*\nimport \"example.org/app/tests\"\n*/\npackage app\n");
    root.write("client/run.go", br#"package client
import "example.org/app"
func Run() { app.Open() }
"#);
    root.write("client/bad.go", br#"package client
import (
    // "example.org/app/tests"
    fixtures `example.org/app/tests`
)
func Bad() { fixtures.Data(); fixtures.Data() }
"#);
    let args = ["--format", "json", "--no-cache", "--only", "production-imports-test-code"];
    let output = run_summary(&root.path, &args);
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    let finding = &findings[0];
    assert_eq!(finding["code"], "production-imports-test-code");
    assert_eq!(finding["path"], "client/bad.go");
    assert_eq!(finding["line"], 4);
    assert_eq!(finding["confidence"], "high");
    assert_eq!(finding["related_files"], serde_json::json!(["tests/data.go"]));
    let included = run_summary(&root.path, &[args.as_slice(), &["--include-tests"]].concat());
    assert!(included.status.success());
    let report: serde_json::Value = serde_json::from_slice(&included.stdout).unwrap();
    assert_eq!(report["findings"], serde_json::json!([]));
}

#[test]
fn summary_reports_production_imports_of_excluded_test_code() {
    let root = TempDirectory::new("cb-production-imports-test-code");
    for name in ["jest.config.js", "config/vitest.config.mts"] {
        let prefix = if name.contains('/') { "../" } else { "./" };
        root.write(name, format!("import '{prefix}tests/fixture';\n").as_bytes());
    }
    root.write("package.json", br#"{"private":true,"type":"module"}"#);
    root.write(
        "src/main.ts",
        b"import { fixture } from '../tests/fixture';\n\
          import { helper } from './helper';\n\
          export const result = fixture(helper());\n",
    );
    root.write(
        "src/helper.ts",
        b"export function helper(): string { return 'safe'; }\n",
    );
    root.write(
        "src/example.ts",
        b"const sample = \"import '../tests/fixture'\";\n\
          // import { fixture } from '../tests/fixture';\n\
          export { sample };\n",
    );
    root.write(
        "tests/fixture.ts",
        b"export function fixture(value: string): string { return value; }\n",
    );

    let output = run_summary(
        &root.path,
        &[
            "--format",
            "json",
            "--no-cache",
            "--only",
            "production-imports-test-code",
        ],
    );

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array");
    assert_eq!(findings.len(), 1, "unexpected findings: {findings:#?}");
    assert_eq!(findings[0]["code"], "production-imports-test-code");
    assert_eq!(findings[0]["path"], "src/main.ts");
    assert_eq!(findings[0]["related_files"][0], "tests/fixture.ts");
}

#[test]
fn summary_accepts_test_attribute_implementations_but_keeps_runtime_test_imports() {
    let root = TempDirectory::new("cb-rust-test-attribute-exports");
    root.write(
        "Cargo.toml",
        b"[package]\nname = \"macros\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
          [lib]\nproc-macro = true\n",
    );
    root.write(
        "src/lib.rs",
        br##"use proc_macro::TokenStream;
mod test;
mod tests;
mod bench;
mod ordinary;
mod gated;
#[proc_macro_attribute]
pub fn test(args: TokenStream, input: TokenStream) -> TokenStream {
    test::expand(args, input)
}
#[proc_macro_attribute]
pub fn tests(args: TokenStream, input: TokenStream) -> TokenStream {
    tests::expand(args, input)
}
const EXAMPLE: &str = "#[proc_macro_attribute] pub fn bench(args: TokenStream) {}";
"##,
    );
    root.write(
        "src/test.rs",
        b"use proc_macro::TokenStream;\npub fn expand(_: TokenStream, input: TokenStream) -> TokenStream { input }\n",
    );
    root.write(
        "src/tests/mod.rs",
        b"use proc_macro::TokenStream;\npub fn expand(_: TokenStream, input: TokenStream) -> TokenStream { input }\n",
    );
    root.write("src/bench.rs", b"pub fn helper() {}\n");
    root.write("src/ordinary.rs", b"mod test;\npub fn test() {}\n");
    root.write("src/ordinary/test.rs", b"// #![cfg(test)]\n#[cfg(test)] fn check() {}\npub fn helper() {}\n");
    root.write("src/gated.rs", b"mod test;\n");
    root.write("src/gated/test.rs", b"//! helpers\r\n#![allow(dead_code)]\r\n#![cfg(\r\n test\r\n)]\r\nfn check() {}\r\n");
    root.write("tooling/xtask/src/main.rs", b"mod test;\nfn main() {}\n");
    root.write("tooling/xtask/src/test.rs", b"pub fn helper() {}\n");

    let output = run_summary(
        &root.path,
        &["--format", "json", "--no-cache", "--only", "production-imports-test-code"],
    );
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"].as_array().expect("findings array");
    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding["path"].as_str().unwrap(),
                finding["related_files"][0].as_str().unwrap(),
            ))
            .collect::<Vec<_>>(),
        vec![
            ("src/lib.rs", "src/bench.rs"),
            ("src/ordinary.rs", "src/ordinary/test.rs"),
        ]
    );
}

#[test]
fn summary_accepts_explicit_python_test_support_exports() {
    let root = TempDirectory::new("cb-python-test-support-export");
    root.write(
        "package/__init__.py",
        b"from . import testing\n__all__ = [\"testing\"]\n",
    );
    root.write(
        "package/runtime.py",
        b"from . import testing\n\ndef run():\n    return testing.helper()\n",
    );
    root.write(
        "package/app.py",
        b"from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from .testing import Helper\nclass App:\n    def test_client(self):\n        from . import testing\n        return testing.helper()\n",
    );
    root.write(
        "package/commands/test.py",
        b"from package import testing\n\ndef run_tests():\n    return testing.helper()\n",
    );
    root.write(
        "package/testing.py",
        b"def helper():\n    return \"fixture\"\n",
    );
    root.write(
        "vitest.setup.ts",
        b"import { fixture } from './tests/fixture';\nvoid fixture;\n",
    );
    root.write(
        "tests/fixture.ts",
        b"export const fixture = 'fixture';\n",
    );
    root.write(
        "src/lib.rs",
        b"#[cfg(feature = \"__private\")]\nmod axum_test;\n",
    );
    root.write("src/axum_test.rs", b"pub fn support() {}\n");
    root.write(
        "tools/ci/src/commands/mod.rs",
        b"mod test;\npub use test::run;\n",
    );
    root.write(
        "tools/ci/src/commands/test.rs",
        b"pub fn run() {}\n",
    );
    root.write(
        "scripts/record-fixture.ts",
        b"import { fixture } from '../tests/fixture';\nvoid fixture;\n",
    );
    root.write(
        "devscripts/check-fixture.py",
        b"from test.helper import fixture\nprint(fixture())\n",
    );

    let output = run_summary(
        &root.path,
        &[
            "--format",
            "json",
            "--no-cache",
            "--only",
            "production-imports-test-code",
        ],
    );

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array");
    assert_eq!(findings.len(), 1, "unexpected findings: {findings:#?}");
    assert_eq!(findings[0]["path"], "package/runtime.py");
}

#[test]
fn spring_rules_preserve_test_scope_advisory_modes_and_targeted_suppressions() {
    let root = TempDirectory::new("cb-spring-policy");
    root.write(
        "pom.xml",
        br#"<project>
<modelVersion>4.0.0</modelVersion>
<groupId>example</groupId><artifactId>app</artifactId><version>1</version>
<dependencies><dependency>
<groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter</artifactId>
<version>3.4.0</version>
</dependency></dependencies>
</project>"#,
    );
    let source = "package app;\n\
import org.springframework.stereotype.Service;\n\
import org.springframework.scheduling.annotation.Async;\n\
@Service class Jobs {\n\
    @Async public void work() {}\n\
    public void run() { this.work(); }\n\
}\n";
    root.write("src/main/java/app/Jobs.java", source.as_bytes());
    root.write(
        "src/test/java/app/JobsTest.java",
        b"package app;\n\
import org.springframework.stereotype.Service;\n\
import org.springframework.scheduling.annotation.Async;\n\
@Service class JobsTest {\n\
    @Async public int work() { return 1; }\n\
}\n",
    );
    let scan = |arguments: &[&str]| {
        let output = run_summary(&root.path, arguments);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["code"].as_str().unwrap().starts_with("spring-"))
            .cloned()
            .collect::<Vec<_>>()
    };
    let production = scan(&["--format", "json", "--advisory", "--no-cache"]);
    assert_eq!(production.len(), 1, "{production:#?}");
    assert_eq!(production[0]["code"], "spring-async-self-invocation");
    assert_eq!(production[0]["mode"], "count");
    assert_eq!(production[0]["path"], "src/main/java/app/Jobs.java");

    let with_tests = scan(&[
        "--format", "json", "--advisory", "--no-cache", "--include-tests",
    ]);
    assert_eq!(with_tests.len(), 2, "{with_tests:#?}");
    let invalid_return = with_tests
        .iter()
        .find(|finding| finding["code"] == "spring-async-return-type")
        .unwrap();
    assert_eq!(invalid_return["path"], "src/test/java/app/JobsTest.java");
    assert_eq!(invalid_return["mode"], "report");

    root.write(
        "code-buster.toml",
        b"[rules.mode]\nspring-async-self-invocation = \"report\"\n",
    );
    let arguments = [
        "--format", "json", "--no-cache", "--only",
        "spring-async-self-invocation", "--fail-on-issues",
    ];
    let promoted = run_summary(&root.path, &arguments);
    assert_eq!(promoted.status.code(), Some(2), "{promoted:?}");
    let report: serde_json::Value = serde_json::from_slice(&promoted.stdout).unwrap();
    assert_eq!(report["findings"][0]["mode"], "report");

    root.write(
        "src/main/java/app/Jobs.java",
        source.replace(
            "@Async public void work",
            "// code-buster-ignore spring-async-self-invocation\n@Async public void work",
        ).as_bytes(),
    );
    let suppressed = run_summary(&root.path, &arguments);
    assert_eq!(suppressed.status.code(), Some(0), "{suppressed:?}");
    let report: serde_json::Value = serde_json::from_slice(&suppressed.stdout).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn excluded_imports_point_to_resolved_tokens_even_after_a_graph_cache_hit() {
    let root = TempDirectory::new("cb-import-sites");
    let cache = TempDirectory::new("cb-import-sites-cache");
    root.write("src/main.ts", b"// fixture\r\nimport {\r\n  val\r\n} from '../tests/fixture';\r\nimport '../tests/fixture';\r\n");
    root.write("tests/fixture.ts", b"export const val = 1;");
    root.write(
        "main.py",
        b"# helper\r\nimport os, \\\r\n    sys\r\nfrom tests import (\r\n    helper as h,\r\n)\r\n",
    );
    root.write("tests/helper.py", b"value = 1");
    root.write("src/lib.rs", b"// mod\n\nmod tests;\n");
    root.write("src/tests/mod.rs", b"pub fn work() {}");
    root.write(
        "src/main.dart",
        b"// helper\n\nimport '../tests/helper.dart';",
    );
    root.write("tests/helper.dart", b"void f() {}");
    root.write("src/main.cpp", b"// api\n\n#include \"../tests/api.h\"");
    root.write("tests/api.h", b"#pragma once");
    root.write("main.nim", b"# helper\n\nimport tests/helper");
    root.write("tests/helper.nim", b"discard");
    root.write(
        "main.lua",
        b"-- helper\n\nlocal obj = require('tests.helper')",
    );
    root.write("tests/helper.lua", b"return {}");
    root.write("main.mojo", b"# helper\n\nimport helper");
    root.write("tests/helper.mojo", b"fn work(): pass");
    root.write("main.odin", b"// helper\npackage main\nimport \"tests\"");
    root.write("tests/helper.odin", b"package tests");
    root.write(
        "main.wren",
        b"// helper\n\nimport \"tests/helper\" for Work",
    );
    root.write("tests/helper.wren", b"class Work {}");
    root.write("go.mod", b"module example.com/app\n");
    root.write(
        "main.go",
        b"package main\nimport (\n  \"example.com/app/tests\"\n)",
    );
    root.write("tests/helper.go", b"package tests");
    let cache_dir = cache.path.to_str().expect("UTF-8 path");
    let graph = run_graph(&root.path, &["--format", "json", "--cache-dir", cache_dir]);
    assert!(graph.status.success());
    let args = [
        "--format",
        "json",
        "--verbose",
        "--only",
        "production-imports-test-code",
    ];
    let read = |extra: &[&str]| {
        let output = run_summary(&root.path, &[args.as_slice(), extra].concat());
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("summary JSON")
    };
    let cached = read(&["--cache-dir", cache_dir]);
    assert_eq!(
        cached["manifest"]["cache"],
        serde_json::json!({"graphHit":true, "findingsHit":false})
    );
    assert_eq!(cached["findings"], read(&["--no-cache"])["findings"]);
    let findings = cached["findings"].as_array().expect("findings");
    let expected = [
        ("main.go", "tests/helper.go", 3),
        ("main.lua", "tests/helper.lua", 3),
        ("main.mojo", "tests/helper.mojo", 3),
        ("main.nim", "tests/helper.nim", 3),
        ("main.odin", "tests/helper.odin", 3),
        ("main.py", "tests/helper.py", 5),
        ("main.wren", "tests/helper.wren", 3),
        ("src/lib.rs", "src/tests/mod.rs", 3),
        ("src/main.cpp", "tests/api.h", 3),
        ("src/main.dart", "tests/helper.dart", 3),
        ("src/main.ts", "tests/fixture.ts", 4),
    ];
    assert_eq!(findings.len(), expected.len());
    for (finding, (path, target, line)) in findings.iter().zip(expected) {
        assert_eq!(finding["path"], path);
        assert_eq!(finding["line"], line, "{path}");
        assert_eq!(finding["related_files"], serde_json::json!([target]));
        assert_eq!(finding["confidence"], "high");
    }
}
