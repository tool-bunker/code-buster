use super::*;

fn one(root: &TempDirectory, rule: &str, path: &str, line: usize) {
    let r = review(root, &["--only", rule, "--no-cache", "--fail-on-issues"]);
    assert_eq!(r["advisorySummary"]["total"], 1, "{path} {rule}: {r}");
    let f = &r["findings"][0];
    assert_eq!(f["path"], path);
    assert_eq!(f["code"], rule);
    assert_eq!(f["line"], line, "{f}");
    assert_eq!(f["confidence"], "medium");
    assert_eq!(f["related_files"], json!([]), "{f}");
}

#[test]
fn private_functions_respect_rust_visibility_and_go_sibling_files() {
    let root = TempDirectory::new("go-private");
    root.write(
        "src/demo.go",
        b"package demo
func stale() {}
func active() {}
func init() {}
func Public() {}
func (s State) method() {}
// stale()
",
    );
    root.write("src/caller.go", b"package demo\nvar callback = active\n");
    root.write(
        "other/caller.go",
        b"package other\nfunc Run() { stale() }\n",
    );
    one(&root, "unused-private-function", "src/demo.go", 2);
    let root = TempDirectory::new("rust-private");
    root.write(
        "src/lib.rs",
        br#"fn main() {}
fn stale() {}
struct Config {
    #[serde(default = "default_limit")]
    limit: usize,
}
fn default_limit() -> usize { 1 }
fn _doc_example() {}
pub fn public() {}
pub(crate) fn internal() {}
fn active() {}
pub fn run() { let callback = active; }
#[cfg(test)]
mod tests {
    fn hidden() {}
}
"#,
    );
    root.write("src/parent.rs", b"mod child;\nfn called_from_child() {}\n");
    root.write(
        "src/owner.rs",
        br#"include!("helpers/body.rs");
pub fn run() { included(); }
"#,
    );
    root.write("src/helpers/body.rs", b"fn included() {}");
    root.write("src/impl.rs", b"impl Thing {\nfn method(&self) {}\n}");
    one(&root, "unused-private-function", "src/lib.rs", 2);
}

#[test]
fn java_skips_hooks_constructors_and_indirect_references() {
    let root = TempDirectory::new("java-private");
    root.write(
        "src/Cache.java",
        br#"class Cache {
  private void stale() {}
  // stale()
  private Cache() {}
  @PostConstruct
  private void init() {}
  private void readObject(ObjectInputStream stream) {}
  private void used() {}
  private void dynamic() {}
  Runnable callback = this::used;
  String key = "dynamic";
  private void overloaded(int i) {}
  private void overloaded() {}
}
"#,
    );
    one(&root, "unused-private-method", "src/Cache.java", 2);
}

#[test]
fn braced_flow_preserves_literals_and_ignores_alternatives() {
    for (path, header, flag, other, semi) in [
        (
            "src/lib.rs",
            "pub fn run(active: bool, ready: bool) {",
            "active",
            "ready",
            ";",
        ),
        (
            "src/demo.go",
            "func Run(active, ready bool) {",
            "active",
            "ready",
            "",
        ),
        (
            "src/Demo.java",
            "void run(boolean active, boolean ready) {",
            "(active)",
            "(ready)",
            ";",
        ),
    ] {
        let root = TempDirectory::new("native-flow");
        let body = format!(
            r#"{header}
    if {flag} {{ if {other} {{ work(); }} }}
    if {flag} {{ if {other} {{ work(); }} }} else {{ stop(); }}
    if {flag} {{ work(); }} else {{ work(); }}
    if {flag} {{ send("å"); }} else {{ send("b"); }}
    if {flag} {{ return{semi} }} else {{ work(); }}
    // if {flag} {{ if {other} {{ work(); }} }}
    return{semi}
    stale();
}}"#
        );
        root.write(path, body.replace('\n', "\r\n").as_bytes());
        for (rule, line) in [
            ("collapsible-if", 2),
            ("identical-branches", 4),
            ("else-after-return", 6),
            ("unreachable-statement", 9),
        ] {
            one(&root, rule, path, line);
        }
    }
}

#[test]
fn native_boolean_results_and_literal_guards() {
    for (path, body) in [
        (
            "src/lib.rs",
            "pub fn ok(flag: bool) -> bool {\n    if flag { true } else { false }\n}",
        ),
        (
            "src/demo.go",
            "func OK(flag bool) bool {\n    if flag { return false } else { return true }\n}",
        ),
        (
            "src/Demo.java",
            "class Demo { boolean ok(boolean flag) {\n    return flag ? true : false;\n} }",
        ),
    ] {
        let root = TempDirectory::new("native-bool");
        root.write(path, body.as_bytes());
        one(&root, "redundant-boolean-expression", path, 2);
    }
    let root = TempDirectory::new("java-guards");
    root.write(
        "src/Demo.java",
        br#"class Demo {
  void run() {
    String s = "if (false) { work(); }";
    // if (false) { work(); }
    if (false) { work(); }
  }
}
"#,
    );
    one(&root, "unreachable-branch", "src/Demo.java", 5);
}

#[test]
fn go_continued_expression_is_not_a_dead_statement() {
    let root = TempDirectory::new("go-continuation");
    root.write(
        "src/cont.go",
        b"package demo\nfunc Ready() bool {\n    return active &&\n    check()\n}\n",
    );
    assert_eq!(
        review(&root, &["--only", "unreachable-statement", "--no-cache"])["findings"],
        json!([])
    );
}
