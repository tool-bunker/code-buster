use super::*;

#[test]
fn unused_private_helpers_respect_exports_callbacks_and_interpolations() {
    let root = TempDirectory::new("unused-private");
    root.write(
        "src/demo.ts",
        br#"export function entry() { return [cb, `${render()}`]; }
function abandoned(value: string) {
    return value.trim();
}
// abandoned();
const text = "abandoned()";
function cb() { return 1; }
function render() { return 2; }
function exposed() {}
export { exposed };
export default
function visible() {}
"#,
    );
    root.write(
        "src/view.tsx",
        br#"export function View() {
    return <div>It's ready <Card value={formatValue()} /></div>;
}
function Card() { return <div />; }
function formatValue() { return 1; }
"#,
    );
    root.write("src/global.js", b"function installedByHtml() {}");
    root.write(
        "src/dynamic.js",
        b"export function run(name) { eval(name); }\nfunction dynamic() {}",
    );
    root.write(
        "tests/demo.test.ts",
        b"export const flag = 1;\nfunction missing() {}",
    );
    let r = review(
        &root,
        &[
            "--only",
            "unused-private-function",
            "--no-cache",
            "--fail-on-issues",
        ],
    );
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    let f = &r["findings"][0];
    assert_eq!(f["path"], "src/demo.ts");
    assert_eq!(f["code"], "unused-private-function");
    assert_eq!(f["line"], 2);
    assert_eq!(f["end_line"], 4);
    assert_eq!(f["confidence"], "medium");
    assert!(f["message"].as_str().unwrap().contains("abandoned"));
    root.write(
        "code-buster.toml",
        b"[rules.mode]\nunused-private-function='off'\n",
    );
    assert_eq!(
        review(&root, &["--only", "unused-private-function", "--no-cache"])["findings"],
        json!([])
    );
}

#[test]
fn c_private_helpers_keep_function_pointer_references() {
    let root = TempDirectory::new("c-private");
    root.write(
        "src/tools.c",
        b"static int stale(int x) { return x; }
static int callback(int x) { return x; }
int (*handler)(int) = callback;
int public_api(int x) { return x; }
",
    );
    let r = review(&root, &["--only", "unused-private-function", "--no-cache"]);
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    assert!(
        r["findings"][0]["message"]
            .as_str()
            .unwrap()
            .contains("stale")
    );
}

#[test]
fn unreachable_branches_group_real_bodies_only() {
    let root = TempDirectory::new("branches");
    root.write(
        "src/demo.ts",
        br#"const text = "if (false) { hidden(); }";
// if (false) { hidden(); }
if (
    false
) {
    if (false) { nested(); }
}
if (true) { keep(); }
else { dead(); }
if (false || ready) { keep(); }
if (false) { /* nothing */ }
"#,
    );
    root.write(
        "src/live.py",
        b"if False:\n    import missing\n    from models import (\n        Model,\n    )\nif False:\n    pass\nif enabled:\n    run()\n",
    );
    let r = review(
        &root,
        &[
            "--only",
            "unreachable-branch",
            "--no-cache",
            "--fail-on-issues",
        ],
    );
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    let f = &r["findings"][0];
    assert_eq!(f["code"], "unreachable-branch");
    assert_eq!(f["path"], "src/demo.ts");
    assert_eq!(f["line"], 3);
    assert_eq!(f["end_line"], 7);
    assert_eq!(f["related_files"], json!(["src/demo.ts:9"]));
}

#[test]
fn unreachable_branches_use_language_masks_and_physical_lines() {
    for (path, source, line) in [
        (
            "src/worker.py",
            "s = '''\nif False:\n    hidden()\n'''\nif True:\n    work()\nelse:\n    dead()\n",
            7,
        ),
        (
            "src/lib.rs",
            "fn run() {\n let sample = r#\"if false { hidden(); }\"#;\n if false { dead(); }\n}",
            3,
        ),
        (
            "src/task.go",
            "package task\nfunc Run() {\n s := `if false { hidden() }`\n if false { dead() }\n}",
            4,
        ),
    ] {
        let root = TempDirectory::new("branch-languages");
        root.write(path, source.replace('\n', "\r\n").as_bytes());
        let r = review(&root, &["--only", "unreachable-branch", "--no-cache"]);
        assert_eq!(r["advisorySummary"]["total"], 1, "{path} {r}");
        assert_eq!(r["findings"][0]["line"], line, "{path}");
        assert_eq!(r["findings"][0]["related_files"], json!([]));
    }
}

#[test]
fn forwarding_arrows_require_one_reference_and_unchanged_inputs() {
    let root = TempDirectory::new("forwarders");
    let source = "function target(x: number) { return x+1; }\nconst _wrap = (x: number) => {\n return target(x);\n};\nexport function run(x: number) { return _wrap(x); }\n";
    let args = ["--only", "single-use-trivial-wrapper", "--no-cache"];
    root.write("src/tools.ts", source.as_bytes());
    let r = review(&root, &args);
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    assert_eq!(r["findings"][0]["line"], 2);
    for code in [
        source.replace("target(x);", "target(x+1);"),
        source.replace("const _wrap", "export const _wrap"),
        source.replace("_wrap = (x: number)", "_wrap = (x = 10)"),
        format!("{source}register(_wrap);"),
        format!("{source}export {{ _wrap }};"),
    ] {
        root.write("src/tools.ts", code.as_bytes());
        assert_eq!(review(&root, &args)["findings"], json!([]), "{code}");
    }
}

#[test]
fn unused_methods_require_explicit_privacy_and_no_references() {
    let root = TempDirectory::new("unused-methods");
    root.write(
        "src/cache.ts",
        br#"export class Cache {
  private stale(
    key: string
  ) { return key; }
  private constructor() {}
  private bound() {}
  private dynamic() {}
  private get size() { return 1; }
  @Hook()
  private ready() {}
  run() { return [this.bound, this["dynamic"]]; }
}
"#,
    );
    root.write(
        "src/state.js",
        br#"class State {
  #unused() {}
  #active() {}
  render() { return `${this.#active()}`; }
  publicApi() {}
  // #unused() and #ghost() {}
}
"#,
    );
    root.write("tests/state.test.js", b"class Test {\n #unused() {}\n}");
    let r = review(
        &root,
        &[
            "--only",
            "unused-private-method",
            "--no-cache",
            "--fail-on-issues",
        ],
    );
    assert_eq!(r["advisorySummary"]["total"], 2, "{r}");
    for (f, path, name, end) in [
        (&r["findings"][0], "src/cache.ts", "stale", 4),
        (&r["findings"][1], "src/state.js", "#unused", 2),
    ] {
        assert_eq!(f["code"], "unused-private-method");
        assert_eq!(f["path"], path);
        assert_eq!(f["line"], 2);
        assert_eq!(f["end_line"], end);
        assert_eq!(f["confidence"], "medium");
        assert!(f["message"].as_str().unwrap().contains(name));
    }
}

#[test]
fn return_requires_an_unconditional_exit_in_the_same_block() {
    let root = TempDirectory::new("return-flow");
    root.write(
        "src/demo.js",
        br#"function run(ok) {
    if (ok)
        return true;
    live();
    return false;
    // gap
    stale();
}
function done() {
    if (ok) { work(); }
    return;
    cleanup();
}
function check() {
    const s = "return;";
    live();
}
"#,
    );
    root.write("src/live.py",b"def run(ok):\n    if ok:\n        return 1\n    live()\n    return (\n        compute()\n    )\n");
    let r = review(&root, &["--only", "unreachable-statement", "--no-cache"]);
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    let f = &r["findings"][0];
    assert_eq!(f["path"], "src/demo.js");
    assert_eq!(f["line"], 7);
    assert_eq!(f["related_files"], json!(["src/demo.js:12"]));
}

#[test]
fn identical_branches_preserve_literals_and_effects() {
    let root = TempDirectory::new("same-branches");
    root.write(
        "src/demo.ts",
        br#"if (enabled) {
  send("a");
} else {
  send("a");
}
if (ready) { send("a"); } else { send("b"); }
if (advance()) { act(); } else { act(); }
// if (ok) { hidden(); } else { hidden(); }
if (ok) { /* nothing */ } else { /* nothing */ }
if (flag) { run(); } else { run(); }
"#,
    );
    let r = review(&root, &["--only", "identical-branches", "--no-cache"]);
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    let f = &r["findings"][0];
    assert_eq!(f["path"], "src/demo.ts");
    assert_eq!(f["line"], 1);
    assert_eq!(f["end_line"], 5);
    assert_eq!(f["related_files"], json!(["src/demo.ts:10"]));
}

#[test]
fn python_flow_respects_suite_boundaries() {
    let root = TempDirectory::new("python-flow");
    let source = "def choose(ok):\n    if ok:\n        return 1\n    else:\n        return 1\n\ndef run():\n    return compute()\n    stale()\n\nif enabled:\n    act()\nelse:\n    act()\n    extra()\n";
    root.write("src/demo.py", source.replace('\n', "\r\n").as_bytes());
    for (rule, line) in [("unreachable-statement", 9), ("identical-branches", 2)] {
        let r = review(&root, &["--only", rule, "--no-cache"]);
        assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
        let f = &r["findings"][0];
        assert_eq!(f["code"], rule);
        assert_eq!(f["line"], line);
        assert_eq!(f["related_files"], json!([]));
    }
}
