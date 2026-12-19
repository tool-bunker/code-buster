use super::*;
use serde_json::{Value, json};
use std::fmt::Write as _;

fn review(root: &TempDirectory, extra: &[&str]) -> Value {
    let mut args = vec!["--advisory", "--verbose", "--format", "json"];
    args.extend_from_slice(extra);
    let output = run_root_command("review", &root.path, &args);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn size_defaults_are_advisory_and_zero_disables_them() {
    let root = TempDirectory::new("size-defaults");
    let source = format!(
        "fn run() {{\n{}}}\n{}",
        "    step();\n".repeat(199),
        "// tail\n".repeat(4651)
    );
    root.write("src/lib.rs", source.as_bytes());
    let args = ["--no-cache", "--fail-on-issues"];
    for (code, message) in [
        ("large-file", "4852 lines > 2000"),
        ("long-function", "run has 201 lines (threshold 200)"),
    ] {
        let report = review(&root, &[args[0], args[1], "--only", code]);
        assert_eq!(report["actionableFindingCount"], 0);
        assert_eq!(report["advisorySummary"]["total"], 1);
        assert_eq!(report["findings"][0]["message"], message);
    }
    let quality = run_complexity(
        &root.path,
        &["--format", "json", "--fail-on-issues", "--no-cache"],
    );
    assert!(quality.status.success());
    let report: Value = serde_json::from_slice(&quality.stdout).unwrap();
    assert_eq!(report["advisorySummary"]["total"], 2);
    root.write(
        "code-buster.toml",
        b"[analysis]\nmax_file_lines = 0\nmax_function_lines = 0\n",
    );
    for code in ["large-file", "long-function"] {
        assert_eq!(
            review(&root, &["--only", code, "--no-cache"])["findings"],
            json!([])
        );
    }
}

#[test]
fn physical_file_lines_handle_final_newlines_and_blank_lines() {
    let root = TempDirectory::new("size-lines");
    root.write("code-buster.toml", b"[analysis]\nmax_file_lines = 3\n");
    for newline in ["\n", "\r\n"] {
        let code = ["fn run() {", "", "}"].join(newline);
        for ending in ["", newline] {
            root.write("src/lib.rs", format!("{code}{ending}").as_bytes());
            assert_eq!(
                review(&root, &["--only", "large-file", "--no-cache"])["findings"],
                json!([])
            );
        }
        root.write("src/lib.rs", format!("{code}{newline}{newline}").as_bytes());
        let report = review(&root, &["--only", "large-file", "--no-cache"]);
        assert_eq!(report["findings"][0]["message"], "4 lines > 3");
    }
}

fn hub(root: &TempDirectory, dependencies: usize, complex: bool) {
    let mut code = String::new();
    for i in 0..dependencies {
        root.write(&format!("dep{i}.js"), b"export const value = 42;");
        writeln!(code, "import './dep{i}';").expect("writing to a String is infallible");
    }
    code.push_str("import './dep0';\n// import './dep7';\nconst example = \"import './dep7';\";\n");
    for name in ["first", "second"] {
        writeln!(code, "export function {name}(x) {{").expect("writing to a String is infallible");
        if complex {
            code.push_str("  if (x) {\n    if (x.active) return 1;\n  }\n");
        }
        code.push_str("  return 0;\n}\n");
    }
    root.write("hub.js", code.as_bytes());
}

#[test]
fn dependency_hotspot_requires_all_three_signals_and_groups_by_file() {
    let root = TempDirectory::new("dependency-hotspot");
    let cache = TempDirectory::new("hotspot-cache");
    root.write(
        "code-buster.toml",
        b"[analysis]\ncomplexity_threshold = 2\n",
    );
    hub(&root, 8, true);
    for i in 0..4 {
        root.write(&format!("use{i}.js"), b"import './hub';\nimport './hub';");
    }
    root.write("tests/example.test.js", b"import '../hub';");
    let args = [
        "--only",
        "dependency-hotspot",
        "--cache-dir",
        cache.path.to_str().unwrap(),
    ];
    assert_eq!(review(&root, &args)["findings"], json!([]));
    root.write("use4.js", b"import './hub';");
    let cold = review(&root, &args);
    let warm = review(&root, &args);
    assert_eq!(
        warm["manifest"]["cache"],
        json!({"graphHit":true,"findingsHit":true})
    );
    assert_eq!(cold["findings"], warm["findings"]);
    assert_eq!(cold["actionableFindingCount"], 0);
    assert_eq!(cold["advisorySummary"]["groups"]["maintainability"], 1);
    let finding = &cold["findings"][0];
    assert_eq!(finding["code"], "dependency-hotspot");
    assert_eq!(finding["path"], "hub.js");
    assert_eq!(finding["line"], 12);
    assert_eq!(finding["confidence"], "medium");
    assert_eq!(finding["related_files"].as_array().unwrap().len(), 8);
    assert_eq!(finding["related_files"][0], "dep0.js");
    let all = review(&root, &["--no-cache"]);
    assert!(all["findings"].as_array().unwrap().contains(finding));
    hub(&root, 7, true);
    assert_eq!(review(&root, &args)["findings"], json!([]));
    hub(&root, 8, false);
    assert_eq!(review(&root, &args)["findings"], json!([]));
}

#[test]
fn go_comments_and_literals_do_not_extend_functions_or_add_branches() {
    let root = TempDirectory::new("go-function-boundary");
    root.write(
        "code-buster.toml",
        b"[analysis]\nmax_function_lines=5\ncomplexity_threshold=1\n",
    );
    root.write(
        "main.go",
        br#"package main
func parse() {
    // Look for a JSON opening brace '{'
    _ = `{
if if if`
}
func next() {
    /* { */
    _ = "{"
}
"#,
    );
    for code in ["long-function", "complex-function"] {
        assert_eq!(
            review(&root, &["--only", code, "--no-cache"])["findings"],
            json!([])
        );
    }
}

#[test]
fn go_hotspots_count_packages_in_both_directions() {
    let root = TempDirectory::new("go-hotspot");
    root.write("go.mod", b"module example.com/app\n");
    root.write(
        "code-buster.toml",
        b"[analysis]\ncomplexity_threshold = 1\n",
    );
    let args = ["--only", "dependency-hotspot", "--no-cache"];
    let write_hub = |n| {
        let imports = (0..n)
            .map(|i| format!("import \"example.com/app/d{i}\"\n"))
            .collect::<String>();
        root.write(
            "hub/main.go",
            format!("package hub\n{imports}func Run() {{\n if ready {{ step() }}\n}}\n").as_bytes(),
        );
    };
    for i in 0..8 {
        root.write(&format!("d{i}/a.go"), format!("package d{i}\n").as_bytes());
    }
    root.write("d0/b.go", b"package d0\n");
    for i in 0..5 {
        root.write(
            &format!("clients/use{i}.go"),
            b"package clients\nimport \"example.com/app/hub\"\n",
        );
    }
    write_hub(8);
    assert_eq!(review(&root, &args)["findings"], json!([]));
    for i in 0..4 {
        root.write(
            &format!("client{i}/use.go"),
            format!("package client{i}\nimport \"example.com/app/hub\"\n").as_bytes(),
        );
    }
    write_hub(7);
    assert_eq!(review(&root, &args)["findings"], json!([]));
    write_hub(8);
    let output = review(&root, &args);
    let finding = &output["findings"][0];
    assert_eq!(finding["path"], "hub/main.go");
    assert_eq!(finding["related_files"].as_array().unwrap().len(), 8);
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .starts_with("5 packages import this package and this file imports 8 local packages")
    );
}

#[test]
fn size_checks_respect_explicit_limits_policy_and_source_only_cache() {
    let root = TempDirectory::new("size-policy");
    let cache = TempDirectory::new("size-cache");
    root.write(
        "src/lib.rs",
        format!("fn run() {{\n{}}}\n", "    step();\n".repeat(199)).as_bytes(),
    );
    let args = [
        "--only",
        "long-function",
        "--cache-dir",
        cache.path.to_str().unwrap(),
    ];
    assert_eq!(review(&root, &args)["actionableFindingCount"], 0);
    let warm = review(&root, &args);
    assert_eq!(
        warm["manifest"]["cache"],
        json!({"graphHit":false,"findingsHit":true})
    );
    root.write(
        "code-buster.toml",
        b"[analysis]\nmax_function_lines = 200\n",
    );
    assert_eq!(review(&root, &args)["actionableFindingCount"], 1);
    root.write(
        "code-buster.toml",
        b"[analysis]\nmax_function_lines = 200\n[rules.mode]\nlong-function = \"count\"\n",
    );
    assert_eq!(review(&root, &args)["advisorySummary"]["total"], 1);
    root.write(
        "code-buster.toml",
        b"[analysis]\nmax_function_lines = 201\n",
    );
    assert_eq!(review(&root, &args)["findings"], json!([]));
}

#[test]
fn function_length_includes_multiline_declarations_and_dart_whitespace() {
    for (path, code) in [
        (
            "src/actions.ts",
            "export const run = (\n  asset: Asset & { id?: string },\n) => {\n  save(asset);\n};\n",
        ),
        (
            "lib/actions.dart",
            "void run() {\n  prepare();\n\n  save();\n}\n",
        ),
    ] {
        let root = TempDirectory::new("function-spans");
        root.write(path, code.as_bytes());
        root.write("code-buster.toml", b"[analysis]\nmax_function_lines = 4\n");
        let report = review(&root, &["--only", "long-function", "--no-cache"]);
        assert_eq!(
            report["findings"][0]["message"], "run has 5 lines (threshold 4)",
            "{path} {report}"
        );
        assert_eq!(report["findings"][0]["line"], 1);
    }
}

#[test]
fn chain_stops_at_shared_files_and_skips_loops() {
    let root = TempDirectory::new("chain");
    let args = ["--only", "long-dependency-chain", "--no-cache"];
    for i in 0..8 {
        root.write(
            &format!("s{i}.js"),
            format!("// import './s4';\nimport './s{}.js';\n", i + 1).as_bytes(),
        );
    }
    assert_eq!(review(&root, &args)["findings"], json!([]));
    root.write("s8.js", b"export const value = 1;");
    root.write("tests/s.test.js", b"import '../s4';");
    let r = review(&root, &args);
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    let f = &r["findings"][0];
    assert_eq!(f["code"], "long-dependency-chain");
    assert_eq!(f["path"], "s0.js");
    assert_eq!(f["line"], 2);
    assert_eq!(f["confidence"], "medium");
    assert_eq!(f["related_files"].as_array().unwrap().len(), 8);
    root.write("s3.js", b"import('./s4');");
    assert_eq!(review(&root, &args)["findings"], json!([]));
    root.write("s3.js", b"import './s4';");
    root.write("s8.js", b"import './s0';");
    assert_eq!(review(&root, &args)["findings"], json!([]));
    root.write("s8.js", b"import './s4';");
    assert_eq!(review(&root, &args)["findings"], json!([]));
    root.write("s8.js", b"export const value = 1;");
    root.write("shared.js", b"import './s4';");
    assert_eq!(review(&root, &args)["findings"], json!([]));
}

#[test]
fn unstable_dependency_requires_a_widely_used_source_and_private_target() {
    let root = TempDirectory::new("unstable");
    let args = ["--only", "unstable-dependency", "--no-cache"];
    root.write("api.js", b"// api\nimport './hub';\nimport './hub';");
    for i in 0..5 {
        root.write(&format!("user{i}.js"), b"import './api';");
    }
    hub(&root, 7, false);
    assert_eq!(review(&root, &args)["findings"], json!([]));
    hub(&root, 8, false);
    let r = review(&root, &args);
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    let f = &r["findings"][0];
    assert_eq!(f["code"], "unstable-dependency");
    assert_eq!(f["path"], "api.js");
    assert_eq!(f["line"], 2);
    assert_eq!(f["confidence"], "medium");
    assert_eq!(f["related_files"], json!(["hub.js"]));
    root.write("other.js", b"import './hub';");
    assert_eq!(review(&root, &args)["findings"], json!([]));
    root.write("other.js", b"");
    root.write("user4.js", b"// import './api';");
    assert_eq!(review(&root, &args)["findings"], json!([]));
}

#[test]
fn file_responsibilities_need_distinct_functions_per_boundary() {
    let root = TempDirectory::new("responsibilities");
    let args = ["--only", "mixed-file-responsibilities", "--no-cache"];
    let mut code = String::new();
    for (i, call) in [
        "db.query()",
        "db.insert()",
        "fetch(url)",
        "client.get(url)",
        "readFile(path)",
        "writeFile(path)",
    ]
    .iter()
    .enumerate()
    {
        code.push_str(&format!("function op{i}() {{\n  // navigate();\n  const s = 'Process.run()';\n  prepare();\n  {call};\n  clean();\n  return s;\n}}\n"));
    }
    root.write("service.js", code.as_bytes());
    root.write("tests/service.test.js", code.as_bytes());
    let r = review(&root, &args);
    assert_eq!(r["advisorySummary"]["total"], 1, "{r}");
    let f = &r["findings"][0];
    assert_eq!(f["code"], "mixed-file-responsibilities");
    assert_eq!(f["path"], "service.js");
    assert_eq!(f["line"], 1);
    assert_eq!(f["confidence"], "medium");
    assert!(
        f["message"]
            .as_str()
            .unwrap()
            .contains("filesystem (op4, op5)")
    );
    for replacement in ["logger.log(path)", "'writeFile(path)'"] {
        root.write(
            "service.js",
            code.replace("writeFile(path)", replacement).as_bytes(),
        );
        assert_eq!(review(&root, &args)["findings"], json!([]));
    }
    root.write("service.js", code.as_bytes());
    root.write(
        "code-buster.toml",
        b"[rules.mode]\nmixed-file-responsibilities = 'off'\n",
    );
    assert_eq!(review(&root, &args)["findings"], json!([]));
}

#[test]
fn bundled_icon_tables_respect_source_overrides_and_keep_mixed_css() {
    let root = TempDirectory::new("icons");
    let path = "src/styles.css";
    let header =
        "/* Shapes v2.1.0\r\n * https://example.org\r\n * Copyright Shapes, MIT License */\r\n";
    let body = (0..128)
        .map(|i| {
            format!(
                ".shape-{i}:before {{\r\n content: \"\\{:x}\";\r\n}}\r\n",
                0xe000 + i
            )
        })
        .collect::<String>();
    let css = format!("{header}{body}");
    let check = |role: &str, included: bool| {
        let output = run_repository_view(
            "inspect",
            &root.path,
            &[path, "--format", "json", "--no-cache"],
        );
        let r: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(r["classification"], role, "{r}");
        assert_eq!(r["included"], included);
        assert_eq!(
            review(
                &root,
                &["--only", "large-file", "--no-cache", "--allow-empty"]
            )["files"],
            usize::from(included)
        );
    };
    root.write(path, body.as_bytes());
    check("production", true);
    root.write(path, format!("{css}body {{ color: red; }}").as_bytes());
    check("production", true);
    root.write(path, css.as_bytes());
    check("vendored", false);
    assert_eq!(
        review(
            &root,
            &["--only", "large-file", "--include-vendored", "--no-cache"]
        )["files"],
        1
    );
    root.write(
        "code-buster.toml",
        b"[classification]\nproduction = ['src/styles.css']\n",
    );
    check("production", true);
}

#[test]
fn rust_module_ownership_is_not_import_evidence() {
    let root = TempDirectory::new("rust-module-ownership");
    let args = ["--only", "unstable-dependency", "--no-cache"];
    for i in 0..5 {
        root.write(&format!("src/user{i}.rs"), b"use crate::api::Service;\n");
    }
    root.write("src/api.rs", b"pub mod controller;\n");
    let mut declarations = String::new();
    let mut imports = String::new();
    for i in 0..8 {
        root.write(&format!("src/part{i}.rs"), b"pub struct Part;\n");
        declarations.push_str(&format!("pub mod part{i};\n"));
        imports.push_str(&format!("use crate::part{i}::Part;\n"));
    }
    root.write("src/controller.rs", declarations.as_bytes());
    assert_eq!(review(&root, &args)["findings"], json!([]));
    root.write("src/controller.rs", imports.as_bytes());
    assert_eq!(review(&root, &args)["findings"], json!([]));
    root.write("src/api.rs", b"use crate::controller::Control;\n");
    let r = review(&root, &args);
    assert_eq!(r["findings"][0]["path"], "src/api.rs", "{r}");
    root.write("src/controller.rs", declarations.as_bytes());
    assert_eq!(review(&root, &args)["findings"], json!([]));
}

#[path = "dead_code.rs"]
mod dead_code;

#[path = "simplify.rs"]
mod simplify;

#[path = "native_flow.rs"]
mod native_flow;

#[path = "extended_flow.rs"]
mod extended_flow;

#[path = "abstractions.rs"]
mod abstractions;
