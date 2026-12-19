use super::*;
use serde_json::{Value, json};

fn dead(root: &TempDirectory, extra: &[&str]) -> Value {
    let mut args = vec!["--advisory", "--verbose", "--format", "json"];
    args.extend_from_slice(extra);
    let output = run_dead(&root.path, &args);
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn private_exports_use_code_references_and_ignore_prose() {
    let root = TempDirectory::new("private-exports");
    root.write("package.json", br#"{"private":true}"#);
    root.write("Cargo.toml", b"[package]\npublish = false\n");
    root.write(
        "src/api.ts",
        br#"// retired
export function retired() {}
export const label = "retired";
export default function ExternalName() {}
export function typeSource() {}
/** @param {ReturnType<typeof typeSource>} options */
/*
export function fake() {}
*/
console.log(`result: ${label}`);
"#,
    );
    root.write(
        "src/lib.rs",
        br##"pub const fn abandoned() -> u8 { 1 }
// abandoned
pub fn called() {}
fn use_it() { called(); }
const TEXT: &str = r#"
pub fn pretend() {}
"#;
"##,
    );
    let report = dead(&root, &["--only", "dead-export", "--no-cache"]);
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["path"], "src/api.ts");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(rows[0]["confidence"], "low");
    assert!(rows[0]["message"].as_str().unwrap().contains("retired"));
    assert!(rows[1]["message"].as_str().unwrap().contains("abandoned"));
}

#[test]
fn private_module_reachability_respects_entries_and_runtime_edges() {
    let root = TempDirectory::new("private-modules");
    root.write("package.json", br#"{"private":true}"#);
    let entry = "import './api';\nconst load = () => import('./lazy');\n";
    root.write("src/main.ts", entry.as_bytes());
    root.write("src/api.ts", b"export { run } from './lib';\n");
    root.write("src/lib.ts", b"export function run() {}\n");
    root.write("src/lazy.ts", b"console.log('lazy');\n");
    root.write(
        "src/disconnected.ts",
        b"import './leaf';\nexport function retired() {}\n",
    );
    root.write("src/leaf.ts", b"console.log(42);\n");
    root.write("src/types.d.ts", b"declare const info: string;\n");
    root.write("src/vendorlib/package.json", b"{}");
    root.write(
        "src/vendorlib/public.ts",
        b"export function published() {}\n",
    );
    let files = || dead(&root, &["--only", "dead-file", "--no-cache"])["findings"].clone();
    assert_eq!(files(), json!([]));
    root.write(
        "code-buster.toml",
        b"[files]\nentry_points = [\"src/main.ts\"]\n",
    );
    let rows = files();
    assert_eq!(rows.as_array().unwrap().len(), 2, "{rows}");
    assert_eq!(rows[0]["path"], "src/disconnected.ts");
    assert_eq!(rows[1]["path"], "src/leaf.ts");
    assert_eq!(
        dead(&root, &["--only", "dead-export", "--no-cache"])["findings"],
        json!([])
    );
    for extra in [
        "import(name);",
        "require('./' + name);",
        "import '@alias/feature';",
        "import './missing';",
    ] {
        root.write("src/main.ts", format!("{entry}{extra}\n").as_bytes());
        assert_eq!(files(), json!([]), "{extra}");
    }
    root.write("src/main.ts", entry.as_bytes());
    root.write(
        "code-buster.toml",
        b"[files]\nentry_points = [\"src/main.ts\", \"src/disconnected.ts\"]\n",
    );
    assert_eq!(files(), json!([]));
}

#[test]
fn private_dependencies_respect_import_forms_and_tooling() {
    let root = TempDirectory::new("private-dependencies");
    root.write(
        "package.json",
        br#"{
  "private":true,
  "dependencies":{
    "@scope/used":"^2", "types":"1", "lazy":"1", "common":"1", "barrel":"1",
    "unused":"~1.0", "optional":"1", "runner":"2", "peer":"1", "local":"file:./local"
  },
  "optionalDependencies":{"optional":"1"},
  "peerDependencies":{"peer":"1"},
  "scripts":{"start":"runner src/main.ts"}
}"#,
    );
    let source = br#"import type { Foo } from 'types';
import '@scope/used/subpath';
export { foo } from 'barrel';
const lib = require("common/sub");
const f = () => import('lazy');
// import 'unused';
const example = "require('unused')";
"#;
    root.write("src/main.ts", source);
    let args = [
        "--only",
        "unused-dependency",
        "--fail-on-issues",
        "--no-cache",
    ];
    let report = dead(&root, &args);
    assert_eq!(report["actionableFindingCount"], 0);
    assert_eq!(report["advisorySummary"]["total"], 1, "{report}");
    let finding = &report["findings"][0];
    assert_eq!(finding["path"], "package.json");
    assert_eq!(finding["line"], 5);
    assert!(finding["message"].as_str().unwrap().contains("`unused`"));
    for load in [
        "import(name);",
        "import('un' + suffix);",
        "require(name);",
        "import 'unused/sub';",
    ] {
        root.write(
            "src/main.ts",
            &[source.as_slice(), load.as_bytes()].concat(),
        );
        assert_eq!(dead(&root, &args)["findings"], json!([]), "{load}");
    }
}

#[test]
fn private_manifest_edits_invalidate_only_dead_findings() {
    let root = TempDirectory::new("private-package-cache");
    root.write(
        "src/api.js",
        b"import 'live';\nexport function retired() {}\n",
    );
    root.write(
        "package.json",
        br#"{"private":true,"dependencies":{"live":"1","unused":"1"}}"#,
    );
    let first = dead(&root, &[]);
    assert_eq!(first["findings"].as_array().unwrap().len(), 2);
    assert_eq!(dead(&root, &[])["manifest"]["cache"]["findingsHit"], true);
    root.write(
        "package.json",
        br#"{"private":false,"dependencies":{"live":"1","unused":"1"}}"#,
    );
    let after = dead(&root, &[]);
    assert_eq!(after["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(after["manifest"]["cache"]["graphHit"], true);
    assert_eq!(after["findings"], json!([]));
}

#[test]
fn cargo_generated_protocol_references_are_scoped_to_the_invoked_macro() {
    let root = TempDirectory::new("cargo-protocol");
    let manifest = br#"[package]
publish = false
[dependencies]
generator = { package = "wayland-scanner", version = "0.31" }
wayland-backend = "0.3"
bitflags = "2"
stale = "1"
"#;
    root.write("Cargo.toml", manifest);
    root.write("tests/check.rs", b"use bitflags::Flags;");
    let unused = ["--only", "unused-dependency"];
    let tests = ["--only", "test-only-dependency"];
    root.write(
        "src/lib.rs",
        br#"macro_rules! bindings {
    ($path:literal) => {
        generator::generate_interfaces!($path);
        generator ::
            generate_client_code ! ( $path );
    };
}
bindings!("spec.xml");
bindings!("other.xml");"#,
    );
    let result = dead(&root, &unused);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["code"], "unused-dependency");
    assert_eq!(rows[0]["path"], "Cargo.toml");
    assert_eq!(rows[0]["line"], 7);
    assert_eq!(rows[0]["confidence"], "low");
    assert_eq!(dead(&root, &tests)["findings"], json!([]));

    root.write(
        "src/lib.rs",
        br#"generator::generate_interfaces!("api.xml");
// generator::generate_client_code!("api.xml");
const SAMPLE: &str = r"generator::generate_server_code!(file)";
other::generate_client_code!(file);
crate::generator::generate_client_code!(file);
generator::generate_server_code(file);"#,
    );
    let result = dead(&root, &tests);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["line"], 6);
    assert_eq!(rows[0]["related_files"], json!(["tests/check.rs"]));

    root.write(
        "src/lib.rs",
        br#"generator::generate_server_code!("api.xml");"#,
    );
    assert_eq!(dead(&root, &tests)["findings"], json!([]));
    assert_eq!(
        dead(&root, &unused)["findings"].as_array().unwrap().len(),
        2
    );

    root.write("src/lib.rs", b"use generator;");
    root.write(
        "tests/check.rs",
        br#"generator::generate_interfaces!("api.xml");
generator::generate_client_code!("api.xml");"#,
    );
    let result = dead(&root, &unused);
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    assert_eq!(result["findings"][0]["line"], 7);
    assert_eq!(dead(&root, &tests)["findings"], json!([]));

    root.write("tests/check.rs", b"use bitflags::Flags;");
    root.write(
        "src/lib.rs",
        br#"generator::generate_server_code!("api.xml");"#,
    );
    root.write(
        "Cargo.toml",
        std::str::from_utf8(manifest)
            .unwrap()
            .replace("wayland-scanner", "unrelated")
            .as_bytes(),
    );
    assert_eq!(dead(&root, &tests)["findings"].as_array().unwrap().len(), 1);
}

#[test]
fn cargo_dependencies_use_local_names_and_registry_versions() {
    let root = TempDirectory::new("cargo-dependencies");
    root.write(
        "Cargo.toml",
        br#"[package]
publish = false
[dependencies]
client-core = { package = "real-client", version = "1" }
legacy = "1"
stale-lib = "1"
local = { path = "../local", version = "1" }
remote = { git = "https://example.org/repo", version = "1" }
shared = { workspace = true }
extra = { version = "1", optional = true }
[dev-dependencies]
test = "1"
[build-dependencies]
build = "1"
[target.'cfg(windows)'.dependencies]
windows = "1"
"#,
    );
    root.write(
        "src/main.rs",
        br#"extern crate legacy as old;
fn main() {
    client_core::run();
    // use stale_lib;
    println!("stale_lib::run()");
}
"#,
    );
    let args = [
        "--only",
        "unused-dependency",
        "--fail-on-issues",
        "--no-cache",
    ];
    let result = dead(&root, &args);
    assert_eq!(result["advisorySummary"]["total"], 1, "{result}");
    let row = &result["findings"][0];
    assert_eq!(row["path"], "Cargo.toml");
    assert_eq!(row["line"], 6);
    assert!(row["message"].as_str().unwrap().contains("`stale-lib`"));
    root.write("src/main.rs", b"fn main() { let legacy = 1; }");
    assert_eq!(dead(&root, &args)["findings"], json!([]));
    root.write(
        "src/main.rs",
        br#"use legacy::run; include!("generated.rs");"#,
    );
    assert_eq!(dead(&root, &args)["findings"], json!([]));
}

#[test]
fn dart_dependencies_respect_directives_assets_and_selected_tests() {
    let root = TempDirectory::new("dart-dependencies");
    let manifest = "publish_to: 'none'
dependencies:
  web: ^1.0.0
  native: ^1.0.0
  api: any
  stale: any
  flutter: {sdk: flutter}
  local: {path: ../local}
  remote: {git: https://example.org/repo}
  custom: any
  icons: any
dependency_overrides:
  custom: {path: ../custom}
flutter:
  assets:
    - packages/icons/image.png
";
    root.write(
        "app/pubspec.yaml",
        manifest.replace('\n', "\r\n").as_bytes(),
    );
    root.write(
        "app/lib/main.dart",
        br#"import 'package:web/web.dart'
  if (dart.library.io) 'package:native/io.dart';
export 'package:api/api.dart';
// import 'package:stale/stale.dart';
const text = "package:stale/stale.dart";
"#,
    );
    root.write(
        "app/lib/adapter_tests.dart",
        b"import 'package:stale/stale.dart';",
    );
    let result = dead(
        &root,
        &["--only", "test-only-dependency", "--fail-on-issues"],
    );
    assert_eq!(result["files"], 1);
    assert_eq!(
        result["findings"][0]["related_files"],
        json!(["app/lib/adapter_tests.dart"])
    );
    assert_eq!(
        dead(&root, &["--only", "unused-dependency"])["findings"],
        json!([])
    );
    assert_eq!(result["advisorySummary"]["total"], 1, "{result}");
    let row = &result["findings"][0];
    assert_eq!(row["path"], "app/pubspec.yaml");
    assert_eq!(row["line"], 6);
    assert!(row["message"].as_str().unwrap().contains("`stale`"));
    assert_eq!(
        dead(&root, &["--only", "unused-dependency", "--include-tests"])["findings"],
        json!([])
    );
}

#[test]
fn nested_manifests_isolate_dependency_usage_and_refresh_cached_findings() {
    let root = TempDirectory::new("nested-dependencies");
    root.write(
        "Cargo.toml",
        b"[package]\npublish=false\n[dependencies]\nlive='1'\nstale='1'",
    );
    root.write("src/main.rs", b"use live::run;");
    root.write("child/Cargo.toml", b"[package]\nname='public'");
    root.write("child/src/lib.rs", b"use stale::run;");
    root.write(
        "pubspec.yaml",
        b"publish_to: none\ndependencies:\n  live: any\n  stale: any",
    );
    root.write("lib/main.dart", b"import 'package:live/live.dart';");
    root.write("child/pubspec.yaml", b"invalid: [");
    root.write("child/lib/api.dart", b"export 'package:stale/api.dart';");
    let args = ["--only", "unused-dependency"];
    assert_eq!(dead(&root, &args)["advisorySummary"]["total"], 2);
    assert_eq!(dead(&root, &args)["manifest"]["cache"]["findingsHit"], true);
    root.write(
        "pubspec.yaml",
        b"name: public\ndependencies:\n  live: any\n  stale: any",
    );
    assert_eq!(dead(&root, &args)["advisorySummary"]["total"], 1);
    root.write(
        "Cargo.toml",
        b"[package]\npublish=true\n[dependencies]\nlive='1'\nstale='1'",
    );
    assert_eq!(dead(&root, &args)["findings"], json!([]));
}

#[test]
fn test_imports_distinguish_runtime_dependencies_and_refresh_cached_evidence() {
    let root = TempDirectory::new("test-only-packages");
    root.write(
        "package.json",
        br#"{"private":true,"dependencies":{
"live":"1",
"@org/check":"1",
"stale":"1"}}"#,
    );
    root.write("src/app.ts", b"import 'live';");
    root.write(
        "tests/a.ts",
        br#"import '@org/check/helpers';
import 'live';
require('@org/check');
// import 'stale';
const text = "require('stale')";"#,
    );
    root.write("tests/b.ts", b"import type { Checker } from '@org/check';");
    root.write("tests/nested/package.json", b"{}");
    root.write("tests/nested/index.ts", b"import 'stale';");
    let args = ["--only", "test-only-dependency", "--fail-on-issues"];
    let result = dead(&root, &args);
    assert_eq!(result["advisorySummary"]["total"], 1, "{result}");
    let row = &result["findings"][0];
    assert_eq!(row["code"], "test-only-dependency");
    assert_eq!(row["confidence"], "low");
    assert_eq!(row["path"], "package.json");
    assert_eq!(row["line"], 3);
    assert_eq!(row["related_files"], json!(["tests/a.ts", "tests/b.ts"]));
    assert_eq!(dead(&root, &args)["manifest"]["cache"]["findingsHit"], true);
    root.write("tests/b.ts", b"import 'live';");
    let after = dead(&root, &args);
    assert_eq!(after["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(after["manifest"]["cache"]["graphHit"], true);
    assert_eq!(after["findings"][0]["related_files"], json!(["tests/a.ts"]));
    let unused = dead(&root, &["--only", "unused-dependency"]);
    assert_eq!(unused["advisorySummary"]["total"], 1);
    assert_eq!(unused["findings"][0]["line"], 4);
    root.write("src/app.ts", b"import 'live';\nimport '@org/check';");
    assert_eq!(dead(&root, &args)["findings"], json!([]));
}

#[test]
fn cargo_test_imports_require_code_and_respect_classification() {
    let root = TempDirectory::new("test-only-crates");
    root.write("Cargo.toml",b"[package]\npublish=false\n[dependencies]\nlive='1'\ncheck-lib={package='real',version='1'}\nstale='1'");
    root.write("src/main.rs", b"use live::run;");
    root.write(
        "code-buster.toml",
        b"[classification]\ntest=['checks/**']\ngenerated=['checks/generated.rs']",
    );
    root.write(
        "checks/spec.rs",
        br#"use check_lib::assert_eq;
// use stale::run;
fn check() { let stale = "stale::run()"; }"#,
    );
    root.write("checks/generated.rs", b"use stale::run;");
    for flag in ["--no-cache", "--include-tests"] {
        let result = dead(&root, &["--only", "test-only-dependency", flag]);
        assert_eq!(result["advisorySummary"]["total"], 1, "{result}");
        assert_eq!(result["findings"][0]["line"], 5);
        assert_eq!(
            result["findings"][0]["related_files"],
            json!(["checks/spec.rs"])
        );
    }
}

fn development_imports(root: &TempDirectory) -> Value {
    dead(
        root,
        &[
            "--only",
            "dev-dependency-in-production",
            "--fail-on-issues",
            "--include-tests",
        ],
    )
}

#[test]
fn npm_runtime_imports_distinguish_types_tools_and_package_boundaries() {
    let root = TempDirectory::new("dev-npm");
    root.write(
        "web/package.json",
        br#"{"private":true,
"devDependencies":{
  "@org/runtime":"1",
  "types":"1","peer":"1","config":"1","testing":"1","text":"1","nested":"1"
},
"peerDependencies":{"peer":"1"}}"#,
    );
    root.write(
        "web/src/index.ts",
        br#"import type { Foo } from 'types';
type Alias = import('types').Foo;
export { type Foo,
  type Bar } from "types";
import '@org/runtime/sub';
import 'peer';
const example = "require('text')";
// import 'text';
import(name);
require('@org/runtime');
"#,
    );
    root.write("web/src/other.js", b"export { run } from '@org/runtime';");
    root.write("web/src/index.test.ts", b"import 'testing';");
    root.write("web/src/vite.config.ts", b"import 'config';");
    root.write("web/src/child/package.json", b"{}");
    root.write("web/src/child/index.ts", b"import 'nested';");
    let result = development_imports(&root);
    assert_eq!(result["advisorySummary"]["total"], 1, "{result}");
    let row = &result["findings"][0];
    assert_eq!(row["code"], "dev-dependency-in-production");
    assert_eq!(row["path"], "web/package.json");
    assert_eq!(row["line"], 3);
    assert_eq!(row["confidence"], "low");
    assert_eq!(
        row["related_files"],
        json!(["web/src/index.ts", "web/src/other.js"])
    );
    root.write(
        "web/package.json",
        br#"{"private":true,"dependencies":{"@org/runtime":"1"}}"#,
    );
    assert_eq!(development_imports(&root)["findings"], json!([]));
}

#[test]
fn cargo_development_imports_ignore_test_scopes_and_target_dependencies() {
    let root = TempDirectory::new("dev-cargo");
    root.write(
        "Cargo.toml",
        br#"[package]
publish=false
[dev-dependencies]
client-lib = {package="client",version="1"}
testing = "1"
windows = "1"
shared = "1"
[dependencies]
shared = "1"
[target.'cfg(windows)'.dependencies]
windows = "1"
"#,
    );
    root.write(
        "src/lib.rs",
        br#"use client_lib::run;
use windows::Api;
use shared::api;
// use testing::test;
#[cfg(test)]
mod tests {
    use testing::test;
}
"#,
    );
    root.write("tests/integration.rs", b"use testing::run;");
    let result = development_imports(&root);
    assert_eq!(result["advisorySummary"]["total"], 1, "{result}");
    let row = &result["findings"][0];
    assert_eq!(row["path"], "Cargo.toml");
    assert_eq!(row["line"], 4);
    assert_eq!(row["related_files"], json!(["src/lib.rs"]));
    assert!(row["message"].as_str().unwrap().contains("`client-lib`"));
}

#[test]
fn dart_development_imports_include_conditional_exports_and_exclude_tooling() {
    let root = TempDirectory::new("dev-dart");
    root.write(
        "pubspec.yaml",
        b"publish_to: none\ndev_dependencies:\n  api: any\n  helper: any\n",
    );
    root.write(
        "lib/client.dart",
        b"export 'stub.dart'\n  if (dart.library.io) 'package:api/api.dart';",
    );
    root.write("tool/build.dart", b"import 'package:helper/helper.dart';");
    root.write(
        "lib/client_test.dart",
        b"import 'package:helper/helper.dart';",
    );
    let result = development_imports(&root);
    assert_eq!(result["advisorySummary"]["total"], 1, "{result}");
    assert_eq!(result["findings"][0]["path"], "pubspec.yaml");
    assert_eq!(result["findings"][0]["line"], 3);
    assert_eq!(
        result["findings"][0]["related_files"],
        json!(["lib/client.dart"])
    );
}

fn undeclared(root: &TempDirectory) -> Value {
    dead(
        root,
        &[
            "--only",
            "undeclared-dependency",
            "--include-tests",
            "--fail-on-issues",
        ],
    )
}

#[test]
fn npm_hoisted_imports_are_grouped_by_the_locked_workspace_member() {
    let root = TempDirectory::new("undeclared-npm");
    root.write(
        "package.json",
        br#"{"private":true,"workspaces":["apps/*"],"dependencies":{"@lib/client":"1"}}"#,
    );
    root.write(
        "package-lock.json",
        br#"{"lockfileVersion":3,"packages":{
        "apps/web":{},
        "node_modules/@lib/client":{"version":"1.0.0"},
        "node_modules/linked":{"version":"1.0.0","link":true},
        "node_modules/path":{"version":"1.0.0"},
        "node_modules/types":{"version":"1.0.0"},
        "node_modules/self":{"version":"1.0.0"},
        "node_modules/dev":{"version":"1.0.0"},
        "node_modules/tester":{"version":"1.0.0"},
        "node_modules/peer":{"version":"1.0.0"}
    }}"#,
    );
    root.write("apps/web/package.json",br#"{"name":"self","private":true,"devDependencies":{"dev":"1"},"peerDependencies":{"peer":"1"}}"#);
    root.write(
        "apps/web/src/app.ts",
        br#"import type { Foo } from 'types';
import {
  client
} from '@lib/client/sub';
require('@lib/client');
import 'path';
import 'self/sub';
import 'linked';
import 'peer';
import 'dev';
// require('tester')
const label = "import 'tester'";
"#,
    );
    root.write("apps/web/src/other.js", b"import('@lib/client');");
    root.write("apps/web/src/app.test.ts", b"import 'tester';");
    root.write("apps/other/package.json", br#"{"private":true}"#);
    root.write("apps/other/src/main.js", b"import '@lib/client';");
    let result = undeclared(&root);
    assert_eq!(result["advisorySummary"]["total"], 1, "{result}");
    let row = &result["findings"][0];
    assert_eq!(row["code"], "undeclared-dependency");
    assert_eq!(row["confidence"], "low");
    assert_eq!(row["path"], "apps/web/src/app.ts");
    assert_eq!(row["line"], 4);
    assert_eq!(
        row["related_files"],
        json!(["apps/web/package.json", "apps/web/src/other.js"])
    );
    root.write("apps/web/package.json",br#"{"private":true,"name":"self","dependencies":{"@lib/client":"1","peer":"1","dev":"1"}}"#);
    assert_eq!(undeclared(&root)["findings"], json!([]));
}

#[test]
fn npm_workspace_imports_use_the_nearest_locked_installation() {
    let root = TempDirectory::new("workspace-installation");
    root.write(
        "package.json",
        br#"{"private":true,"workspaces":["apps/*"]}"#,
    );
    root.write("apps/web/package.json", br#"{"private":true}"#);
    root.write(
        "apps/web/src/app.ts",
        br#"import 'linked/sub';
import '@org/local';
import 'shared';
import 'unknown';
import 'sibling';
"#,
    );
    let lock = r#"{"lockfileVersion":3,"packages":{
        "apps/web":{},
        "apps/web/node_modules/linked":{"link":true,"resolved":"libs/linked"},
        "node_modules/linked":{"version":"1"},
        "apps/web/node_modules/@org/local":{"version":"2"},
        "node_modules/@org/local":{"link":true},
        "apps/node_modules/shared":{"version":"1"},
        "apps/web/node_modules/unknown":{},
        "node_modules/unknown":{"version":"1"},
        "apps/other/node_modules/sibling":{"version":"1"}
    }}"#;
    root.write("package-lock.json", lock.as_bytes());
    let result = undeclared(&root);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(rows[1]["line"], 3);
    assert_eq!(rows[0]["related_files"], json!(["apps/web/package.json"]));
    assert_eq!(undeclared(&root)["manifest"]["cache"]["findingsHit"], true);

    root.write(
        "package-lock.json",
        lock.replace(
            "apps/web/node_modules/linked",
            "apps/other/node_modules/linked",
        )
        .as_bytes(),
    );
    let changed = undeclared(&root);
    assert_eq!(changed["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(changed["findings"].as_array().unwrap().len(), 3);
    assert!(
        changed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["line"] == 1)
    );
    root.write(
        "apps/web/tsconfig.json",
        br#"{"compilerOptions":{"paths":{"linked/*":["./src/*"]}}}"#,
    );
    assert_eq!(undeclared(&root)["findings"], result["findings"]);
}

#[test]
fn npm_lock_and_alias_edits_refresh_import_evidence() {
    let root = TempDirectory::new("undeclared-alias");
    root.write("package.json", br#"{"private":true}"#);
    root.write("src/index.ts", b"import 'local/helpers';");
    assert_eq!(undeclared(&root)["findings"], json!([]));
    root.write(
        "package-lock.json",
        br#"{"lockfileVersion":2,"packages":{"node_modules/local":{"version":"1"}}}"#,
    );
    let result = undeclared(&root);
    assert_eq!(result["advisorySummary"]["total"], 1, "{result}");
    assert_eq!(undeclared(&root)["manifest"]["cache"]["findingsHit"], true);
    root.write(
        "tsconfig.json",
        br#"{
      // This name resolves to our sources
      "compilerOptions":{"paths":{"local/*":["./src/*"]}}
    }"#,
    );
    let after = undeclared(&root);
    assert_eq!(after["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(after["findings"], json!([]));
}

#[test]
fn dart_undeclared_imports_need_transitive_evidence_and_respect_overrides() {
    let root = TempDirectory::new("undeclared-dart");
    root.write("pubspec.yaml",b"name: app\npublish_to: none\ndependencies:\n  live: any\ndependency_overrides:\n  helper: any\n");
    root.write("pubspec.lock",b"packages:\n  indirect: {dependency: transitive}\n  helper: {dependency: transitive}\n  live: {dependency: transitive}\n  app: {dependency: transitive}\n");
    root.write(
        "lib/client.dart",
        br#"import 'package:app/app.dart';
import 'package:helper/helper.dart';
import 'package:live/live.dart';
export 'stub.dart'
  if (dart.library.io) 'package:indirect/io.dart';
"#,
    );
    let result = undeclared(&root);
    assert_eq!(result["advisorySummary"]["total"], 1, "{result}");
    let row = &result["findings"][0];
    assert_eq!(row["path"], "lib/client.dart");
    assert_eq!(row["line"], 5);
    assert_eq!(row["related_files"], json!(["pubspec.yaml"]));
    root.write(
        "pubspec.lock",
        b"packages:\n  indirect: {dependency: 'direct main'}\n",
    );
    assert_eq!(undeclared(&root)["findings"], json!([]));
}

#[test]
fn re_exports_only_report_code_and_preserve_original_lines() {
    let root = TempDirectory::new("re-export-syntax");
    root.write(
        "src/lib.rs",
        br##"const EXAMPLE: &str = r#"
pub use pretend::Foo;
"#;
/* nested /* comment */
pub use hidden::Foo;
*/
pub /* facade */ use actual::Foo;
"##,
    );
    root.write(
        "src/index.ts",
        br#"const doc = `
export * from 'pretend';
`;
/*
export { X } from 'fake';
*/
export {
  Real
} from './actual';
export type { RealType } from './types';
export { local };
"#,
    );
    root.write(
        "lib/client.dart",
        br#"const doc = """
export 'pretend.dart';
""";
/*
export 'fake.dart';
*/
export 'actual.dart';
"#,
    );
    let result = dead(&root, &["--only", "re-export", "--no-cache"]);
    assert_eq!(
        result["findings"][1]["related_files"],
        json!(["src/index.ts:10"])
    );
    let locations = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            assert_eq!(f["code"], "re-export");
            assert_eq!(f["confidence"], "medium");
            (f["path"].as_str().unwrap(), f["line"].as_u64().unwrap())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        locations,
        vec![
            ("lib/client.dart", 7),
            ("src/index.ts", 7),
            ("src/lib.rs", 7)
        ]
    );
}

#[test]
fn component_imports_count_as_references_without_scanning_markup_as_code() {
    let root = TempDirectory::new("component-imports");
    root.write("package.json", br#"{"private":true}"#);
    root.write("api.ts", b"export function loadItems() {}\nexport const Item = 1;\nexport function unused() {}\nexport function renderPage() {}\n");
    root.write(
        "Page.svelte",
        br#"<!-- <script>import { unused } from './api'</script> -->
<script module lang="ts">
import type { Item } from './api'
</script>
<script>
import {
  loadItems as load
} from './api'
const doc = "import { unused } from './api'"
// import { unused } from './api'
load()
</script>
<div>unused</div>"#,
    );
    let args = ["--only", "dead-export"];
    let before = dead(&root, &args);
    assert_eq!(before["findings"].as_array().unwrap().len(), 2);
    root.write(
        "Page.vue",
        br#"<template><p>unused</p></template>
<script setup lang="ts">
import { renderPage } from './api'
renderPage()
</script>"#,
    );
    root.write(
        "tests/Unused.vue",
        b"<script>import { unused } from './api'</script>",
    );
    let report = dead(&root, &args);
    assert_eq!(report["files"], 2);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    let row = &report["findings"][0];
    assert_eq!(row["code"], "dead-export");
    assert_eq!(row["path"], "api.ts");
    assert_eq!(row["line"], 3);
    assert_eq!(row["confidence"], "low");
    assert_eq!(dead(&root, &args)["manifest"]["cache"]["findingsHit"], true);
    assert_eq!(
        dead(&root, &["--only", "dead-export", "--include-tests"])["findings"],
        json!([])
    );
}

#[test]
fn application_playground_routes_are_not_example_projects() {
    let root = TempDirectory::new("component-routes");
    root.write("package.json", br#"{"private":true}"#);
    root.write(
        "src/lib/api.ts",
        b"export function getItems() {}\nexport function unused() {}\n",
    );
    root.write(
        "src/routes/(app)/playground/+page.svelte",
        b"<script>import View from '$lib/components/playground/View.svelte'</script>",
    );
    root.write(
        "src/lib/components/playground/View.svelte",
        b"<script>import { getItems } from '$lib/api'</script>",
    );
    root.write(
        "playground/Demo.svelte",
        b"<script>import { unused } from '../src/lib/api'</script>",
    );
    let report = dead(&root, &["--only", "dead-export", "--no-cache"]);
    assert_eq!(report["files"], 3);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["line"], 2);
}

#[test]
fn discarded_test_assets_do_not_mark_dead_scans_partial() {
    let root = TempDirectory::new("test-assets");
    root.write("src/main.ts", b"const value = 42;");
    root.write("tests/invalid.css", b"\xff");
    let report = dead(&root, &["--no-cache"]);
    assert_eq!(report["manifest"]["status"], "complete");
    assert_eq!(report["coverage"]["test"], 1);
    assert_eq!(report["coverage"]["malformed_encoding"], Value::Null);
    let all = dead(&root, &["--include-tests", "--no-cache"]);
    assert_eq!(all["manifest"]["status"], "partial");
    assert_eq!(all["coverage"]["malformed_encoding"], 1);
}

#[test]
fn route_options_require_a_kit_package_and_dynamic_imports_need_code() {
    let root = TempDirectory::new("route-options");
    root.write(
        "package.json",
        br#"{"private":true,"devDependencies":{"@sveltejs/kit":"^2"}}"#,
    );
    root.write("src/routes/+layout.js", b"export const ssr = false;\nexport const trailingSlash = 'ignore';\nexport const extra = false;\n");
    root.write(
        "src/routes/+page.server.ts",
        b"export const actions = {};\n",
    );
    root.write(
        "src/api.ts",
        b"export function mountView() {}\nexport const other = 1;\n",
    );
    root.write(
        "src/Picker.vue",
        br#"<script setup>
const { mountView: show } = await import('./api');
// const { other } = await import('./api');
</script>"#,
    );
    let args = ["--only", "dead-export", "--no-cache"];
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["path"], "src/api.ts");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(rows[1]["line"], 3);
    root.write("package.json", br#"{"private":true}"#);
    assert_eq!(dead(&root, &args)["findings"].as_array().unwrap().len(), 5);
}

#[test]
fn ambient_types_and_literal_provider_lookups_are_not_dead_exports() {
    let root = TempDirectory::new("provider-references");
    root.write("package.json", br#"{"private":true}"#);
    for extension in ["ts", "mts", "cts"] {
        root.write(
            &format!("src/types.d.{extension}"),
            format!(
                "declare module 'ui-{extension}' {{\n  export interface Theme{extension} {{}}\n}}"
            )
            .as_bytes(),
        );
    }
    root.write(
        "src/hooks.ts",
        br#"export function makeService() {}
export const onStart = () => {};
export class LiveProvider {}
export function obsolete() {}
export class ForgottenProvider {}
export function unrelated() {}
"#,
    );
    root.write("src/other.ts", b"export function onlyInOther() {}\n");
    root.write(
        "src/register.ts",
        br#"import * as hooks from './hooks';
import { LiveProvider } from './hooks';
const providers = [{ provide: LiveProvider, useFactory: hooks["makeService"] }];
async function boot() {
  const handlers = await import(
    "./hooks"
  );
  register(handlers['onStart']);
}
// register(hooks['obsolete']);
const example = "hooks['ForgottenProvider']";
register(hooks['onlyInOther']);
register(plugin.hooks['unrelated']);
"#,
    );
    let args = ["--only", "dead-export"];
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    let locations = rows
        .iter()
        .map(|f| (f["path"].as_str().unwrap(), f["line"].as_u64().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(
        locations,
        [
            ("src/hooks.ts", 4),
            ("src/hooks.ts", 5),
            ("src/hooks.ts", 6),
            ("src/other.ts", 1)
        ],
        "{rows:?}"
    );
    assert_eq!(dead(&root, &args)["manifest"]["cache"]["findingsHit"], true);
    root.write(
        "src/register.ts",
        b"import * as hooks from './hooks';\nregister(hooks['obsolete']);",
    );
    let changed = dead(&root, &args);
    assert_eq!(changed["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(changed["findings"][0]["line"], 1);
    assert!(
        !changed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["line"] == 4)
    );
}

#[test]
fn type_reference_directives_are_compile_time_package_uses() {
    let root = TempDirectory::new("type-directives");
    root.write(
        "package.json",
        br#"{"private":true,"dependencies":{
"live":"1",
"@org/schema":"1",
"test-shim":"1",
"stale":"1"},"devDependencies":{"dev-only":"1"}}"#,
    );
    let app = r#"/* license
/// <reference types="stale" />
*/
  /// <reference types='@org/schema' />
/// <reference types="dev-only" />
import 'live';
/// <reference types="stale" />
"#;
    root.write("src/app.ts", app.replace('\n', "\r\n").as_bytes());
    root.write(
        "tests/example.ts",
        b"/// <reference types=\"test-shim\" />\n",
    );
    let unused = dead(&root, &["--only", "unused-dependency"]);
    assert_eq!(unused["findings"].as_array().unwrap().len(), 1, "{unused}");
    assert_eq!(unused["findings"][0]["line"], 5);
    let tests = dead(&root, &["--only", "test-only-dependency"]);
    assert_eq!(tests["findings"][0]["line"], 4);
    assert_eq!(
        tests["findings"][0]["related_files"],
        json!(["tests/example.ts"])
    );
    for id in ["dev-dependency-in-production", "undeclared-dependency"] {
        assert_eq!(dead(&root, &["--only", id])["findings"], json!([]));
    }
}

#[test]
fn literal_module_reads_require_a_resolved_binding_and_a_complete_key() {
    let root = TempDirectory::new("literal-registrations");
    root.write("package.json", br#"{"private":true}"#);
    root.write(
        "src/plugins/index.js",
        b"export function boot() {}\nexport function retired() {}\nexport function other() {}\n",
    );
    root.write(
        "src/main.js",
        br#"const plugins = require('./plugins');
register(plugins?.['boot']);
register(plugins['retired' + suffix]);
const nested = require('./plugins').nested;
register(nested['other']);
const pending = import('./plugins');
register(pending['other']);
const external = require('external');
register(external['other']);
function first() {
  const local = require('./different');
  register(local['other']);
}
function second() {
  const local = require('./plugins');
  return local;
}
"#,
    );
    let result = dead(&root, &["--only", "dead-export", "--no-cache"]);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(rows[1]["line"], 3);
}

#[test]
fn npm_yaml_parser_usage_requires_a_local_config_file_and_runtime_loader() {
    let root = TempDirectory::new("npm-config-parser");
    root.write(
        "service/package.json",
        br#"{"private":true,"dependencies":{
"config":"^4",
"js-yaml":"4",
"stale":"1",
"live":"2"
}}"#,
    );
    root.write(
        "service/server.ts",
        b"import 'live'; import config from 'config';",
    );
    root.write("config/default.yml", b"parent: true");
    root.write("service/config/test.yaml", b"tests: true");
    root.write("service/config/default.json", b"{}");
    let unused = ["--only", "unused-dependency"];
    let tests = ["--only", "test-only-dependency"];
    assert_eq!(
        dead(&root, &unused)["findings"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        dead(&root, &unused)["manifest"]["cache"]["findingsHit"],
        true
    );

    root.write("service/config/default.yml", b"port: 8000");
    let result = dead(&root, &unused);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["path"], "service/package.json");
    assert_eq!(rows[0]["line"], 4);
    assert_eq!(rows[0]["confidence"], "low");
    assert_eq!(result["manifest"]["cache"]["findingsHit"], false);
    root.write("service/tests/check.ts", b"import 'js-yaml';");
    assert_eq!(dead(&root, &tests)["findings"], json!([]));
    std::fs::remove_file(root.path.join("service/config/default.yml")).unwrap();
    let result = dead(&root, &tests);
    assert_eq!(result["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(result["findings"][0]["line"], 3);
    root.write(
        "service/config/custom-environment-variables.yaml",
        b"port: PORT",
    );
    assert_eq!(dead(&root, &tests)["findings"], json!([]));

    root.write(
        "service/server.ts",
        br#"import 'live';
import type { Config } from 'config';
// require('config');
const example = "import 'config';";"#,
    );
    assert_eq!(dead(&root, &tests)["findings"].as_array().unwrap().len(), 1);
}

#[test]
fn npm_config_prefers_yaml_and_requires_the_actual_loader() {
    let root = TempDirectory::new("npm-parser-precedence");
    let manifest = r#"{"private":true,"dependencies":{
"config":"4",
"yaml":"2",
"js-yaml":"4"
}}"#;
    root.write("package.json", manifest.as_bytes());
    root.write("config/default.yaml", b"key: value");
    root.write("src/app.js", b"const settings = require('config');");
    let args = ["--only", "unused-dependency"];
    let result = dead(&root, &args);
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    assert_eq!(result["findings"][0]["line"], 4);

    root.write("src/app.js", b"require('config/parser');");
    assert_eq!(dead(&root, &args)["findings"].as_array().unwrap().len(), 2);
    root.write("src/app.js", b"require('config');");
    root.write(
        "package.json",
        manifest
            .replace(r#""config":"4""#, r#""config":"npm:other@4""#)
            .as_bytes(),
    );
    assert_eq!(dead(&root, &args)["findings"].as_array().unwrap().len(), 2);
}

#[test]
fn npm_framework_plugins_and_locked_peers_are_usage_evidence() {
    let root = TempDirectory::new("npm-plugin-usage");
    root.write(
        "package.json",
        br#"{"private":true,"workspaces":["apps/*"]}"#,
    );
    root.write(
        "apps/site/package.json",
        br#"{"private":true,
"dependencies":{
"host":"1",
"@org/adapter":"1",
"formatter":"1",
"transform":"1",
"test-only":"1",
"stale":"1",
"other-peer":"1"
},
"prettier":{"plugins":["formatter/sub"]},
"babel":{"plugins":[["transform",{"message":"stale"}]]}
}"#,
    );
    root.write("apps/site/src/main.ts", b"import 'host/init';");
    root.write(
        "apps/site/tests/app.ts",
        b"import 'test-only'; import '@org/adapter';",
    );
    let lock = r#"{"lockfileVersion":3,"packages":{
      "apps/site":{},
      "node_modules/host":{"version":"1","peerDependencies":{"other-peer":"*"}},
      "apps/site/node_modules/host":{"version":"2","peerDependencies":{"@org/adapter":"*"},"peerDependenciesMeta":{"@org/adapter":{"optional":true}}}
    }}"#;
    root.write("package-lock.json", lock.as_bytes());
    let unused = ["--only", "unused-dependency"];
    let result = dead(&root, &unused);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["line"], 9);
    assert_eq!(rows[1]["line"], 8);
    let tests = dead(&root, &["--only", "test-only-dependency"]);
    assert_eq!(tests["findings"].as_array().unwrap().len(), 1);
    assert_eq!(tests["findings"][0]["line"], 7);
    assert_eq!(
        dead(&root, &unused)["manifest"]["cache"]["findingsHit"],
        true
    );
    root.write(
        "package-lock.json",
        lock.replace("@org/adapter", "different").as_bytes(),
    );
    let changed = dead(&root, &["--only", "test-only-dependency"]);
    assert_eq!(changed["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(changed["findings"].as_array().unwrap().len(), 2);

    // With no local host, the workspace uses the hoisted version.
    root.write(
        "package-lock.json",
        lock.replace(
            "apps/site/node_modules/host",
            "apps/other/node_modules/host",
        )
        .as_bytes(),
    );
    let hoisted = dead(&root, &unused);
    let rows = hoisted["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["line"], 8);
}

#[test]
fn deployment_settings_are_not_worker_dependencies() {
    let root = TempDirectory::new("deployment-settings");
    let manifest = r#"{"private":true,"scripts":{"deploy":"alchemy deploy --stage prod"},
"dependencies":{"alchemy":"1"},"devDependencies":{
"setup":"1",
"worker":"1"
}}"#;
    root.write("package.json", manifest.as_bytes());
    let stack = r#"import * as infra from 'alchemy';
import { settings } from './src/options';
import { worker } from './src/worker';
export default infra.Stack('app', {
  secrets: [settings]
}, worker);"#;
    root.write("alchemy.run.ts", stack.as_bytes());
    root.write(
        "src/options.ts",
        b"import 'setup'; export const settings = {};",
    );
    root.write(
        "src/worker.ts",
        b"import 'worker'; export const worker = {};",
    );
    let result = development_imports(&root);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["related_files"], json!(["src/worker.ts"]));
    for changed in [
        stack.replace("from 'alchemy'", "from 'other'"),
        stack.replace("}, worker)", "}, worker(settings))"),
        format!("import './src/options.ts';\n{stack}"),
        stack.replace("secrets:", "// secrets:"),
    ] {
        root.write("alchemy.run.ts", changed.as_bytes());
        assert_eq!(
            development_imports(&root)["findings"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    root.write("alchemy.run.ts", stack.as_bytes());
    root.write(
        "package.json",
        manifest
            .replace(
                r#""private":true"#,
                r#""private":true,"main":"./src/options.ts""#,
            )
            .as_bytes(),
    );
    assert_eq!(
        development_imports(&root)["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    root.write("package.json", manifest.as_bytes());
    root.write("src/server.ts", b"import './options';");
    assert_eq!(
        development_imports(&root)["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    root.write("src/server.ts", b"");
    root.write(
        "package.json",
        manifest
            .replace("alchemy deploy", "echo alchemy deploy")
            .as_bytes(),
    );
    assert_eq!(
        development_imports(&root)["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn vite_serve_alias_needs_an_empty_build_target_and_exclusive_imports() {
    let root = TempDirectory::new("vite-dev-alias");
    root.write(
        "package.json",
        br#"{"private":true,"main":"dist/host.js","devDependencies":{
"vite":"7",
"inspector":"1",
"runtime":"1"
}}"#,
    );
    root.write(
        "index.html",
        br#"<script type="module" src="/src/main.ts"></script>"#,
    );
    root.write(
        "src/main.ts",
        b"import 'virtual:monitor'; import 'runtime';",
    );
    root.write("src/monitor.ts", b"import './trace';");
    root.write("src/trace.ts", b"import 'inspector';");
    root.write("src/off.ts", b"// deliberately empty\nexport {};");
    let config = r#"import { defineConfig } from 'vite';
import path from 'node:path';
const select = (command: string) =>
  command === 'serve'
    ? path.resolve(__dirname, './src/monitor.ts')
    : path.resolve(__dirname, './src/off.ts');
export default defineConfig(({command}) => ({
  resolve: { alias: { 'virtual:monitor': select(command) } }
}));"#;
    root.write("vite.config.ts", config.as_bytes());
    let result = development_imports(&root);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["related_files"], json!(["src/main.ts"]));
    root.write("src/host.ts", b"import './trace';");
    assert_eq!(
        development_imports(&root)["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    root.write("src/host.ts", b"");
    root.write("src/off.ts", b"import './trace';");
    assert_eq!(
        development_imports(&root)["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    root.write("src/off.ts", b"export {};");
    for changed in [
        config.replace("'serve'", "'build'"),
        config.replace("select(command)", "other(command)"),
        config.replace("node:path", "not-path"),
        config.replace("select(command)", "select(command, custom)"),
        config.replace("const select", "// const select"),
        config.replace("virtual:monitor", "other"),
    ] {
        root.write("vite.config.ts", changed.as_bytes());
        assert_eq!(
            development_imports(&root)["findings"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
}

#[test]
fn vite_browser_imports_preserve_shared_server_and_undeclared_evidence() {
    let root = TempDirectory::new("vite-app");
    let manifest = r#"{"private":true,"scripts":{"build":"vite build"},"devDependencies":{
"vite":"7",
"vue":"3",
"ui":"1",
"shared":"1",
"other":"1"
}}"#;
    root.write("web/package.json", manifest.as_bytes());
    root.write(
        "web/package-lock.json",
        br#"{"lockfileVersion":3,"packages":{"node_modules/missing":{"version":"1"}}}"#,
    );
    root.write(
        "web/index.html",
        br#"<script
        src="/src/main.ts" type="module"></script>"#,
    );
    root.write(
        "web/vite.config.mts",
        b"// ssr: true\nexport default {base:'external'}",
    );
    root.write(
        "web/src/main.ts",
        b"import './Panel.vue'; import './shared'; import 'ui'; import 'missing';",
    );
    root.write("web/src/shared.ts", b"import 'shared';");
    root.write("web/src/server/run.ts", b"import '../shared';");
    root.write("web/src/other.ts", b"import 'other';");
    root.write("web/src/Unused.vue", b"<script>import './other';</script>");
    root.write(
        "web/src/Panel.vue",
        br#"<script setup lang="ts">import './composable';</script>"#,
    );
    root.write("web/src/composable.ts", b"import 'ui';");
    let result = development_imports(&root);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["related_files"], json!(["web/src/other.ts"]));
    assert_eq!(rows[1]["related_files"], json!(["web/src/shared.ts"]));
    assert_eq!(undeclared(&root)["findings"][0]["path"], "web/src/main.ts");
    for build in ["vite build --ssr", "echo vite build", "node server.js"] {
        root.write(
            "web/package.json",
            manifest.replace("vite build", build).as_bytes(),
        );
        assert_eq!(
            development_imports(&root)["findings"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
    }
    root.write("web/package.json", manifest.as_bytes());
    root.write(
        "web/vite.config.mts",
        b"export default {build:{rollupOptions:{external:['ui']}}}",
    );
    assert_eq!(
        development_imports(&root)["findings"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    root.write("web/vite.config.mts", b"export default {}");
    root.write(
        "web/index.html",
        br#"<!-- <script type="module" src="/src/main.ts"></script> -->"#,
    );
    assert_eq!(
        development_imports(&root)["findings"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn sveltekit_static_adapter_and_browser_layout_must_agree() {
    let root = TempDirectory::new("kit-static");
    root.write(
        "package.json",
        br#"{"private":true,"scripts":{"build":"vite build"},"devDependencies":{
"vite":"6",
"@sveltejs/kit":"2",
"@sveltejs/adapter-static":"3",
"svelte":"5"
}}"#,
    );
    root.write(
        "vite.config.ts",
        b"export default { plugins: [sveltekit()] };",
    );
    let config = r#"import pages from '@sveltejs/adapter-static';
export default {kit: {adapter: pages({fallback:'index.html'})}}"#;
    root.write("svelte.config.js", config.as_bytes());
    root.write("src/routes/+layout.js", b"export const ssr = false;");
    root.write(
        "src/routes/+page.ts",
        b"import { redirect } from '@sveltejs/kit';",
    );
    root.write(
        "src/app.d.ts",
        b"interface Events { listener: string | import('$lib/store').Listener }",
    );
    root.write(
        "src/lib/store.ts",
        b"import { writable } from 'svelte/store';",
    );
    root.write(
        "src/routes/+server.ts",
        b"import { json } from '@sveltejs/kit';",
    );
    let result = development_imports(&root);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["line"], 3);
    assert_eq!(rows[0]["related_files"], json!(["src/routes/+server.ts"]));
    assert_eq!(
        development_imports(&root)["manifest"]["cache"]["findingsHit"],
        true
    );
    root.write(
        "svelte.config.js",
        config.replace("adapter: pages", "adapter: node").as_bytes(),
    );
    let after = development_imports(&root);
    assert_eq!(after["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(after["findings"].as_array().unwrap().len(), 2);
    root.write("svelte.config.js", config.as_bytes());
    root.write("src/routes/+server.ts", b"import '$lib/store';");
    let shared = development_imports(&root);
    assert_eq!(shared["findings"].as_array().unwrap().len(), 1);
    assert_eq!(
        shared["findings"][0]["related_files"],
        json!(["src/lib/store.ts"])
    );
    root.write(
        "src/routes/+server.ts",
        b"import { json } from '@sveltejs/kit';",
    );
    root.write("src/routes/nested/+page.ts", b"export const ssr = true;");
    assert_eq!(
        development_imports(&root)["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    root.write("src/routes/nested/+page.ts", b"");
    root.write(
        "src/routes/+layout.js",
        b"// export const ssr = false;\nexport const ssr = true;",
    );
    assert_eq!(
        development_imports(&root)["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn npm_build_and_test_helpers_keep_runtime_consumers_visible() {
    let root = TempDirectory::new("npm-script-imports");
    root.write(
        "package.json",
        br#"{"private":true,"scripts":{"test:unit":"node scripts/test-suite.ts"}}"#,
    );
    root.write(
        "app/package.json",
        br#"{"scripts":{"build:cli":"node ./scripts/build.ts bundle"}}"#,
    );
    root.write(
        "scripts/package.json",
        br#"{"private":true,"devDependencies":{
"builder":"1",
"runner":"1",
"public-api":"1",
"shared":"1",
"unrelated":"1"
},"exports":{"./api":{"import":"./lib/public.ts"}}}"#,
    );
    root.write("scripts/test-suite.ts", b"import './lib/suite';");
    root.write(
        "app/scripts/build.ts",
        b"import '../../scripts/lib/public'; import '../../scripts/lib/compile'; import '../../scripts/lib/shared';",
    );
    root.write("scripts/lib/public.ts", b"import 'public-api';");
    root.write("scripts/lib/compile.ts", b"import 'builder';");
    root.write("scripts/lib/suite.ts", b"import 'runner';");
    root.write("scripts/lib/shared.ts", b"import 'shared';");
    root.write("scripts/lib/other.ts", b"import 'unrelated';");
    root.write("app/src/index.ts", b"import '../../scripts/lib/shared';");
    let args = ["--only", "dev-dependency-in-production"];
    for result in [dead(&root, &args), development_imports(&root)] {
        let rows = result["findings"].as_array().unwrap();
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert_eq!(rows[0]["related_files"], json!(["scripts/lib/public.ts"]));
        assert_eq!(rows[1]["related_files"], json!(["scripts/lib/shared.ts"]));
        assert_eq!(rows[2]["related_files"], json!(["scripts/lib/other.ts"]));
    }
    root.write(
        "app/package.json",
        br#"{"scripts":{"build":"node scripts/build.ts","start":"node scripts/build.ts"}}"#,
    );
    let after = dead(&root, &args);
    assert_eq!(after["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(after["findings"].as_array().unwrap().len(), 4);
    root.write(
        "package.json",
        br#"{"private":true,"scripts":{"test":"echo node scripts/test-suite.ts"}}"#,
    );
    assert_eq!(dead(&root, &args)["findings"].as_array().unwrap().len(), 5);
}

#[test]
fn npm_support_imports_do_not_establish_production_use() {
    let root = TempDirectory::new("npm-support-roles");
    root.write(
        "package.json",
        br#"{"private":true,"devDependencies":{
"runner":"1",
"shared":"1",
"helper":"1"
},"optionalDependencies":{"adapter":"1"}}"#,
    );
    root.write(
        "package-lock.json",
        br#"{"lockfileVersion":3,"packages":{
"node_modules/transitive":{"version":"1"},
"node_modules/adapter":{"version":"1"}
}}"#,
    );
    root.write(
        "src/render.bench.ts",
        b"import 'runner'; import 'transitive';",
    );
    root.write(
        "src/view-test-utils.tsx",
        b"import 'helper'; import 'transitive';",
    );
    root.write("src/sharedTestHarness.ts", b"import 'shared';");
    root.write(
        "src/main.ts",
        b"import './sharedTestHarness'; import 'adapter';",
    );
    root.write(
        "src/view.test.ts",
        b"import './view-test-utils'; import './sharedTestHarness';",
    );
    for extra in [
        vec!["--only", "dev-dependency-in-production"],
        vec!["--only", "dev-dependency-in-production", "--include-tests"],
    ] {
        let result = dead(&root, &extra);
        let rows = result["findings"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            rows[0]["related_files"],
            json!(["src/sharedTestHarness.ts"])
        );
    }
    assert_eq!(undeclared(&root)["findings"], json!([]));
    root.write(
        "package.json",
        br#"{"private":true,"main":"./src/render.bench.ts","devDependencies":{
"runner":"1",
"shared":"1",
"helper":"1"
},"optionalDependencies":{"adapter":"1"}}"#,
    );
    assert_eq!(
        undeclared(&root)["findings"][0]["path"],
        "src/render.bench.ts"
    );
    root.write(
        "src/main.ts",
        b"import './view-test-utils'; import './render.bench';",
    );
    let result = development_imports(&root);
    assert_eq!(result["findings"].as_array().unwrap().len(), 2);
    assert_eq!(
        undeclared(&root)["findings"][0]["related_files"],
        json!(["package.json", "src/view-test-utils.tsx"])
    );
}
