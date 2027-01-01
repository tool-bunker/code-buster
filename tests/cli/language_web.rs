#[test]
fn javascript_reports_explain_the_specific_await_and_parse_input() {
    let root = TempDirectory::new("cb-js-evidence");
    root.write("src/load.js", b"for (const id of ids) {\nawait Promise.all(tasks(id));\n}\nJSON.parse(localStorage.state);\nJSON.parse(input);\nschema.safeParse(\n JSON.parse(payload)\n);\n");
    let output = run_summary(&root.path, &["--format", "json", "--all-findings", "--verbose"]);
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    for (code, line, evidence) in [
        ("ts-await-in-loop", 2, "group of promises"),
        ("ts-json-parse-unsafe", 4, "browser storage"),
        ("ts-json-parse-unsafe", 5, "Malformed input"),
        ("ts-json-parse-unsafe", 7, "before safeParse"),
        ("ts-localstorage-json", 4, "shape"),
    ] {
        assert!(findings.iter().any(|f| f["code"] == code && f["line"] == line &&
            f["why"].as_str().is_some_and(|why| why.contains(evidence))), "{code} at {line}: {findings:?}");
    }
}

#[test]
fn summary_reports_complete_javascript_and_typescript_rule_family() {
    let root = TempDirectory::new("cbr-typescript");
    root.write(
        "code-buster.toml",
        b"languages = [\"typescript\"]\n[files]\nentry_points = [\"main.ts\"]\n",
    );
    root.write(
        "main.ts",
        b"import { R_OK, W_OK } from 'node:fs';\n\
          const value: any = JSON.parse(input);\n\
          console.log(value);\n\
          debugger;\n\
          eval(input);\n\
          element.innerHTML = input;\n\
          fetch('/api');\n\
          const password = \"secret\";\n\
          for (const item of items) {\n\
          await save(item);\n\
          }\n\
          const definite = value!.name;\n\
          const cached = JSON.parse(localStorage.value);\n\
          setTimeout(\"runTask()\", 10);\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| {
            let code = finding["code"].as_str().unwrap();
            (code.starts_with("ts-") || code == "js-node-fs-constant-import").then_some((
                code,
                finding["path"].as_str().unwrap(),
                finding["line"].as_u64().unwrap(),
                finding["end_line"].as_u64().unwrap(),
            ))
        })
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("js-node-fs-constant-import", "main.ts", 1, 0),
            ("ts-any", "main.ts", 2, 2),
            ("ts-json-parse-unsafe", "main.ts", 2, 2),
            ("ts-console", "main.ts", 3, 3),
            ("ts-debugger", "main.ts", 4, 4),
            ("ts-eval", "main.ts", 5, 5),
            ("ts-inner-html", "main.ts", 6, 6),
            ("ts-floating-promise", "main.ts", 7, 7),
            ("ts-hardcoded-secret", "main.ts", 8, 8),
            ("ts-await-in-loop", "main.ts", 10, 10),
            ("ts-non-null-assertion", "main.ts", 12, 12),
            ("ts-json-parse-unsafe", "main.ts", 13, 13),
            ("ts-localstorage-json", "main.ts", 13, 13),
            ("ts-string-timer-code-execution", "main.ts", 14, 14),
        ]
    );
}

#[test]
fn jsx_inner_html_has_one_owner_with_or_without_the_react_profile() {
    let root = TempDirectory::new("cb-jsx-inner-html");
    root.write(
        "code-buster.toml",
        b"languages = [\"typescript\"]\n[files]\nentry_points = [\"src/view.tsx\"]\n",
    );
    root.write(
        "src/view.tsx",
        br#"import Clean from 'dompurify';
export const safe = <section dangerouslySetInnerHTML={{ __html: Clean.sanitize(input) }} />;
export const raw = <section
  dangerouslySetInnerHTML={{ __html: Clean.sanitize(input) + input }}
/>;
import { useEffect } from 'react';
export function View() {
  useEffect(async () => loadPreview(), []);
  return raw;
}
"#,
    );

    let scan = |arguments: &[&str], expect_react_finding: bool| {
        let output = run_summary(&root.path, arguments);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(output.stderr.is_empty());
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let all_findings = report["findings"].as_array().unwrap();
        assert_eq!(
            all_findings
                .iter()
                .any(|finding| finding["code"] == "react-async-useeffect"),
            expect_react_finding,
        );
        let findings = all_findings
            .iter()
            .filter(|finding| finding["code"].as_str().unwrap().ends_with("inner-html"))
            .collect::<Vec<_>>();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0]["code"], "ts-inner-html");
        assert_eq!(findings[0]["path"], "src/view.tsx");
        assert_eq!(findings[0]["line"], 4);
        assert_eq!(findings[0]["end_line"], 4);
    };

    scan(
        &[
            "--format",
            "json",
            "--only",
            "ts-inner-html",
            "--all-findings",
        ],
        false,
    );
    root.write("package.json", br#"{"dependencies":{"react":"^19.0.0"}}"#);
    scan(&["--format", "json", "--all-findings"], true);
}

#[test]
fn summary_reports_project_wide_typescript_oop_findings() {
    let root = TempDirectory::new("cbr-oop-typescript");
    root.write(
        "first.ts",
        br#"export function createOrder(
  tenant: string,
  region: number,
  active: boolean,
): void {}
class Service {
  update(tenant: string, region: number, active: boolean): void {}
}
"#,
    );
    root.write(
        "second.ts",
        br#"interface Gateway {
  send(tenant: string, region: number, active: boolean): void;
}
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let oop_findings = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter(|finding| {
            finding["code"]
                .as_str()
                .is_some_and(|code| code.starts_with("oop-"))
        })
        .collect::<Vec<_>>();

    assert_eq!(oop_findings.len(), 1);
    assert_eq!(oop_findings[0]["code"], "oop-data-clump");
    assert_eq!(oop_findings[0]["path"], "first.ts");
    assert_eq!(
        oop_findings[0]["related_files"],
        serde_json::json!(["second.ts"])
    );
}

#[test]
fn summary_reports_complete_html_rule_family() {
    let root = TempDirectory::new("cbr-html-rules");
    root.write("code-buster.toml", b"languages = [\"html\"]\n");
    root.write(
        "index.html",
        br#"<html>
<head><script>alert(1)</script></head>
<body onclick="run()">
<button>Save</button><div role="button">Cancel</div>
<a target="_blank">open</a>
<img src="http://example.test/image.png">
<input id="name">
<div id="same"></div>
<span id="same"></span>
<form></form>
</body></html>
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let html_codes = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter_map(|finding| finding["code"].as_str())
        .filter(|code| code.starts_with("html-"))
        .collect::<std::collections::BTreeSet<_>>();

    assert_eq!(
        html_codes,
        std::collections::BTreeSet::from([
            "html-blank-no-rel",
            "html-duplicate-id",
            "html-form-method",
            "html-http-resource",
            "html-img-alt",
            "html-inline-event",
            "html-inline-script",
            "html-input-label",
            "html-missing-lang",
            "html-missing-title",
            "html-missing-viewport",
            "html-parallel-control-pattern",
        ])
    );
}

#[test]
fn summary_reports_complete_css_rule_family() {
    let root = TempDirectory::new("cbr-css-rules");
    root.write("code-buster.toml", b"languages = [\"css\"]\n");
    root.write(
        "hazards.css",
        br#"* .a .b .c .d > span {
  color: red;
  color: blue !important;
  font-size: 12px;
  z-index: 9999;
  animation: pulse 1s;
  -webkit-transform: scale(1);
}
"#,
    );
    root.write(
        "primary.css",
        b".primary { color: #fff; background: #369; padding: 12px 24px; border-radius: 6px; }\n",
    );
    root.write(
        "confirm.css",
        b".confirm { border-radius: 6px; padding: 12px 24px; background: #369; color: #ffffff; }\n",
    );
    root.write(
        "tokens.css",
        b":root { --color-primary: #123456; }\n.card { color: #123456; }\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let css_codes = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter_map(|finding| finding["code"].as_str())
        .filter(|code| code.starts_with("css-"))
        .collect::<std::collections::BTreeSet<_>>();

    assert_eq!(
        css_codes,
        std::collections::BTreeSet::from([
            "css-animation-no-reduced-motion",
            "css-design-token-drift",
            "css-duplicate-declaration-set",
            "css-duplicate-property",
            "css-fixed-font-px",
            "css-high-z-index",
            "css-important",
            "css-selector-depth",
            "css-universal-selector",
            "css-vendor-prefix-only",
        ])
    );
}

#[test]
fn summary_reports_complete_svelte_rule_family() {
    let root = TempDirectory::new("cbr-svelte-rules");
    root.write("code-buster.toml", b"languages = [\"html\"]\n");
    root.write("package.json", br#"{"dependencies":{"svelte":"^5.0.0"}}"#);
    root.write(
        "src/Panel.svelte",
        br#"<script module>
  const width = window.innerWidth;
</script>
<script lang="ts">
  import { onMount } from 'svelte';
  import { flip } from 'svelte/animate';
  let content = $state('');
  onMount(async () => {
    window.addEventListener('resize', resize);
    setInterval(refresh, 1000);
    await refresh();
    return () => refresh();
  });
</script>
{#each rows as row}
  <div animate:flip>{row.name}</div>
{/each}
<section>{@html content}</section>
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let svelte_codes = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter_map(|finding| finding["code"].as_str())
        .filter(|code| code.starts_with("svelte-"))
        .collect::<std::collections::BTreeSet<_>>();

    assert_eq!(
        svelte_codes,
        std::collections::BTreeSet::from([
            "svelte-animate-unkeyed-each",
            "svelte-async-onmount-cleanup",
            "svelte-dynamic-html",
            "svelte-global-listener-without-cleanup",
            "svelte-interval-without-cleanup",
            "svelte-module-browser-global",
        ])
    );
}

#[test]
fn interval_cleanup_is_bound_to_the_framework_effect_and_timer_handle() {
    let root = TempDirectory::new("cb-interval-cleanup");
    root.write(
        "package.json",
        br#"{"dependencies":{"react":"^19.0.0","svelte":"^5.0.0"}}"#,
    );
    root.write(
        "src/Effects.tsx",
        br#"import React, { useEffect as effect } from 'react';
effect(() => {
    const timer = window.setInterval(tick, 1000);
    return () => clearInterval(previous);
}, []);
React.useEffect(() => {
    const timer = window.setInterval(
        tick,
        1000,
    );
    return () => { window.clearInterval(timer); };
}, []);
effect(() => {
    const timer = window.setInterval(tick, 1000);
    return () => cleanupWithHelper(timer);
}, []);
React.useEffect(() => {
    window.setInterval(tick, 1000);
}, []);
effect(() => {
    const example = "window.setInterval(tick, 1000)";
    return () => record(example);
}, []);
"#,
    );
    root.write(
        "src/Shadowed.tsx",
        br#"import { useEffect as effect } from 'react';
function local(effect: EffectRunner) {
    effect(() => { window.setInterval(tick, 1000); });
}
"#,
    );
    root.write(
        "src/CustomTimers.tsx",
        br#"import * as R from 'react';
function local(window: FakeTimers) {
    R.useEffect(() => { window.setInterval(tick, 1000); });
}
"#,
    );
    root.write(
        "src/Counters.svelte",
        br#"<script>
import { onMount as mount } from 'svelte';
mount(() => {
    const interval = setInterval(tick, 1000);
    return () => clearInterval(other);
});
$effect(() => {
    const interval = setInterval(tick, 1000);
    return () => clearInterval(interval);
});
</script>
<div>Counter</div>
"#,
    );

    let scan = |rule: &str, advisory: bool| {
        let mut args = vec!["--only", rule, "--format", "json", "--no-cache"];
        if advisory {
            args.push("--advisory");
        }
        let output = run_summary(&root.path, &args);
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let react = scan("react-interval-without-cleanup", true);
    assert_eq!(react["actionableFindingCount"], 0);
    let react_lines = react["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            assert_eq!(finding["path"], "src/Effects.tsx");
            assert_eq!(finding["mode"], "count");
            finding["line"].as_u64().unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(react_lines, [3, 18]);
    assert_eq!(
        scan("react-interval-without-cleanup", false)["detailedFindingCount"],
        0
    );
    let svelte = scan("svelte-interval-without-cleanup", false);
    let findings = svelte["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["path"], "src/Counters.svelte");
    assert_eq!(findings[0]["line"], 4);
}

#[test]
fn summary_reports_complete_pixijs_rule_family() {
    let root = TempDirectory::new("cbr-pixijs-rules");
    root.write("code-buster.toml", b"languages = [\"typescript\"]\n");
    root.write("package.json", br#"{"dependencies":{"pixi.js":"^8.0.0"}}"#);
    root.write(
        "src/game.ts",
        br#"import { Application, Graphics, Text } from 'pixi.js';
const app = new Application();
app.init({ background: '#000' });
button.interactive = true;
world.cacheAsBitmap = true;
function update() {}
app.ticker.add(update);
app.ticker.add((delta) => {
  player.x += delta;
  const graphics = new Graphics();
  const label = new Text({ text: 'score' });
  stage.addChild(graphics, label);
});
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let pixijs_codes = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter_map(|finding| finding["code"].as_str())
        .filter(|code| code.starts_with("pixijs-"))
        .collect::<std::collections::BTreeSet<_>>();

    assert_eq!(
        pixijs_codes,
        std::collections::BTreeSet::from([
            "pixijs-frame-loop-allocation",
            "pixijs-ticker-listener-without-removal",
            "pixijs-v8-cache-as-bitmap",
            "pixijs-v8-legacy-interactive",
            "pixijs-v8-numeric-ticker-delta",
            "pixijs-v8-unawaited-application-init",
        ])
    );
}

#[test]
fn jsx_html_cache_tracks_changes_to_imported_sanitizers() {
    let root = TempDirectory::new("cb-html-wrapper");
    let cache = TempDirectory::new("cb-html-wrapper-cache");
    root.write("src/view.tsx", b"import { format as display } from './public';\nexport const View = () => <div dangerouslySetInnerHTML={{__html: display(raw)}} />;");
    root.write("src/public.ts", b"export { render as format } from './render';");
    let scan = || {
        let output = run_summary(
            &root.path,
            &["--format", "json", "--verbose", "--cache-dir", cache.path.to_str().unwrap()],
        );
        assert!(output.status.success());
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    for (binding, export) in [("{ format }", "const format ="), ("format", "default")] {
        let renderer = format!(
            "import {binding} from './format';\nexport function render(raw: string) {{ return format(raw); }}"
        );
        root.write("src/render.ts", renderer.as_bytes());
        let helper = format!(
            "import D from 'dompurify';\nexport {export} (raw: string) => D.sanitize(raw)"
        );
        root.write("src/format.ts", format!("{helper};").as_bytes());
        let first = scan();
        assert!(first["findings"].as_array().unwrap().iter().all(|f| f["code"] != "ts-inner-html"));
        assert_eq!(scan()["manifest"]["cache"]["findingsHit"], true);

        root.write("src/format.ts", format!("{helper} || raw;").as_bytes());
        let changed = scan();
        assert_eq!(changed["manifest"]["cache"]["findingsHit"], false);
        assert!(changed["findings"].as_array().unwrap().iter().any(|f|
            f["code"] == "ts-inner-html" && f["path"] == "src/view.tsx" && f["line"] == 2
        ));
    }
}

#[test]
fn model_output_cache_tracks_provider_edits() {
    let root = TempDirectory::new("cb-model-return");
    let cache = TempDirectory::new("cb-model-cache");
    root.write("run.py", b"from provider import make\ncommand = make()\nos.system(command)");
    for (result, expected) in [("'status'", false), ("llm.generate()", true), ("'status'", false)] {
        let source = format!("def make():\n    return {result}\n");
        root.write("provider.py", source.as_bytes());
        let output = run_summary(
            &root.path,
            &["--format", "json", "--verbose", "--cache-dir", cache.path.to_str().unwrap()],
        );
        assert!(output.status.success());
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["findings"].as_array().unwrap().iter().any(|f|
            f["code"] == "ai-model-output-to-execution" && f["path"] == "run.py" && f["line"] == 2
        ), expected, "{report}");
    }
}
