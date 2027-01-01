mod sanitizers;

use super::super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::BTreeMap;

#[test]
fn parses_multiline_inner_html_expressions_to_their_boundary() {
    let sources = BTreeMap::from([(
        "src/render.ts".to_owned(),
        "safe.innerHTML =\n\
enabled ? '<b>yes</b>' : '<i>no</i>';\n\
grouped.innerHTML = (\n\
  ({ show: items[0] }).show ? ('<b>;yes</b>') : '<i>no</i>'\n\
);\n\
unsafe.innerHTML =\n\
enabled ? render(user) : '<i>no</i>';\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "ts-inner-html")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [6]
    );
}

#[test]
fn accepts_static_html_templates_interpolating_imported_bindings() {
    let sources = BTreeMap::from([(
        "src/render.ts".to_owned(),
        "import logo from './logo.svg'\n\
import icon from './icon.svg'\n\
import userInput from './runtime.js'\n\
safe.innerHTML = `<img src=\"${logo}\"><img src=\"${icon}\">`;\n\
unsafe.innerHTML = `<p>${userInput}</p>`;\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "ts-inner-html")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [5]
    );
}

#[test]
fn accepts_static_html_templates_interpolating_local_string_constants() {
    let sources = BTreeMap::from([(
        "src/render.ts".to_owned(),
        "const label = 'Theme';\n\
             const icon = \"theme.svg\";\n\
             safe.innerHTML = `<button title=\"${label}\"><img src=\"${icon}\"></button>`;\n\
             unsafe.innerHTML = `<p>${userInput}</p>`;\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "ts-inner-html")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [4]
    );
}

#[test]
fn jsx_inner_html_bounds_multiline_calls_and_independent_sinks() {
    let path = "src/render.tsx";
    let source = r#"import { default as Clean } from 'dompurify';
const fixed = <section dangerouslySetInnerHTML={{ '__html': '<b>' + 'Fixed</b>', }} />;
const sanitized = (
  <Card data-label="Preview" dangerouslySetInnerHTML
    = {{ __html: (Clean . sanitize(
      render({ value: input }), { USE_PROFILES: { html: true } }
    )), }}
  />
);
const dynamic = <section
  dangerouslySetInnerHTML={
    { __html: render({ content: input }) }
  }
/>;
const mixed = <><b dangerouslySetInnerHTML={{__html: Clean.sanitize(input)}} /><i dangerouslySetInnerHTML={{__html: Clean.sanitize(input) + input}} /></>; element.innerHTML = input;
const preview = <p>Preview</p>; element.innerHTML='<b>Fixed</b>'; element.innerHTML = input;
"#;
    let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .iter()
            .filter(|finding| finding.code == "ts-inner-html")
            .map(|finding| (
                finding.path.as_str(),
                finding.line,
                finding.end_line,
                finding.confidence.as_str(),
            ))
            .collect::<Vec<_>>(),
        [
            (path, 11, 13, "medium"),
            (path, 15, 15, "medium"),
            (path, 15, 15, "medium"),
            (path, 16, 16, "medium"),
        ]
    );
}

#[test]
fn jsx_inner_html_requires_canonical_unshadowed_sanitizer_evidence() {
    for (prefix, payload) in [
        (
            "// import DOMPurify from 'dompurify';",
            "DOMPurify.sanitize(input)",
        ),
        (
            "import DOMPurify from './purifier';",
            "DOMPurify.sanitize(input)",
        ),
        (
            "import type DOMPurify from 'dompurify';",
            "DOMPurify.sanitize(input)",
        ),
        (
            "const example = `import DOMPurify from 'dompurify';`;",
            "DOMPurify.sanitize(input)",
        ),
        (
            "const example = <>import DOMPurify from 'dompurify';</>;",
            "DOMPurify.sanitize(input)",
        ),
        ("", "sanitizeHtml(input)"),
        ("", "trustedHtml"),
        ("", "policy.createHTML('<p>Preview</p>')"),
        (
            "import Clean from 'dompurify';\nClean.sanitize = replace;",
            "Clean.sanitize(input)",
        ),
        (
            "import Clean from 'dompurify';",
            "Clean.sanitize(input).concat(input)",
        ),
        (
            "import Clean from 'dompurify';",
            "Clean.sanitize(input) || input",
        ),
        (
            "import Clean from 'dompurify';",
            "Clean.sanitize(input) + ` (extra)`",
        ),
    ] {
        let source = format!(
            "{prefix}\nconst view = <section dangerouslySetInnerHTML={{{{__html: {payload}}}}} />;"
        );
        let expected_line = prefix.lines().count().max(1) + 1;
        let sources = BTreeMap::from([("src/preview.jsx".to_owned(), source)]);
        let context = SourceAnalysisContext::unchanged(&sources);
        assert_eq!(
            analyze(&context)
                .iter()
                .filter(|finding| finding.code == "ts-inner-html")
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            [expected_line],
            "{prefix}: {payload}",
        );
    }
    let source = r#"import Clean from 'dompurify';
function View({ sanitizer: Clean, input }: Props) {
    return <section dangerouslySetInnerHTML={{ __html: Clean.sanitize(input) }} />;
}
"#;
    let sources = BTreeMap::from([("src/view.tsx".to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .iter()
            .filter(|finding| finding.code == "ts-inner-html")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [3]
    );
}

#[test]
fn jsx_inner_html_ignores_non_attributes_and_lexical_examples() {
    let source = r#"// <div dangerouslySetInnerHTML={{ __html: input }} />
const string = "<div dangerouslySetInnerHTML={{ __html: input }} />";
const template = `<div dangerouslySetInnerHTML={{ __html: input }} />`;
const pattern = /<div dangerouslySetInnerHTML=[{][{] __html: input [}][}] \/>/;
const data = { dangerouslySetInnerHTML: { __html: input } };
const label = <span>dangerouslySetInnerHTML is a prop</span>;
const view = <Card data-dangerouslySetInnerHTML={input} title="<div dangerouslySetInnerHTML='example' />" />;
const fixed = <Card dangerouslySetInnerHTML={{ __html: enabled ? `Preview` : "Hidden" }} />;
const empty = <Card dangerouslySetInnerHTML={null} />;
const raw = <Card dangerouslySetInnerHTML={data} />;
"#;
    let sources = BTreeMap::from([("src/view.jsx".to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .iter()
            .filter(|finding| finding.code == "ts-inner-html")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [10]
    );
}

#[test]
fn reports_dynamic_child_process_shell_commands() {
    let sources = BTreeMap::from([(
        "src/commands.ts".to_owned(),
        "import { exec, spawn as run } from 'node:child_process';\n\
exec(`git show ${revision}`);\n\
exec('git status');\n\
run('convert', [input], { shell: true });\n\
run('convert', ['input.png'], { shell: true });\n\
const child = require('child_process');\n\
child.exec(command);\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "js-child-process-shell-interpolation")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [2, 4, 7]
    );
}

#[test]
fn accepts_non_shell_child_process_calls_and_unrelated_functions() {
    let sources = BTreeMap::from([
        (
            "src/safe.ts".to_owned(),
            "import { exec, execFile, spawn } from 'child_process';\n\
const staticCommand = 'git status';\n\
const OUTPUT_DIRECTORY = 'tmp/emfile-check';\n\
const CONFIG_DIRECTORY = 'tests/fixtures/emfile';\n\
exec('git ' + 'status');\n\
exec(staticCommand);\n\
exec(`node bin/eslint.js ${OUTPUT_DIRECTORY} -c ${CONFIG_DIRECTORY}/eslint.config.js --fix`);\n\
execFile('git', ['show', revision]);\n\
spawn(command, args);\n\
spawn('git', ['show'], { shell: false });\n\
function inspectDrive(drive: string) {\n\
  if (!/^[a-z]:$/i.test(drive)) { throw new Error('invalid drive') }\n\
  exec(`powershell ${drive.replace(':', '')}`);\n\
}\n\
// exec(command);\n\
const sample = 'exec(command)';\n"
                .to_owned(),
        ),
        (
            "src/unrelated.ts".to_owned(),
            "function exec(command: string) { return command; }\nexec(command);\n".to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert!(
        analyze(&context)
            .iter()
            .all(|finding| finding.code != "js-child-process-shell-interpolation")
    );
}

#[test]
fn reports_node_tls_weak_crypto_and_path_traversal_while_allowing_sanitized_jsx_html() {
    let sources = BTreeMap::from([(
        "src/server.tsx".to_owned(),
        r#"import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import DOMPurify from "dompurify";
export function handle(req: any, rawHtml: string) {
  const agent = new https.Agent({ rejectUnauthorized: false });
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  const signature = crypto.createHash("md5").update(req.body).digest("hex");
  const etag = crypto.createHash("md5").update("v1").digest("hex");
  const content = fs.readFileSync(path.join("/srv/files", req.query.file), "utf8");
  return (
    <div>
      <section dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(rawHtml) }} />
      <section dangerouslySetInnerHTML={{ __html: rawHtml }} />
    </div>
  );
}
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let mut selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "js-insecure-tls" | "js-weak-crypto" | "js-path-traversal" | "ts-inner-html"
            )
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    selected.sort_by_key(|(_, line)| *line);

    assert_eq!(
        selected,
        vec![
            ("js-insecure-tls".to_owned(), 7),
            ("js-insecure-tls".to_owned(), 8),
            ("js-weak-crypto".to_owned(), 9),
            ("js-path-traversal".to_owned(), 11),
            ("ts-inner-html".to_owned(), 15),
        ]
    );
}

#[test]
fn jsx_html_after_unicode_requires_a_static_field_in_every_mapped_record() {
    let source = r#"const title = "Café 👋";
const rows = [
  { title: "One", html: "<b>第一</b>", link: { href: "/one" } },
  { title: "Two", html: "Two", link: { href: "/two" } },
];
const view = <section>{rows.map((row) => (
  <article key={row.title}>
    <p dangerouslySetInnerHTML={{ __html: row.html }} />
    <a href={row.link.href}>{row.title}</a>
  </article>
))}</section>;
const external = <p dangerouslySetInnerHTML={{ __html: input }} />;"#;
    let lines = |text: String| {
        let sources = BTreeMap::from([("src/list.tsx".to_owned(), text)]);
        analyze(&SourceAnalysisContext::unchanged(&sources))
            .into_iter()
            .filter(|f| f.code == "ts-inner-html")
            .map(|f| f.line)
            .collect::<Vec<_>>()
    };
    assert_eq!(lines(source.to_owned()), [12]);
    for variant in [
        source.replace("html: \"Two\"", "html: input"),
        source.replace("html: \"Two\"", "html: `${input}`"),
        source.replace("html: \"Two\"", "other: \"Two\""),
        source.replace("html: \"Two\"", "html: \"Two\", ...extra"),
        source.replace("html: \"Two\"", "html: \"Two\", html: input"),
        source.replace("const view", "rows.push(extra); const view"),
        source.replace("const view", "mutate(rows); const view"),
        source
            .replace("const view", "} const view")
            .replace("const rows", "{ const rows"),
        source.replace("{rows.map", "{other.rows.map"),
        source.replace("{row.title}", "{mutate(row)}"),
        source.replace("{row.title}", "{row.html = input}"),
        source.replace("row.html", "other.html"),
        source.replace("rows.map((row)", "rows.map((other)"),
    ] {
        assert_eq!(lines(variant.clone()), [8, 12], "{variant}");
    }
}

fn secret_lines(path: &str, source: &str) -> Vec<usize> {
    let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
    analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|finding| finding.code == "ts-hardcoded-secret")
        .map(|finding| finding.line)
        .collect()
}

#[test]
fn secret_check_distinguishes_format_selectors_from_credentials() {
    let source = r#"function display(short: boolean) {
  let token: TimeFormatToken;
  if (short) {
    token = "compact";
  } else {
    token = "longForm";
  }
  return locale.formatTime(token, value);
}"#;
    assert!(secret_lines("display.ts", source).is_empty());
    assert_eq!(
        secret_lines("display.ts", &source.replace("compact", "secret-1234")),
        [4]
    );
    for changed in [
        source.replace("return locale", "log(`value: ${token}`); return locale"),
        source.replace("TimeFormatToken", "AccessToken"),
        source.replace("formatTime", "authorize"),
        source.replace("return locale", "login(token); return locale"),
        source
            .replace("return locale", "return 'locale")
            .replace("value);", "value)';"),
        source.replace("token =", "auth.token ="),
        source.replace(
            "let token: TimeFormatToken;",
            "// let token: TimeFormatToken;",
        ),
    ] {
        assert_eq!(secret_lines("display.ts", &changed), [4, 6], "{changed}");
    }
    assert_eq!(
        secret_lines(
            "login.js",
            "const token = 'compact';\nconst password = 'admin123';"
        ),
        [1, 2]
    );
}

#[test]
fn secret_check_requires_an_executable_assignment_in_nested_templates() {
    let source = r#"const content = `<section${
    enabled ? ` nonce="${dynamic}"` : ''
  }></section>`;
const nonce = "fixed-value";
settings.apiKey = `constant-value`;
const tag = `<a ${flag ? ` token="${id}"` : ''}>`;
const password = 'admin123';"#;
    for path in ["view.ts", "view.js"] {
        assert_eq!(secret_lines(path, source), [4, 5, 7], "{path}");
    }
}
