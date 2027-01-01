use super::{BTreeMap, SourceAnalysisContext, analyze};

fn sinks(helper: &str, component: &str) -> Vec<usize> {
    let sources = BTreeMap::from([
        ("src/html/index.ts".to_owned(), helper.to_owned()),
        ("src/views/view.tsx".to_owned(), component.to_owned()),
    ]);
    analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|f| f.code == "ts-inner-html")
        .map(|f| {
            assert_eq!(f.path, "src/views/view.tsx");
            assert_eq!(f.confidence, "medium");
            f.line
        })
        .collect()
}

const CLEAN: &str = "import Purify from 'dompurify';\nexport function render(raw: string): string {\n  return Purify.sanitize(raw);\n}";
const VIEW: &str = "import { render as clean } from '../html';\nconst view = <p dangerouslySetInnerHTML={{ __html: clean(input) }} />;";

#[test]
fn follows_whole_sanitizer_results_through_helpers_and_relative_imports() {
    assert!(sinks(CLEAN, VIEW).is_empty());
    assert!(sinks(CLEAN, &VIEW.replace("../html", "../html/index.ts")).is_empty());
    let local = r#"import D from "dompurify";
function sanitize(text) { return D.sanitize(text, { USE_PROFILES: { html: true } }); }
const html = sanitize(input);
const a = <p dangerouslySetInnerHTML={{__html: html}} />;
const b = <p dangerouslySetInnerHTML={{__html: sanitize(data)}} />;
const c = <p dangerouslySetInnerHTML={{__html: sanitize(data) + raw}} />;
const d = <p dangerouslySetInnerHTML={{__html: raw}} />;"#;
    assert_eq!(sinks("", local), [6, 7]);
}

#[test]
fn requires_runtime_bindings_and_complete_synchronous_returns() {
    for helper in [
        CLEAN.replace("dompurify", "./dompurify"),
        CLEAN.replace("import", "// import"),
        CLEAN.replace("export ", ""),
        CLEAN.replace("function", "async function"),
        CLEAN.replace("return Purify", "if (raw) return raw; return Purify"),
        CLEAN.replace("sanitize(raw)", "sanitize(raw) + raw"),
        CLEAN.replace("return Purify", "return fake"),
        CLEAN.replace(
            "export function",
            "Purify.sanitize = fake;\nexport function",
        ),
        CLEAN.replace("export function", "render = fake;\nexport function"),
        CLEAN.replace("render(raw: string)", "render(Purify)"),
        CLEAN.replace("export function", "const example = `export function") + "\u{60};",
    ] {
        assert_eq!(sinks(&helper, VIEW), [2], "{helper}");
    }
    for view in [
        VIEW.replace("import ", "import type "),
        VIEW.replace("import ", "// import "),
        VIEW.replace("../html", "../other"),
        VIEW.replace("render as", "other as"),
        VIEW.replace("const view", "clean = fake; const view"),
        VIEW.replace("const view =", "const view = (clean) =>"),
        VIEW.replace("clean(input)", "clean(input) || input"),
        VIEW.replace("clean(input)", "clean(input).concat(raw)"),
    ] {
        assert_eq!(sinks(CLEAN, &view), [2], "{view}");
    }
}

#[test]
fn tracks_memoized_sanitizer_results_only_in_their_scope() {
    let view = r#"import D from 'dompurify'
import { useState, useMemo as memo } from 'react'
function View({raw, kind}) {
  const clean = memo(
    () => (kind === 'svg' ? D.sanitize(raw, {USE_PROFILES: {svg: true}}) : ''),
    [raw, kind]
  )
  if (!clean.trim()) return null
  return <div dangerouslySetInnerHTML={{__html: clean}} />
}
const other = <p dangerouslySetInnerHTML={{__html: clean}} />"#;
    assert_eq!(sinks("", view), [11]);
    assert_eq!(
        sinks(
            "",
            &view.replace("(kind === 'svg' ? ", "").replace(" : '')", "")
        ),
        [11]
    );
    for variant in [
        view.replace("'react'", "'mock'"),
        view.replace("kind})", "kind}, memo)"),
        view.replace(" : ''", " : raw"),
        view.replace("D.sanitize", "other.sanitize"),
        view.replace("const clean", "let clean"),
        view.replace("if (!clean", "clean = raw; if (!clean"),
        view.replace("return <div", "return (clean) => <div"),
        view.replace("  )\n", "  ) + raw\n"),
        view.replace("() =>", "async () =>"),
    ] {
        assert_eq!(sinks("", &variant), [9, 11], "{variant}");
    }
}

#[test]
fn verifies_arrow_exports_and_rejects_rebinding_and_partial_results() {
    let helper =
        "import D from 'dompurify';\nexport const render = (text: string) => D.sanitize(text);";
    assert!(sinks(helper, VIEW).is_empty());
    assert!(sinks(&helper.replace("(text: string)", "text"), VIEW).is_empty());
    for tail in [
        " || text;",
        "\n + text;",
        ".concat(text);",
        " ? text : '';",
        "\nas string || text;",
    ] {
        let bypass = format!("{}{tail}", helper.trim_end_matches(';'));
        assert_eq!(sinks(&bypass, VIEW), [2], "{tail}");
    }
    let shadow = VIEW.replace(
        "const view =",
        "function wrapper() { function clean(x) { return x; } return",
    ) + " }";
    assert_eq!(sinks(CLEAN, &shadow), [2]);
    let conflict = BTreeMap::from([
        ("src/html/index.ts".to_owned(), CLEAN.to_owned()),
        (
            "src/html.ts".to_owned(),
            "export function render(x) { return x; }".to_owned(),
        ),
        ("src/views/view.tsx".to_owned(), VIEW.to_owned()),
    ]);
    assert!(
        analyze(&SourceAnalysisContext::unchanged(&conflict))
            .iter()
            .any(|f| f.code == "ts-inner-html")
    );
}

fn chain(barrel: &str, middle: &str, view: &str) -> Vec<usize> {
    let sources = BTreeMap::from([
        ("lib/source.ts".to_owned(), CLEAN.to_owned()),
        ("lib/index.ts".to_owned(), barrel.to_owned()),
        ("src/format.ts".to_owned(), middle.to_owned()),
        ("src/page.tsx".to_owned(), view.to_owned()),
    ]);
    analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|f| f.code == "ts-inner-html")
        .map(|f| f.line)
        .collect()
}

const BARREL: &str = "export { render as filter } from './source';";
const MIDDLE: &str = r#"import { filter as scrub } from '../lib';
const convert = (s: string) => scrub(s);
function display(text: string) { return convert(text); }
export { display as html };"#;
const PAGE: &str = r#"import { html as clean } from './format';
const helper = raw => clean(raw);
const safe = <div dangerouslySetInnerHTML={{__html: helper(input)}} />;
const mixed = <div dangerouslySetInnerHTML={{__html: helper(input) || input}} />;"#;

#[test]
fn follows_only_complete_returns_across_named_and_local_exports() {
    assert_eq!(chain(BARREL, MIDDLE, PAGE), [4]);
    let forwarded = "import {render as strip} from './source';\nexport {strip as filter};";
    assert_eq!(chain(forwarded, MIDDLE, PAGE), [4]);
    let star = "/* public API */ export * from './source';";
    let middle = MIDDLE.replace("filter as", "render as");
    assert_eq!(chain(star, &middle, PAGE), [4]);
    let inline = format!(
        "{CLEAN}\nconst convert = s => render(s);\nfunction show(text) {{ return convert(text); }}\nconst a = <p dangerouslySetInnerHTML={{{{__html:show(raw)}}}} />;"
    );
    assert!(sinks("", &inline).is_empty());
}

#[test]
fn unresolved_reexports_cycles_and_tainted_helpers_preserve_the_sink() {
    for barrel in [
        "export {render as filter} from './missing';",
        "export {render as filter} from '../../lib/source';",
        "export {filter} from './index';",
        "export { html as filter } from '../src/format';",
        "export type {render as filter} from './source';",
        "export {type render as filter} from './source';",
        "export {render as filter} from './source';\nexport {raw as filter} from './other';",
        "export * as filter from './source';",
        "// export {render as filter} from './source';",
        "const s = `export {render as filter} from './source';`;",
    ] {
        assert_eq!(chain(barrel, MIDDLE, PAGE), [3, 4], "{barrel}");
    }
    for middle in [
        MIDDLE.replace("scrub(s)", "scrub(s) + s"),
        MIDDLE.replace("scrub(s)", "scrub(s) || s"),
        MIDDLE.replace("scrub(s)", "display(s)"),
        MIDDLE.replace(
            "return convert(text)",
            "return convert(text).replace('a', text)",
        ),
        MIDDLE.replace("function display", "async function display"),
        MIDDLE.replace("const convert", "scrub = fake;\nconst convert"),
        MIDDLE.replace("(s: string) => scrub(s)", "scrub => scrub(input)"),
        MIDDLE.replace("as html", "as other"),
    ] {
        assert_eq!(chain(BARREL, &middle, PAGE), [3, 4], "{middle}");
    }
    let middle = MIDDLE.replace("filter as", "render as");
    for barrel in [
        "export * from './source'; export * from './other';",
        "export * from './source'; export const render = raw => raw;",
    ] {
        assert_eq!(chain(barrel, &middle, PAGE), [3, 4]);
    }
}

#[test]
fn long_forwarding_chains_end_at_the_actual_sanitizer_or_cycle() {
    let mut sources = BTreeMap::from([
        ("view.jsx".to_owned(), "import {render} from './step0';\nconst page = <p dangerouslySetInnerHTML={{__html: render(raw)}} />;".to_owned()),
        ("step128.ts".to_owned(), CLEAN.to_owned()),
    ]);
    for n in 0..128 {
        sources.insert(
            format!("step{n}.ts"),
            format!("export {{ render }} from './step{}';", n + 1),
        );
    }
    let warnings = |files: &BTreeMap<String, String>| {
        analyze(&SourceAnalysisContext::unchanged(files))
            .into_iter()
            .filter(|f| f.code == "ts-inner-html")
            .count()
    };
    assert_eq!(warnings(&sources), 0);
    sources.insert(
        "step127.ts".to_owned(),
        "export {render} from './step0';".to_owned(),
    );
    assert_eq!(warnings(&sources), 1);
}

#[test]
fn constants_are_resolved_at_each_sink_even_with_reused_names() {
    let view = r#"import D from 'dompurify';
function first(raw) {
  const html = D.sanitize(raw);
  return <p dangerouslySetInnerHTML={{__html: html}} />;
}
function second(raw) {
  const html = raw;
  return <p dangerouslySetInnerHTML={{__html: html}} />;
}
function third(raw) {
  const html = D.sanitize(raw);
  return <p dangerouslySetInnerHTML={{__html: html}} />;
}
const outside = <p dangerouslySetInnerHTML={{__html: html}} />;"#;
    assert_eq!(sinks("", view), [8, 14]);
}

#[test]
fn follows_default_sanitizer_exports_without_inventing_named_exports() {
    let view = VIEW.replace("{ render as clean }", "clean");
    for helper in [
        CLEAN.replace("export function", "export default function"),
        CLEAN.replace("export function render", "export default function"),
        format!("{}\nexport default render;", CLEAN.replace("export ", "")),
        "import D from 'dompurify';\nexport default (text: string) => D.sanitize(text);".to_owned(),
    ] {
        assert!(sinks(&helper, &view).is_empty(), "{helper}");
        assert_eq!(sinks(&helper, VIEW), [2], "{helper}");
        assert_eq!(
            sinks(
                &helper,
                &view.replace("clean(input)", "clean(input) || input")
            ),
            [2]
        );
        assert_eq!(
            sinks(&helper, &view.replace("import clean", "import type clean")),
            [2]
        );
        assert_eq!(
            sinks(
                &helper,
                &view.replace("const view =", "const view = (clean) =>")
            ),
            [2]
        );
    }
}

#[test]
fn follows_default_imports_across_reexports_and_checks_the_final_return() {
    let barrel = "export { render as default } from './source';";
    let middle = "import scrub, { other } from '../lib';\nexport default function display(raw) { return scrub(raw); }";
    let page = PAGE.replace("{ html as clean }", "clean");
    assert_eq!(chain(barrel, middle, &page), [4]);
    for changed in [
        middle.replace("return scrub(raw)", "return scrub(raw) + raw"),
        middle.replace("return scrub(raw)", "return raw"),
        middle.replace("export default function", "export default async function"),
        middle.replace("export default", "scrub = other;\nexport default"),
    ] {
        assert_eq!(chain(barrel, &changed, &page), [3, 4], "{changed}");
    }
    for unresolved in [
        "export * from './source';",
        "export { default } from '../src/format';",
        "export { render as default } from './source';\nexport default other;",
    ] {
        assert_eq!(chain(unresolved, middle, &page), [3, 4]);
    }
}

#[test]
fn accepts_only_complete_in_scope_literal_constants_in_jsx() {
    let literal = "const markup = \n  `<p>\n   déjà vu\n  </p>`";
    let view = "export default function View() {\nreturn <p dangerouslySetInnerHTML={{__html: markup}} />;\n}";
    assert!(sinks("", &format!("{literal}\n{view}")).is_empty());
    assert!(sinks("", &format!("const markup = 'ok';\n{view}")).is_empty());
    for candidate in [
        literal.replace("déjà vu", "${raw}"),
        literal.replace("const", "let"),
        format!("{literal} + raw;"),
        format!("{literal};\nmarkup = raw;"),
        format!("function other() {{\n{literal};\n}}"),
    ] {
        assert_eq!(
            sinks("", &format!("{candidate}\n{view}")).len(),
            1,
            "{candidate}"
        );
    }
    assert_eq!(
        sinks(
            "",
            &format!("{literal}\n{}", view.replace("View()", "View(markup)"))
        )
        .len(),
        1
    );
}

#[test]
fn jsx_prose_cannot_declare_a_fixed_value() {
    let source = r#"const example = <pre>
const markup = "example";
</pre>;
const page = <div dangerouslySetInnerHTML={{__html: markup}} />;"#;
    assert_eq!(sinks("", source), [4]);
}
