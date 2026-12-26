use super::json_advice;

fn reader(check: &str) -> String {
    format!(
        r#"const label = `préférences`;
function read() {{
  try {{
    const value = JSON.parse(
      window.localStorage.getItem('選択') ?? 'null'
    );
    {check}
  }} catch {{ return null; }}
}}"#
    )
}

#[test]
fn accepts_immediate_checks_on_the_returned_data() {
    for check in [
        "return typeof value === 'string' ? value : null;",
        "if (typeof value !== 'string') return null\nreturn value",
        "if (typeof value !== \"number\") return undefined; return value;",
        "return Array.isArray(value) && value.every(item => typeof item === 'boolean') ? value : [];",
        "return Array.isArray(value) &&\n value.every((item) => typeof item === 'string')\n ? value : null;",
        "return typeof value === 'object' && value !== null && !Array.isArray(value) && typeof value.name === 'string' ? value.name : null;",
        "return value !== null && typeof value === 'object' && !Array.isArray(value) &&\n typeof value.name === 'string' && typeof value.id === 'number'\n ? { name: value.name, id: value.id } : null;",
    ] {
        let source = reader(check);
        for text in [source.clone(), source.replace('\n', "\r\n")] {
            assert!(json_advice(&text).is_empty(), "{text}");
        }
    }
}

#[test]
fn retains_advice_for_partial_or_misdirected_guards() {
    for check in [
        "return typeof value==='object' && other!==null && !Array.isArray(value) && typeof value.id === 'number' ? value.id : null;",
        "return typeof other === 'string' ? value : null;",
        "return typeof value === 'object' ? value : null;",
        "return typeof value === 'string' ? value : value;",
        "return typeof value === 'string' || ok ? value : null;",
        "return Array.isArray(value) ? value : [];",
        "return Array.isArray(value) && other.every(x => typeof x === 'string') ? value : [];",
        "return Array.isArray(value) && value.every(x => typeof other === 'string') ? value : [];",
        "return Array.isArray(value) && value.every(async x => typeof x === 'string') ? value : [];",
        "return typeof value === 'object' && value !== null && !Array.isArray(value) && typeof value.id === 'number' ? value : null;",
        "return typeof value === 'object' && value !== null && !Array.isArray(value) && typeof value.id === 'number' ? {id: value.id, name: value.name} : null;",
        "return typeof value === 'object' && typeof value.id === 'number' ? value.id : null;",
        "return value && Array.isArray(value.ids) ? value : undefined;",
        "send(value); return typeof value === 'string' ? value : null;",
        "return () => typeof value === 'string' ? value : null;",
        "/* return typeof value === 'string' ? value : null; */ return value;",
        "return \"typeof value === 'string' ? value : null\" + value;",
    ] {
        assert_eq!(
            json_advice(&reader(check)),
            [("ts-localstorage-json".to_owned(), 4)],
            "{check}"
        );
    }
}

#[test]
fn requires_a_real_catch_and_no_bypass() {
    let source = reader(
        "return Array.isArray(value) && value.every(v => typeof v === 'string') ? value : [];",
    );
    for variant in [
        source.replace("read()", "read(Array)"),
        source.replace("catch { return null; }", "catch (e) { throw e; }"),
        source.replace("'null'", "'null', reviver"),
        source.replace("const value", "let value"),
        source.replace("try {", "try { log(JSON.parse(localStorage.key));"),
    ] {
        assert!(
            json_advice(&variant)
                .iter()
                .any(|(id, _)| id == "ts-localstorage-json"),
            "{variant}"
        );
    }
    let unguarded = source
        .replace("try {", "")
        .replace("} catch { return null; }", "");
    assert_eq!(json_advice(&unguarded).len(), 2);
}

#[test]
fn keeps_callback_recovery_separate_from_checked_storage() {
    let source = r#"import { tasks } from './tasks';
function decode(raw) { return JSON.parse(raw); }
try { tasks.push(() => decode(payload)); } catch {}
function read() {
    try {
        const name: unknown = JSON.parse(localStorage.name);
        return typeof name === 'string' ? name : null;
    } catch { return null; }
}"#;
    assert_eq!(
        json_advice(source),
        [("ts-json-parse-unsafe".to_owned(), 2)]
    );
}
