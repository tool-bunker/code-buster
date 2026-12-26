mod manual;
mod recovery;
mod trusted;
mod validation;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use super::SourceLine;
use crate::findings::Finding;
static IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z_$][A-Za-z0-9_$]*").expect("JavaScript identifier regex"));
pub(super) fn analyze_json_parsing(line: &SourceLine<'_>, findings: &mut Vec<Finding>) {
    if let Some(context) = line.json.unhandled.get(&line.index)
        && line.line.contains("JSON.parse(")
    {
        let mut result = line.finding(
            "ts-json-parse-unsafe",
            "JSON.parse without recognized error handling",
        );
        if matches!(context, ParseContext::Storage) {
            result.why = "JSON.parse reads browser storage here. A stale or truncated value can throw before validation runs. CB found no recognized recovery path. Check whether a caller handles that error.".into();
        }
        if let ParseContext::Argument(method) = context {
            result.why = format!(
                "Malformed JSON throws before {method} receives its argument. Check where the caller catches that syntax error."
            );
            result.suggestion = "Handle malformed JSON at the input boundary. Keep runtime checks on the decoded value.".into();
        }
        findings.push(result);
    }
    if line.json.storage.contains(&line.index) {
        line.add(
            findings,
            "ts-localstorage-json",
            "localStorage JSON parsed directly",
        );
    }
}

// A member of a different object (such as codec.JSON.parse) is not evidence
// of the built-in parser. Keep explicit references to the global object.
fn builtin_parse(runtime: &str, offset: usize) -> bool {
    let before = &runtime[..offset];
    if before.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$')) {
        return false;
    }
    if before.trim_end().ends_with("...") {
        return true;
    }
    let Some(owner) = before.trim_end().strip_suffix('.') else {
        return true;
    };
    matches!(
        super::syntax::trailing_identifier(owner.trim_end()),
        "globalThis" | "window" | "self" | "global"
    )
}

static STORAGE_INPUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:window|globalThis|self)\s*\.\s*)?localStorage\s*\.").unwrap()
});

enum ParseContext {
    Storage,
    Argument(&'static str),
    Other,
}

fn parse_context(prefix: &str, storage: bool) -> ParseContext {
    if storage {
        return ParseContext::Storage;
    }
    let Some(callee) = prefix.trim_end().strip_suffix('(') else {
        return ParseContext::Other;
    };
    let callee = callee.trim_end();
    if callee.ends_with(".safeParse") {
        ParseContext::Argument("safeParse")
    } else if callee.ends_with(".parse") && !callee.ends_with("JSON.parse") {
        ParseContext::Argument("parse")
    } else {
        ParseContext::Other
    }
}

#[derive(Default)]
pub(super) struct ParseLines {
    unhandled: BTreeMap<usize, ParseContext>,
    storage: BTreeSet<usize>,
}

impl ParseLines {
    fn record(&mut self, line: usize, context: ParseContext) {
        // A storage read takes precedence over other parses on the same line.
        if matches!(context, ParseContext::Storage) {
            self.unhandled.insert(line, context);
        } else {
            self.unhandled.entry(line).or_insert(context);
        }
    }
}

pub(super) fn parse_lines(
    runtime: &str,
    runtime_lines: &[&str],
    recovery_required: bool,
    source: &str,
    syntax: &str,
) -> ParseLines {
    let mut lines = ParseLines::default();
    if !runtime.contains("JSON.parse(") {
        return lines;
    }
    let (guards, validated) = recovery::evidence(runtime, source, syntax, recovery_required);
    let mut guarded = recovery::guarded_offsets(runtime, guards);
    let mut trusted = trusted::Inputs::default();
    let mut previous_offset = 0;
    let mut line = 0;
    for (offset, _) in runtime.match_indices("JSON.parse(") {
        if !builtin_parse(runtime, offset) {
            continue;
        }
        line += runtime[previous_offset..offset]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        previous_offset = offset;
        let storage_input = STORAGE_INPUT.is_match(&runtime[offset + "JSON.parse(".len()..]);
        if storage_input && !validated.contains(&offset) {
            lines.storage.insert(line);
        }
        if !recovery_required || guarded(offset) {
            continue;
        }
        if !trusted.recognizes(&runtime[offset..], &runtime_lines[..line]) {
            lines.record(line, parse_context(&runtime[..offset], storage_input));
        }
    }
    lines
}

fn is_body_level(prefix: &str) -> bool {
    let mut depth = 0usize;
    for byte in prefix.bytes() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                let Some(remaining) = depth.checked_sub(1) else {
                    return false;
                };
                depth = remaining;
            }
            _ => {}
        }
    }
    depth == 0
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::source_analysis_context::SourceAnalysisContext;

    fn parsing_findings(source: &str) -> Vec<String> {
        let sources = BTreeMap::from([("src/parser.ts".to_owned(), source.to_owned())]);
        super::super::analyze(&SourceAnalysisContext::unchanged(&sources))
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "ts-json-parse-unsafe" | "ts-localstorage-json"
                )
            })
            .map(|finding| finding.code)
            .collect()
    }

    #[test]
    fn storage_must_supply_the_parse_input_even_when_recovery_exists() {
        for source in [
            "try { JSON.parse(\n window.localStorage.getItem('prefs')\n); } catch {}",
            "try { JSON.parse(/* data */ localStorage.prefs); } catch {}",
        ] {
            assert_eq!(parsing_findings(source), ["ts-localstorage-json"]);
        }
        for source in [
            "localStorage.clear(); JSON.parse(payload);",
            "JSON.parse(payload, localStorage.reviver);",
            "const s = 'JSON.parse(localStorage.state)';",
            "readJSON.parse(localStorage.state);",
        ] {
            assert!(
                !parsing_findings(source)
                    .iter()
                    .any(|id| id == "ts-localstorage-json"),
                "{source}"
            );
        }
    }

    #[test]
    fn distinguishes_global_calls_and_mixed_recovery_on_one_line() {
        for safe in [
            "customJSON.parse(input); codec.JSON.parse(input);",
            "codec. /* member */ JSON.parse(input);",
            "try { if (x) { JSON.parse(raw); } } /* ok */ catch {}",
            "const s = 'JSON.parse(raw)'; // JSON.parse(raw)",
        ] {
            assert!(parsing_findings(safe).is_empty(), "{safe}");
        }
        for unsafe_call in [
            "const result = { ...JSON.parse(input) };",
            "JSON.parse(JSON.stringify(obj)); JSON.parse(raw);",
            "JSON.parse(raw); JSON.parse(JSON.stringify(obj));",
            "const s = JSON.stringify(obj);\nJSON.parse(s); JSON.parse(raw);",
            "let s = JSON.stringify(obj); s = raw;\nJSON.parse(s);",
            "try { JSON.parse(a); } catch {} JSON.parse(b);",
            "try { JSON.parse(raw); } finally { cleanup(); }",
            "const x = 'try {'; globalThis.JSON.parse(input); // } catch {}",
            "try { JSON.parse(a); } catch { JSON.parse(b); }",
            "try { JSON.parse(a); } catch {}\r\nJSON.parse(b);",
        ] {
            assert_eq!(
                parsing_findings(unsafe_call),
                ["ts-json-parse-unsafe"],
                "{unsafe_call}"
            );
        }
    }

    #[test]
    fn accepts_private_synchronous_parsers_with_handled_callers() {
        for ending in [
            "try { decode(first); } catch (error) { respond(error); }\ntry { decode(second); } catch { reject(); }",
            "export async function route() { try { return decode(raw); } catch (error) { return failure(error); } }",
            "// decode(untrusted);\nconst sample = 'decode(untrusted)';\ntry { decode(raw); } catch (error) { reject(error); }",
            "client.eval('return 1');\ntry { decode(raw); } catch (error) { reject(error); }",
        ] {
            let source = format!(
                "import {{ z }} from 'zod';\nfunction decode(raw: string) {{\n if (!raw) {{ throw new Error('empty'); }}\n const decoded = JSON.parse(raw);\n return z.strictObject({{ name: z.string() }}).parse(decoded);\n}}\n{ending}"
            );
            assert!(parsing_findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn retains_unknown_and_deferred_parser_boundaries() {
        for (declaration, body, ending) in [
            ("function decode", "return JSON.parse(raw);", "decode(raw);"),
            (
                "function decode",
                "return JSON.parse(raw);",
                "try { decode(first); } catch {}\ndecode(second);",
            ),
            (
                "export function decode",
                "return JSON.parse(raw);",
                "try { decode(raw); } catch {}",
            ),
            (
                "async function decode",
                "return JSON.parse(raw);",
                "try { decode(raw); } catch {}",
            ),
            (
                "function* decode",
                "return JSON.parse(raw);",
                "try { decode(raw); } catch {}",
            ),
            (
                "function decode",
                "return JSON.parse(raw);",
                "const alias = decode;\ntry { alias(raw); } catch {}",
            ),
            (
                "function decode",
                "return JSON.parse(raw);",
                "try { setTimeout(() => decode(raw)); } catch {}",
            ),
            (
                "function decode",
                "return JSON.parse(raw);",
                "try { setTimeout(() => { decode(raw); }); } catch {}",
            ),
            (
                "function decode",
                "return JSON.parse(raw);",
                "try { const later = (value = decode(raw)) => value; } catch {}",
            ),
            (
                "function decode",
                "return JSON.parse(raw);",
                "try { function later(value = decode(raw)) {} } catch {}",
            ),
            (
                "function decode",
                "return JSON.parse(raw);",
                "try { const object = { get value() { return decode(raw); } }; } catch {}",
            ),
            (
                "function decode",
                "return () => JSON.parse(raw);",
                "try { decode(raw); } catch {}",
            ),
            (
                "function decode",
                "return (value = JSON.parse(raw)) => value;",
                "try { decode(raw); } catch {}",
            ),
            (
                "function decode",
                "return { get value() { return JSON.parse(raw); } };",
                "try { decode(raw); } catch {}",
            ),
            (
                "function decode",
                "return JSON.parse(raw);",
                "try { decode(raw); } finally { cleanup(); }",
            ),
            (
                "function decode",
                "return JSON.parse(raw);",
                "try { decode(raw); } catch (error) { throw error; }",
            ),
            (
                "function decode",
                "return JSON.parse(raw);",
                "try { decode(raw); } catch {}\nconst text = `${decode(raw)}`;",
            ),
            (
                "function decode",
                "return JSON.parse(raw);",
                "try { decode(raw); } catch {}\neval(code);",
            ),
            ("function decode", "return JSON.parse(raw);", ""),
        ] {
            let source = format!(
                "import {{ z }} from 'zod';\n{declaration}(raw: string) {{ {body} }}\n{ending}"
            );
            assert_eq!(
                parsing_findings(&source),
                ["ts-json-parse-unsafe"],
                "{source}"
            );
        }
        let script =
            "function decode(raw) { return JSON.parse(raw); }\ntry { decode(raw); } catch {}";
        assert_eq!(parsing_findings(script), ["ts-json-parse-unsafe"]);
    }

    #[test]
    fn requires_evidence_not_schema_names_and_preserves_storage_advice() {
        for name in ["safe", "schema", "zod", "validate"] {
            let source = format!("const {name} = JSON.parse(raw);");
            assert_eq!(
                parsing_findings(&source),
                ["ts-json-parse-unsafe"],
                "{source}"
            );
        }
        let source = "import { z } from 'zod';\nfunction decode() { return JSON.parse(localStorage.getItem('state')); }\ntry { decode(); } catch {}";
        assert_eq!(parsing_findings(source), ["ts-localstorage-json"]);
        let mixed = "import { z } from 'zod';\nfunction decode(raw) { return JSON.parse(raw); } const unchecked = JSON.parse(input);\ntry { decode(raw); } catch {}";
        assert_eq!(parsing_findings(mixed), ["ts-json-parse-unsafe"]);
    }
}
