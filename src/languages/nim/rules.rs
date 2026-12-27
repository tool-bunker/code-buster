use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::rule_catalog;

pub fn analyze(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let nim_sources = sources
        .iter()
        .filter(|(path, _)| path.ends_with(".nim") || path.ends_with(".nims"))
        .collect::<Vec<_>>();
    if nim_sources.is_empty() {
        return Vec::new();
    }

    let mut findings = project_findings(&nim_sources);
    for (path, source) in nim_sources {
        findings.extend(scan_file(path, source));
    }
    findings
}

fn project_findings(sources: &[(&String, &String)]) -> Vec<Finding> {
    let source_modules = sources
        .iter()
        .filter(|(path, _)| path.starts_with("src/") && path.ends_with(".nim"))
        .copied()
        .collect::<Vec<_>>();
    let test_files = sources
        .iter()
        .filter(|(path, _)| path.starts_with("tests/") && path.ends_with(".nim"))
        .copied()
        .collect::<Vec<_>>();
    let mut findings = Vec::new();
    if !source_modules.is_empty() && test_files.is_empty() {
        findings.push(finding(
            "nim-no-test-suite",
            ".",
            1,
            "Nim project has src modules but no tests directory/files",
            "medium",
            Some(Severity::Warn),
        ));
    }
    let combined_tests = test_files
        .iter()
        .map(|(_, source)| source.as_str())
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    let named_test_modules = test_files
        .iter()
        .filter_map(|(path, _)| file_stem(path))
        .filter_map(|name| name.strip_prefix("test_").map(str::to_owned))
        .collect::<BTreeSet<_>>();
    for (path, _) in source_modules {
        let Some(module) = file_stem(path) else {
            continue;
        };
        if ["main", "host", "host_release"].contains(&module)
            || named_test_modules.contains(module)
            || combined_tests.contains(&format!("../src/{module}"))
        {
            continue;
        }
        findings.push(finding(
            "nim-missing-test-for-module",
            path,
            1,
            "source module has no matching test_*.nim file",
            "low",
            Some(Severity::Info),
        ));
    }
    findings
}

fn file_stem(path: &str) -> Option<&str> {
    path.rsplit('/').next()?.split('.').next()
}

#[derive(Default)]
struct ScanState {
    loop_indents: Vec<usize>,
    hot_proc_indents: Vec<usize>,
    draw_proc_indents: Vec<usize>,
    loop_collections: Vec<(String, usize)>,
    render_begin_count: usize,
    render_end_count: usize,
    render_proc_line: usize,
    destroyed_entities: BTreeSet<String>,
    camera_modified: bool,
    camera_restored: bool,
    camera_proc_line: usize,
    asset_load_count: usize,
    asset_free_count: usize,
    float_edge_finding_added: bool,
    proc_parameters: Vec<(usize, BTreeSet<String>)>,
    tainted_values: BTreeSet<String>,
    unordered_tables: BTreeSet<String>,
    capture_indents: Vec<usize>,
    in_exported_ref_object: bool,
    object_indent: usize,
    generic_hook_count: usize,
    has_import: bool,
    has_generic_serialization_wrapper: bool,
    json_api_count: usize,
    distinct_types: BTreeSet<String>,
    dump_types: BTreeSet<String>,
    parse_types: BTreeSet<String>,
}

struct FileFacts {
    import_count: usize,
    export_count: usize,
    mutable_declarations: BTreeMap<String, usize>,
}

struct LineContext<'a> {
    path: &'a str,
    source: &'a str,
    lines: &'a [&'a str],
    index: usize,
    raw: &'a str,
    line: &'a str,
    lower: &'a str,
    indent: usize,
    is_test: bool,
    mentions_websocket: bool,
}

fn scan_file(path: &str, source: &str) -> Vec<Finding> {
    let lines = source.split('\n').collect::<Vec<_>>();
    let file_lower = source.to_ascii_lowercase();
    let is_test = path.starts_with("tests/")
        || path
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with("test_"));
    let mentions_websocket = file_lower.contains("websocket")
        || file_lower.contains("sec-websocket")
        || (file_lower.contains("connection") && file_lower.contains("upgrade"));
    let mut findings = split_recursive_types(path, &lines);
    let mut state = ScanState {
        render_proc_line: 1,
        camera_proc_line: 1,
        ..ScanState::default()
    };
    let mut facts = FileFacts {
        import_count: 0,
        export_count: 0,
        mutable_declarations: BTreeMap::new(),
    };

    for (index, raw) in lines.iter().enumerate() {
        let uncommented = without_comment(raw);
        let line = uncommented.trim();
        let lower_owned = line.to_ascii_lowercase();
        let lower = lower_owned.as_str();
        let indent = leading_indent(raw);
        let context = LineContext {
            path,
            source,
            lines: &lines,
            index,
            raw,
            line,
            lower,
            indent,
            is_test,
            mentions_websocket,
        };
        analyze_file_basics(&context, &mut facts, &mut findings);
        runtime::analyze_runtime(&context, &file_lower, &mut state, &mut findings);
        advanced::analyze_advanced(&context, &mut state, &mut findings);
        simple::analyze_simple(&context, &mut findings);
    }
    analyze_aggregate(
        path,
        source,
        &lines,
        is_test,
        &file_lower,
        mentions_websocket,
        &state,
        &facts,
        &mut findings,
    );
    findings
}

fn analyze_file_basics(
    context: &LineContext<'_>,
    facts: &mut FileFacts,
    findings: &mut Vec<Finding>,
) {
    analyze_nim_number(context, findings);
    record_nim_declarations(context, facts);
    analyze_nim_import(context, facts, findings);
    analyze_exported_nim_type(context, findings);
    analyze_nim_type_contract(context, findings);
    analyze_nim_template(context, findings);
    analyze_nim_public_proc(context, findings);
}

fn analyze_nim_number(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    if has_ungrouped_large_number(context.line) {
        push_str(
            findings,
            "nim-large-number-ungrouped",
            context.path,
            context.index + 1,
            "large numeric literal is not digit-grouped",
            "high",
            Some(Severity::Warn),
        );
    }
}

fn record_nim_declarations(context: &LineContext<'_>, facts: &mut FileFacts) {
    if let Some(captures) = VARIABLE_DECLARATION.captures(context.line) {
        facts
            .mutable_declarations
            .insert(captures[1].to_owned(), context.index);
    }
    if context.line.contains('*') && EXPORTED_DECLARATION.is_match(context.line) {
        facts.export_count += 1;
    }
}

fn analyze_nim_import(
    context: &LineContext<'_>,
    facts: &mut FileFacts,
    findings: &mut Vec<Finding>,
) {
    if !context.line.starts_with("import ") && !context.line.starts_with("from ") {
        return;
    }
    facts.import_count += 1;
    if !context.line.starts_with("import ") {
        return;
    }
    let (Some(open), Some(close)) = (context.line.find('['), context.line.rfind(']')) else {
        return;
    };
    if close <= open {
        return;
    }
    let count = context.line[open + 1..close].split(',').count();
    if count > 8 {
        push(
            findings,
            "nim-broad-import",
            context.path,
            context.index + 1,
            format!("large grouped import with {count} modules"),
            "medium",
            Some(Severity::Info),
        );
    }
}

fn analyze_exported_nim_type(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    if !context.line.contains('*') || !EXPORTED_TYPE.is_match(context.line) {
        return;
    }
    if !(context.index > 0 && context.lines[context.index - 1].trim().starts_with("##")) {
        push_str(
            findings,
            "nim-exported-object-without-doc",
            context.path,
            context.index + 1,
            "exported type lacks a doc comment",
            "low",
            Some(Severity::Info),
        );
    }
    if context.line.contains("= tuple") {
        push_str(
            findings,
            "nim-tuple-used-as-domain-type",
            context.path,
            context.index + 1,
            "exported tuple type may be better modeled as an object",
            "low",
            Some(Severity::Info),
        );
    }
}

fn analyze_nim_type_contract(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    if context.line.contains("ref object of ") {
        push_str(
            findings,
            "nim-ref-object-inheritance",
            context.path,
            context.index + 1,
            "ref object inheritance used; consider whether composition is simpler",
            "medium",
            Some(Severity::Info),
        );
    }
    if context.line.contains("{.raises")
        && (context.line.contains("CatchableError") || context.line.contains("Exception"))
    {
        push_str(
            findings,
            "nim-raises-catchableerror",
            context.path,
            context.index + 1,
            "raises contract is too broad",
            "medium",
            Some(Severity::Info),
        );
    }
}

fn analyze_nim_template(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    if !context.line.starts_with("template ") {
        return;
    }
    let body_length = context.lines[context.index + 1..]
        .iter()
        .take_while(|next| next.trim().is_empty() || leading_indent(next) > context.indent)
        .count();
    if body_length + 1 > 20 {
        push(
            findings,
            "nim-large-template",
            context.path,
            context.index + 1,
            format!("template spans {} lines", body_length + 1),
            "medium",
            Some(Severity::Warn),
        );
    }
}

fn analyze_nim_public_proc(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let declaration_paren = context.line.find('(').unwrap_or(context.line.len());
    let exported_proc = (context.line.starts_with("proc ") || context.line.starts_with("func "))
        && context.line[..declaration_paren].contains('*');
    if !exported_proc {
        return;
    }
    if context.line.contains("cstring") {
        push_str(
            findings,
            "nim-cstring-public-api",
            context.path,
            context.index + 1,
            "exported API exposes cstring",
            "medium",
            Some(Severity::Info),
        );
    }
    if RAW_POINTER.is_match(context.line) {
        push_str(
            findings,
            "nim-pointer-public-api",
            context.path,
            context.index + 1,
            "exported API exposes a raw pointer",
            "medium",
            Some(Severity::Info),
        );
    }
    if PUBLIC_VAR_SCALAR.is_match(context.line) {
        push_str(
            findings,
            "nim-public-var-scalar-accessor",
            context.path,
            context.index + 1,
            "exported API returns mutable scalar access",
            "medium",
            Some(Severity::Warn),
        );
    }
    if let Some(captures) = CONSTRUCTOR.captures(context.line) {
        let returned = context.line.rfind(')').is_some_and(|close| {
            RETURN_TYPE
                .captures(&context.line[close + 1..])
                .is_some_and(|returned| returned[1] == captures[1])
        });
        if !returned {
            push_str(
                findings,
                "nim-constructor-name",
                context.path,
                context.index + 1,
                "constructor-style name does not return the matching type",
                "low",
                Some(Severity::Info),
            );
        }
    }
}

fn has_ungrouped_large_number(line: &str) -> bool {
    UNGROUPED_LARGE_NUMBER.is_match(&without_string_literals(line))
}

fn writes_unescaped_markup(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let writes_output =
        lower.starts_with("echo ") || lower.starts_with("echo(") || OUTPUT_WRITE.is_match(&lower);
    if !writes_output || ESCAPE_CALL.is_match(&lower) {
        return false;
    }
    let Some(opening) = OPENING_TAG.captures(line) else {
        return false;
    };
    let whole = opening.get(0).expect("opening tag match must exist");
    let tag = &opening[1];
    let remainder = &line[whole.end()..];
    let Some(closing) = closing_tag_start(remainder, tag) else {
        return false;
    };
    IDENTIFIER_ANY.is_match(&without_quoted_text(&remainder[..closing]))
}

fn has_member(line: &str, receiver: &str, members: &[&str]) -> bool {
    line.match_indices(receiver).any(|(index, _)| {
        let Some(rest) = line[index + receiver.len()..].strip_prefix('.') else {
            return false;
        };
        members.is_empty() || members.iter().any(|member| rest.starts_with(member))
    })
}

fn has_member_call(line: &str, receiver: &str, members: &[&str]) -> bool {
    line.match_indices(receiver).any(|(index, _)| {
        let Some(rest) = line[index + receiver.len()..].strip_prefix('.') else {
            return false;
        };
        members.iter().any(|member| {
            rest.strip_prefix(member)
                .is_some_and(|suffix| suffix.starts_with('('))
        })
    })
}

fn has_assignment(line: &str, name: &str) -> bool {
    let code = without_comment(line);
    let bytes = code.as_bytes();
    let is_identifier_byte = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    let is_var = code.trim_start().starts_with("var ");
    code.match_indices(name).any(|(index, _)| {
        let end = index + name.len();
        if index
            .checked_sub(1)
            .and_then(|before| bytes.get(before))
            .is_some_and(is_identifier_byte)
            || bytes.get(end).is_some_and(is_identifier_byte)
        {
            return false;
        }
        writes_assignment_suffix(code[end..].trim_start(), is_var)
            || calls_assignment_mutator(code[..index].trim_end())
    })
}

fn writes_assignment_suffix(suffix: &str, is_var: bool) -> bool {
    let bytes = suffix.as_bytes();
    match bytes.first() {
        Some(b'=') => !suffix.starts_with("=="),
        Some(b'+' | b'-' | b'*' | b'&') => bytes.get(1) == Some(&b'='),
        Some(b':') => is_var && suffix.contains('='),
        Some(b'.') => [
            ".add(", ".add ", ".del(", ".delete(", ".incl(", ".excl(", ".pop(", ".clear(",
            ".setLen(", ".inc(", ".dec(",
        ]
        .iter()
        .any(|method| suffix.starts_with(method)),
        Some(b'[') => true,
        _ => false,
    }
}

fn calls_assignment_mutator(prefix: &str) -> bool {
    ["inc(", "dec(", "swap("]
        .iter()
        .any(|call| prefix.ends_with(call))
        || prefix
            .split_whitespace()
            .next_back()
            .is_some_and(|token| matches!(token, "inc" | "dec"))
}

fn closing_tag_start(source: &str, tag: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    for index in 0..bytes.len() {
        let quote = bytes[index];
        if quote != b'"' && quote != b'\'' || !source[index + 1..].starts_with("</") {
            continue;
        }
        let name_start = index + 3;
        let name_end = name_start + tag.len();
        if name_end > bytes.len() || !source[name_start..name_end].eq_ignore_ascii_case(tag) {
            continue;
        }
        let remainder = &source[name_end..];
        let whitespace = remainder.len() - remainder.trim_start().len();
        let remainder = &remainder[whitespace..];
        if remainder.starts_with('>')
            && remainder
                .as_bytes()
                .get(1)
                .is_some_and(|closing_quote| *closing_quote == quote)
        {
            return Some(index);
        }
    }
    None
}

#[derive(Default)]
struct QuoteState {
    quote: Option<char>,
    escaped: bool,
}

impl QuoteState {
    fn contains(&mut self, character: char) -> bool {
        let Some(active) = self.quote else {
            if character == '"' || character == '\'' {
                self.quote = Some(character);
                return true;
            }
            return false;
        };

        if self.escaped {
            self.escaped = false;
        } else if character == '\\' {
            self.escaped = true;
        } else if character == active {
            self.quote = None;
        }
        true
    }
}

fn without_quoted_text(source: &str) -> String {
    let mut result = String::with_capacity(source.len());
    let mut quotes = QuoteState::default();
    for character in source.chars() {
        if !quotes.contains(character) {
            result.push(character);
        }
    }
    result
}

fn without_string_literals(line: &str) -> String {
    let mut code = String::with_capacity(line.len());
    let mut quotes = QuoteState::default();
    for character in line.chars() {
        code.push(if quotes.contains(character) {
            ' '
        } else {
            character
        });
    }
    code
}

fn without_comment(line: &str) -> &str {
    let mut quotes = QuoteState::default();
    let end = line
        .char_indices()
        .find_map(|(index, character)| {
            let quoted = quotes.contains(character);
            (character == '#' && !quoted).then_some(index)
        })
        .unwrap_or(line.len());
    &line[..end]
}

fn indented_body<'a>(lines: &'a [&str], index: usize, indent: usize) -> Vec<&'a str> {
    lines[index + 1..]
        .iter()
        .copied()
        .take_while(|next| next.trim().is_empty() || leading_indent(next) > indent)
        .collect()
}

fn nearby_lines(lines: &[&str], index: usize, before: usize, after: usize) -> String {
    let start = index.saturating_sub(before);
    let end = (index + after + 1).min(lines.len());
    lines[start..end].join("\n")
}

fn leading_indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn pop_scopes(indent: usize, scopes: &mut Vec<usize>) {
    while scopes.last().is_some_and(|scope| indent <= *scope) {
        scopes.pop();
    }
}

fn add_line(
    findings: &mut Vec<Finding>,
    context: &LineContext<'_>,
    code: &str,
    message: &str,
    confidence: &str,
    severity: Option<Severity>,
) {
    push_str(
        findings,
        code,
        context.path,
        context.index + 1,
        message,
        confidence,
        severity,
    );
}

fn push_str(
    findings: &mut Vec<Finding>,
    code: &str,
    path: &str,
    line: usize,
    message: &str,
    confidence: &str,
    severity: Option<Severity>,
) {
    findings.push(finding(code, path, line, message, confidence, severity));
}

fn push(
    findings: &mut Vec<Finding>,
    code: &str,
    path: &str,
    line: usize,
    message: String,
    confidence: &str,
    severity: Option<Severity>,
) {
    findings.push(finding(code, path, line, &message, confidence, severity));
}

fn finding(
    code: &str,
    path: &str,
    line: usize,
    message: &str,
    confidence: &str,
    severity: Option<Severity>,
) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Nim rule metadata must exist");
    let default_severity =
        Severity::parse(metadata.default_severity).expect("catalog severity must be valid");
    Finding {
        code: code.to_owned(),
        severity: severity.unwrap_or(default_severity),
        path: path.to_owned(),
        line,
        end_line: line,
        message: message.to_owned(),
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

struct CachedRegex {
    compiled: LazyLock<Option<Regex>>,
}

impl CachedRegex {
    fn is_match(&self, haystack: &str) -> bool {
        LazyLock::force(&self.compiled)
            .as_ref()
            .is_some_and(|regex| regex.is_match(haystack))
    }

    fn captures<'h>(&self, haystack: &'h str) -> Option<regex::Captures<'h>> {
        LazyLock::force(&self.compiled)
            .as_ref()
            .and_then(|regex| regex.captures(haystack))
    }

    fn captures_iter<'a>(
        &'a self,
        haystack: &'a str,
    ) -> impl Iterator<Item = regex::Captures<'a>> + 'a {
        LazyLock::force(&self.compiled)
            .as_ref()
            .into_iter()
            .flat_map(move |regex| regex.captures_iter(haystack))
    }
}

macro_rules! regexes {
    ($($name:ident = $pattern:literal;)+) => {$(
        static $name: CachedRegex = CachedRegex {
            compiled: std::sync::LazyLock::new(|| regex::Regex::new($pattern).ok()),
        };
    )+};
}

regexes! {
    UNGROUPED_LARGE_NUMBER = r"(?:^|[^A-Za-z0-9_.])[0-9]{7,}(?:$|[^A-Za-z0-9_.])";
    VARIABLE_DECLARATION = r"^var\s+([A-Za-z_]\w*)";
    EXPORTED_DECLARATION = r"^(?:proc|func|method|template|iterator|type|[A-Za-z_]\w*\*\s*(?::|=))";
    EXPORTED_TYPE = r"=\s*(?:ref\s+)?object|=\s*tuple|=\s*enum|=\s*distinct";
    RAW_POINTER = r"(?:\bptr\s+|:\s*ptr\b|\bpointer\b)";
    PUBLIC_VAR_SCALAR = r"\)\s*:\s*var\s+(?:int|bool|float|string|char)\b";
    CONSTRUCTOR = r"^(?:proc|func)\s+(?:init|new)([A-Z][A-Za-z0-9_]*)\*?\s*\(";
    RETURN_TYPE = r"^\s*:\s*(?:ref\s+)?([A-Za-z_]\w*)\b";
    OUTPUT_WRITE = r"(?:^|\.)write(?:line)?\s*\(";
    ESCAPE_CALL = r"\b(?:[a-z_]\w*\.)?(?:(?:xml|html)escape(?:attr)?|escape(?:html|xml|attr)?)\s*\(";
    OPENING_TAG = r#"["']<([A-Za-z][A-Za-z0-9:._-]*)(?:\s[^>]*)?>["']"#;
    IDENTIFIER_ANY = r"\b[A-Za-z_]\w*\b";
}

#[path = "advanced.rs"]
mod advanced;
#[path = "aggregate.rs"]
mod aggregate;
#[path = "runtime.rs"]
mod runtime;
#[path = "simple.rs"]
mod simple;
#[path = "simulation.rs"]
mod simulation;
use aggregate::{analyze_aggregate, split_recursive_types};
include!("tests.rs");
