mod async_guards;

use async_guards::AsyncGuards;
use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::languages::dart::comments::{mask_comments, mask_comments_preserving_strings};
use crate::languages::line_at;
use crate::rule_catalog;
#[cfg(test)]
use crate::source_analysis_context::SourceAnalysisContext;

use super::{index::DartSourceIndex, matching_delimiter, matching_open_backward, split_top_level};

#[cfg(test)]
pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    analyze_index(&DartSourceIndex::new(context))
}

pub fn analyze_index(index: &DartSourceIndex<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in index.paths() {
        let masked = mask_comments(index.masked_lines(path)).join("\n");
        let original = index.source(path);
        let scopes = scopes(&masked);
        findings.extend(throw_string_findings(path, original, &masked));
        findings.extend(catch_findings(path, &masked, original, &scopes));
        findings.extend(invocation_findings(path, &masked, &scopes));
    }
    findings
}
#[derive(Debug)]
pub(crate) struct AsyncContextUse {
    pub start: usize,
    pub name: String,
}

pub(crate) fn unguarded_context_uses(source: &str) -> Vec<AsyncContextUse> {
    let scopes = scopes(source);
    let guards = AsyncGuards::new(source);
    let mut reported = BTreeSet::new();
    let mut uses = Vec::new();
    for context in CONTEXT_USE.find_iter(source) {
        let suffix = source[context.end()..].trim_start();
        if suffix.starts_with(".mounted") || suffix.starts_with(':') {
            continue;
        }
        let Some(scope) = enclosing_scope(&scopes, context.start()) else {
            continue;
        };
        if !scope.is_async
            || !guards.unguarded_after_await(scope, context.start())
            || !reported.insert((scope.start, scope.end))
        {
            continue;
        }
        uses.push(AsyncContextUse {
            start: scope.start,
            name: scope.name.clone(),
        });
    }
    uses
}

#[derive(Debug)]
struct Scope {
    start: usize,
    body_start: usize,
    end: usize,
    parameters: BTreeSet<String>,
    return_type: Option<String>,
    is_async: bool,
    name: String,
}

fn scopes(source: &str) -> Vec<Scope> {
    let mut scopes = Vec::new();
    for captures in NAMED_FUNCTION.captures_iter(source) {
        let return_type = captures.name("return").unwrap().as_str();
        let name = captures.name("name").unwrap().as_str();
        if matches!(return_type, "await" | "else")
            || matches!(name, "for" | "if" | "while" | "switch" | "catch")
        {
            continue;
        }
        let marker = captures.name("marker").unwrap();
        let Some((body_start, end)) = scope_range(source, marker) else {
            continue;
        };
        scopes.push(Scope {
            start: captures.get(0).unwrap().start(),
            name: name.to_owned(),
            body_start,
            end,
            parameters: parameter_names(captures.name("parameters").unwrap().as_str()),
            return_type: Some(return_type.to_owned()),
            is_async: captures.name("async").is_some(),
        });
    }
    for captures in NAMED_GETTER.captures_iter(source) {
        let marker = captures.name("marker").unwrap();
        let Some((body_start, end)) = scope_range(source, marker) else {
            continue;
        };
        scopes.push(Scope {
            start: captures.get(0).unwrap().start(),
            name: captures.name("name").unwrap().as_str().to_owned(),
            body_start,
            end,
            parameters: BTreeSet::new(),
            return_type: Some(captures.name("return").unwrap().as_str().to_owned()),
            is_async: captures.name("async").is_some(),
        });
    }
    for captures in CLOSURE.captures_iter(source) {
        let complete = captures.get(0).unwrap();
        if source[..complete.start()]
            .trim_end()
            .as_bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b')' | b']'))
        {
            continue;
        }
        let marker = captures.name("marker").unwrap();
        let Some((body_start, end)) = scope_range(source, marker) else {
            continue;
        };
        scopes.push(Scope {
            start: complete.start(),
            name: "async callback".to_owned(),
            body_start,
            end,
            parameters: parameter_names(captures.name("parameters").unwrap().as_str()),
            return_type: None,
            is_async: captures.name("async").is_some(),
        });
    }
    scopes
}

fn scope_range(source: &str, marker: regex::Match<'_>) -> Option<(usize, usize)> {
    if marker.as_str() == "{" {
        Some((
            marker.end(),
            matching_delimiter(source, marker.start(), b'{', b'}')?,
        ))
    } else {
        let end = expression_end(source, marker.end());
        Some((marker.end(), end))
    }
}

fn expression_end(source: &str, start: usize) -> usize {
    let bytes = source.as_bytes();
    let mut depth = super::DelimiterDepth::default();
    for (index, byte) in bytes.iter().enumerate().skip(start) {
        if matches!(*byte, b',' | b';') && depth.is_top_level() {
            return index;
        }
        depth.consume(*byte);
    }
    source.len()
}

fn parameter_names(parameters: &str) -> BTreeSet<String> {
    split_top_level(parameters, b',')
        .into_iter()
        .filter_map(|parameter| {
            IDENTIFIER
                .find_iter(parameter.split('=').next().unwrap_or(parameter))
                .map(|identifier| identifier.as_str())
                .filter(|identifier| {
                    !matches!(
                        *identifier,
                        "required" | "final" | "const" | "covariant" | "this" | "super"
                    )
                })
                .last()
                .map(str::to_owned)
        })
        .collect()
}

fn enclosing_scope(scopes: &[Scope], offset: usize) -> Option<&Scope> {
    scopes
        .iter()
        .filter(|scope| scope.start <= offset && offset < scope.end)
        .min_by_key(|scope| scope.end - scope.start)
}

fn containing_scopes(scopes: &[Scope], offset: usize) -> impl Iterator<Item = &Scope> {
    scopes
        .iter()
        .filter(move |scope| scope.start <= offset && offset < scope.end)
}

fn throw_string_findings(path: &str, original: &str, masked: &str) -> Vec<Finding> {
    THROW_KEYWORD
        .find_iter(masked)
        .filter(|matched| {
            let suffix = original[matched.end()..].trim_start();
            suffix.starts_with(['\'', '"'])
                || suffix
                    .strip_prefix(['r', 'R'])
                    .is_some_and(|raw| raw.starts_with(['\'', '"']))
        })
        .map(|matched| {
            finding(
                "dart-throw-string",
                path,
                line_at(masked, matched.start()),
                "a string is thrown instead of an exception",
            )
        })
        .collect()
}

#[derive(Debug)]
struct CatchClause<'a> {
    start: usize,
    body_start: usize,
    body_end: usize,
    exception: Option<&'a str>,
    stack: Option<&'a str>,
}

fn catch_clauses(source: &str) -> Vec<CatchClause<'_>> {
    CATCH_START
        .captures_iter(source)
        .filter_map(|captures| {
            let whole = captures.get(0)?;
            if whole.as_str().trim_start().starts_with("on ")
                && !source[..whole.start()].trim_end().ends_with('}')
            {
                return None;
            }
            let open = whole.end() - 1;
            let close = matching_delimiter(source, open, b'{', b'}')?;
            let parameters = captures
                .name("typed_parameters")
                .or_else(|| captures.name("untyped_parameters"))
                .map(|value| value.as_str())
                .unwrap_or("");
            let mut names = parameters
                .split(',')
                .map(str::trim)
                .filter(|name| IDENTIFIER.is_match(name));
            Some(CatchClause {
                start: whole.start(),
                body_start: open + 1,
                body_end: close,
                exception: names.next(),
                stack: names.next(),
            })
        })
        .collect()
}

fn catch_findings(path: &str, source: &str, original: &str, scopes: &[Scope]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for clause in catch_clauses(source) {
        let body = &source[clause.body_start..clause.body_end];
        let original_body =
            mask_comments_preserving_strings(&original[clause.body_start..clause.body_end]);
        let line = line_at(source, clause.start);
        let end_line = line_at(source, clause.body_end);
        if RETURN_NULL.is_match(body) && !intentional_nullable_fallback(&clause, body, scopes) {
            findings.push(range_finding(
                "dart-catch-return-null",
                path,
                line,
                end_line,
                "catch clause converts a failure to null",
            ));
        }
        if let Some(exception) = clause.exception
            && clause.stack.is_none()
            && logs_exception_without_stack(&original_body, exception)
            && !THROWS_FAILURE.is_match(body)
        {
            findings.push(range_finding(
                "dart-catch-without-stack-trace",
                path,
                line,
                end_line,
                "caught exception is logged without its stack trace",
            ));
        }
    }
    findings
}

fn intentional_nullable_fallback(clause: &CatchClause<'_>, body: &str, scopes: &[Scope]) -> bool {
    clause.exception.is_none()
        && RETURN_NULL_ONLY.is_match(body)
        && enclosing_scope(scopes, clause.start)
            .and_then(|scope| scope.return_type.as_deref())
            .is_some_and(|return_type| return_type.ends_with('?'))
}

fn logs_exception_without_stack(body: &str, exception: &str) -> bool {
    Regex::new(&format!(
        r"(?m)(?:(?:\b(?:logger|log)\s*\.\s*(?:debug|info|warn|warning|error|severe))|(?:^|[^.\w])(?:print|log|debug|info|warn|warning|error|severe))\s*\([^)]*\b{}\b",
        regex::escape(exception)
    ))
    .unwrap()
    .is_match(body)
}

#[derive(Debug)]
struct Invocation<'a> {
    target: &'a str,
    method: &'a str,
    start: usize,
    method_start: usize,
    end: usize,
}

fn invocations(source: &str) -> Vec<Invocation<'_>> {
    INVOCATION
        .captures_iter(source)
        .filter_map(|captures| {
            let whole = captures.get(0)?;
            let close = matching_delimiter(source, whole.end() - 1, b'(', b')')?;
            let method = captures.name("method")?;
            Some(Invocation {
                target: captures.name("target").map_or("", |value| value.as_str()),
                method: method.as_str(),
                start: invocation_start(source, whole.start(), method.start()),
                method_start: method.start(),
                end: close + 1,
            })
        })
        .collect()
}

fn invocation_start(source: &str, whole_start: usize, method_start: usize) -> usize {
    let bytes = source.as_bytes();
    let mut cursor = method_start;
    while cursor > 0 && bytes[cursor - 1].is_ascii_whitespace() {
        cursor -= 1;
    }
    if cursor == 0 || bytes[cursor - 1] != b'.' {
        return whole_start;
    }
    cursor -= 1;
    while cursor > 0 && bytes[cursor - 1].is_ascii_whitespace() {
        cursor -= 1;
    }
    expression_start_backward(source, cursor)
}

enum BackwardComponent {
    Identifier,
    Suffix,
}

enum BackwardBoundary {
    ContinueFrom(usize),
    ExpressionStart,
}

fn expression_start_backward(source: &str, mut cursor: usize) -> usize {
    let bytes = source.as_bytes();
    while let Some(component) = consume_backward_component(bytes, &mut cursor) {
        let component_start = cursor;
        match classify_backward_boundary(bytes, cursor, component) {
            BackwardBoundary::ContinueFrom(next_cursor) => cursor = next_cursor,
            BackwardBoundary::ExpressionStart => return component_start,
        }
    }
    cursor
}

fn consume_backward_component(bytes: &[u8], cursor: &mut usize) -> Option<BackwardComponent> {
    match bytes.get(cursor.wrapping_sub(1)) {
        Some(b']') => {
            *cursor = matching_open_backward(bytes, *cursor - 1, b'[', b']')?;
            Some(BackwardComponent::Suffix)
        }
        Some(b')') => {
            *cursor = matching_open_backward(bytes, *cursor - 1, b'(', b')')?;
            Some(BackwardComponent::Suffix)
        }
        Some(byte) if byte.is_ascii_alphanumeric() || *byte == b'_' => {
            while *cursor > 0
                && (bytes[*cursor - 1].is_ascii_alphanumeric() || bytes[*cursor - 1] == b'_')
            {
                *cursor -= 1;
            }
            Some(BackwardComponent::Identifier)
        }
        _ => None,
    }
}

fn classify_backward_boundary(
    bytes: &[u8],
    mut cursor: usize,
    component: BackwardComponent,
) -> BackwardBoundary {
    while cursor > 0 && bytes[cursor - 1].is_ascii_whitespace() {
        cursor -= 1;
    }
    if cursor > 0 && bytes[cursor - 1] == b'.' {
        cursor -= 1;
        while cursor > 0 && bytes[cursor - 1].is_ascii_whitespace() {
            cursor -= 1;
        }
        return BackwardBoundary::ContinueFrom(cursor);
    }
    if matches!(component, BackwardComponent::Suffix)
        && cursor > 0
        && can_precede_backward_suffix(bytes[cursor - 1])
    {
        return BackwardBoundary::ContinueFrom(cursor);
    }
    BackwardBoundary::ExpressionStart
}

fn can_precede_backward_suffix(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b')' | b']')
}

fn invocation_findings(path: &str, source: &str, scopes: &[Scope]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let guards = AsyncGuards::new(source);
    for invocation in invocations(source) {
        let line = line_at(source, invocation.start);
        if SYNC_FILE_METHODS.contains(&invocation.method)
            && enclosing_scope(scopes, invocation.method_start).is_some_and(|scope| scope.is_async)
        {
            findings.push(range_finding(
                "dart-synchronous-file-io-in-async",
                path,
                line,
                line_at(source, invocation.end),
                &format!(
                    "synchronous filesystem operation `{}` runs in async code",
                    invocation.method
                ),
            ));
        }
        let flutter_set_state = invocation.method == "setState"
            && matches!(invocation.target, "" | "this")
            && !containing_scopes(scopes, invocation.method_start)
                .any(|scope| scope.parameters.contains("setState"));
        if flutter_set_state
            && let Some(scope) = enclosing_scope(scopes, invocation.method_start)
            && guards.unguarded_after_await(scope, invocation.method_start)
        {
            findings.push(range_finding(
                "flutter-set-state-after-await",
                path,
                line,
                line_at(source, invocation.end),
                "setState occurs after an async gap without a mounted guard",
            ));
        }
    }
    findings
}

fn range_finding(code: &str, path: &str, line: usize, end_line: usize, message: &str) -> Finding {
    let mut finding = finding(code, path, line, message);
    finding.end_line = end_line;
    finding
}

fn finding(code: &str, path: &str, line: usize, message: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Dart reliability metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("Dart reliability severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: line,
        message: message.to_owned(),
        confidence: "high".to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

const SYNC_FILE_METHODS: [&str; 13] = [
    "copySync",
    "createSync",
    "deleteSync",
    "existsSync",
    "listSync",
    "openSync",
    "readAsBytesSync",
    "readAsLinesSync",
    "readAsStringSync",
    "renameSync",
    "statSync",
    "writeAsBytesSync",
    "writeAsStringSync",
];

static NAMED_FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:(?:external|static|abstract|covariant)[ \t]+)*(?P<return>(?:[A-Za-z_]\w*(?:<[^{};\n]+>)?\??|[A-Za-z_]\w*<\(\{[^;\n]*\}\)>\??))[ \t]+(?P<name>[A-Za-z_]\w*)(?:<[^{};()\n]+>)?[ \t]*\((?P<parameters>(?:[^;()]|\([^;()]*\))*)\)[ \t\r\n]*(?P<async>async\*?[ \t\r\n]*)?(?P<marker>\{|=>)").unwrap()
});
static NAMED_GETTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:(?:external|static|abstract|covariant)[ \t]+)*(?P<return>[A-Za-z_]\w*(?:<[^{};\n]+>)?\??)[ \t]+get[ \t]+(?P<name>[A-Za-z_]\w*)[ \t\r\n]*(?P<async>async\*?[ \t\r\n]*)?(?P<marker>\{|=>)").unwrap()
});
static CLOSURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\((?P<parameters>[^;{}()]*)\)[ \t\r\n]*(?P<async>async\*?[ \t\r\n]*)?(?P<marker>\{|=>)",
    )
    .unwrap()
});
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z_]\w*").unwrap());
static THROW_KEYWORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bthrow\b").unwrap());
static CATCH_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(?:\bon\s+[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:<[^>]+>)?\s+)(?:catch\s*\((?P<typed_parameters>[^)]*)\)\s*)?|\bcatch\s*\((?P<untyped_parameters>[^)]*)\)\s*)\{").unwrap()
});
static RETURN_NULL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\breturn\s+null\s*;").unwrap());
static RETURN_NULL_ONLY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*return\s+null\s*;\s*$").unwrap());
static THROWS_FAILURE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\brethrow\b|\bthrow\b").unwrap());
static INVOCATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:(?P<target>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*)?(?P<method>[A-Za-z_]\w*)\s*\(",
    )
    .unwrap()
});
static CONTEXT_USE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bcontext\b").unwrap());

#[cfg(test)]
mod tests;
