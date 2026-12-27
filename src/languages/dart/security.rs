use super::interpolations::argument_code;
use super::{IDENTIFIER, contains_identifier};
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::languages::dart::comments::{mask_comments, mask_comments_preserving_strings};
use crate::languages::line_at;
use crate::rule_catalog;
#[cfg(test)]
use crate::source_analysis_context::SourceAnalysisContext;

use super::{
    brace_depth, index::DartSourceIndex, matching_delimiter, skip_whitespace, split_top_level,
};

#[cfg(test)]
pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    analyze_index(&DartSourceIndex::new(context))
}

pub fn analyze_index(index: &DartSourceIndex<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in index.paths() {
        let original = index.source(path);
        let masked = mask_comments(index.masked_lines(path)).join("\n");
        let functions = functions(&masked);
        let classes = classes(&masked);
        let sql_constants = sql_constants(original, &masked, &classes);
        findings.extend(certificate_findings(path, &masked));
        findings.extend(invocation_findings(
            path,
            original,
            &masked,
            &functions,
            &classes,
            &sql_constants,
        ));
    }
    findings
}

#[derive(Debug)]
struct Function {
    start: usize,
    end: usize,
    parameters: BTreeSet<String>,
    locals: BTreeSet<String>,
}

fn functions(source: &str) -> Vec<Function> {
    let mut result = Vec::new();
    for captures in FUNCTION_START.captures_iter(source) {
        let name = captures.name("name").unwrap().as_str();
        if CONTROL_KEYWORDS.contains(&name) {
            continue;
        }
        let marker = captures.name("marker").unwrap();
        let end = if marker.as_str() == "{" {
            let Some(close) = matching_delimiter(source, marker.start(), b'{', b'}') else {
                continue;
            };
            close + 1
        } else {
            source[marker.end()..]
                .find(';')
                .map_or(source.len(), |relative| marker.end() + relative + 1)
        };
        let parameters = super::parameter_names(split_top_level(
            captures.name("parameters").unwrap().as_str(),
            b',',
        ));
        let locals = LOCAL_DECLARATION
            .captures_iter(&source[marker.end()..end])
            .filter_map(|declaration| declaration.get(1).map(|name| name.as_str().to_owned()))
            .collect();
        result.push(Function {
            start: captures.get(0).unwrap().start(),
            end,
            parameters,
            locals,
        });
    }
    result
}

fn enclosing_function(functions: &[Function], offset: usize) -> Option<&Function> {
    functions
        .iter()
        .filter(|function| function.start <= offset && offset < function.end)
        .min_by_key(|function| function.end - function.start)
}

#[derive(Debug)]
struct Class {
    name: String,
    start: usize,
    end: usize,
}

fn classes(source: &str) -> Vec<Class> {
    CLASS_START
        .captures_iter(source)
        .filter_map(|captures| {
            let whole = captures.get(0)?;
            let name = captures.get(1)?;
            let open = whole.end().checked_sub(1)?;
            Some(Class {
                name: name.as_str().to_owned(),
                start: whole.start(),
                end: matching_delimiter(source, open, b'{', b'}')?,
            })
        })
        .collect()
}

fn enclosing_class(classes: &[Class], offset: usize) -> Option<&Class> {
    classes
        .iter()
        .filter(|class| class.start <= offset && offset < class.end)
        .min_by_key(|class| class.end - class.start)
}

#[derive(Default)]
struct SqlConstants {
    top_level: BTreeSet<String>,
    by_class: BTreeMap<String, BTreeSet<String>>,
}

fn sql_constants(original: &str, masked: &str, classes: &[Class]) -> SqlConstants {
    let mut constants = SqlConstants::default();
    for captures in CONST_STRING.captures_iter(original) {
        let matched = captures.get(0).unwrap();
        let name = captures.get(1).unwrap().as_str().to_owned();
        if let Some(class) = enclosing_class(classes, matched.start()) {
            if matched.as_str().contains("static")
                && brace_depth(masked, class.start, matched.start()) == 1
            {
                constants
                    .by_class
                    .entry(class.name.clone())
                    .or_default()
                    .insert(name);
            }
        } else if brace_depth(masked, 0, matched.start()) == 0 {
            constants.top_level.insert(name);
        }
    }
    constants
}

fn certificate_findings(path: &str, source: &str) -> Vec<Finding> {
    CERTIFICATE_CALLBACK
        .find_iter(source)
        .map(|matched| {
            finding(
                "dart-bad-certificate-callback",
                path,
                line_at(source, matched.start()),
                "certificate callback accepts every certificate",
            )
        })
        .collect()
}

struct Invocation<'a> {
    target: &'a str,
    method: &'a str,
    start: usize,
    open: usize,
    close: usize,
}

fn invocations(source: &str) -> Vec<Invocation<'_>> {
    let mut result = Vec::new();
    for captures in INVOCATION.captures_iter(source) {
        let whole = captures.get(0).unwrap();
        let open = whole.end() - 1;
        let Some(close) = matching_delimiter(source, open, b'(', b')') else {
            continue;
        };
        result.push(Invocation {
            target: captures.name("target").map_or("", |value| value.as_str()),
            method: captures.name("method").unwrap().as_str(),
            start: captures.name("method").unwrap().start(),
            open,
            close,
        });
    }
    result
}

fn invocation_findings(
    path: &str,
    original: &str,
    masked: &str,
    functions: &[Function],
    classes: &[Class],
    constants: &SqlConstants,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for invocation in invocations(masked) {
        let arguments = &original[invocation.open + 1..invocation.close];
        let function = enclosing_function(functions, invocation.start);
        let qualification = qualify_invocation(
            &invocation,
            arguments,
            function,
            original,
            masked,
            classes,
            constants,
        );
        emit_invocation_findings(path, masked, &invocation, qualification, &mut findings);
    }
    findings
}

#[derive(Clone, Copy)]
enum PathInvocationKind {
    Constructor,
    Method,
}

struct InvocationQualification {
    sql_interpolation: bool,
    process_untrusted_argument: bool,
    path_traversal: Option<PathInvocationKind>,
    sensitive_data_logging: bool,
}

fn qualify_invocation(
    invocation: &Invocation<'_>,
    arguments: &str,
    function: Option<&Function>,
    original: &str,
    masked: &str,
    classes: &[Class],
    constants: &SqlConstants,
) -> InvocationQualification {
    let code = LazyCell::new(|| argument_code(arguments));
    let sql_interpolation = SQL_METHODS.contains(&invocation.method)
        && unsafe_sql(&code, invocation.start, function, classes, constants);
    let process_untrusted_argument = invocation.target == "Process"
        && PROCESS_METHODS.contains(&invocation.method)
        && references_parameter(&code, function, &COMMAND_INPUT_NAME);
    let path_kind = match (invocation.target, invocation.method) {
        ("", "File" | "Directory") => Some(PathInvocationKind::Constructor),
        ("File" | "Directory" | "p" | "path", method) if PATH_METHODS.contains(&method) => {
            Some(PathInvocationKind::Method)
        }
        _ => None,
    };
    let path_traversal = path_kind.filter(|_| {
        references_unguarded_path_parameter(&code, invocation.start, function, original, masked)
    });
    let sensitive_data_logging = (LOGGING_METHODS.contains(&invocation.method)
        || invocation.method == "print" && invocation.target.is_empty())
        && logs_sensitive_data(arguments, &code);
    InvocationQualification {
        sql_interpolation,
        process_untrusted_argument,
        path_traversal,
        sensitive_data_logging,
    }
}

fn emit_invocation_findings(
    path: &str,
    masked: &str,
    invocation: &Invocation<'_>,
    qualification: InvocationQualification,
    findings: &mut Vec<Finding>,
) {
    let line = line_at(masked, invocation.start);
    if qualification.sql_interpolation {
        let mut issue = finding(
            "dart-sql-interpolation",
            path,
            line,
            &format!("interpolated SQL reaches `{}`", invocation.method),
        );
        issue.end_line = line_at(masked, invocation.close);
        findings.push(issue);
    }
    if qualification.process_untrusted_argument {
        let mut process_finding = finding(
            "dart-process-untrusted-argument",
            path,
            line,
            "function input reaches a process invocation",
        );
        process_finding.end_line = line_at(masked, invocation.close);
        findings.push(process_finding);
    }
    if let Some(path_kind) = qualification.path_traversal {
        findings.push(finding(
            "dart-path-traversal",
            path,
            line,
            match path_kind {
                PathInvocationKind::Constructor => "function input is used as a filesystem path",
                PathInvocationKind::Method => {
                    "function input is used to construct a filesystem path"
                }
            },
        ));
    }
    if qualification.sensitive_data_logging {
        findings.push(finding(
            "dart-sensitive-data-logging",
            path,
            line,
            "sensitive value may be written to logs",
        ));
    }
}

fn unsafe_sql(
    arguments: &str,
    offset: usize,
    function: Option<&Function>,
    classes: &[Class],
    constants: &SqlConstants,
) -> bool {
    sql_text_arguments(arguments).any(|argument| {
        STRING_CONCATENATION.is_match(argument)
            || INTERPOLATION.captures_iter(argument).any(|captures| {
                let Some(expression) = captures.name("braced").or_else(|| captures.name("simple"))
                else {
                    return true;
                };
                !literal_sql_constant(
                    expression.as_str().trim(),
                    offset,
                    function,
                    classes,
                    constants,
                )
            })
    })
}

fn sql_text_arguments(arguments: &str) -> impl Iterator<Item = &str> {
    split_top_level(arguments, b',')
        .into_iter()
        .enumerate()
        .filter_map(|(index, argument)| {
            let argument = argument.trim();
            let sql = index == 0 || SQL_FRAGMENT.is_match(argument);
            (sql && !SQL_BIND_VALUES.is_match(argument) && !callback_argument(argument))
                .then_some(argument)
        })
}

// The shared inline SQL rule also checks assignments and unknown APIs.
// Narrow its evidence only when we can identify the enclosing SQL call.
pub(crate) fn has_sql_interpolation(line: &str, statement: usize) -> bool {
    let code = argument_code(line);
    if let Some(call) = invocations(&code).into_iter().rev().find(|call| {
        call.open < statement && statement < call.close && SQL_METHODS.contains(&call.method)
    }) {
        // Preserve separate dynamic statements on the same line.
        return INTERPOLATION.is_match(&code[..call.open])
            || INTERPOLATION.is_match(&code[call.close..])
            || sql_text_arguments(&code[call.open + 1..call.close])
                .any(|argument| INTERPOLATION.is_match(argument));
    }
    INTERPOLATION.is_match(&code)
}

fn callback_argument(argument: &str) -> bool {
    if !argument.starts_with('(') {
        return false;
    }
    let Some(close) = matching_delimiter(argument, 0, b'(', b')') else {
        return false;
    };
    let tail = argument[close + 1..].trim_start();
    let body = tail.strip_prefix("async").unwrap_or(tail).trim_start();
    body.starts_with('{') || body.starts_with("=>")
}

fn literal_sql_constant(
    expression: &str,
    offset: usize,
    function: Option<&Function>,
    classes: &[Class],
    constants: &SqlConstants,
) -> bool {
    if !SIMPLE_EXPRESSION.is_match(expression) {
        return false;
    }
    if let Some((prefix, name)) = expression.split_once('.') {
        return constants
            .by_class
            .get(prefix)
            .is_some_and(|names| names.contains(name));
    }
    if function.is_some_and(|function| {
        function.parameters.contains(expression) || function.locals.contains(expression)
    }) {
        return false;
    }
    enclosing_class(classes, offset)
        .and_then(|class| constants.by_class.get(&class.name))
        .is_some_and(|names| names.contains(expression))
        || constants.top_level.contains(expression)
}

fn references_parameter(arguments: &str, function: Option<&Function>, pattern: &Regex) -> bool {
    function.is_some_and(|function| {
        function.parameters.iter().any(|parameter| {
            pattern.is_match(parameter) && contains_identifier(arguments, parameter)
        })
    })
}

fn references_unguarded_path_parameter(
    arguments: &str,
    invocation: usize,
    function: Option<&Function>,
    original: &str,
    masked: &str,
) -> bool {
    let Some(function) = function else {
        return false;
    };
    function.parameters.iter().any(|parameter| {
        PATH_INPUT_NAME.is_match(parameter)
            && contains_identifier(arguments, parameter)
            && !has_complete_path_guard(original, masked, function.start, invocation, parameter)
    })
}

fn has_complete_path_guard(
    original: &str,
    masked: &str,
    function_start: usize,
    invocation: usize,
    parameter: &str,
) -> bool {
    for matched in IF_START.find_iter(&masked[function_start..invocation]) {
        let open = function_start + matched.end() - 1;
        let Some(close) = matching_delimiter(masked, open, b'(', b')') else {
            continue;
        };
        let Some((statement_end, exits)) = statement_end(masked, close + 1) else {
            continue;
        };
        if statement_end > invocation || !exits {
            continue;
        }
        let after = skip_whitespace(masked, statement_end);
        if masked[after..].starts_with("else") {
            continue;
        }
        let condition = &original[open + 1..close];
        if rejects_unsafe_path(condition, parameter) {
            return true;
        }
    }
    false
}

fn rejects_unsafe_path(condition: &str, parameter: &str) -> bool {
    let name = regex::escape(parameter);
    let Ok(unix) = Regex::new(&format!(r"{name}\s*\.\s*startsWith\s*\([^)]*/[^)]*\)")) else {
        return false;
    };
    let Ok(windows) = Regex::new(&format!(r"{name}\s*\.\s*startsWith\s*\([^)]*\\[^)]*\)")) else {
        return false;
    };
    let Ok(drive) = Regex::new(&format!(r"\w+\s*\.\s*hasMatch\s*\(\s*{name}\s*\)")) else {
        return false;
    };
    let Ok(parent) = Regex::new(&format!(
        r"{name}\s*\.\s*split\s*\([^)]*\)\s*\.\s*contains\s*\([^)]*\.\.[^)]*\)"
    )) else {
        return false;
    };
    unix.is_match(condition)
        && windows.is_match(condition)
        && drive.is_match(condition)
        && parent.is_match(condition)
}

fn statement_end(source: &str, offset: usize) -> Option<(usize, bool)> {
    let start = skip_whitespace(source, offset);
    if source.as_bytes().get(start) == Some(&b'{') {
        let close = matching_delimiter(source, start, b'{', b'}')?;
        let body = source[start + 1..close].trim_end();
        return Some((close + 1, EXITING_STATEMENT_END.is_match(body)));
    }
    let semicolon = source[start..]
        .find(';')
        .map(|relative| start + relative + 1)?;
    Some((
        semicolon,
        EXITING_STATEMENT_START.is_match(source[start..semicolon].trim_start()),
    ))
}

fn logs_sensitive_data(arguments: &str, code: &str) -> bool {
    let mut token = false;
    for identifier in IDENTIFIER.find_iter(code) {
        if code[identifier.end()..].trim_start().starts_with('.') {
            continue;
        }
        let name = identifier.as_str();
        if sensitive_identifier(name) {
            return true;
        }
        token |= name.eq_ignore_ascii_case("token");
    }
    token && RESET_PASSWORD_TOKEN.is_match(&mask_comments_preserving_strings(arguments))
}

fn sensitive_identifier(name: &str) -> bool {
    SENSITIVE_NAME.is_match(name) && !SENSITIVE_METADATA_SUFFIX.is_match(name)
}

fn finding(code: &str, path: &str, line: usize, message: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Dart security metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("Dart security severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: line,
        message: message.to_owned(),
        confidence: if matches!(
            code,
            "dart-sql-interpolation" | "dart-process-untrusted-argument"
        ) {
            "high"
        } else {
            "medium"
        }
        .to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

const CONTROL_KEYWORDS: [&str; 6] = ["if", "for", "while", "switch", "catch", "assert"];
const SQL_METHODS: [&str; 6] = [
    "execute",
    "query",
    "rawDelete",
    "rawInsert",
    "rawQuery",
    "rawUpdate",
];
const PROCESS_METHODS: [&str; 4] = ["run", "start", "runSync", "startDetached"];
const PATH_METHODS: [&str; 5] = ["join", "resolve", "open", "readAsString", "writeAsString"];
const LOGGING_METHODS: [&str; 7] = ["debug", "error", "info", "log", "severe", "warning", "warn"];

static FUNCTION_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?P<name>[A-Za-z_]\w*)\s*\((?P<parameters>(?:[^;()]|\([^;()]*\))*)\)\s*(?:async\s*)?(?P<marker>\{|=>)",
    )
    .unwrap()
});
static LOCAL_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:final|var|const|late(?:\s+final)?|[A-Za-z_]\w*(?:<[^;=]+>)?\??)\s+([A-Za-z_]\w*)\s*(?:=|;)").unwrap()
});
static CLASS_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bclass\s+([A-Za-z_]\w*)[^\{;]*\{").unwrap());
static CONST_STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:static\s+)?const\s+String\s+([A-Za-z_]\w*)\s*=\s*(?:r)?['"][^'"\r\n]*['"]\s*;"#,
    )
    .unwrap()
});
static CERTIFICATE_CALLBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)\b(?:badCertificateCallback|onBadCertificate)\s*=\s*(?:\([^;{}]*\)\s*=>\s*true\b|\([^;{}]*\)\s*\{[^{}]*\breturn\s+true\s*;[^{}]*\})").unwrap()
});
static INVOCATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:(?P<target>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*)?(?P<method>[A-Za-z_]\w*)\s*\(",
    )
    .unwrap()
});
static SQL_BIND_VALUES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:arguments|parameters|whereArgs|substitutionValues)\s*:")
        .expect("SQL bind argument regex must compile")
});
static SQL_FRAGMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:sql|query|table|where|orderBy|groupBy|having|columns)\s*:")
        .expect("SQL fragment name regex must compile")
});
static INTERPOLATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$(?:\{(?P<braced>[^}]+)\}|(?P<simple>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?))").unwrap()
});
static SIMPLE_EXPRESSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?$").unwrap());
static STRING_CONCATENATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"['\"]\s*\+|\+\s*['\"]"#).unwrap());
static COMMAND_INPUT_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)command|cmd|request|user|input").unwrap());
static PATH_INPUT_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)relativePath|requestPath|upload|userPath|inputPath").unwrap()
});
static IF_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bif\s*\(").unwrap());
static EXITING_STATEMENT_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:return\b|break(?:\s+\w+)?\s*;|continue(?:\s+\w+)?\s*;|throw\b)").unwrap()
});
static EXITING_STATEMENT_END: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:return\b[^;]*;|break(?:\s+\w+)?\s*;|continue(?:\s+\w+)?\s*;|throw\b[^;]*;)\s*$")
        .unwrap()
});
static SENSITIVE_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)password|secret|api_?key|access_?token|auth_?token|authorization|cookie|private_?key",
    )
    .unwrap()
});
static SENSITIVE_METADATA_SUFFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:length|limit|minimum|maximum|name|policy|requirements?)$").unwrap()
});
static RESET_PASSWORD_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)reset[\s_-]+password[\s_-]+token").unwrap());

#[cfg(test)]
mod tests;
