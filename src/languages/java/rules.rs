use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;
use crate::trivial_wrappers::mask_comments_and_strings;

pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let sources = context
        .sources()
        .iter()
        .filter(|(path, _)| path.ends_with(".java"))
        .map(|(path, source)| (path.as_str(), source.as_str()))
        .collect::<BTreeMap<_, _>>();
    if sources.is_empty() {
        return Vec::new();
    }

    let (mut findings, security_findings) = line_findings(&sources);
    findings.extend(ignored_future_results(&sources));
    findings.extend(catch_findings(&sources));
    findings.extend(hardcoded_secrets(&sources));
    findings.extend(package_cycles(&sources));
    findings.extend(resources_not_closed(&sources));
    findings.extend(loop_performance_findings(&sources));
    findings.extend(too_many_parameters(&sources));
    findings.extend(weak_crypto(&sources));
    findings.extend(security_findings);
    findings
}

#[derive(Clone, Copy)]
struct JavaLineFinding {
    code: &'static str,
    message: &'static str,
}

impl JavaLineFinding {
    fn emit(self, path: &str, line: usize) -> Finding {
        finding(self.code, path, line, self.message, "medium", Vec::new())
    }
}

fn line_findings(sources: &BTreeMap<&str, &str>) -> (Vec<Finding>, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut security_findings = Vec::new();
    for (path, source) in sources {
        let jdbc_source = JDBC_CONTEXT.is_match(source);
        let mut in_block_comment = false;
        let allow_console_output = is_java_test_or_command_line_source(path, source);
        let check_security = !(path.contains("/test/") && allow_console_output);
        let mut security_lines = Vec::new();
        let mut reported_object_input_stream = false;
        for (index, raw) in source.split('\n').enumerate() {
            let (without_comments, next_block_state) =
                java_code_without_comments(raw, in_block_comment);
            in_block_comment = next_block_state;
            let masked = mask_quoted_text(&without_comments);
            let line_number = index + 1;
            let candidates = classify_line_findings(
                raw,
                &without_comments,
                &masked,
                allow_console_output,
                jdbc_source,
                &mut reported_object_input_stream,
            );
            findings.extend(
                candidates
                    .into_iter()
                    .flatten()
                    .map(|candidate| candidate.emit(path, line_number)),
            );
            if check_security {
                security_lines.push(JavaSecurityLine {
                    command_execution: has_java_command_execution(&without_comments, &masked),
                    masked,
                });
            }
        }
        if check_security {
            security_boundary_findings(path, source, &security_lines, &mut security_findings);
        }
    }
    (findings, security_findings)
}

fn classify_line_findings(
    raw: &str,
    without_comments: &str,
    masked: &str,
    allow_console_output: bool,
    jdbc_source: bool,
    reported_object_input_stream: &mut bool,
) -> [Option<JavaLineFinding>; 7] {
    let object_input_stream =
        !*reported_object_input_stream && OBJECT_INPUT_STREAM_CONSTRUCTION.is_match(masked);
    *reported_object_input_stream |= object_input_stream;
    let print_stacktrace = !allow_console_output && PRINT_STACKTRACE.is_match(masked);
    let sensitive_random = raw.contains("new Random(") && SENSITIVE_RANDOM.is_match(raw);
    let sql_string_build = jdbc_source && has_sql_string_build(raw);
    let string_identity = has_string_identity_comparison(without_comments);
    let system_out = !allow_console_output && SYSTEM_OUT.is_match(masked);
    let thread_sleep = THREAD_SLEEP.is_match(masked);

    [
        object_input_stream.then_some(JavaLineFinding {
            code: "java-objectinputstream",
            message: "ObjectInputStream constructed",
        }),
        print_stacktrace.then_some(JavaLineFinding {
            code: "java-print-stacktrace",
            message: "printStackTrace used",
        }),
        sensitive_random.then_some(JavaLineFinding {
            code: "java-random-security",
            message: "java.util.Random appears used for sensitive value",
        }),
        sql_string_build.then_some(JavaLineFinding {
            code: "java-sql-string-build",
            message: "SQL appears concatenated",
        }),
        string_identity.then_some(JavaLineFinding {
            code: "java-string-equals",
            message: "string compared with ==/!=",
        }),
        system_out.then_some(JavaLineFinding {
            code: "java-system-out",
            message: "System.out/System.err logging used",
        }),
        thread_sleep.then_some(JavaLineFinding {
            code: "java-thread-sleep",
            message: "Thread.sleep used",
        }),
    ]
}

fn has_sql_string_build(line: &str) -> bool {
    SQL_STRING_BUILD.captures_iter(line).any(|capture| {
        let suffix = &line[capture.get(0).unwrap().end()..];
        suffix
            .chars()
            .next()
            .is_some_and(|character| character != '"' && !character.is_whitespace())
    })
}

fn has_string_identity_comparison(line: &str) -> bool {
    STRING_IDENTITY.find_iter(line).any(|candidate| {
        !inside_java_quote(line, candidate.start())
            && !is_boolean_string_method_comparison(line, candidate.start(), candidate.end())
    })
}

fn is_boolean_string_method_comparison(line: &str, start: usize, end: usize) -> bool {
    BOOLEAN_OPERAND.is_match(&line[..start]) && line[end..].trim_start().starts_with('.')
}

#[derive(Clone, Copy)]
enum JavaQuotePosition {
    Code,
    Quoted { delimiter: u8, escaped: bool },
}

impl JavaQuotePosition {
    fn advance(self, byte: u8) -> Self {
        match self {
            Self::Code if matches!(byte, b'"' | b'\'') => Self::Quoted {
                delimiter: byte,
                escaped: false,
            },
            Self::Code => Self::Code,
            Self::Quoted {
                delimiter,
                escaped: true,
            } => Self::Quoted {
                delimiter,
                escaped: false,
            },
            Self::Quoted {
                delimiter,
                escaped: false,
            } if byte == b'\\' => Self::Quoted {
                delimiter,
                escaped: true,
            },
            Self::Quoted {
                delimiter,
                escaped: false,
            } if byte == delimiter => Self::Code,
            quoted @ Self::Quoted { .. } => quoted,
        }
    }
}

fn inside_java_quote(line: &str, offset: usize) -> bool {
    let state = line.as_bytes()[..offset]
        .iter()
        .copied()
        .fold(JavaQuotePosition::Code, JavaQuotePosition::advance);
    matches!(state, JavaQuotePosition::Quoted { .. })
}

fn is_java_test_or_command_line_source(path: &str, source: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    JAVA_TEST_PATH.is_match(&normalized)
        || JAVA_CLI_PATH.is_match(&normalized)
        || file_name.contains("CommandLine")
        || file_name.contains("Console")
        || file_name.ends_with("Cli.java")
        || JAVA_MAIN_METHOD.is_match(source)
        || PRINT_TO_CONSOLE_METHOD.is_match(source)
}

fn catch_findings(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, raw_source) in sources {
        let source = mask_comments_and_strings(raw_source);
        for header in CATCH_EXCEPTION.captures_iter(&source) {
            let matched = header.get(0).unwrap();
            let open = matched.end() - 1;
            let preserves = matching_delimiter(&source, open, '{', '}').is_some_and(|close| {
                preserves_caught_exception(&source[open + 1..close], &header[1])
            });
            if !preserves {
                findings.push(finding(
                    "java-catch-exception",
                    path,
                    line_at(&source, matched.start()),
                    "broad Java exception handler",
                    "medium",
                    Vec::new(),
                ));
            }
        }
        for catch_match in EMPTY_CATCH.find_iter(&source) {
            let original = &raw_source[catch_match.start()..catch_match.end()];
            if original.contains("//")
                || original.contains("/*")
                || IGNORED_CATCH_PARAMETER.is_match(original)
            {
                continue;
            }
            findings.push(finding(
                "java-empty-catch",
                path,
                line_at(&source, catch_match.start()),
                "catch block is empty",
                "high",
                Vec::new(),
            ));
        }
    }
    findings
}

fn preserves_caught_exception(body: &str, parameter: &str) -> bool {
    let Some(rethrow) = DIRECT_RETHROW.find(body) else {
        return false;
    };
    let thrown = rethrow
        .as_str()
        .split_whitespace()
        .nth(1)
        .map(|name| name.trim_end_matches(';'));
    if thrown != Some(parameter) {
        return false;
    }
    let mut prefix = body[..rethrow.start()].trim();
    if prefix.contains(['{', '}', '=']) || prefix.contains("->") {
        return false;
    }
    while !prefix.is_empty() {
        let Some(logging) = LOGGING_CALL.find(prefix) else {
            return false;
        };
        let Some(close) = matching_delimiter(prefix, logging.end() - 1, '(', ')') else {
            return false;
        };
        let Some(rest) = prefix[close + 1..].trim_start().strip_prefix(';') else {
            return false;
        };
        prefix = rest.trim_start();
    }
    true
}

fn hardcoded_secrets(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let mut in_block_comment = false;
        for (index, raw) in source.split('\n').enumerate() {
            let (line, next_block_state) = java_code_without_comments(raw, in_block_comment);
            in_block_comment = next_block_state;
            if is_hardcoded_secret_candidate(&line) {
                findings.push(hardcoded_secret_finding(path, index + 1));
            }
        }
    }
    findings
}

fn is_hardcoded_secret_candidate(line: &str) -> bool {
    let Some(assignment) = LITERAL_ASSIGNMENT.captures(line) else {
        return false;
    };
    let identifier = &assignment[1];
    let literal = &assignment[2];
    let lower_identifier = identifier.to_ascii_lowercase();
    let lower_literal = literal.to_ascii_lowercase();
    let normalized_identifier = normalize_alphanumeric(&lower_identifier);
    let normalized_literal = normalize_alphanumeric(&lower_literal);

    SECRET_IDENTIFIER.is_match(&lower_identifier)
        && !is_excluded_secret_assignment(
            line,
            identifier,
            literal,
            &lower_identifier,
            &lower_literal,
            &normalized_identifier,
            &normalized_literal,
        )
}

fn is_excluded_secret_assignment(
    line: &str,
    identifier: &str,
    literal: &str,
    lower_identifier: &str,
    lower_literal: &str,
    normalized_identifier: &str,
    normalized_literal: &str,
) -> bool {
    literal.trim().is_empty()
        || is_symbolic_credential_reference(
            identifier,
            literal,
            normalized_identifier,
            normalized_literal,
        )
        || is_non_credential_identifier(lower_identifier)
        || is_non_secret_literal(
            literal,
            lower_identifier,
            lower_literal,
            normalized_identifier,
            normalized_literal,
        )
        || is_runtime_secret_lookup(line)
}

fn is_non_credential_identifier(lower_identifier: &str) -> bool {
    NON_CREDENTIAL_KEY.is_match(lower_identifier) || NON_CREDENTIAL_ROLE.is_match(lower_identifier)
}

fn is_non_secret_literal(
    literal: &str,
    lower_identifier: &str,
    lower_literal: &str,
    normalized_identifier: &str,
    normalized_literal: &str,
) -> bool {
    normalized_identifier == normalized_literal
        || literal.trim().len() != literal.len()
        || (normalized_literal
            .chars()
            .all(|value| value.is_ascii_digit())
            && normalized_literal.len() < 8)
        || SYMBOLIC_LITERAL.is_match(literal)
        || PLACEHOLDER_LITERAL.is_match(normalized_literal)
        || (CREDENTIAL_PLACEHOLDER.is_match(lower_literal)
            && lower_identifier
                .split('_')
                .any(|part| part == lower_literal))
}

fn is_runtime_secret_lookup(line: &str) -> bool {
    line.to_ascii_lowercase().contains("system.getenv")
        || line.to_ascii_lowercase().contains("getproperty")
}

fn hardcoded_secret_finding(path: &str, line: usize) -> Finding {
    finding(
        "java-hardcoded-secret",
        path,
        line,
        "possible hardcoded secret",
        "medium",
        Vec::new(),
    )
}

fn normalize_alphanumeric(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect()
}

fn is_symbolic_credential_reference(
    identifier: &str,
    literal: &str,
    normalized_identifier: &str,
    normalized_literal: &str,
) -> bool {
    if LEXICAL_TOKEN_IDENTIFIER.is_match(identifier) && LEXICAL_TOKEN_LITERAL.is_match(literal) {
        return true;
    }
    if UPPERCASE_IDENTIFIER.is_match(identifier)
        && (literal.contains('%') || literal.contains("{{"))
    {
        return true;
    }
    if (literal.contains('-') || literal.contains('_'))
        && normalized_literal.ends_with(normalized_identifier)
    {
        return true;
    }
    ["key", "token", "password", "secret"].iter().any(|suffix| {
        normalized_identifier
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix == normalized_literal)
    })
}

fn weak_crypto(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let lines = source.split('\n').collect::<Vec<_>>();
        let mut in_block_comment = false;
        for (index, raw) in lines.iter().enumerate() {
            let (code, next_block_state) = java_code_without_comments(raw, in_block_comment);
            in_block_comment = next_block_state;
            if !(OBSOLETE_CIPHER.is_match(&code)
                || LEGACY_DIGEST.is_match(&code) && has_security_context(&lines, index))
            {
                continue;
            }
            findings.push(finding(
                "java-weak-crypto",
                path,
                index + 1,
                "weak cryptography referenced",
                "medium",
                Vec::new(),
            ));
        }
    }
    findings
}

fn has_security_context(lines: &[&str], index: usize) -> bool {
    let mut context = lines[index].to_ascii_lowercase();
    let first = index.saturating_sub(12);
    for previous in (first..index).rev() {
        let candidate = lines[previous];
        if METHOD_CONTEXT.is_match(candidate) {
            context.push(' ');
            context.push_str(&candidate.to_ascii_lowercase());
            break;
        }
    }
    SECURITY_CONTEXT.is_match(&context)
}

#[derive(Debug)]
struct JavaFunction<'a> {
    path: &'a str,
    name: String,
    line: usize,
    source: String,
}

fn java_functions<'a>(sources: &'a BTreeMap<&str, &str>) -> Vec<JavaFunction<'a>> {
    let mut functions = Vec::new();
    for (path, raw_source) in sources {
        let commentless = java_source_without_comments(raw_source);
        let source = mask_quoted_text(&commentless);
        let lines = source.split('\n').collect::<Vec<_>>();
        let mut index = 0;
        while index < lines.len() {
            let declaration_line = LEADING_CLOSERS.replace(lines[index].trim_start(), "");
            let Some(method) = JAVA_METHOD.captures(&declaration_line) else {
                index += 1;
                continue;
            };
            if JAVA_CONTROL.is_match(&declaration_line) {
                index += 1;
                continue;
            }
            let mut depth = 0isize;
            let mut started = false;
            let mut end = index;
            while end < lines.len() {
                depth += lines[end].matches('{').count() as isize;
                depth -= lines[end].matches('}').count() as isize;
                started |= lines[end].contains('{');
                if started && depth <= 0 {
                    break;
                }
                end += 1;
            }
            let exclusive_end = (end + 1).min(lines.len());
            functions.push(JavaFunction {
                path,
                name: method[1].to_owned(),
                line: index + 1,
                source: lines[index..exclusive_end].join("\n"),
            });
            index = exclusive_end;
        }
    }
    functions
}

fn resources_not_closed(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for function in java_functions(sources) {
        for allocation in CLOSEABLE_ALLOCATION.captures_iter(&function.source) {
            let (Some(allocation_match), Some(variable)) = (allocation.get(0), allocation.get(1))
            else {
                continue;
            };
            let variable = variable.as_str();
            let escaped = regex::escape(variable);
            let Ok(close) = Regex::new(&format!(r"\b{escaped}\.close\s*\(")) else {
                continue;
            };
            let Ok(returned) = Regex::new(&format!(r"\breturn\s+{escaped}\s*;")) else {
                continue;
            };
            let Ok(escaped_to_callee) = Regex::new(&format!(r"(?:\(|,)\s*{escaped}\s*(?:,|\))"))
            else {
                continue;
            };
            if close.is_match(&function.source)
                || TRY_WITH_RESOURCES.is_match(&function.source)
                || returned.is_match(&function.source)
                || escaped_to_callee.is_match(&function.source[allocation_match.end()..])
            {
                continue;
            }
            findings.push(finding(
                "java-resource-not-closed",
                function.path,
                function.line
                    + function.source[..allocation_match.start()]
                        .matches('\n')
                        .count(),
                &format!("locally-created resource `{variable}` is not closed"),
                "high",
                Vec::new(),
            ));
        }
    }
    findings
}

fn too_many_parameters(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for function in java_functions(sources) {
        let Some(open) = function.source.find('(') else {
            continue;
        };
        if has_externally_defined_signature(sources[function.path], function.line)
            || is_forwarding_constructor(&function.source)
        {
            continue;
        }
        let Some(close) = matching_delimiter(&function.source, open, '(', ')') else {
            continue;
        };
        let count = parameter_count(&function.source[open + 1..close]);
        if count <= 7 {
            continue;
        }
        findings.push(finding(
            "java-too-many-parameters",
            function.path,
            function.line,
            &format!("`{}` has {count} parameters", function.name),
            "high",
            Vec::new(),
        ));
    }
    findings
}

fn has_externally_defined_signature(source: &str, declaration_line: usize) -> bool {
    let lines = source.split('\n').collect::<Vec<_>>();
    if declaration_line < 2 {
        return false;
    }
    let first = declaration_line.saturating_sub(12);
    for index in (first..declaration_line - 1).rev() {
        let line = lines[index].trim();
        if line.is_empty() {
            continue;
        }
        if let Some(annotation) = ANNOTATION.captures(line) {
            if EXTERNAL_SIGNATURE_ANNOTATIONS.contains(&&annotation[1]) {
                return true;
            }
            continue;
        }
        if line.contains(';') || line.contains('{') || line.contains('}') {
            break;
        }
    }
    false
}

fn is_forwarding_constructor(source: &str) -> bool {
    FORWARDING_CONSTRUCTOR.is_match(source)
}

fn parameter_count(parameters: &str) -> usize {
    let mut counter = ParameterCounter::default();
    for character in parameters.chars() {
        counter.consume(character);
    }
    counter.finish()
}

#[derive(Default)]
struct ParameterCounter {
    scan: ParameterScanState,
    separators: usize,
    has_content: bool,
}

impl ParameterCounter {
    fn consume(&mut self, character: char) {
        self.has_content |= !character.is_whitespace();
        if self.scan.consume(character) {
            self.separators += 1;
        }
    }

    fn finish(self) -> usize {
        if self.has_content {
            self.separators + 1
        } else {
            0
        }
    }
}

#[derive(Default)]
struct ParameterScanState {
    generic_depth: usize,
    annotation_depth: usize,
    delimiter_depth: usize,
}

impl ParameterScanState {
    fn consume(&mut self, character: char) -> bool {
        match character {
            '<' => self.generic_depth += 1,
            '>' => self.generic_depth = self.generic_depth.saturating_sub(1),
            '(' => self.annotation_depth += 1,
            ')' => self.annotation_depth = self.annotation_depth.saturating_sub(1),
            '[' => self.delimiter_depth += 1,
            ']' => self.delimiter_depth = self.delimiter_depth.saturating_sub(1),
            ',' => return self.at_parameter_boundary(),
            _ => {}
        }
        false
    }

    fn at_parameter_boundary(&self) -> bool {
        self.generic_depth == 0 && self.annotation_depth == 0 && self.delimiter_depth == 0
    }
}

fn ignored_future_results(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, raw_source) in sources {
        let comments_masked = java_source_without_comments(raw_source);
        let code = mask_quoted_text(&comments_masked);
        for call in JAVA_IGNORED_FUTURE.captures_iter(&code) {
            let whole = call.get(0).unwrap();
            if call.name("receiver").is_some_and(|receiver| {
                !java_variable_type_before(&code, receiver.as_str(), whole.start())
                    .is_some_and(|(_, kind)| java_executor_type(kind))
            }) {
                continue;
            }
            if future_result_is_observed(&code, &whole) {
                continue;
            }
            findings.push(finding(
                "java-ignored-future",
                path,
                line_at(&code, whole.start()),
                "Future-returning asynchronous work is started without retaining its result",
                "high",
                Vec::new(),
            ));
        }
    }
    findings
}
fn future_result_is_observed(code: &str, call: &regex::Match<'_>) -> bool {
    let Some(open) = call.end().checked_sub(1) else {
        return false;
    };
    let Some(close) = matching_delimiter(code, open, '(', ')') else {
        return false;
    };
    let argument = code[open + 1..close].trim();
    if is_java_identifier(argument)
        && (java_variable_type_before(code, argument, call.start())
            .is_some_and(|(_, kind)| java_future_task_type(kind))
            || java_future_task_declared_before(code, argument, call.start()))
    {
        return true;
    }
    let after = code[close + 1..].trim_start();
    let before = code[..call.start()].trim_end();
    if before.ends_with(['(', ',']) && after.starts_with([')', ',']) {
        return true;
    }
    if after.starts_with(')') && list_stream_returns_future(code, before, call.start()) {
        return true;
    }
    if after.starts_with('.') {
        return true;
    }
    code[..call.start()]
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|line| {
            let line = line.trim_end();
            line.ends_with('=') || line == "return" || line.ends_with(" return")
        })
}

fn list_stream_returns_future(code: &str, before: &str, offset: usize) -> bool {
    let start = before.rfind([';', '{', '}']).map_or(0, |index| index + 1);
    let Some(receiver) = JAVA_LIST_STREAM_MAP
        .captures(&before[start..])
        .and_then(|capture| capture.name("receiver"))
    else {
        return false;
    };
    if before[..start + receiver.start()].trim_end().ends_with('.') {
        return false;
    }
    java_variable_type_before(code, receiver.as_str(), offset)
        .is_some_and(|(_, kind)| java_linear_collection_type(kind))
}

fn is_java_identifier(value: &str) -> bool {
    let mut characters = value.chars();
    characters
        .next()
        .is_some_and(|character| character == '$' || character == '_' || character.is_alphabetic())
        && characters
            .all(|character| character == '$' || character == '_' || character.is_alphanumeric())
}

fn java_future_task_type(variable_type: &str) -> bool {
    variable_type
        .split('<')
        .next()
        .and_then(|base| base.trim().rsplit('.').next())
        == Some("FutureTask")
}

fn java_future_task_declared_before(code: &str, variable: &str, offset: usize) -> bool {
    JAVA_FUTURE_TASK_DECLARATION
        .captures_iter(&code[..offset])
        .any(|capture| &capture[1] == variable)
}

// code-buster-ignore complex-function: one loop traversal shares source ranges and deduplication across performance rules.
fn loop_performance_findings(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, raw_source) in sources {
        let comments_masked = java_source_without_comments(raw_source);
        let code = mask_quoted_text(&comments_masked);
        let mut reported = BTreeSet::new();
        for loop_match in LOOP.find_iter(&code) {
            let Some(relative_open) = code[loop_match.start()..].find('{') else {
                continue;
            };
            let open = loop_match.start() + relative_open;
            let Some(close) = matching_delimiter(&code, open, '{', '}') else {
                continue;
            };
            let body = &code[open + 1..close];
            for concatenation in JAVA_STRING_CONCAT.captures_iter(body) {
                let whole = concatenation.get(0).unwrap();
                let variable = &concatenation[1];
                let offset = open + 1 + whole.start();
                if !java_variable_type_before(&code, variable, offset)
                    .is_some_and(|(declaration, kind)| declaration < open && java_string_type(kind))
                    || concatenation.get(2).is_some_and(|rhs| {
                        rhs.as_str() != variable
                            && concatenation
                                .get(3)
                                .is_none_or(|suffix| suffix.as_str() != variable)
                    })
                {
                    continue;
                }
                if reported.insert(("java-string-concat-in-loop", offset)) {
                    findings.push(finding(
                        "java-string-concat-in-loop",
                        path,
                        line_at(&code, offset),
                        &format!("String `{variable}` is concatenated inside a loop"),
                        "high",
                        Vec::new(),
                    ));
                }
            }
            let repeated_source = &comments_masked[open + 1..close];
            for compiled in JAVA_CONSTANT_PATTERN.captures_iter(repeated_source) {
                let whole = compiled.get(0).unwrap();
                let offset = open + 1 + whole.start();
                if reported.insert(("java-pattern-compile-in-loop", offset)) {
                    findings.push(finding(
                        "java-pattern-compile-in-loop",
                        path,
                        line_at(&code, offset),
                        "constant regular expression is compiled inside a loop",
                        "high",
                        Vec::new(),
                    ));
                }
            }
            for membership in JAVA_LINEAR_MEMBERSHIP.captures_iter(body) {
                let whole = membership.get(0).unwrap();
                let variable = &membership[1];
                let offset = open + 1 + whole.start();
                if !java_variable_type_before(&code, variable, offset).is_some_and(
                    |(declaration, kind)| declaration < open && java_linear_collection_type(kind),
                ) {
                    continue;
                }
                if reported.insert(("java-linear-membership-in-loop", offset)) {
                    findings.push(finding(
                        "java-linear-membership-in-loop",
                        path,
                        line_at(&code, offset),
                        &format!("List `{variable}` performs linear membership inside a loop"),
                        "high",
                        Vec::new(),
                    ));
                }
            }
            for access in JAVA_INDEXED_ACCESS.captures_iter(body) {
                let whole = access.get(0).unwrap();
                let variable = &access[1];
                let offset = open + 1 + whole.start();
                if !java_variable_type_before(&code, variable, offset).is_some_and(
                    |(declaration, kind)| declaration < open && java_linked_list_type(kind),
                ) {
                    continue;
                }
                if reported.insert(("java-linked-list-indexed-loop", offset)) {
                    findings.push(finding(
                        "java-linked-list-indexed-loop",
                        path,
                        line_at(&code, offset),
                        &format!("LinkedList `{variable}` is accessed by index inside a loop"),
                        "high",
                        Vec::new(),
                    ));
                }
            }
        }
    }
    findings
}

fn java_variable_type_before<'source>(
    code: &'source str,
    variable: &str,
    offset: usize,
) -> Option<(usize, &'source str)> {
    JAVA_VARIABLE_DECLARATION
        .captures_iter(&code[..offset])
        .filter(|capture| &capture[2] == variable)
        .last()
        .and_then(|capture| Some((capture.get(0)?.start(), capture.get(1)?.as_str().trim())))
}

fn java_string_type(variable_type: &str) -> bool {
    variable_type == "String" || variable_type.ends_with(".String")
}

fn java_linear_collection_type(variable_type: &str) -> bool {
    variable_type
        .split('<')
        .next()
        .and_then(|base| base.trim().rsplit('.').next())
        .is_some_and(|base| matches!(base, "List" | "ArrayList" | "LinkedList" | "Vector"))
}
fn java_linked_list_type(variable_type: &str) -> bool {
    variable_type
        .split('<')
        .next()
        .and_then(|base| base.trim().rsplit('.').next())
        == Some("LinkedList")
}

fn java_executor_type(variable_type: &str) -> bool {
    variable_type
        .split('<')
        .next()
        .and_then(|base| base.trim().rsplit('.').next())
        .is_some_and(|base| {
            matches!(
                base,
                "ExecutorService"
                    | "ScheduledExecutorService"
                    | "ListeningExecutorService"
                    | "ListeningScheduledExecutorService"
            )
        })
}

fn package_cycles(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let packages = index_packages(sources);
    let edges = build_package_graph(sources, &packages);
    emit_package_cycles(&edges)
}

struct PackageIndex<'a> {
    owners: BTreeMap<&'a str, (String, String)>,
    nodes_by_package: BTreeMap<String, BTreeSet<String>>,
}

fn index_packages<'a>(sources: &BTreeMap<&'a str, &str>) -> PackageIndex<'a> {
    let mut owners = BTreeMap::new();
    let mut nodes_by_package = BTreeMap::<String, BTreeSet<String>>::new();
    for (&path, source) in sources {
        let Some(package) = PACKAGE
            .captures(source)
            .map(|capture| capture[1].to_owned())
        else {
            continue;
        };
        let module = module_for(path).to_owned();
        let node = package_node(&module, &package);
        owners.insert(path, (module, package.clone()));
        nodes_by_package.entry(package).or_default().insert(node);
    }
    PackageIndex {
        owners,
        nodes_by_package,
    }
}

fn build_package_graph(
    sources: &BTreeMap<&str, &str>,
    packages: &PackageIndex<'_>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut edges = packages
        .nodes_by_package
        .values()
        .flatten()
        .map(|node| (node.clone(), BTreeSet::new()))
        .collect::<BTreeMap<_, _>>();
    for (path, source) in sources {
        let Some((owner_module, owner_package)) = packages.owners.get(path) else {
            continue;
        };
        let owner_node = package_node(owner_module, owner_package);
        for import in IMPORT.captures_iter(source) {
            add_import_dependency(
                &mut edges,
                packages,
                owner_module,
                owner_package,
                &owner_node,
                &import[1],
            );
        }
    }
    edges
}

fn add_import_dependency(
    edges: &mut BTreeMap<String, BTreeSet<String>>,
    packages: &PackageIndex<'_>,
    owner_module: &str,
    owner_package: &str,
    owner_node: &str,
    imported: &str,
) {
    let Some(target) = resolve_import_target(packages, owner_module, owner_package, imported)
    else {
        return;
    };
    if target == owner_node {
        return;
    }
    let Some(owner_edges) = edges.get_mut(owner_node) else {
        return;
    };
    owner_edges.insert(target);
}

fn resolve_import_target(
    packages: &PackageIndex<'_>,
    owner_module: &str,
    owner_package: &str,
    imported: &str,
) -> Option<String> {
    let package = imported_package(&packages.nodes_by_package, imported)?;
    if package == owner_package {
        return None;
    }
    let candidates = &packages.nodes_by_package[package];
    let same_module = package_node(owner_module, package);
    if candidates.contains(&same_module) {
        Some(same_module)
    } else if candidates.len() == 1 {
        candidates.first().cloned()
    } else {
        None
    }
}

fn imported_package<'a>(
    nodes_by_package: &'a BTreeMap<String, BTreeSet<String>>,
    imported: &str,
) -> Option<&'a str> {
    nodes_by_package
        .keys()
        .filter(|candidate| {
            imported == candidate.as_str() || imported.starts_with(&format!("{candidate}."))
        })
        .max_by_key(|candidate| candidate.len())
        .map(String::as_str)
}

fn emit_package_cycles(edges: &BTreeMap<String, BTreeSet<String>>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for component in strongly_connected_components(edges) {
        if let Some(finding) = package_cycle_finding(edges, &component) {
            findings.push(finding);
        }
    }
    findings
}

fn package_cycle_finding(
    edges: &BTreeMap<String, BTreeSet<String>>,
    component: &BTreeSet<String>,
) -> Option<Finding> {
    if component.len() < 2 {
        return None;
    }
    let cycle = representative_cycle(edges, component)?;
    let cycle_start = cycle.first()?;
    let represented = cycle.iter().cloned().collect::<BTreeSet<_>>();
    let related = component
        .difference(&represented)
        .take(20)
        .map(|node| display_package_node(node))
        .collect::<Vec<_>>();
    let description = cycle.join(" -> ");
    let size_detail = if component.len() > represented.len() {
        format!(
            " ({} modules in strongly connected component)",
            component.len()
        )
    } else {
        String::new()
    };
    Some(finding(
        "java-package-cycle",
        &display_package_node(cycle_start),
        1,
        &format!("package cycle: {description}{size_detail}"),
        "high",
        related,
    ))
}

struct Tarjan<'a> {
    edges: &'a BTreeMap<String, BTreeSet<String>>,
    next_index: usize,
    indices: BTreeMap<String, usize>,
    low_links: BTreeMap<String, usize>,
    stack: Vec<String>,
    on_stack: BTreeSet<String>,
    components: Vec<BTreeSet<String>>,
}

impl<'a> Tarjan<'a> {
    fn new(edges: &'a BTreeMap<String, BTreeSet<String>>) -> Self {
        Self {
            edges,
            next_index: 0,
            indices: BTreeMap::new(),
            low_links: BTreeMap::new(),
            stack: Vec::new(),
            on_stack: BTreeSet::new(),
            components: Vec::new(),
        }
    }

    fn collect_components(mut self) -> Vec<BTreeSet<String>> {
        for node in self.edges.keys() {
            if !self.indices.contains_key(node) {
                self.visit(node);
            }
        }
        self.components
    }

    fn visit(&mut self, node: &str) {
        let Some(dependencies) = self.edges.get(node) else {
            return;
        };
        self.begin_visit(node);
        for dependency in dependencies {
            self.follow_dependency(node, dependency);
        }
        self.finalize_component(node);
    }

    fn begin_visit(&mut self, node: &str) {
        let index = self.next_index;
        self.next_index += 1;
        self.indices.insert(node.to_owned(), index);
        self.low_links.insert(node.to_owned(), index);
        self.stack.push(node.to_owned());
        self.on_stack.insert(node.to_owned());
    }

    fn follow_dependency(&mut self, node: &str, dependency: &str) {
        if !self.edges.contains_key(dependency) {
            return;
        }
        if !self.indices.contains_key(dependency) {
            self.visit(dependency);
            self.apply_child_low_link(node, dependency);
        } else if self.on_stack.contains(dependency) {
            self.apply_back_edge(node, dependency);
        }
    }

    fn apply_child_low_link(&mut self, node: &str, dependency: &str) {
        let low = self.low_links[node].min(self.low_links[dependency]);
        self.low_links.insert(node.to_owned(), low);
    }

    fn apply_back_edge(&mut self, node: &str, dependency: &str) {
        let low = self.low_links[node].min(self.indices[dependency]);
        self.low_links.insert(node.to_owned(), low);
    }

    fn finalize_component(&mut self, node: &str) {
        if self.low_links[node] != self.indices[node] {
            return;
        }
        let mut component = BTreeSet::new();
        loop {
            let Some(member) = self.stack.pop() else {
                return;
            };
            let is_root = member == node;
            self.on_stack.remove(&member);
            component.insert(member);
            if is_root {
                break;
            }
        }
        self.components.push(component);
    }
}

fn strongly_connected_components(
    edges: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<BTreeSet<String>> {
    Tarjan::new(edges).collect_components()
}

fn representative_cycle(
    edges: &BTreeMap<String, BTreeSet<String>>,
    component: &BTreeSet<String>,
) -> Option<Vec<String>> {
    fn search(
        current: &str,
        start: &str,
        edges: &BTreeMap<String, BTreeSet<String>>,
        component: &BTreeSet<String>,
        path: &mut Vec<String>,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        path.push(current.to_owned());
        visited.insert(current.to_owned());
        let Some(dependencies) = edges.get(current) else {
            path.pop();
            return false;
        };
        for next in dependencies {
            if !component.contains(next) {
                continue;
            }
            if next == start {
                path.push(start.to_owned());
                return true;
            }
            if !visited.contains(next) && search(next, start, edges, component, path, visited) {
                return true;
            }
        }
        path.pop();
        false
    }
    let start = component.first()?;
    let mut path = Vec::new();
    let mut visited = BTreeSet::new();
    search(start, start, edges, component, &mut path, &mut visited).then_some(path)
}

fn module_for(path: &str) -> &str {
    const STANDARD_MARKER: &str = "/src/main/java/";
    if let Some(index) = path.find(STANDARD_MARKER) {
        return &path[..index];
    }
    if let Some(rest) = path.strip_prefix("src/")
        && let Some(module_end) = rest.find('/')
        && rest[module_end + 1..].contains("/classes/")
    {
        return &path[..4 + module_end];
    }
    "."
}

fn package_node(module: &str, package: &str) -> String {
    if module == "." {
        package.to_owned()
    } else {
        format!("{module}::{package}")
    }
}

fn display_package_node(node: &str) -> String {
    if let Some((module, package)) = node.split_once("::") {
        let source_root = if module.starts_with("src/") {
            format!("{module}/share/classes")
        } else {
            format!("{module}/src/main/java")
        };
        format!("{source_root}/{}", package.replace('.', "/"))
    } else {
        node.replace('.', "/")
    }
}

fn matching_delimiter(source: &str, open: usize, opening: char, closing: char) -> Option<usize> {
    let mut depth = 0;
    for (offset, character) in source[open..].char_indices() {
        if character == opening {
            depth += 1;
        } else if character == closing {
            depth -= 1;
            if depth == 0 {
                return Some(open + offset);
            }
        }
    }
    None
}

fn java_source_without_comments(source: &str) -> String {
    let mut in_block_comment = false;
    source
        .split('\n')
        .map(|line| {
            let (code, next) = java_code_without_comments(line, in_block_comment);
            in_block_comment = next;
            code
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Clone, Copy)]
enum JavaCommentScanState {
    Code,
    BlockComment,
    LineComment,
    Quoted(char),
}

impl JavaCommentScanState {
    fn consume(self, character: char, next: Option<char>, result: &mut String) -> (Self, bool) {
        match self {
            Self::Code => Self::consume_code(character, next, result),
            Self::BlockComment => Self::consume_block_comment(character, next, result),
            Self::LineComment => {
                push_masked_character(character, result);
                (Self::LineComment, false)
            }
            Self::Quoted(delimiter) => Self::consume_quoted(character, next, delimiter, result),
        }
    }

    fn consume_code(character: char, next: Option<char>, result: &mut String) -> (Self, bool) {
        match (character, next) {
            ('/', Some('/')) => {
                result.push_str("  ");
                (Self::LineComment, true)
            }
            ('/', Some('*')) => {
                result.push_str("  ");
                (Self::BlockComment, true)
            }
            (delimiter @ ('"' | '\''), _) => {
                result.push(delimiter);
                (Self::Quoted(delimiter), false)
            }
            _ => {
                result.push(character);
                (Self::Code, false)
            }
        }
    }

    fn consume_block_comment(
        character: char,
        next: Option<char>,
        result: &mut String,
    ) -> (Self, bool) {
        if character == '*' && next == Some('/') {
            result.push_str("  ");
            (Self::Code, true)
        } else {
            push_masked_character(character, result);
            (Self::BlockComment, false)
        }
    }

    fn consume_quoted(
        character: char,
        next: Option<char>,
        delimiter: char,
        result: &mut String,
    ) -> (Self, bool) {
        result.push(character);
        match (character, next) {
            ('\\', Some(escaped)) => {
                result.push(escaped);
                (Self::Quoted(delimiter), true)
            }
            _ if character == delimiter => (Self::Code, false),
            _ => (Self::Quoted(delimiter), false),
        }
    }
}

fn java_code_without_comments(line: &str, in_block_comment: bool) -> (String, bool) {
    let mut result = String::with_capacity(line.len());
    let mut state = if in_block_comment {
        JavaCommentScanState::BlockComment
    } else {
        JavaCommentScanState::Code
    };
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        let (next_state, consume_next) =
            state.consume(character, characters.peek().copied(), &mut result);
        state = next_state;
        if consume_next {
            let _ = characters.next();
        }
    }
    (result, matches!(state, JavaCommentScanState::BlockComment))
}

#[derive(Clone, Copy)]
enum JavaQuoteScanState {
    Code,
    Quoted(char),
}

impl JavaQuoteScanState {
    fn consume(self, character: char, next: Option<char>, result: &mut String) -> (Self, bool) {
        match self {
            Self::Code => Self::consume_code(character, result),
            Self::Quoted(delimiter) => Self::consume_quoted(character, next, delimiter, result),
        }
    }

    fn consume_code(character: char, result: &mut String) -> (Self, bool) {
        if matches!(character, '"' | '\'') {
            result.push(' ');
            (Self::Quoted(character), false)
        } else {
            result.push(character);
            (Self::Code, false)
        }
    }

    fn consume_quoted(
        character: char,
        next: Option<char>,
        delimiter: char,
        result: &mut String,
    ) -> (Self, bool) {
        push_masked_character(character, result);
        if character == '\\' {
            return Self::consume_escape(next, delimiter, result);
        }
        if character == delimiter {
            (Self::Code, false)
        } else {
            (Self::Quoted(delimiter), false)
        }
    }

    fn consume_escape(escaped: Option<char>, delimiter: char, result: &mut String) -> (Self, bool) {
        if let Some(escaped) = escaped {
            push_masked_character(escaped, result);
            (Self::Quoted(delimiter), true)
        } else {
            (Self::Quoted(delimiter), false)
        }
    }
}

fn push_masked_character(character: char, result: &mut String) {
    if character == '\n' {
        result.push('\n');
    } else {
        result.extend(std::iter::repeat_n(' ', character.len_utf8()));
    }
}

fn mask_quoted_text(source: &str) -> String {
    let mut result = String::with_capacity(source.len());
    let mut state = JavaQuoteScanState::Code;
    let mut characters = source.chars().peekable();
    while let Some(character) = characters.next() {
        let (next_state, consume_next) =
            state.consume(character, characters.peek().copied(), &mut result);
        state = next_state;
        if consume_next {
            let _ = characters.next();
        }
    }
    result
}

fn line_at(source: &str, offset: usize) -> usize {
    source[..offset].matches('\n').count() + 1
}

struct JavaSecurityLine {
    command_execution: bool,
    masked: String,
}

fn security_boundary_findings(
    path: &str,
    source: &str,
    lines: &[JavaSecurityLine],
    findings: &mut Vec<Finding>,
) {
    for (index, line) in lines.iter().enumerate() {
        let line_number = index + 1;
        if line.command_execution {
            findings.push(finding(
                "java-command-execution",
                path,
                line_number,
                "shell or dynamic command execution invoked",
                "high",
                Vec::new(),
            ));
        }
        if JAVA_PERMISSIVE_HOSTNAME_VERIFIER.is_match(&line.masked)
            || has_empty_check_server_trusted(lines, index)
        {
            findings.push(finding(
                "java-insecure-tls",
                path,
                line_number,
                "TLS peer or hostname verification is bypassed",
                "high",
                Vec::new(),
            ));
        }
    }
    if source.contains("Factory") {
        push_xml_factory_findings(path, source, findings);
    }
}

fn has_java_command_execution(uncommented: &str, masked: &str) -> bool {
    (JAVA_RUNTIME_EXEC.is_match(masked) && !JAVA_RUNTIME_EXEC_STATIC.is_match(uncommented))
        || JAVA_PROCESS_BUILDER_SHELL.is_match(uncommented)
}

fn has_empty_check_server_trusted(lines: &[JavaSecurityLine], index: usize) -> bool {
    let line = &lines[index].masked;
    if !line.contains("checkServerTrusted") {
        return false;
    }
    let window_lines = &lines[index..(index + 4).min(lines.len())];
    let capacity = window_lines
        .iter()
        .map(|line| line.masked.len())
        .sum::<usize>()
        + window_lines.len()
        - 1;
    let mut window = String::with_capacity(capacity);
    window.push_str(line);
    for next in &window_lines[1..] {
        window.push(' ');
        window.push_str(&next.masked);
    }
    JAVA_EMPTY_CHECK_SERVER_TRUSTED.is_match(&window)
}

fn push_xml_factory_findings(path: &str, source: &str, findings: &mut Vec<Finding>) {
    let code = mask_comments_and_strings(source);
    let (mut line, mut previous, mut reported_line) = (1, 0, 0);
    for creation in JAVA_XML_FACTORY_CREATION.captures_iter(&code) {
        let call = creation.get(0).unwrap();
        let factory = creation.get(1).unwrap();
        line += code[previous..factory.start()].matches('\n').count();
        previous = factory.start();
        if line != reported_line
            && xml_factory_is_hardened(source, &code, call, factory.as_str()) != Some(true)
        {
            findings.push(finding(
                "java-xxe",
                path,
                line,
                "XML parser factory created without disabling external entities or DOCTYPE",
                "medium",
                Vec::new(),
            ));
            reported_line = line;
        }
    }
}

fn xml_factory_is_hardened(
    source: &str,
    code: &str,
    creation: regex::Match<'_>,
    factory: &str,
) -> Option<bool> {
    let declaration = code[..creation.start()]
        .rsplit([';', '{', '}'])
        .next()?
        .trim();
    let binding = xml_local_declaration(declaration)?;
    let after_call = matching_delimiter(code, creation.end() - 1, '(', ')')? + 1;
    let after_init = code[after_call..].trim_start().strip_prefix(';')?;
    let start = code.len() - after_init.len();
    Some(xml_settings_before_use(
        &source[start..],
        after_init,
        binding,
        factory,
    ))
}

fn xml_local_declaration(prefix: &str) -> Option<&str> {
    let local = JAVA_VARIABLE_DECLARATION.captures(prefix)?;
    let declaration = local.get(0)?;
    if declaration.end() != prefix.len()
        || !matches!(prefix[..declaration.start()].trim(), "" | "final")
    {
        return None;
    }
    Some(local.get(2)?.as_str())
}

struct XmlFactoryPolicy {
    setter: &'static str,
    keys: &'static [&'static str],
    safe_value: &'static str,
    creators: &'static [&'static str],
}

impl XmlFactoryPolicy {
    // None means the call may be followed by more configuration; a result
    // ends the scan at a creation site or an unsupported use.
    fn apply_call(
        &self,
        call: XmlFactoryCall<'_>,
        source: &str,
        code: &str,
        enabled: &mut [bool],
    ) -> Option<bool> {
        let XmlFactoryCall {
            prefix,
            name,
            arguments,
        } = call;
        match (prefix, name) {
            ("", name) if name == self.setter => update_xml_settings(
                &source[arguments.clone()],
                &code[arguments],
                self.keys,
                self.safe_value,
                enabled,
            ),
            ("", "setNamespaceAware") => {}
            ("", name) if name.starts_with("set") => enabled.fill(false),
            (prefix, "isNamespaceAware" | "getFeature" | "getProperty" | "getAttribute")
                if xml_direct_call_prefix(prefix) => {}
            (prefix, name) => {
                return Some(
                    self.creators.contains(&name)
                        && xml_direct_call_prefix(prefix)
                        && enabled.iter().all(|value| *value),
                );
            }
        }
        None
    }
}

fn xml_factory_policy(factory: &str) -> Option<XmlFactoryPolicy> {
    let (setter, keys, safe_value, creators): (_, &[&str], _, &[&str]) = match factory {
        "DocumentBuilderFactory" => (
            "setFeature",
            &["disallow-doctype-decl"],
            "true",
            &["newDocumentBuilder"],
        ),
        "SAXParserFactory" => (
            "setFeature",
            &["disallow-doctype-decl"],
            "true",
            &["newSAXParser"],
        ),
        "XMLInputFactory" => (
            "setProperty",
            &["SUPPORT_DTD", "IS_SUPPORTING_EXTERNAL_ENTITIES"],
            "false",
            &["createXMLEventReader", "createXMLStreamReader"],
        ),
        "TransformerFactory" => (
            "setAttribute",
            &["ACCESS_EXTERNAL_DTD", "ACCESS_EXTERNAL_STYLESHEET"],
            "\"\"",
            &["newTransformer", "newTemplates"],
        ),
        "SchemaFactory" => (
            "setProperty",
            &["ACCESS_EXTERNAL_DTD", "ACCESS_EXTERNAL_SCHEMA"],
            "\"\"",
            &["newSchema"],
        ),
        _ => return None,
    };
    Some(XmlFactoryPolicy {
        setter,
        keys,
        safe_value,
        creators,
    })
}

fn xml_settings_before_use(source: &str, code: &str, binding: &str, factory: &str) -> bool {
    let Some(policy) = xml_factory_policy(factory) else {
        return false;
    };
    let mut enabled = [false; 2];
    let enabled = &mut enabled[..policy.keys.len()];
    let window_end = code
        .match_indices('\n')
        .nth(15)
        .map_or(code.len(), |(end, _)| end);
    let mut start = 0;
    for (end, boundary) in xml_statement_boundaries(&code[..window_end]) {
        if boundary == "{" {
            // A nested scope may conditionally use or reconfigure the local.
            return false;
        }
        let statement_start = start;
        start = end + 1;
        let statement = &code[statement_start..end];
        match (boundary, xml_factory_use(statement, binding)) {
            ("}", Some(XmlFactoryUse::Unmentioned)) | (";", Some(XmlFactoryUse::Returned)) => {
                return enabled.iter().all(|value| *value);
            }
            (_, Some(XmlFactoryUse::Unmentioned)) => {}
            (";", Some(XmlFactoryUse::Call(call))) => {
                if let Some(result) =
                    policy.apply_call(call, &source[statement_start..end], statement, enabled)
                {
                    return result;
                }
            }
            _ => return false,
        }
    }
    false
}

enum XmlFactoryUse<'a> {
    Unmentioned,
    Returned,
    Call(XmlFactoryCall<'a>),
}

struct XmlFactoryCall<'a> {
    prefix: &'a str,
    name: &'a str,
    arguments: std::ops::Range<usize>,
}

fn xml_factory_use<'a>(statement: &'a str, binding: &str) -> Option<XmlFactoryUse<'a>> {
    let mut receivers = xml_local_references(statement, binding);
    let Some(receiver) = receivers.next() else {
        return Some(XmlFactoryUse::Unmentioned);
    };
    if receivers.next().is_some() {
        return None;
    }
    let prefix = statement[..receiver].trim();
    let tail_start = receiver + binding.len();
    let tail = &statement[tail_start..];
    if tail.trim().is_empty() {
        return (prefix == "return").then_some(XmlFactoryUse::Returned);
    }
    let call = JAVA_XML_FACTORY_CALL.captures(tail)?;
    let arguments_start = call.get(0)?.end();
    let arguments_end = matching_delimiter(tail, arguments_start - 1, '(', ')')?;
    tail[arguments_end + 1..]
        .trim()
        .is_empty()
        .then_some(XmlFactoryUse::Call(XmlFactoryCall {
            prefix,
            name: call.get(1)?.as_str(),
            arguments: tail_start + arguments_start..tail_start + arguments_end,
        }))
}

fn xml_direct_call_prefix(prefix: &str) -> bool {
    matches!(prefix, "" | "return")
        || prefix.strip_suffix('=').is_some_and(|target| {
            is_java_identifier(target.trim()) || xml_local_declaration(prefix).is_some()
        })
}

fn xml_statement_boundaries(code: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut parens = 0usize;
    code.match_indices(['(', ')', ';', '{', '}'])
        .filter(move |(_, token)| match *token {
            "(" => {
                parens += 1;
                false
            }
            ")" => {
                parens = parens.saturating_sub(1);
                false
            }
            ";" => parens == 0,
            _ => true,
        })
}

fn xml_local_references<'a>(
    statement: &'a str,
    binding: &'a str,
) -> impl Iterator<Item = usize> + 'a {
    let identifier = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    statement
        .match_indices(binding)
        .filter_map(move |(offset, name)| {
            let before = &statement[..offset];
            let after = &statement[offset + name.len()..];
            (!before.ends_with(identifier)
                && !before.trim_end().ends_with('.')
                && !after.starts_with(identifier))
            .then_some(offset)
        })
}

fn update_xml_settings(
    source: &str,
    code: &str,
    keys: &[&str],
    safe_value: &str,
    enabled: &mut [bool],
) {
    let Some(comma) = code.find(',') else {
        enabled.fill(false);
        return;
    };
    let args = java_source_without_comments(source);
    let Some(key) = xml_restriction_key(args[..comma].trim()) else {
        enabled.fill(false);
        return;
    };
    if let Some(index) = keys.iter().position(|known| *known == key) {
        let value = match args[comma + 1..].trim() {
            "Boolean.FALSE" | "java.lang.Boolean.FALSE" => "false",
            "Boolean.TRUE" | "java.lang.Boolean.TRUE" => "true",
            value => value,
        };
        enabled[index] = value == safe_value;
    }
}

fn xml_restriction_key(key: &str) -> Option<&str> {
    match key {
        r#""http://apache.org/xml/features/disallow-doctype-decl""# => {
            Some("disallow-doctype-decl")
        }
        r#""javax.xml.stream.supportDTD""# => Some("SUPPORT_DTD"),
        r#""javax.xml.stream.isSupportingExternalEntities""# => {
            Some("IS_SUPPORTING_EXTERNAL_ENTITIES")
        }
        r#""http://javax.xml.XMLConstants/property/accessExternalDTD""# => {
            Some("ACCESS_EXTERNAL_DTD")
        }
        r#""http://javax.xml.XMLConstants/property/accessExternalSchema""# => {
            Some("ACCESS_EXTERNAL_SCHEMA")
        }
        r#""http://javax.xml.XMLConstants/property/accessExternalStylesheet""# => {
            Some("ACCESS_EXTERNAL_STYLESHEET")
        }
        _ => {
            if key
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .is_some_and(|value| !value.contains(['\\', '"']))
            {
                // A known literal for another property leaves settings intact.
                return Some(key);
            }
            let (owner, name) = key.rsplit_once('.')?;
            let name = name.trim();
            match (owner.trim(), name) {
                (
                    "XMLInputFactory" | "javax.xml.stream.XMLInputFactory",
                    "SUPPORT_DTD" | "IS_SUPPORTING_EXTERNAL_ENTITIES",
                )
                | (
                    "XMLConstants" | "javax.xml.XMLConstants",
                    "ACCESS_EXTERNAL_DTD"
                    | "ACCESS_EXTERNAL_SCHEMA"
                    | "ACCESS_EXTERNAL_STYLESHEET"
                    | "FEATURE_SECURE_PROCESSING",
                ) => Some(name),
                _ => None,
            }
        }
    }
}

fn finding(
    code: &str,
    path: &str,
    line: usize,
    message: &str,
    confidence: &str,
    related_files: Vec<String>,
) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Java rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: 0,
        message: message.to_owned(),
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files,
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

const EXTERNAL_SIGNATURE_ANNOTATIONS: &[&str] = &[
    "Inject",
    "ModifyArg",
    "ModifyArgs",
    "ModifyConstant",
    "ModifyExpressionValue",
    "ModifyVariable",
    "Override",
    "Redirect",
    "WrapOperation",
    "WrapWithCondition",
];

static JAVA_LINEAR_MEMBERSHIP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*contains\s*\(").unwrap());
static JAVA_CONSTANT_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bPattern\s*\.\s*compile\s*\(\s*\"(?:\\.|[^\"\\])*\""#).unwrap()
});
static JAVA_STRING_CONCAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\s*(?:\+=|=\s*([A-Za-z_]\w*)\s*\+(?:\s*([A-Za-z_]\w*)\s*;)?)")
        .unwrap()
});
static CATCH_EXCEPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bcatch\s*\(\s*(?:Exception|Throwable)\b(?:\s*\|\s*[\w.]+)*\s+([A-Za-z_$][\w$]*)\s*\)\s*\{").unwrap()
});
static DIRECT_RETHROW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bthrow\s+[A-Za-z_$][\w$]*\s*;\s*$").unwrap());
static LOGGING_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:log|logger|LOG|LOGGER)\s*\.\s*(?:trace|debug|info|warn|error|fatal|log)\s*\(")
        .unwrap()
});
static OBJECT_INPUT_STREAM_CONSTRUCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bnew\s+(?:java\s*\.\s*io\s*\.\s*)?ObjectInputStream\s*\(").unwrap()
});
static PRINT_STACKTRACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[a-z_$][\w$]*\.printStackTrace\s*\(").unwrap());
static SENSITIVE_RANDOM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:token|secret|password|passwd|api[_-]?key|nonce|salt)\w*\b|[a-z0-9](?:token|secret|password|passwd|nonce|salt|key)\b|\bkey\b|[_$]key\b|key[_$]",
    )
    .unwrap()
});
static SQL_STRING_BUILD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)"\s*(?:select\b[^"]*\bfrom\b|insert\s+into\b|update\b[^"]*\bset\b|delete\s+from\b)[^"]*"\s*\+\s*"#).unwrap()
});
static STRING_IDENTITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:==|!=)\s*"(?:\\.|[^"\\])*"|"(?:\\.|[^"\\])*"\s*(?:==|!=)"#).unwrap()
});
static BOOLEAN_OPERAND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:true|false)\s*$").unwrap());
static SYSTEM_OUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"System\.(?:out|err)\.println\s*\(").unwrap());
static THREAD_SLEEP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"Thread\.sleep\s*\(").unwrap());
static JAVA_MAIN_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bpublic\s+static\s+void\s+main\s*\(\s*(?:final\s+)?String\s*(?:\[\s*\]\s*\w+|\w+\s*\[\s*\]|\.\.\.\s*\w+)",
    )
    .unwrap()
});
static PRINT_TO_CONSOLE_METHOD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bprintToConsole\s*\(").unwrap());
static JAVA_TEST_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|/)(?:src/test|tests?)(/|$)").unwrap());
static JAVA_CLI_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|/)(?:cli|tools?|[^/]+-cli|[^/]*(?:-|_)tools?(?:[-_][^/]*)?)(/|$)").unwrap()
});
static EMPTY_CATCH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\bcatch\s*\([^()]*\)\s*\{\s*\}").unwrap());
static IGNORED_CATCH_PARAMETER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bcatch\s*\([^()]*(?:\b(?:ignored?|unused)|_)\s*\)").unwrap()
});
static LITERAL_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[^\w$"'])([A-Za-z_$][\w$]*)\s*=\s*"((?:\\.|[^"\\])*)"\s*;"#).unwrap()
});
static SECRET_IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|_)(?:token|secret|password|passwd|api_?(?:key|secret)|nonce|salt)(?:$|_)")
        .unwrap()
});
static NON_CREDENTIAL_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|_)(?:map|preference|package|action|type|path|error|width|height|quality)(?:_|$)",
    )
    .unwrap()
});
static NON_CREDENTIAL_ROLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|_)(?:prefix|suffix|cache|header|claim|message|name|path|pattern|regex|property|success|failure|template|format|metadata|descriptor|descriptors|label|tag|field|xfield|column|location|description|parameter|expiration|id|redacted|invalid|missing|mismatch|mismatching|option|query)(?:_|$)").unwrap()
});
static UPPERCASE_IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z][A-Z0-9_]*$").unwrap());
static SYMBOLIC_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:[A-Z][A-Z0-9_]*|[A-Za-z][A-Za-z0-9]*(?:[.:][A-Za-z0-9_]+)+|[A-Za-z0-9_]+[:_]|_[a-z0-9_]+|</?[A-Za-z][A-Za-z0-9_-]*>|\[[A-Za-z][A-Za-z0-9_-]*\]|[a-z]+(?:[A-Z][A-Za-z0-9]*)+)$",
    )
    .unwrap()
});
static PLACEHOLDER_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:changeme|placeholder|example|test|your(?:token|secret|password|apikey)|(?:fake|mock|dummy|test)[a-z0-9]*(?:key|token|secret|password|passwd)|(?:asdf){2,})$").unwrap()
});
static CREDENTIAL_PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:token|secret|password|passwd|api[_-]?(?:key|secret)|nonce|salt)$").unwrap()
});
static LEXICAL_TOKEN_IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|_)(?:script|parse)_token_[0-9]+$").unwrap());
static LEXICAL_TOKEN_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\.?[a-z][a-z0-9._-]{2,31}$").unwrap());
static LEGACY_DIGEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bMessageDigest\s*\.\s*getInstance\s*\(\s*"[^"]*\b(?:MD5|SHA-?1)\b"#).unwrap()
});
static OBSOLETE_CIPHER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:Cipher|Mac|SecretKeyFactory|KeyGenerator)\s*\.\s*getInstance\s*\(\s*"[^"]*\b(?:HmacSHA1|DES|RC4)\b"#).unwrap()
});
static METHOD_CONTEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z_$][\w$]*\s*\([^;]*\)\s*(?:\{|$)").unwrap());
static SECURITY_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:auth|credential|password|passwd|secret|token|signature|signing|certificate|encryption|encrypt|decrypt|keyderivation|key derivation)").unwrap()
});
static LEADING_CLOSERS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:}\s*)+(?:else\s+)?").unwrap());
static JAVA_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|\s)([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:throws[^{}]+)?\{").unwrap()
});
static JAVA_CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:if|for|while|switch|catch|try|synchronized)\b").unwrap());
static CLOSEABLE_ALLOCATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:FileInputStream|FileOutputStream|FileReader|FileWriter|Connection|Statement|ResultSet)\s+([A-Za-z_]\w*)\s*=\s*new\s+").unwrap()
});
static TRY_WITH_RESOURCES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\btry\s*\(").unwrap());
static ANNOTATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^@(?:[A-Za-z_]\w*\.)*([A-Za-z_]\w*)\b").unwrap());
static FORWARDING_CONSTRUCTOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)\{\s*super\s*\([^;]*\);\s*}\s*$").unwrap());
static JAVA_FUTURE_TASK_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[A-Za-z_$][\w$]*\.)*FutureTask(?:\s*<[^;\n=]+>)?\s+([A-Za-z_$][\w$]*)\s*=")
        .unwrap()
});
static JAVA_VARIABLE_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b([A-Za-z_$][\w$.]*(?:\s*<[^;(){}=>\n]+>)?(?:\s*\[\])?)\s+([A-Za-z_$][\w$]*)\s*(?:=|,|\)|;|:)",
    )
    .unwrap()
});
static LOOP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:(?:for|while)\s*\([^{}]*\)|do)\s*\{").unwrap());
static JAVA_INDEXED_ACCESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_$][\w$]*)\s*\.\s*get\s*\(").unwrap());
static JAVA_IGNORED_FUTURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(?:(?P<receiver>[A-Za-z_$][\w$]*)\s*\.\s*(?:submit|schedule|scheduleAtFixedRate|scheduleWithFixedDelay)|CompletableFuture\s*\.\s*(?:runAsync|supplyAsync))\s*\(",
    )
    .unwrap()
});
static JAVA_LIST_STREAM_MAP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?P<receiver>[A-Za-z_$][\w$]*)\s*\.\s*(?:stream|parallelStream)\s*\(\s*\)\s*\.\s*map\s*\(\s*(?:[A-Za-z_$][\w$]*|\(\s*[A-Za-z_$][\w$]*\s*\))\s*->\s*$",
    )
    .unwrap()
});
static PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*package\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*;").unwrap()
});
static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*import\s+(?:static\s+)?([A-Za-z_]\w*(?:\.[A-Za-z_*]\w*)*)\s*;").unwrap()
});
static JDBC_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*import\s+java\.sql(?:\.|\s*;)|\b(?:Connection|PreparedStatement|CallableStatement|ResultSet|RowSet|DatabaseMetaData)\b|\b(?:executeQuery|executeUpdate|prepareStatement)\s*\(").unwrap()
});
static JAVA_RUNTIME_EXEC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(").unwrap()
});
static JAVA_RUNTIME_EXEC_STATIC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*(?:new\s+String\s*\[\s*\]\s*\{\s*"(?:\\.|[^"\\])*"(?:\s*,\s*"(?:\\.|[^"\\])*")*\s*\}|"(?:\\.|[^"\\])*")\s*\)"#,
    )
    .unwrap()
});
static JAVA_PROCESS_BUILDER_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\bnew\s+ProcessBuilder\s*\(\s*"(?:(?:/bin/|/usr/bin/)?(?:ba|z|da|k)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)"\s*,"#,
    )
    .unwrap()
});
static JAVA_PERMISSIVE_HOSTNAME_VERIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:HostnameVerifier\s+[A-Za-z_$][\w$]*\s*=\s*|setHostnameVerifier\s*\(\s*)(?:\(\s*[A-Za-z_$][\w$]*\s*,\s*[A-Za-z_$][\w$]*\s*\)|\(\s*_\s*,\s*_\s*\))\s*->\s*true\b",
    )
    .unwrap()
});
static JAVA_EMPTY_CHECK_SERVER_TRUSTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bvoid\s+checkServerTrusted\s*\([^)]*\)(?:\s*throws\s+[^{]+)?\s*\{\s*\}").unwrap()
});
static JAVA_XML_FACTORY_CREATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:javax\s*\.\s*xml\s*\.\s*(?:parsers|stream|transform|validation)\s*\.\s*)?(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\s*\.\s*new(?:Default)?(?:Instance|NSInstance|Factory)\s*\(",
    )
    .unwrap()
});
static JAVA_XML_FACTORY_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\.\s*([A-Za-z_$][\w$]*)\s*\(").unwrap());

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::analyze;
    use crate::source_analysis_context::SourceAnalysisContext;

    #[test]
    fn reports_all_standalone_java_rules() {
        let sources = BTreeMap::from([
            (
                "src/a/A.java".to_owned(),
                "package app.a;\nimport app.b.B;\nclass A { B value; }\n".to_owned(),
            ),
            (
                "src/b/B.java".to_owned(),
                "package app.b;\nimport app.a.A;\nclass B { A value; }\n".to_owned(),
            ),
            (
                "Main.java".to_owned(),
                "class Main { Connection connection;\n\
+  void run(int a, int b, int c, int d, int e, int f, int g, int h) {\n\
+    String password = \"real-secret-value\";\n\
+    ObjectInputStream input = new ObjectInputStream(stream);\n\
+    FileInputStream file = new FileInputStream(path);\n\
+    String text = \"\";\n\
+    for (String value : values) { text += value; }\n\
+    if (text == \"ready\") System.out.println(text);\n\
+    Thread.sleep(1);\n\
+    error.printStackTrace();\n\
+    Random tokenRandom = new Random();\n\
+    String query = \"SELECT * FROM users WHERE id=\" + id;\n\
+    Cipher.getInstance(\"DES\");\n\
+    try { work(); } catch (Exception error) {}\n\
+    String mismatch = \"vector dimensions incompatible: \" + left + \"!= \" + right;\n\
+  }\n\
+}\n"
                    .replace("\n+", "\n"),
            ),
        ]);
        let context = SourceAnalysisContext::unchanged(&sources);

        let findings = analyze(&context);
        assert!(findings.iter().all(|finding| finding.end_line == 0));
        let codes = findings
            .iter()
            .map(|finding| finding.code.clone())
            .collect::<BTreeSet<_>>();

        assert_eq!(
            codes,
            BTreeSet::from([
                "java-catch-exception".to_owned(),
                "java-empty-catch".to_owned(),
                "java-hardcoded-secret".to_owned(),
                "java-objectinputstream".to_owned(),
                "java-package-cycle".to_owned(),
                "java-print-stacktrace".to_owned(),
                "java-random-security".to_owned(),
                "java-resource-not-closed".to_owned(),
                "java-sql-string-build".to_owned(),
                "java-string-concat-in-loop".to_owned(),
                "java-string-equals".to_owned(),
                "java-system-out".to_owned(),
                "java-thread-sleep".to_owned(),
                "java-too-many-parameters".to_owned(),
                "java-weak-crypto".to_owned(),
            ])
        );
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.code.as_str(), finding.path.as_str(), finding.line))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                ("java-catch-exception", "Main.java", 14),
                ("java-empty-catch", "Main.java", 14),
                ("java-hardcoded-secret", "Main.java", 3),
                ("java-objectinputstream", "Main.java", 4),
                ("java-package-cycle", "app/a", 1),
                ("java-print-stacktrace", "Main.java", 10),
                ("java-random-security", "Main.java", 11),
                ("java-resource-not-closed", "Main.java", 5),
                ("java-sql-string-build", "Main.java", 12),
                ("java-string-concat-in-loop", "Main.java", 7),
                ("java-string-equals", "Main.java", 8),
                ("java-system-out", "Main.java", 8),
                ("java-thread-sleep", "Main.java", 9),
                ("java-too-many-parameters", "Main.java", 2),
                ("java-weak-crypto", "Main.java", 13),
            ])
        );
    }

    #[test]
    fn retains_broad_catches_unless_the_original_failure_is_rethrown() {
        let sources = BTreeMap::from([(
            "Boundary.java".to_owned(),
            r#"class Boundary {
 void run() throws Throwable {
  try { work(); } catch (Exception e) { throw e; }
  try { work(); } catch (Throwable cause) { logger.warn("return; throw other;", cause); throw cause; }
  try { work(); } catch (Exception e) { if (retry) return; throw e; }
  try { work(); } catch (Exception e) { e = other; throw e; }
  try { work(); } catch (Exception e) { throw new Wrapped(e); }
  try { work(); } catch (Exception e) { if (retry) throw e; }
  try { work(); } catch (Exception e) { reset(); throw e; }
  try { work(); } catch (Exception e) { log.error("failure", e); return; }
  try { work(); } catch (Exception e) { /* throw e; */ recover(); }
  try { work(); } catch (Exception e) { throw existing; }
  try { work(); } catch (Exception e) { log.error("failure", e = other); throw e; }
  String example = "catch (Exception e) { recover(); }";
 }
}"#
                .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);
        assert_eq!(
            analyze(&context)
                .iter()
                .filter(|finding| finding.code == "java-catch-exception")
                .map(|finding| (
                    finding.path.as_str(),
                    finding.line,
                    finding.confidence.as_str()
                ))
                .collect::<Vec<_>>(),
            (5..=13)
                .map(|line| ("Boundary.java", line, "medium"))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn preserves_java_findings_after_unicode_comments_and_literals() {
        let sources = BTreeMap::from([
            (
                "Unicode.java".to_owned(),
                "/* ── */\n\
class Unicode {\n\
 void run() {\n\
  String example = \"catch (IOException error) {}\";\n\
  String greeting = \"你好🙂\";\n\
  String exampleBlock = \"\"\"\n\
  \"catch (IOException error) {}\"\n\
  \"\"\";\n\
  try { work(); } catch (IOException error) {}\n\
  try { work(); } catch (IOException error) { /* 失败 */ }\n\
  try { work(); } catch (IOException ignored) {}\n\
 }\n\
}\n"
                .to_owned(),
            ),
            (
                "Patterns.java".to_owned(),
                "class Patterns {\n\
 void run(List<String> values) {\n\
  String label = \"├─ café 🙂\";\n\
  // 日本語\n\
  for (String value : values) {\n\
   Pattern.compile(\"汉字\");\n\
  }\n\
 }\n\
}\n"
                .to_owned(),
            ),
        ]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let findings = analyze(&context);

        assert_eq!(
            findings
                .iter()
                .filter(|finding| matches!(
                    finding.code.as_str(),
                    "java-empty-catch" | "java-pattern-compile-in-loop"
                ))
                .map(|finding| (finding.code.as_str(), finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            [
                ("java-empty-catch", "Unicode.java", 9),
                ("java-pattern-compile-in-loop", "Patterns.java", 6),
            ]
        );
    }

    #[test]
    fn distinguishes_sensitive_random_values_from_non_secret_key_identifiers() {
        let sources = BTreeMap::from([(
            "Session.java".to_owned(),
            "int currentKeyID = new Random(System.nanoTime()).nextInt();\n\
             int keyboardIndex = new Random().nextInt();\n\
             int apiToken = new Random().nextInt();\n\
             int encryptionKey = new Random().nextInt();"
                .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| finding.code == "java-random-security")
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            [3, 4]
        );
    }

    #[test]
    fn applies_java_exclusions_and_once_per_file_behavior() {
        let sources = BTreeMap::from([
            (
                "Orders.java".to_owned(),
                "class Orders {\n\
  void acceptable(Map<String, Integer> values, int b, int c, int d, int e, int f, int g) {}\n\
  void excessive(int a, int b, int c, int d, int e, int f, int g, int h) {}\n\
  @Inject(method = \"render\")\n\
  void injected(int a, int b, int c, int d, int e, int f, int g, int h) {}\n\
  @Override\n\
  void callback(int a, int b, int c, int d, int e, int f, int g, int h) {}\n\
}\n\
class Derived extends Base {\n\
  Derived(int a, int b, int c, int d, int e, int f, int g, int h) { super(a, b, c, d, e, f, g, h); }\n\
}\n"
                    .to_owned(),
            ),
            (
                "Loader.java".to_owned(),
                "class Loader {\n\
 void load() {\n\
  try { first(); } catch (IOException error) {}\n\
  try { second(); } catch (IOException error) { /* intentionally ignored */ }\n\
  try { third(); } catch (IOException ignored) {}\n\
  try { fourth(); } catch (IOException _) {}\n\
 }\n\
}\n"
                    .to_owned(),
            ),
            (
                "Main.java".to_owned(),
                "import java.io.ObjectInputStream;\n\
ObjectInputStream first = new ObjectInputStream(stream);\n\
ObjectInputStream second = reopen();\n\
Thread.sleep(100);\n\
String sleepExample = \"Thread.sleep(100)\";\n\
error.printStackTrace();\n\
String traceExample = \"error.printStackTrace()\";\n\
Random tokenRandom = new Random();\n\
Random animationRandom = new Random();\n\
System.out.println(value);\n\
String outputExample = \"System.err.println(value)\";\n"
                    .to_owned(),
            ),
            (
                "src/test/java/AppTest.java".to_owned(),
                "System.out.println(\"fixture\");".to_owned(),
            ),
            (
                "app-cli/src/main/java/Command.java".to_owned(),
                "System.out.println(result);".to_owned(),
            ),
            (
                "tools/src/main/java/MetadataCommand.java".to_owned(),
                "System.out.println(metadata);".to_owned(),
            ),
            (
                "build-tools-internal/src/main/java/BuildReporter.java".to_owned(),
                "System.out.println(summary);".to_owned(),
            ),
            (
                "service/src/main/java/Command.java".to_owned(),
                "public static void main(String[] args) {\n\
                 System.out.println(result);\n\
                 }"
                .to_owned(),
            ),
            (
                "service/src/main/java/CommandLineUtils.java".to_owned(),
                "System.err.println(message);\n\
                 error.printStackTrace();\n\
                 Functions.printStackTrace(error, writer);"
                    .to_owned(),
            ),
            (
                "service/src/main/java/StackTraceFormatter.java".to_owned(),
                "Functions.printStackTrace(error, writer);".to_owned(),
            ),
            (
                "service/src/main/java/ViolationReporter.java".to_owned(),
                "void printToConsole() {\n\
                 System.out.println(report);\n\
                 }"
                .to_owned(),
            ),
            (
                "service/src/main/java/Worker.java".to_owned(),
                "System.out.println(debugValue);".to_owned(),
            ),
        ]);
        let context = SourceAnalysisContext::unchanged(&sources);

        let findings = analyze(&context)
            .into_iter()
            .filter(|finding| {
                [
                    "java-empty-catch",
                    "java-objectinputstream",
                    "java-print-stacktrace",
                    "java-random-security",
                    "java-system-out",
                    "java-thread-sleep",
                    "java-too-many-parameters",
                ]
                .contains(&finding.code.as_str())
            })
            .map(|finding| (finding.code, finding.path, finding.line))
            .collect::<BTreeSet<_>>();

        assert_eq!(
            findings,
            BTreeSet::from([
                ("java-empty-catch".to_owned(), "Loader.java".to_owned(), 3),
                (
                    "java-objectinputstream".to_owned(),
                    "Main.java".to_owned(),
                    2,
                ),
                (
                    "java-print-stacktrace".to_owned(),
                    "Main.java".to_owned(),
                    6,
                ),
                ("java-random-security".to_owned(), "Main.java".to_owned(), 8,),
                ("java-system-out".to_owned(), "Main.java".to_owned(), 10),
                (
                    "java-system-out".to_owned(),
                    "service/src/main/java/Worker.java".to_owned(),
                    1,
                ),
                ("java-thread-sleep".to_owned(), "Main.java".to_owned(), 4),
                (
                    "java-too-many-parameters".to_owned(),
                    "Orders.java".to_owned(),
                    3,
                ),
            ])
        );
    }
    #[test]
    fn reports_java_loop_performance_patterns() {
        let sources = BTreeMap::from([(
            "src/main/java/app/Scan.java".to_owned(),
            "class Scan {\n\
+  void scan(List<String> blocked, List<String> values) {\n\
+    String output = \"\";\n\
+    for (String value : values) {\n\
+      Pattern matcher = Pattern.compile(\"^[a-z]+$\");\n\
+      if (blocked.contains(value)) output += value;\n\
+    }\n\
+  }\n\
+}\n"
                .replace("\n+", "\n"),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| {
                    matches!(
                        finding.code.as_str(),
                        "java-pattern-compile-in-loop"
                            | "java-linear-membership-in-loop"
                            | "java-string-concat-in-loop"
                    )
                })
                .map(|finding| (finding.code, finding.line))
                .collect::<Vec<_>>(),
            vec![
                ("java-string-concat-in-loop".to_owned(), 6),
                ("java-pattern-compile-in-loop".to_owned(), 5),
                ("java-linear-membership-in-loop".to_owned(), 6),
            ]
        );
    }

    #[test]
    fn reports_simple_string_prepending_without_unrelated_rhs_matches() {
        let sources = BTreeMap::from([(
            "src/main/java/app/Padding.java".to_owned(),
            r#"class Padding {
  String padStart(String value, char pad, int length) {
    while (value.length() < length) {
      value = pad +
          /* preserve the growing suffix */ value;
    }
    return value;
  }
  void doubleUp(String value, int count) {
    for (int i = 0; i < count; i++) {
      value = value + value;
    }
  }
  void independent(List<String> items, char pad, Holder holder) {
    String value = "";
    for (String item : items) {
      value = pad + item;
      value = pad + holder.value;
      String perIteration = item;
      perIteration = pad + perIteration;
      // value = pad + value;
      String example = "value = pad + value;";
    }
    value = pad + value;
  }
}"#
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);
        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| finding.code == "java-string-concat-in-loop")
                .map(|finding| (finding.path, finding.line, finding.confidence))
                .collect::<Vec<_>>(),
            vec![
                (
                    "src/main/java/app/Padding.java".to_owned(),
                    4,
                    "high".to_owned()
                ),
                (
                    "src/main/java/app/Padding.java".to_owned(),
                    11,
                    "high".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn accepts_java_loop_performance_safe_variants() {
        let sources = BTreeMap::from([(
            "src/main/java/app/SafeScan.java".to_owned(),
            "class SafeScan {\n\
+  String result = \"\";\n\
+  void scan(String pattern, Set<String> allowed, List<String> values) {\n\
+    Pattern stable = Pattern.compile(\"^[a-z]+$\");\n\
+    StringBuilder output = new StringBuilder();\n\
+    int result = 0;\n\
+    for (String value : values) {\n\
+      Pattern dynamic = Pattern.compile(pattern);\n\
+      String perIteration = \"\";\n\
+      perIteration += value;\n\
+      if (allowed.contains(value)) output.append(value);\n\
+      result += 1;\n\
+      // Pattern.compile(\"commented\");\n\
+      String example = \"Pattern.compile(\\\"literal\\\")\";\n\
+    }\n\
+  }\n\
+}\n"
                .replace("\n+", "\n"),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        let selected = analyze(&context)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "java-pattern-compile-in-loop"
                        | "java-linear-membership-in-loop"
                        | "java-string-concat-in-loop"
                )
            })
            .collect::<Vec<_>>();
        assert!(selected.is_empty(), "unexpected findings: {selected:?}");
    }
    #[test]
    fn reports_ignored_futures_and_indexed_linked_list_loops() {
        let sources = BTreeMap::from([(
            "src/main/java/app/AsyncWork.java".to_owned(),
            r#"class AsyncWork {
  void run(ExecutorService executor, LinkedList<String> queue) {
    executor.submit(this::work);
    CompletableFuture.runAsync(this::work);
    Future<?> retained = executor.submit(this::work);
    for (int index = 0; index < queue.size(); index++) {
      consume(queue.get(index));
    }
  }
}"#
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| {
                    matches!(
                        finding.code.as_str(),
                        "java-ignored-future" | "java-linked-list-indexed-loop"
                    )
                })
                .map(|finding| (finding.code, finding.line))
                .collect::<Vec<_>>(),
            vec![
                ("java-ignored-future".to_owned(), 3),
                ("java-ignored-future".to_owned(), 4),
                ("java-linked-list-indexed-loop".to_owned(), 7),
            ]
        );
    }

    #[test]
    fn accepts_observed_futures_and_reports_only_directly_discarded_results() {
        let sources = BTreeMap::from([(
            "src/main/java/app/AsyncWork.java".to_owned(),
            r#"class AsyncWork {
  void run(ExecutorService executor) {
    Future<?> retained =
        executor.submit(this::work);
    executor.submit(this::work).get();
    executor.submit(this::work);
  }
}"#
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| finding.code == "java-ignored-future")
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![6]
        );
    }

    #[test]
    fn accepts_future_arguments_without_hiding_discarded_sibling_calls() {
        let sources = BTreeMap::from([(
            "src/main/java/app/AsyncWork.java".to_owned(),
            r#"class AsyncWork {
  void run(ScheduledExecutorService executor) {
    state.setScheduledTask(/* the result is retained by the owner */
        executor.schedule(this::work, 1, TimeUnit.SECONDS)
    );
    observe(
        executor.submit(this::work),
        callback);
    tasks.add(
        CompletableFuture.runAsync(this::work)
    );
    observe(callback,
        executor.submit(this::work) /* the second argument is the Future */);
    observe(
        executor.submit(this::work).get());
    if (ready)
        executor.submit(this::work);
    executor.schedule(this::work, 1, TimeUnit.SECONDS);
  }
}"#
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);
        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| finding.code == "java-ignored-future")
                .map(|finding| (finding.line, finding.confidence))
                .collect::<Vec<_>>(),
            vec![(17, "high".to_owned()), (18, "high".to_owned())]
        );
    }

    #[test]
    fn accepts_list_stream_future_results_but_keeps_consumer_discards() {
        let sources = BTreeMap::from([(
            "src/main/java/app/AsyncWork.java".to_owned(),
            r#"class AsyncWork {
  List<Future<?>> launch(List<Job> jobs, ExecutorService executor, CustomValues custom) {
    jobs.forEach(job ->
        executor.submit(job::run));
    jobs.stream().forEach(job ->
        executor.submit(job::run));
    jobs.stream().map(job -> {
        executor.submit(job::run);
        return completedFuture;
    }).toList();
    custom.stream().map(job ->
        executor.submit(job::run));
    other.jobs.stream().map(job ->
        executor.submit(job::run));
    executor.submit(this::work);
    return jobs.stream().map(job ->
        executor.submit(() -> {
            try { job.run(); } catch (Exception e) { log.error("failed", e); }
        })
    ).toList();
  }
  List<CompletableFuture<Void>> launchParallel(java.util.ArrayList<Job> jobs) {
    return jobs.parallelStream()
        .map((job) ->
            CompletableFuture.runAsync(job::run)
        ).toList();
  }
}"#
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);
        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| finding.code == "java-ignored-future")
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![4, 6, 8, 12, 14, 15]
        );
    }

    #[test]
    fn accepts_submitted_future_tasks_retained_for_later_observation() {
        let sources = BTreeMap::from([(
            "src/main/java/app/AsyncWork.java".to_owned(),
            r#"class AsyncWork {
  Optional<FutureTask<Set<Location>>> run(ExecutorService executor) {
    FutureTask<Set<Location>> task = new FutureTask<>(this::work);
    tasks.add(task);
    executor.submit(task);
    return Optional.of(task);
  }
}"#
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert!(
            analyze(&context)
                .into_iter()
                .all(|finding| finding.code != "java-ignored-future")
        );
    }

    #[test]
    fn ignores_serialization_hooks_documentation_examples_and_non_database_query_dsls() {
        let sources = BTreeMap::from([(
            "Safe.java".to_owned(),
            r#"/** Example: FileInputStream file = new FileInputStream(path); */
class Safe {
  private void readObject(ObjectInputStream input) throws Exception {
    input.defaultReadObject();
  }
  void query(String eventType) {
    Query query = new Query("SELECT * FROM " + eventType);
  }
}"#
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let findings = analyze(&context)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "java-objectinputstream" | "java-resource-not-closed" | "java-sql-string-build"
                )
            })
            .collect::<Vec<_>>();

        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn reports_only_resources_that_remain_owned_by_the_creating_method() {
        let sources = BTreeMap::from([(
            "Resources.java".to_owned(),
            r#"class Resources {
  void load(Path path) {
    FileReader transferred = new FileReader(path.toFile());
    BufferedReader buffered = new BufferedReader(transferred);
    buffered.close();
    FileReader leaked = new FileReader(path.toFile());
    leaked.read();
  }
}"#
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| finding.code == "java-resource-not-closed")
                .map(|finding| (finding.line, finding.message))
                .collect::<Vec<_>>(),
            [(
                6,
                "locally-created resource `leaked` is not closed".to_owned()
            )]
        );
    }

    #[test]
    fn distinguishes_secrets_from_symbolic_token_labels() {
        let sources = BTreeMap::from([(
            "Secrets.java".to_owned(),
            "String api_token = \"real-secret-value\";\n\
             String DEFAULT_SUPERUSER_PASSWORD = \"cassandra\";\n\
             String DEFAULT_UNK_TOKEN = \"<unk>\";\n\
             String MASK_TOKEN = \"[MASK]\";\n\
             String BY_TOKEN = \" by \";\n\
             String TOKEN_METADATA_NAME = \"saml_nameid_val\";\n\
             String API_KEY_ID_KEY = \"_security_api_key_id\";\n\
             String WEB_IDENTITY_TOKEN_FILE_LOCATION = \"service/token-file\";\n\
             String MISSING_PASSWORD_MESSAGE = \"No password is configured.\";\n\
             String AUTH_API_KEY = \"apiKey\";\n\
             String API_KEY_EXPIRATION = \"30m\";\n\
             String COLUMN_TOKEN_VALUE = \"token_value\";\n\
             String REMOVED_TOKEN = \"removed\";\n\
             String TOKEN = \"ownership_token\";\n\
             String PASSWD_OPTION = \"password\";\n\
             String MISMATCHING_TOKEN = \"token did not match\";\n\
             String TOKEN_QUERY = \"/latest/api/token\";\n\
             String JDK_SCRIPT_TOKEN_1 = \"configure\";\n\
             String JDK_SCRIPT_TOKEN_2 = \".jcheck\";\n\
             String EXCLUDE_PARSE_TOKEN_1 = \"gtest\";\n\
             String _TAG_KA_NONCE = \"KA-Nonce\";"
                .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| finding.code == "java-hardcoded-secret")
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
    }

    #[test]
    fn distinguishes_string_identity_from_boolean_string_methods() {
        let sources = BTreeMap::from([(
            "Comparisons.java".to_owned(),
            "if (false == \"http\".equals(scheme)) {}\n\
             if (\"js\" == language) {}"
                .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| finding.code == "java-string-equals")
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![2]
        );
    }

    #[test]
    fn reports_java_command_execution_insecure_tls_and_xxe_without_hardened_false_positives() {
        let sources = BTreeMap::from([(
            "src/main/java/app/SecurityBoundary.java".to_owned(),
            r#"import javax.net.ssl.*;
import javax.xml.parsers.*;

class SecurityBoundary {
  void exec(String userCmd) throws Exception {
    Runtime.getRuntime().exec("git status");
    Runtime.getRuntime().exec(userCmd);
    new ProcessBuilder("sh", "-c", userCmd).start();
  }

  void tls(HttpsURLConnection conn) {
    conn.setHostnameVerifier((host, session) -> true);
    X509TrustManager manager = new X509TrustManager() {
      public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String auth) {}
      public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String auth) {}
      public java.security.cert.X509Certificate[] getAcceptedIssuers() { return null; }
    };
  }

  void unhardenedXml() throws Exception {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
    factory.newDocumentBuilder();
  }

  void hardenedXml() throws Exception {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.newDocumentBuilder();
  }
}"#
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let selected = analyze(&context)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "java-command-execution" | "java-insecure-tls" | "java-xxe"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>();

        assert_eq!(
            selected,
            vec![
                ("java-command-execution".to_owned(), 7),
                ("java-command-execution".to_owned(), 8),
                ("java-insecure-tls".to_owned(), 12),
                ("java-insecure-tls".to_owned(), 14),
                ("java-xxe".to_owned(), 21),
            ]
        );
    }

    fn java_xxe_lines(source: &str) -> Vec<usize> {
        let path = "src/main/java/app/XmlBoundary.java";
        let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "java-xxe")
            .map(|finding| {
                assert_eq!(finding.path, path);
                assert_eq!(finding.confidence, "medium");
                assert!(finding.related_files.is_empty());
                finding.line
            })
            .collect()
    }

    #[test]
    fn java_xxe_requires_settings_on_the_same_local_before_use_or_rebinding() {
        let source = r#"import javax.xml.parsers.DocumentBuilderFactory;
class XmlBoundary {
  DocumentBuilderFactory fieldFactory = DocumentBuilderFactory.newInstance();
  void neighboringFactory(DocumentBuilderFactory other) throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    other.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.newDocumentBuilder();
  }
  void afterUse() throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory.newDocumentBuilder(); factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  }
  void afterRebinding(DocumentBuilderFactory replacement) throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory = replacement;
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.newDocumentBuilder();
  }
  void anotherMethod() {
    var factory = DocumentBuilderFactory.newInstance();
  }
  void configure(DocumentBuilderFactory factory) throws Exception {
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  }
  void escapesBeforeConfiguration() throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    configure(factory);
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  }
  void conditional(boolean enabled) throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    if (enabled) factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.newDocumentBuilder();
  }
  void conditionalOverride() throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    if (factory.isNamespaceAware()) factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
    factory.newDocumentBuilder();
  }
  DocumentBuilderFactory conditionalReturn(boolean ready) throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    if (ready) return factory;
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
    factory.newDocumentBuilder();
    return factory;
  }
  void configurationRead() throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.isNamespaceAware();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
    factory.newDocumentBuilder();
  }
  void safeLocals() throws Exception {
    var other = DocumentBuilderFactory.newInstance(); other.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    final var factory =
        javax.xml.parsers.DocumentBuilderFactory
            .newDefaultInstance();
    factory.setFeature(
        "http://apache.org/xml/features/disallow-doctype-decl", /* blocking */ true);
    factory.setNamespaceAware(true);
    boolean namespaced = factory.isNamespaceAware();
    other.newDocumentBuilder();
    var builder = factory.newDocumentBuilder();
  }
}"#;
        assert_eq!(
            java_xxe_lines(source),
            [3, 5, 10, 14, 20, 26, 31, 36, 42, 50]
        );
    }

    #[test]
    fn java_xxe_ignores_comments_strings_and_text_blocks() {
        let source = r#"import javax.xml.parsers.DocumentBuilderFactory;
class XmlBoundary {
  void parse() throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    // factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    /* factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); */
    String message = "factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);";
    String example = """
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var pretend = DocumentBuilderFactory.newInstance();
        """;
    factory.newDocumentBuilder();
  }
  void safe() throws Exception {
    // var pretend = DocumentBuilderFactory.newInstance();
    var factory = DocumentBuilderFactory.newInstance();
    factory.setFeature(/* block DOCTYPE */ "http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.newDocumentBuilder();
  }
}"#;
        assert_eq!(java_xxe_lines(source), [4]);
    }

    #[test]
    fn java_xxe_requires_factory_specific_settings_and_safe_values() {
        let source = r#"import javax.xml.XMLConstants;
import javax.xml.parsers.*;
import javax.xml.stream.XMLInputFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.validation.SchemaFactory;
class XmlBoundary {
  void overriddenDom(boolean enabled) throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", enabled);
    factory.newDocumentBuilder();
  }
  void sax() throws Exception {
    var factory = SAXParserFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", Boolean.TRUE);
    factory.newSAXParser();
  }
  XMLInputFactory partialStax() {
    var factory = XMLInputFactory.newFactory();
    factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
    return factory;
  }
  XMLInputFactory stax() {
    var factory = XMLInputFactory.newDefaultFactory();
    factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
    factory.setProperty("javax.xml.stream.isSupportingExternalEntities", Boolean.FALSE);
    return factory;
  }
  void wrongTransformerValue() throws Exception {
    var factory = TransformerFactory.newInstance();
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "file");
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
    factory.newTransformer();
  }
  void transformer() throws Exception {
    var factory = TransformerFactory.newInstance();
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
    factory.newTransformer();
  }
  void unrelatedSchemaSetting() throws Exception {
    var factory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    factory.newSchema();
  }
  void schema() throws Exception {
    var factory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
    factory.setProperty(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, "");
    factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
    factory.newSchema();
  }
}"#;
        assert_eq!(java_xxe_lines(source), [8, 19, 30, 42]);
    }
}
