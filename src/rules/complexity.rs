mod python;
mod scripts;
pub(crate) use scripts::{is_script, script_complexity_source};

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use super::is_localization_path;
use crate::analysis_cache::CleanFiles;
use crate::config::Config;
use crate::findings::{Finding, Severity};
use crate::function_sources::{FunctionSource, RustComplexityContext, rust_complexity_source};
use crate::source_analysis_context::SourceAnalysisContext;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FunctionMetrics {
    cyclomatic: usize,
    cognitive: usize,
    length: usize,
    declarative_map: bool,
}

pub fn analyze(
    functions: &[FunctionSource],
    sources: &BTreeMap<String, String>,
    config: &Config,
) -> Vec<Finding> {
    analyze_with_contexts(
        functions,
        sources,
        config,
        RustComplexityContext::for_sources(sources),
        CleanFiles::default(),
        None,
    )
}

pub(crate) fn needs_functions(selected: Option<&str>) -> bool {
    !matches!(selected, Some("large-file" | "goto-statement"))
}

pub(crate) fn analyze_in_context(
    functions: &[FunctionSource],
    context: &SourceAnalysisContext<'_>,
    config: &Config,
    selected: Option<&str>,
) -> Vec<Finding> {
    if !needs_functions(selected) {
        return file_findings(context.sources().iter(), config, selected);
    }
    let masks = context
        .sources()
        .keys()
        .filter(|path| path.ends_with(".rs"))
        .map(|path| (path.as_str(), context.rust_facts(path).0.as_str()));
    let rust_contexts = RustComplexityContext::for_masks(masks);
    // Rebuild quote resolution first. A macro edit can add or remove templates
    // in an unchanged caller. Grouped localization evidence also spans files.
    let clean = CleanFiles::load(
        context.file_cache.as_ref(),
        "complexity",
        context
            .sources()
            .iter()
            .filter(|(path, _)| {
                !is_localization_path(path)
                    && !crate::function_sources::extraction_depends_on_project(path)
                    && !rust_contexts
                        .get(*path)
                        .is_some_and(RustComplexityContext::has_templates)
            })
            .map(|(path, source)| (path.as_str(), source.as_str(), false)),
    );
    analyze_with_contexts(
        functions,
        context.sources(),
        config,
        rust_contexts,
        clean,
        Some(context),
    )
}

fn analyze_with_contexts(
    functions: &[FunctionSource],
    sources: &BTreeMap<String, String>,
    config: &Config,
    rust_contexts: BTreeMap<String, RustComplexityContext>,
    clean: CleanFiles<'_>,
    context: Option<&SourceAnalysisContext<'_>>,
) -> Vec<Finding> {
    let changed_review = context.is_some_and(SourceAnalysisContext::has_changed_base);
    let mut findings = Vec::new();
    let mut localization = None;
    for (index, function) in functions.iter().enumerate() {
        if clean.contains(&function.path) {
            continue;
        }
        let rust_context = rust_contexts.get(&function.path);
        let in_quote_template =
            rust_context.is_some_and(|context| context.contains_template_function(function.line));
        let metrics = measure(function, rust_context, &functions[index + 1..], context);
        if !in_quote_template
            && !metrics.declarative_map
            && (metrics.cyclomatic as i64 > config.complexity_threshold
                || metrics.cognitive as i64 > config.cognitive_threshold)
        {
            record_complexity(
                &mut findings,
                &mut localization,
                function,
                metrics,
                changed_review,
            );
        }
        if config.max_function_lines > 0 && metrics.length as i64 > config.max_function_lines {
            let metadata =
                crate::rule_catalog::metadata("long-function").expect("complexity rule metadata");
            findings.push(Finding {
                code: "long-function".to_owned(),
                severity: Severity::Warn,
                path: function.path.clone(),
                line: function.line,
                end_line: function.line + metrics.length - 1,
                message: format!(
                    "{} has {} lines (threshold {})",
                    function.name, metrics.length, config.max_function_lines
                ),
                confidence: String::new(),
                why: metadata.why.to_owned(),
                suggestion: metadata.suggestion.to_owned(),
                related_files: Vec::new(),
                snippet: String::new(),
                code_flow: Vec::new(),
            });
        }
    }
    findings.extend(group_localization(localization));
    findings.extend(file_findings(
        sources.iter().filter(|(path, _)| !clean.contains(path)),
        config,
        None,
    ));
    clean.save(findings.iter().map(|finding| finding.path.as_str()));
    findings
}

fn group_localization(localization: Option<Finding>) -> Option<Finding> {
    localization.map(|mut representative| {
        if !representative.related_files.is_empty() {
            representative.message = format!(
                "{}; {} localization implementations grouped",
                representative.message,
                representative.related_files.len() + 1
            );
        }
        representative
    })
}

fn record_complexity(
    findings: &mut Vec<Finding>,
    localization: &mut Option<Finding>,
    function: &FunctionSource,
    metrics: FunctionMetrics,
    changed_review: bool,
) {
    let is_localization = is_localization_path(&function.path);
    if is_localization && let Some(representative) = localization {
        representative
            .related_files
            .push(format!("{}:{}", function.path, function.line));
        return;
    }

    let finding = Finding {
        code: "complex-function".to_owned(),
        severity: Severity::Warn,
        path: function.path.clone(),
        line: function.line,
        // A body edit need not touch the declaration. Keep the existing
        // declaration-only location for full repository reports.
        end_line: if changed_review {
            function.end_line.max(function.line)
        } else {
            function.line
        },
        message: format!(
            "{} complexity={} cognitive={}",
            function.name, metrics.cyclomatic, metrics.cognitive
        ),
        confidence: String::new(),
        why: String::new(),
        suggestion: String::new(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    };
    if is_localization {
        *localization = Some(finding);
    } else {
        findings.push(finding);
    }
}

fn update_indent_depth(
    line: &str,
    trimmed: &str,
    indentation_scoped: bool,
    scopes: &mut Vec<usize>,
    depth: &mut isize,
) -> Option<usize> {
    if !indentation_scoped || trimmed.is_empty() {
        return None;
    }
    let indent = line
        .bytes()
        .take_while(|byte| matches!(*byte, b' ' | b'\t'))
        .count();
    while scopes.last().is_some_and(|scope| indent <= *scope) {
        scopes.pop();
    }
    *depth = scopes.len() as isize;
    Some(indent)
}

fn cognitive_increment(controls: usize, depth: isize, line: &str, word_operators: bool) -> usize {
    controls * (1 + (depth - 1).max(0) as usize) + logical_operator_sequences(line, word_operators)
}

fn measure(
    function: &FunctionSource,
    rust_context: Option<&RustComplexityContext>,
    following: &[FunctionSource],
    context: Option<&SourceAnalysisContext<'_>>,
) -> FunctionMetrics {
    let extension = function
        .path
        .rsplit_once('.')
        .map_or("", |(_, extension)| extension);
    if extension == "py" {
        return python::measure(function, following);
    }
    if extension == "rs" {
        let masked = match context {
            Some(context) => context.rust_function_mask(function).into_owned(),
            None => crate::rust_rules::source_lexical_mask(&function.source),
        };
        return measure_rust(function, rust_context, masked);
    }
    let script = scripts::is_script(&function.path);
    let source = match extension {
        "go" => std::borrow::Cow::Owned(crate::go_rules::go_structure(&function.source)),
        _ if script => std::borrow::Cow::Owned(script_complexity_source(&function.source)),
        _ => std::borrow::Cow::Borrowed(&function.source),
    };
    measure_lines(function, &source, extension, script)
}

fn measure_lines(
    function: &FunctionSource,
    source: &str,
    extension: &str,
    script: bool,
) -> FunctionMetrics {
    let mut cyclomatic = 1usize;
    let mut cognitive = 0usize;
    let mut length = 0;
    let mut depth = 0isize;
    let mut indent_scopes = Vec::<usize>::new();
    let mut lexical = LexicalState::default();
    let dart = extension == "dart";
    let indentation_scoped = matches!(extension, "mojo" | "nim" | "nims");
    for line in source.lines() {
        length += 1;
        let stripped;
        let code = if script || extension == "go" {
            line
        } else {
            stripped = strip_code(line, &mut lexical, dart, indentation_scoped);
            &stripped
        };
        let trimmed = code.trim();
        let indent = update_indent_depth(
            line,
            trimmed,
            indentation_scoped,
            &mut indent_scopes,
            &mut depth,
        );
        let (cyclomatic_signals, cognitive_controls) =
            control_signals(code, indentation_scoped, extension);
        cyclomatic += cyclomatic_signals;
        cognitive += cognitive_increment(cognitive_controls, depth, code, indentation_scoped);
        if let Some(indent) = indent.filter(|_| {
            cognitive_controls > 0 && (trimmed.ends_with(':') || trimmed.ends_with('='))
        }) {
            indent_scopes.push(indent);
        }
        if !indentation_scoped {
            depth = (depth + brace_depth_change(code)).max(0);
        }
    }
    // Dart normalizes whitespace in extracted bodies for comparison.
    if dart {
        length = function.end_line.saturating_sub(function.line) + 1;
    }
    FunctionMetrics {
        cyclomatic,
        cognitive,
        length,
        declarative_map: false,
    }
}

static GO_CYCLOMATIC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:if|for|case)\b|&&|\|\|").unwrap());
static GO_COGNITIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:if|for|switch)\b").unwrap());

fn control_signals(code: &str, indentation_scoped: bool, extension: &str) -> (usize, usize) {
    if extension == "go" {
        return (
            GO_CYCLOMATIC.find_iter(code).count(),
            GO_COGNITIVE.find_iter(code).count(),
        );
    }
    let mut cyclomatic = CYCLOMATIC_SIGNAL.find_iter(code).count();
    let mut cognitive = COGNITIVE_CONTROL.find_iter(code).count();
    if indentation_scoped {
        cyclomatic += INDENTATION_CYCLOMATIC_SIGNAL.find_iter(code).count();
        cognitive += INDENTATION_COGNITIVE_CONTROL.find_iter(code).count();
    }
    (cyclomatic, cognitive)
}

fn brace_depth_change(code: &str) -> isize {
    code.bytes().fold(0, |depth, byte| match byte {
        b'{' => depth + 1,
        b'}' => depth - 1,
        _ => depth,
    })
}

#[derive(Default)]
struct RustComplexityNesting {
    scopes: Vec<(bool, Option<usize>, usize)>,
    depth: usize,
    delimiters: usize,
    control_pending: Option<usize>,
    match_pending: bool,
    pattern_pending: bool,
    closure_pending: bool,
    expression_start: bool,
    async_block: bool,
}

impl RustComplexityNesting {
    fn scope_token(&mut self, token: &str) -> usize {
        let alternatives = match token {
            "{" => {
                self.open_scope();
                0
            }
            "}" => {
                if let Some((nested, _, _)) = self.scopes.pop() {
                    self.depth -= usize::from(nested);
                }
                0
            }
            "=>" => self.match_alternative(),
            _ => {
                self.expression_token(token);
                0
            }
        };
        self.expression_start = matches!(
            token,
            "(" | "[" | "{" | "=" | ":" | "," | "=>" | "move" | "async" | "return"
        );
        self.async_block = matches!(token, "async" | "move");
        alternatives
    }

    fn open_scope(&mut self) {
        let control = self.control_pending == Some(self.delimiters) && !self.pattern_pending;
        let nested = control || self.closure_pending || self.async_block;
        self.scopes.push((
            nested,
            (control && self.match_pending).then_some(0),
            self.delimiters,
        ));
        self.depth += usize::from(nested);
        self.closure_pending = false;
        if control {
            self.control_pending = None;
            self.match_pending = false;
        }
    }

    fn expression_token(&mut self, token: &str) {
        match token {
            "(" | "[" => self.delimiters += 1,
            ")" | "]" => self.delimiters = self.delimiters.saturating_sub(1),
            "|" if self.expression_start => self.closure_pending = true,
            "let" if self.control_pending.is_some() => self.pattern_pending = true,
            "=" | "in" => self.pattern_pending = false,
            ";" => self.closure_pending = false,
            "else" => self.control_pending = Some(self.delimiters),
            _ => {}
        }
    }

    fn match_alternative(&mut self) -> usize {
        self.closure_pending = false;
        let Some((_, Some(arms), delimiters)) = self.scopes.last_mut() else {
            return 0;
        };
        if *delimiters != self.delimiters {
            return 0;
        }
        self.control_pending = None;
        self.match_pending = false;
        self.pattern_pending = false;
        *arms += 1;
        usize::from(*arms > 1)
    }
}

fn measure_rust(
    function: &FunctionSource,
    context: Option<&RustComplexityContext>,
    masked: String,
) -> FunctionMetrics {
    let source = rust_complexity_source(&function.source, masked, context, function.line);
    let mut metrics = FunctionMetrics {
        cyclomatic: 1,
        cognitive: 0,
        length: function.source.lines().count(),
        declarative_map: false,
    };
    let mut nesting = RustComplexityNesting::default();
    let mut logical = None;
    for matched in RUST_COMPLEXITY_TOKEN.find_iter(&source) {
        let token = matched.as_str();
        // A higher-ranked lifetime binder (`for<'a>`) is part of a type,
        // not a loop. A runtime `for` requires a pattern before `in`.
        if token == "for"
            && source[matched.end()..]
                .trim_start()
                .strip_prefix('<')
                .is_some_and(|binder| binder.trim_start().starts_with('\''))
        {
            continue;
        }
        if matches!(token, "if" | "for" | "while" | "match") {
            metrics.cyclomatic += usize::from(token != "match");
            metrics.cognitive += 1 + nesting.depth;
            nesting.control_pending = Some(nesting.delimiters);
            nesting.match_pending = token == "match";
            nesting.pattern_pending = token == "for";
        } else if matches!(token, "&&" | "||") {
            metrics.cyclomatic += 1;
            metrics.cognitive += usize::from(logical.map(|(operator, _)| operator) != Some(token));
            logical = Some((token, nesting.delimiters));
        }
        metrics.cyclomatic += nesting.scope_token(token);
        if matches!(token, "{" | "}" | ";" | "=>")
            || token == "," && logical.is_some_and(|(_, depth)| nesting.delimiters <= depth)
        {
            logical = None;
        }
    }
    metrics.declarative_map = rust_declarative_map(&source, &function.source);
    metrics
}

fn rust_declarative_map(masked: &str, source: &str) -> bool {
    let Some(table) = RUST_DECLARATIVE_MAP.captures(masked) else {
        return false;
    };
    let (Some(subject), Some(body)) = (table.name("subject"), table.name("arms")) else {
        return false;
    };
    let mut end = 0;
    let mut arms = 0;
    for captures in RUST_MAP_ARM.captures_iter(body.as_str()) {
        let (Some(complete), Some(pattern), Some(value)) = (
            captures.get(0),
            captures.name("pattern"),
            captures.name("block").or_else(|| captures.name("value")),
        ) else {
            return false;
        };
        if complete.start() != end || !rust_map_pattern(pattern.as_str()) {
            return false;
        }
        let range = body.start() + value.start()..body.start() + value.end();
        if !source
            .get(range)
            .is_some_and(|original| rust_map_value(value.as_str(), original, subject.as_str()))
        {
            return false;
        }
        end = complete.end();
        arms += 1;
    }
    arms > 0 && body.as_str()[end..].trim().is_empty()
}

fn rust_map_pattern(pattern: &str) -> bool {
    if let Some(fields) = pattern
        .trim()
        .strip_prefix('(')
        .and_then(|p| p.strip_suffix(')'))
    {
        return fields
            .trim_end()
            .trim_end_matches(',')
            .split(',')
            .all(rust_map_scalar_pattern);
    }
    rust_map_scalar_pattern(pattern)
}

fn rust_map_scalar_pattern(pattern: &str) -> bool {
    pattern
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_ :|\t\r\n".contains(&byte))
        && !pattern.split_whitespace().any(|word| word == "if")
}

fn rust_map_value(masked: &str, original: &str, subject: &str) -> bool {
    let value = original.trim();
    if rust_map_atom(value, subject) {
        return true;
    }
    let Some(fields) = value
        .strip_prefix('(')
        .and_then(|tuple| tuple.strip_suffix(')'))
    else {
        return false;
    };
    let mut start = original.len() - original.trim_start().len() + 1;
    let end = start + fields.len();
    masked[start..end].split_inclusive(',').all(|field| {
        let length = field.strip_suffix(',').unwrap_or(field).len();
        let atom = original[start..start + length].trim();
        start += field.len();
        rust_map_atom(atom, subject) || atom.is_empty() && start == end && length == field.len()
    })
}

fn rust_map_atom(value: &str, subject: &str) -> bool {
    RUST_MAP_VALUE.is_match(value)
        || !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            && subject
                .trim_matches(['(', ')'])
                .split(',')
                .any(|element| element.trim() == value)
}

fn logical_operator_sequences(code: &str, word_operators: bool) -> usize {
    let mut previous = None;
    let mut sequences = 0;
    let pattern = if word_operators {
        &*INDENTATION_LOGICAL_OPERATOR
    } else {
        &*LOGICAL_OPERATOR
    };
    for operator in pattern.find_iter(code).map(|matched| matched.as_str()) {
        if previous != Some(operator) {
            sequences += 1;
            previous = Some(operator);
        }
    }
    sequences
}

fn file_findings<'a>(
    sources: impl Iterator<Item = (&'a String, &'a String)>,
    config: &Config,
    selected: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        if selected != Some("goto-statement")
            && config.max_file_lines > 0
            && let line_count = source.lines().count()
            && line_count as i64 > config.max_file_lines
        {
            let metadata =
                crate::rule_catalog::metadata("large-file").expect("complexity rule metadata");
            findings.push(Finding {
                code: "large-file".to_owned(),
                severity: Severity::Warn,
                path: path.clone(),
                line: 1,
                end_line: 1,
                message: format!("{line_count} lines > {}", config.max_file_lines),
                confidence: "high".to_owned(),
                why: metadata.why.to_owned(),
                suggestion: metadata.suggestion.to_owned(),
                related_files: Vec::new(),
                snippet: String::new(),
                code_flow: Vec::new(),
            });
        }
        if selected == Some("large-file")
            || !path
                .rsplit_once('.')
                .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("cs"))
        {
            continue;
        }
        let mut lexical = LexicalState::default();
        let goto_lines = source
            .split('\n')
            .enumerate()
            .filter_map(|(index, line)| {
                GOTO_STATEMENT
                    .is_match(strip_code(line, &mut lexical, false, false).trim())
                    .then_some(index + 1)
            })
            .collect::<Vec<_>>();
        if goto_lines.is_empty() {
            continue;
        }
        let metadata =
            crate::rule_catalog::metadata("goto-statement").expect("complexity rule metadata");
        findings.push(Finding {
            code: "goto-statement".to_owned(),
            severity: Severity::Warn,
            path: path.clone(),
            line: goto_lines[0],
            end_line: goto_lines[0],
            message: if goto_lines.len() == 1 {
                "use of goto makes control flow hard to review and analyze".to_owned()
            } else {
                format!(
                    "{} goto statements make control flow hard to review and analyze",
                    goto_lines.len()
                )
            },
            confidence: "high".to_owned(),
            why: metadata.why.to_owned(),
            suggestion: metadata.suggestion.to_owned(),
            related_files: goto_lines
                .iter()
                .skip(1)
                .map(|line| format!("{path}:{line}"))
                .collect(),
            snippet: String::new(),
            code_flow: Vec::new(),
        });
    }
    findings
}

#[derive(Clone, Copy, Default)]
enum LexicalMode {
    #[default]
    Code,
    BlockComment,
    DartMultiline {
        quote: u8,
        raw: bool,
    },
}

#[derive(Default)]
struct LexicalState {
    mode: LexicalMode,
}

struct CodeStripper<'a> {
    bytes: &'a [u8],
    state: &'a mut LexicalState,
    output: String,
    index: usize,
    dart: bool,
    hash_comments: bool,
    multiline_escaped: bool,
}

impl<'a> CodeStripper<'a> {
    fn new(line: &'a str, state: &'a mut LexicalState, dart: bool, hash_comments: bool) -> Self {
        Self {
            bytes: line.as_bytes(),
            state,
            output: String::with_capacity(line.len()),
            index: 0,
            dart,
            hash_comments,
            multiline_escaped: false,
        }
    }

    fn strip(mut self) -> String {
        while self.index < self.bytes.len() {
            match self.state.mode {
                LexicalMode::Code => {
                    if !self.scan_code() {
                        break;
                    }
                }
                LexicalMode::BlockComment => self.scan_block_comment(),
                LexicalMode::DartMultiline { quote, raw } => {
                    self.scan_dart_multiline(quote, raw);
                }
            }
        }
        self.output
    }

    fn scan_code(&mut self) -> bool {
        if self.starts_with(b"//") || (self.hash_comments && self.starts_with(b"#")) {
            return false;
        }
        if self.starts_with(b"/*") {
            self.state.mode = LexicalMode::BlockComment;
            self.mask_bytes(2);
            return true;
        }

        let quote = self.bytes[self.index];
        if matches!(quote, b'\'' | b'"') {
            self.scan_quoted_literal(quote);
        } else {
            self.output.push(quote as char);
            self.index += 1;
        }
        true
    }

    fn scan_block_comment(&mut self) {
        if self.starts_with(b"*/") {
            self.state.mode = LexicalMode::Code;
            self.mask_bytes(2);
        } else {
            self.mask_bytes(1);
        }
    }

    fn scan_dart_multiline(&mut self, quote: u8, raw: bool) {
        let delimiter = [quote, quote, quote];
        if self.starts_with(&delimiter) && (raw || !self.multiline_escaped) {
            self.state.mode = LexicalMode::Code;
            self.mask_bytes(3);
            self.multiline_escaped = false;
            return;
        }

        let byte = self.bytes[self.index];
        self.multiline_escaped = !raw && byte == b'\\' && !self.multiline_escaped;
        self.mask_bytes(1);
    }

    fn scan_quoted_literal(&mut self, quote: u8) {
        let raw = self.dart && is_dart_raw_prefix(self.bytes, self.index);
        if self.dart && self.starts_with(&[quote, quote, quote]) {
            self.state.mode = LexicalMode::DartMultiline { quote, raw };
            self.mask_bytes(3);
            self.multiline_escaped = false;
            return;
        }

        match quoted_literal_end(self.bytes, self.index, quote, raw)
            .or_else(|| self.dart.then_some(self.bytes.len()))
        {
            Some(end) => self.mask_bytes(end - self.index),
            None => {
                self.output.push(quote as char);
                self.index += 1;
            }
        }
    }

    fn starts_with(&self, needle: &[u8]) -> bool {
        self.bytes[self.index..].starts_with(needle)
    }

    fn mask_bytes(&mut self, count: usize) {
        self.output.extend(std::iter::repeat_n(' ', count));
        self.index += count;
    }
}

fn strip_code(line: &str, state: &mut LexicalState, dart: bool, hash_comments: bool) -> String {
    CodeStripper::new(line, state, dart, hash_comments).strip()
}

fn is_dart_raw_prefix(bytes: &[u8], index: usize) -> bool {
    index > 0
        && matches!(bytes[index - 1], b'r' | b'R')
        && (index == 1 || !(bytes[index - 2].is_ascii_alphanumeric() || bytes[index - 2] == b'_'))
}

fn quoted_literal_end(bytes: &[u8], start: usize, quote: u8, raw: bool) -> Option<usize> {
    let mut index = start + 1;
    while index < bytes.len() {
        if !raw && bytes[index] == b'\\' {
            index = (index + 2).min(bytes.len());
        } else {
            let closing = bytes[index] == quote;
            index += 1;
            if closing {
                return Some(index);
            }
        }
    }
    None
}

static CYCLOMATIC_SIGNAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|[^A-Za-z0-9_])(if|elseif|else\s+if|for|foreach|while|case|catch)([^A-Za-z0-9_]|$)|&&|\|\|")
        .expect("cyclomatic signal regex must compile")
});
static COGNITIVE_CONTROL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(^|[^A-Za-z0-9_])(if|elseif|else\s+if|for|foreach|while|switch|catch)([^A-Za-z0-9_]|$)",
    )
    .expect("cognitive control regex must compile")
});
static INDENTATION_CYCLOMATIC_SIGNAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|[^A-Za-z0-9_])(elif|except|and|or)([^A-Za-z0-9_]|$)")
        .expect("indentation cyclomatic signal regex must compile")
});
static INDENTATION_COGNITIVE_CONTROL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|[^A-Za-z0-9_])(elif|except|match)([^A-Za-z0-9_]|$)")
        .expect("indentation cognitive control regex must compile")
});
static INDENTATION_LOGICAL_OPERATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"&&|\|\||\b(?:and|or)\b").expect("indentation logical operator regex must compile")
});
static RUST_DECLARATIVE_MAP: LazyLock<Regex> = LazyLock::new(|| {
    let path = r"(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*";
    // Invariant: the composed path pattern above is a fixed literal.
    Regex::new(&format!(
        r"(?s)\A[^{{]*\{{\s*(?:return\s+)?match\s+(?P<subject>{path}|\(\s*{path}(?:\s*,\s*{path})*,?\s*\))\s*\{{(?P<arms>(?:[^{{}}]|\{{[^{{}}]*\}})*)\}}\s*;?\s*\}}\s*\z"
    ))
    .expect("Rust declarative map regex must compile")
});
static RUST_MAP_ARM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)(?P<pattern>[^=]*?)=>(?:\s*\{(?P<block>[^{}]*)\}(?:\s*,)?|(?P<value>\s*(?:&\[[^\[\]]*\]|\([^()]*\))|[^,]*)(?:[ \t\r\n]*,|$))")
        .expect("Rust map arm regex must compile")
});
static RUST_MAP_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    let scalar = r#"(?:true|false|-?[0-9][0-9_]*(?:\.[0-9][0-9_]*)?(?:[iu](?:8|16|32|64|128|size)|f(?:32|64))?|"(?:[^"\\]|\\.)*"|(?:[A-Za-z_]\w*::)*[A-Z][A-Z0-9_]*)"#;
    // Invariant: all interpolated regex fragments are fixed literals, not runtime input.
    Regex::new(&format!(
        r"\A(?:{scalar}|&\[\s*(?:{scalar}\s*(?:,\s*{scalar}\s*)*,?\s*)?\])\z"
    ))
    .expect("Rust map value regex must compile")
});
static RUST_COMPLEXITY_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"r#[A-Za-z_]\w*|[A-Za-z_]\w*|&&|\|\||=>|[{}();,:=|\[\]]")
        .expect("Rust complexity token regex must compile")
});
static LOGICAL_OPERATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"&&|\|\|").expect("logical operator regex must compile"));
static GOTO_STATEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^goto\s+[A-Za-z_]\w*\s*;").expect("goto statement regex must compile")
});

#[cfg(test)]
mod tests {
    use super::{FunctionMetrics, analyze};

    use crate::config::Config;
    use crate::function_sources::{FunctionSource, RustComplexityContext, extract};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn measure(
        function: &FunctionSource,
        context: Option<&RustComplexityContext>,
    ) -> FunctionMetrics {
        super::measure(function, context, &[], None)
    }

    #[test]
    fn resolves_qualified_forwarders_when_the_caller_only_names_an_alias() {
        let sources = BTreeMap::from([
            ("src/lib.rs".to_owned(), "mod state;\nmod generator;".to_owned()),
            ("src/state.rs".to_owned(), "macro_rules! emit { ($body:tt) => { quote::quote! $body }; }\npub(crate) use emit;".to_owned()),
            ("src/generator.rs".to_owned(), "use super::state::emit as tokens;\nfn generate() {\n tokens!({ if generated { run(); } });\n if actual { run(); }\n}".to_owned()),
        ]);
        let functions = extract(&sources);
        let contexts = RustComplexityContext::for_sources(&sources);
        let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
        assert_eq!((metrics.cyclomatic, metrics.cognitive), (2, 1));
    }

    #[test]
    fn resolves_direct_quote_forwarding_without_hiding_evaluated_arguments() {
        let source = r#"use quote::quote;
macro_rules! emit {
    ($setup:tt, $body:tt) => {{ let _ = $setup; quote! $body }};
}
fn generate() {
    emit!(
        { if evaluated { first(); } else { second(); } },
        { if generated { while generated { run(); } } }
    );
    // emit!({}, { if not_code { run(); } });
    let text = "if not_code { run(); }";
    if actual { run(); }
    execute! { if runtime { run(); } }
}"#;
        let sources = BTreeMap::from([("src/generator.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let contexts = RustComplexityContext::for_sources(&sources);
        let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
        assert_eq!((metrics.cyclomatic, metrics.cognitive), (4, 3));
    }

    #[test]
    fn accumulates_indentation_nesting_and_masks_hash_comments_in_python_and_nim() {
        let python = "def evaluate(items, flag):\n    # if comment and flag:\n    if flag:\n        for item in items:\n            if item > 0 and item < 10:\n                return item\n    return 0\n";
        let py_sources = BTreeMap::from([("app.py".to_owned(), python.to_owned())]);
        let py_functions = extract(&py_sources);
        let py_metrics = measure(&py_functions[0], None);
        assert_eq!(py_metrics.cyclomatic, 5);
        assert!(
            py_metrics.cognitive >= 5,
            "expected nested cognitive penalty, got {}",
            py_metrics.cognitive
        );

        let nim = "proc evaluate(items: seq[int], flag: bool): int =\n  # if ignored and flag:\n  if flag:\n    for item in items:\n      if item > 0:\n        return item\n  0\n";
        let nim_sources = BTreeMap::from([("app.nim".to_owned(), nim.to_owned())]);
        let nim_functions = extract(&nim_sources);
        let nim_metrics = measure(&nim_functions[0], None);
        assert_eq!(nim_metrics.cyclomatic, 4);
        assert!(
            nim_metrics.cognitive >= 4,
            "expected nested cognitive penalty, got {}",
            nim_metrics.cognitive
        );
    }

    #[test]
    fn resolves_explicit_sibling_quote_exports_and_aliases_but_keeps_generator_branches() {
        for binding in ["emit", "emit as tokens"] {
            let name = if binding.contains(" as ") {
                "tokens"
            } else {
                "emit"
            };
            let source = format!(
                r#"use quote::quote;
use super::state::{binding};
fn generate(fields: &[Field]) {{
    for field in fields {{
        if field.optional {{
            {name}!(state(first, second) => {{
                fn emitted() {{
                    if generated {{ while generated {{ run(); }} }}
                }}
            }});
        }}
    }}
    execute! {{ if runtime {{ run(); }} }}
    fn helper() {{
        if actual {{ run(); }}
    }}
}}"#
            );
            let sources = BTreeMap::from([
                (
                    "src/lib.rs".to_owned(),
                    "mod state;\nmod generator;".to_owned(),
                ),
                (
                    "src/state.rs".to_owned(),
                    r#"macro_rules! emit {
    ($state:ident($($fields:ident),*) => $body:tt) => {{
        $(let $fields = &$state.$fields;)*
        quote! $body
    }};
}
pub(crate) use emit;"#
                        .to_owned(),
                ),
                ("src/generator.rs".to_owned(), source),
            ]);
            let functions = extract(&sources);
            let contexts = RustComplexityContext::for_sources(&sources);
            let generator = functions
                .iter()
                .find(|function| function.name == "generate")
                .unwrap();
            let metrics = measure(generator, contexts.get("src/generator.rs"));
            assert_eq!((metrics.cyclomatic, metrics.cognitive), (4, 4), "{binding}");
            let mut config = Config::defaults(PathBuf::from("."));
            config.complexity_threshold = 1;
            config.cognitive_threshold = 100;
            config.max_function_lines = 0;
            let findings = analyze(&functions, &sources, &config);
            assert_eq!(findings.len(), 2, "{binding}");
            assert!(
                findings
                    .iter()
                    .all(|finding| finding.code == "complex-function"
                        && finding.path == "src/generator.rs"
                        && finding.end_line == finding.line)
            );
            assert!(findings.iter().any(|finding| finding.line == 3
                && finding.message == "generate complexity=4 cognitive=4"));
            assert!(findings.iter().any(|finding| finding.line == 14
                && finding.message == "helper complexity=2 cognitive=1"));
        }
    }

    #[test]
    fn quote_forwarding_matches_empty_and_required_identifier_lists() {
        for (quantifier, fields) in [("*", ""), ("+", "first, second")] {
            let source = format!(
                "macro_rules! emit {{ ($state:ident($($fields:ident),{quantifier}) => $body:tt) => {{ quote::quote! $body }}; }}\n\
                 fn generate() {{ emit!(state({fields}) => {{ if generated {{ while generated {{ run(); }} }} }}); if actual {{ run(); }} }}"
            );
            let sources = BTreeMap::from([("src/generator.rs".to_owned(), source)]);
            let functions = extract(&sources);
            let contexts = RustComplexityContext::for_sources(&sources);
            let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
            assert_eq!(
                (metrics.cyclomatic, metrics.cognitive),
                (2, 1),
                "{quantifier}"
            );
        }
    }

    #[test]
    fn retains_unsafe_ambiguous_and_runtime_using_quote_forwarders() {
        for declaration in [
            "macro_rules! emit { ($body:tt) => {{ $body; quote! $body }}; }",
            "macro_rules! emit { ($body:tt) => { quote! $body }; ($other:tt) => { $other }; }",
            "macro_rules! emit { ($body:tt) => {{ if setup { run(); } quote! $body }}; }",
            "macro_rules! emit { ($body:tt) => {{ macro_rules! quote { ($other:tt) => { $other }; } quote! $body }}; }",
            "macro_rules! emit { ($body:tt) => { execute!(quote! $body) }; }",
            "macro_rules! emit { ($body:tt) => { runtime! $body }; }",
            "macro_rules! emit { ($body:tt) => { quote_spanned! { Span::call_site() => $body } }; }",
        ] {
            let source = format!(
                "use quote::{{quote, quote_spanned}};\n{declaration}\nfn generate() {{ emit!({{ if actual {{ run(); }} }}); }}"
            );
            let sources = BTreeMap::from([("src/generator.rs".to_owned(), source)]);
            let functions = extract(&sources);
            let contexts = RustComplexityContext::for_sources(&sources);
            let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
            assert_eq!(
                (metrics.cyclomatic, metrics.cognitive),
                (2, 1),
                "{declaration}"
            );
        }
    }

    #[test]
    fn quote_forwarding_preserves_local_shadowing_and_does_not_leak_sibling_scopes() {
        let source = r#"use quote::quote;
macro_rules! emit { ($body:tt) => { quote! $body }; }
fn generate() {
    emit!({ if generated { run(); } });
    {
        macro_rules! emit { ($body:tt) => { $body }; }
        emit!({ if actual { run(); } });
    }
    {
        macro_rules! quote { ($body:tt) => { $body }; }
        emit!({ if actual { run(); } });
    }
    emit!({ if generated { run(); } });
}"#;
        let sources = BTreeMap::from([("src/generator.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let contexts = RustComplexityContext::for_sources(&sources);
        let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
        assert_eq!((metrics.cyclomatic, metrics.cognitive), (3, 2));
    }

    #[test]
    fn quote_semantics_require_unshadowed_namespaces_and_scoped_imports() {
        for source in [
            "use quote::quote;\nfn generate() {\n quote! { if generated { run(); } }\n quote::quote! { while generated { run(); } }\n if actual { run(); }\n}",
            "mod quote { pub use runtime::execute as quote; }\nfn generate() { quote::quote! { if actual { run(); } } }",
            "use runtime as quote;\nfn generate() { quote::quote! { if actual { run(); } } }",
            "extern crate runtime as quote;\nfn generate() { quote::quote! { if actual { run(); } } }",
            "use quote::quote as tokens;\nfn generate() {\n tokens! { if generated { run(); } }\n {\n use runtime::execute as tokens;\n tokens! { if actual { run(); } }\n }\n tokens! { if generated { run(); } }\n}",
        ] {
            let sources = BTreeMap::from([("src/generator.rs".to_owned(), source.to_owned())]);
            let functions = extract(&sources);
            let contexts = RustComplexityContext::for_sources(&sources);
            let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
            assert_eq!((metrics.cyclomatic, metrics.cognitive), (2, 1), "{source}");
        }
    }

    #[test]
    fn quote_forwarding_requires_explicit_unambiguous_module_and_export_evidence() {
        for (parent, export, extra) in [
            ("mod generator;", "pub(crate) use emit;", None),
            ("mod state;\nmod generator;", "", None),
            (
                "mod state;\nmod generator;",
                "pub(crate) use emit;",
                Some(("src/state/mod.rs", "")),
            ),
            (
                "mod state;\nmod generator;",
                "pub(crate) use emit;",
                Some(("src/generator/mod.rs", "")),
            ),
            (
                "#[path = \"runtime.rs\"] mod state;\nmod generator;",
                "pub(crate) use emit;",
                None,
            ),
        ] {
            let mut sources = BTreeMap::from([
                ("src/lib.rs".to_owned(), parent.to_owned()),
                ("src/state.rs".to_owned(), format!("macro_rules! emit {{ ($body:tt) => {{ quote! $body }}; }}\n{export}")),
                ("src/generator.rs".to_owned(), "use quote::quote;\nuse super::state::emit;\nfn generate() { emit!({ if actual { run(); } }); }".to_owned()),
            ]);
            if let Some((path, source)) = extra {
                sources.insert(path.to_owned(), source.to_owned());
            }
            let functions = extract(&sources);
            let contexts = RustComplexityContext::for_sources(&sources);
            let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
            assert_eq!((metrics.cyclomatic, metrics.cognitive), (2, 1));
        }
    }

    #[test]
    fn measures_rust_nested_visitors_independently_without_changing_extracted_sources() {
        let source = r#"fn deserialize(value: bool) -> bool {
    struct Field;
    impl Read for Field {
        fn deserialize(value: bool) -> bool {
            struct FieldVisitor;
            impl Visitor for FieldVisitor {
                fn expecting() -> bool { true }
                fn visit_str(value: bool) -> bool {
                    if value { return true; }
                    false
                }
            }
            FieldVisitor::visit_str(value)
        }
    }
    struct RawBindingVisitor;
    impl Visitor for RawBindingVisitor {
        fn visit_map(values: &[bool]) -> bool {
            for value in values {
                if *value && values.len() > 1 {
                    return true;
                }
            }
            false
        }
    }
    RawBindingVisitor::visit_map(&[Field::deserialize(value)])
}"#;
        let sources = BTreeMap::from([("src/visitor.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        assert!(functions[0].source.contains("if *value"));
        assert_eq!(
            functions
                .iter()
                .map(|function| {
                    let metrics = measure(function, None);
                    (
                        function.name.as_str(),
                        function.line,
                        metrics.cyclomatic,
                        metrics.cognitive,
                    )
                })
                .collect::<Vec<_>>(),
            [
                ("deserialize", 1, 1, 0),
                ("deserialize", 4, 1, 0),
                ("expecting", 7, 1, 0),
                ("visit_str", 8, 2, 1),
                ("visit_map", 18, 4, 4),
            ]
        );
        let mut config = Config::defaults(PathBuf::from("."));
        config.complexity_threshold = 2;
        config.cognitive_threshold = 100;
        config.max_function_lines = 0;
        let findings = analyze(&functions, &sources, &config);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "complex-function");
        assert_eq!(findings[0].path, "src/visitor.rs");
        assert_eq!(findings[0].line, 18);
        assert_eq!(findings[0].end_line, 18);
        assert_eq!(findings[0].message, "visit_map complexity=4 cognitive=4");
    }

    #[test]
    fn retains_rust_owner_branches_and_closure_logic_around_nested_functions() {
        let source = r#"fn outer(value: bool) {
    fn helper(value: bool) {
        while value {
            if value { break; }
        }
    }
    if value { helper(value); }
    let callback = || {
        if value { helper(value); }
    };
    callback();
}"#;
        let sources = BTreeMap::from([("src/callback.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        assert_eq!(
            functions
                .iter()
                .map(|function| {
                    let metrics = measure(function, None);
                    (
                        function.name.as_str(),
                        metrics.cyclomatic,
                        metrics.cognitive,
                    )
                })
                .collect::<Vec<_>>(),
            [("outer", 3, 3), ("helper", 3, 3)]
        );
        let mut config = Config::defaults(PathBuf::from("."));
        config.complexity_threshold = 2;
        config.cognitive_threshold = 100;
        config.max_function_lines = 0;
        let findings = analyze(&functions, &sources, &config);
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.code.as_str(), finding.line))
                .collect::<Vec<_>>(),
            [("complex-function", 1), ("complex-function", 2)]
        );
    }

    #[test]
    fn distinguishes_empty_rust_closures_from_boolean_or() {
        for modifiers in ["", "move ", "async ", "async move "] {
            let source = format!(
                "fn probe(left: bool, right: bool) {{\n    let callback = {modifiers}|| {{\n        if left || right {{ return true; }}\n        false\n    }};\n    callback();\n}}"
            );
            let sources = BTreeMap::from([("src/closure.rs".to_owned(), source)]);
            let functions = extract(&sources);
            let metrics = measure(&functions[0], None);
            assert_eq!(
                (metrics.cyclomatic, metrics.cognitive),
                (3, 3),
                "{modifiers}"
            );
        }
        for name in ["r#move", "émove"] {
            let source = format!(
                "fn probe({name}: bool, right: bool) {{\n    if {name} || right {{ return; }}\n}}"
            );
            let sources = BTreeMap::from([("src/condition.rs".to_owned(), source)]);
            let functions = extract(&sources);
            let metrics = measure(&functions[0], None);
            assert_eq!((metrics.cyclomatic, metrics.cognitive), (3, 2), "{name}");
        }
    }

    #[test]
    fn excludes_proven_quote_templates_but_retains_generator_and_runtime_macro_branches() {
        let source = r#"use quote::{format_ident, quote as tokens};
fn generate(fields: &[Field]) -> Tokens {
    let base = tokens! {
        fn generated() {
            if never { while never { if never {} } }
        }
    };
    for field in fields {
        if field.optional {
            let extra = quote::quote! {
                if value.is_none() { continue; }
                #base
            };
            emit(extra);
        }
    }
    evaluate! {
        if ready { emit(base); }
    }
    base
}"#;
        let sources = BTreeMap::from([("src/generator.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let contexts = RustComplexityContext::for_sources(&sources);
        let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
        assert_eq!(metrics.cyclomatic, 4);
        assert_eq!(metrics.cognitive, 4);
        assert_eq!(metrics.length, 20);
        let mut config = Config::defaults(PathBuf::from("."));
        config.complexity_threshold = 2;
        config.cognitive_threshold = 100;
        config.max_function_lines = 0;
        let findings = analyze(&functions, &sources, &config);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "complex-function");
        assert_eq!(findings[0].path, "src/generator.rs");
        assert_eq!(findings[0].line, 2);
        assert_eq!(findings[0].message, "generate complexity=4 cognitive=4");
    }

    #[test]
    fn retains_unproven_and_shadowed_quote_macros_and_evaluated_span_expressions() {
        for source in [
            "fn generate() {\n    quote! { if ready { run(); } }\n}",
            "use quote::quote;\nmacro_rules! quote { ($($input:tt)*) => { $($input)* }; }\nfn generate() {\n    quote! { if ready { run(); } }\n}",
            "use quote::quote_spanned;\nfn generate() {\n    quote_spanned! { if ready { first } else { second } => value }\n}",
        ] {
            let sources = BTreeMap::from([("src/generator.rs".to_owned(), source.to_owned())]);
            let functions = extract(&sources);
            let contexts = RustComplexityContext::for_sources(&sources);
            let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
            assert_eq!(metrics.cyclomatic, 2);
            assert_eq!(metrics.cognitive, 1);
        }
    }

    #[test]
    fn measures_field_deserializer_without_artificial_match_arm_nesting() {
        let source = r#"use quote::quote;
fn field_deserializer(fields: &mut Fields, field: &Field) {
    let assignment = quote! {
        match deserialize(value) {
            Ok(value) => config.field = value,
            Err(error) => { log(error); }
        }
    };
    for attr in &field.attrs {
        match attr.kind {
            Flatten => {
                if fields.has_flatten { return; }
            }
            Deprecated => {
                if let Some(warning) = attr.param { emit(warning); }
            }
            Alias => {
                if let Some(alias) = attr.param { emit(alias); }
            }
            _ => {}
        }
    }
    if let Type::Path(path) = &field.ty {
        if path.is_option {
            let assignment = quote! {
                if value.is_none() { continue; }
                #assignment
            };
        }
    }
}"#;
        let sources = BTreeMap::from([("src/derive.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let contexts = RustComplexityContext::for_sources(&sources);
        let metrics = measure(&functions[0], contexts.get("src/derive.rs"));
        assert_eq!(metrics.cyclomatic, 10);
        assert_eq!(metrics.cognitive, 15);
        let findings = analyze(&functions, &sources, &Config::defaults(PathBuf::from(".")));
        assert!(findings.is_empty());
    }

    #[test]
    fn keeps_match_metrics_without_refactoring_advice_for_declarative_tables() {
        for source in [
            "fn rank(value: &str) -> usize {\n match value {\n \"a\" | \"b\" => 0,\n \"c\" => 1,\n \"d\" => 2,\n _ => usize::MAX,\n }\n}",
            "fn migrate(kind: Kind, key: &str) -> (&str, &str) {\n match (kind, key) {\n (Kind::Root, \"one\") => (\"root,\", KEY),\n (Kind::Child, \"two\") => (\"child\", \"new\"),\n _ => (\"\", key),\n }\n}",
            "fn migrate(kind: Kind, key: &str) -> (&str, &str) {\n match (kind, key) {\n (Kind::Root, \"one\") => { (\"root\", KEY) }\n (Kind::Child, \"two\") => { (\"child\", \"new\") },\n _ => (\"\", key),\n }\n}",
            "fn group(value: Kind) -> &'static [&'static str] {\n match value {\n Kind::Core => &[\"correctness\", \"maintainability\"],\n Kind::Style => &[\"style\"],\n _ => &[],\n }\n}",
            "fn label(value: Kind) -> &'static str {\n match value {\n Kind::A => \"alpha\",\n Kind::B => \"beta\",\n _ => \"other\",\n }\n}",
        ] {
            let sources = BTreeMap::from([("src/table.rs".to_owned(), source.to_owned())]);
            let functions = extract(&sources);
            let metrics = measure(&functions[0], None);
            assert!(metrics.cyclomatic >= 3);
            assert_eq!(metrics.cognitive, 1);
            assert!(metrics.declarative_map);
            let mut config = Config::defaults(PathBuf::from("."));
            config.complexity_threshold = 1;
            config.cognitive_threshold = 0;
            config.max_function_lines = 0;
            assert!(analyze(&functions, &sources, &config).is_empty());
        }
    }

    #[test]
    fn retains_refactoring_advice_for_guarded_computed_and_nested_matches() {
        for source in [
            "fn decide(value: Kind) -> usize {\n match value {\n Kind::A if allowed() => 0,\n Kind::A => 1,\n _ => 2,\n }\n}",
            "fn decide(value: Kind) -> usize {\n match value {\n Kind::A => compute(),\n Kind::B => 1,\n _ => 2,\n }\n}",
            "fn decide(value: Kind) -> usize {\n match value {\n Kind::A => { record(); 0 },\n Kind::B => 1,\n _ => 2,\n }\n}",
            "fn decide(value: Kind) -> usize {\n match value {\n Kind::A => match other {\n Other::A => 0,\n _ => 1,\n },\n _ => 2,\n }\n}",
            "fn decide(value: Kind) -> usize {\n prepare();\n match value {\n Kind::A => 0,\n Kind::B => 1,\n _ => 2,\n }\n}",
            "fn decide(value: Kind) -> fn() {\n match value {\n Kind::A => handlers::first,\n Kind::B => handlers::second,\n _ => handlers::fallback,\n }\n}",
            "fn decide(character: char) -> usize {\n match character {\n value if value == '#' => 0,\n 'a' => 1,\n _ => 2,\n }\n}",
            "fn decide(value: Kind) -> State {\n match value {\n Kind::A => Factory::Continue(value),\n Kind::B => Factory::Stop(),\n _ => Factory::Fallback(value),\n }\n}",
            "fn migrate(kind: Kind, key: &str) -> (&str, &str) {\n match (kind, key) {\n (Kind::Root, \"old\") => (\"root\", normalize(key)),\n _ => (\"\", key),\n }\n}",
            "fn migrate(kind: Kind, key: &str) -> (&str, &str) {\n match (kind, key) {\n (Kind::Root, k) if k == key => (\"root\", key),\n _ => (\"\", key),\n }\n}",
        ] {
            let sources = BTreeMap::from([("src/decide.rs".to_owned(), source.to_owned())]);
            let functions = extract(&sources);
            assert!(!measure(&functions[0], None).declarative_map);
            let mut config = Config::defaults(PathBuf::from("."));
            config.complexity_threshold = 1;
            config.cognitive_threshold = 0;
            config.max_function_lines = 0;
            let findings = analyze(&functions, &sources, &config);
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].code, "complex-function");
            assert_eq!(findings[0].path, "src/decide.rs");
            assert_eq!(findings[0].line, 1);
        }
    }

    #[test]
    fn measures_rust_match_alternatives_guards_and_nested_control_not_arm_braces() {
        let source = r#"fn dispatch(value: Kind) {
    match value {
        Kind::Named { ready, .. } if ready && allowed => {
            if retry { run(); }
        }
        Kind::Other => if fallback { run(); },
        _ => {}
    }
}"#;
        let sources = BTreeMap::from([("src/dispatch.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let metrics = measure(&functions[0], None);
        assert_eq!((metrics.cyclomatic, metrics.cognitive), (7, 8));
        let mut config = Config::defaults(PathBuf::from("."));
        config.complexity_threshold = 6;
        config.cognitive_threshold = 100;
        config.max_function_lines = 0;
        let findings = analyze(&functions, &sources, &config);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "complex-function");
        assert_eq!(findings[0].path, "src/dispatch.rs");
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[0].message, "dispatch complexity=7 cognitive=8");
    }

    #[test]
    fn rust_boolean_sequences_ignore_newlines_but_separate_expressions_and_operators() {
        for source in [
            "fn check() { if a || b || c { run(); } }",
            "fn check() {\n if a\n || b\n || c {\n run();\n }\n}",
            "fn check() { if a || invoke(first, second) || c { run(); } }",
        ] {
            let sources = BTreeMap::from([("src/predicate.rs".to_owned(), source.to_owned())]);
            let functions = extract(&sources);
            let metrics = measure(&functions[0], None);
            assert_eq!((metrics.cyclomatic, metrics.cognitive), (4, 2));
        }
        let source = "fn check() { let first = a && b; let second = c && d; if first || second && ready { run(); } }";
        let sources = BTreeMap::from([("src/predicate.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let metrics = measure(&functions[0], None);
        assert_eq!((metrics.cyclomatic, metrics.cognitive), (6, 5));
    }

    #[test]
    fn rust_structs_and_pattern_braces_do_not_add_cognitive_nesting() {
        let source = r#"fn build(input: Item) {
    let output = Output {
        enabled: if ready { true } else { false },
        callback: || { if allowed { run(); } },
    };
    if let Item { ready, .. } = input {
        if ready { run(); }
    }
    async { if ready { run(); } };
}"#;
        let sources = BTreeMap::from([("src/build.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let metrics = measure(&functions[0], None);
        assert_eq!((metrics.cyclomatic, metrics.cognitive), (6, 8));
    }

    #[test]
    fn excludes_syn_ast_templates_and_spanned_tokens_but_keeps_span_evaluation() {
        let source = r#"use quote::quote_spanned as spanned;
use syn::{parse_quote as ast, parse_quote_spanned};
fn generate() {
    let body = ast!({
        for item in values { if generated { run(); } }
    });
    let other = syn::parse_quote!({ while generated { run(); } });
    let tokens = spanned! { (match kind {
        Kind::First => if ready { first } else { second },
        _ => fallback,
    }) =>
        fn emitted() {
            if generated { while generated { run(); } }
        }
    };
    let more = parse_quote_spanned!(span => { if generated { run(); } });
    execute! { if ready { run(); } }
}"#;
        let sources = BTreeMap::from([("src/generator.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let contexts = RustComplexityContext::for_sources(&sources);
        let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
        assert_eq!((metrics.cyclomatic, metrics.cognitive), (4, 4));
        let mut config = Config::defaults(PathBuf::from("."));
        config.complexity_threshold = 2;
        config.cognitive_threshold = 100;
        config.max_function_lines = 0;
        let findings = analyze(&functions, &sources, &config);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 3);
        assert_eq!(findings[0].message, "generate complexity=4 cognitive=4");
    }

    #[test]
    fn keeps_unresolved_shadowed_and_ordinary_ast_named_macros() {
        for source in [
            "fn generate() { parse_quote! { if ready { run(); } } }",
            "use syn::parse_quote;\nmacro_rules! parse_quote { ($($input:tt)*) => { $($input)* }; }\nfn generate() { parse_quote! { if ready { run(); } } }",
            "fn generate() { custom::parse_quote! { if ready { run(); } } }",
        ] {
            let sources = BTreeMap::from([("src/generator.rs".to_owned(), source.to_owned())]);
            let functions = extract(&sources);
            let contexts = RustComplexityContext::for_sources(&sources);
            let metrics = measure(&functions[0], contexts.get("src/generator.rs"));
            assert_eq!((metrics.cyclomatic, metrics.cognitive), (2, 1));
        }
    }

    #[test]
    fn rust_tokens_ignore_comments_literals_and_raw_keyword_identifiers() {
        let source = r###"fn probe() {
    let r#if = true;
    let prose = r#"match value { _ => if false { a && b } }"#;
    // for item in values { while false { a || b } }
    if ready { run(); }
}"###;
        let sources = BTreeMap::from([("src/probe.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let metrics = measure(&functions[0], None);
        assert_eq!((metrics.cyclomatic, metrics.cognitive), (2, 1));
    }

    #[test]
    fn rust_type_binders_do_not_count_as_loops() {
        let source = r#"fn inspect<F>(f: F) where F: for<'a> Fn(&'a str) {
    let callback: &dyn for /* lifetime */ <'b> Fn(&'b str) = &f;
    for item in ["first", "second"] {
        if !item.is_empty() {
            callback(item);
        }
    }
}"#;
        let sources = BTreeMap::from([("src/inspect.rs".to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let metrics = measure(&functions[0], None);
        assert_eq!((metrics.cyclomatic, metrics.cognitive), (3, 3));
    }

    #[test]
    fn go_scores_only_named_bodies_and_go_decisions() {
        let source = "package demo\n\
            func external() int // implemented elsewhere\n\
            func Map[T interface{ ~int | ~uint }](\n\
                x T, opts struct{ ready bool },\n\
            ) interface{ Read() } {\n\
                if opts.ready && x > 0 { return nil }\n\
                return nil\n\
            }\n\
            func (v View[T]) Δ(\n\
                x interface{},\n\
            ) {\n\
                while, catch := true, false\n\
                if while || catch { run() }\n\
            }\n\
            func next() {}\n";
        for input in [source.to_owned(), source.replace('\n', "\r\n")] {
            let functions =
                crate::function_sources::extract(&BTreeMap::from([("demo.go".into(), input)]));
            let scores = functions
                .iter()
                .map(|f| {
                    let metrics = measure(f, None);
                    (
                        f.name.as_str(),
                        f.line,
                        f.end_line,
                        metrics.cyclomatic,
                        metrics.cognitive,
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(
                scores,
                [
                    ("Map", 3, 8, 3, 2),
                    ("Δ", 9, 14, 3, 2),
                    ("next", 15, 15, 1, 0)
                ]
            );
        }
    }

    #[test]
    fn measures_nested_control_flow() {
        let function = FunctionSource {
            path: "lib/logic.dart".to_owned(),
            name: "logic".to_owned(),
            line: 3,
            end_line: 11,
            contract_signature: false,
            source: "void logic() {\n  if (first && second) {\n    for (final item in items) {\n      if (item.ready) {\n        save(item);\n      }\n    }\n  }\n}".to_owned(),
        };
        assert_eq!(
            measure(&function, None),
            FunctionMetrics {
                cyclomatic: 5,
                cognitive: 7,
                length: 9,
                declarative_map: false,
            }
        );
    }

    #[test]
    fn counts_a_flat_logical_chain_as_one_cognitive_sequence() {
        let function = FunctionSource {
            path: "src/predicate.rs".to_owned(),
            name: "matches".to_owned(),
            line: 1,
            end_line: 5,
            contract_signature: false,
            source: "fn matches() {\n  if first || second || third || fourth {\n    run();\n  }\n}"
                .to_owned(),
        };

        assert_eq!(
            measure(&function, None),
            FunctionMetrics {
                cyclomatic: 5,
                cognitive: 2,
                length: 5,
                declarative_map: false,
            }
        );
    }
    #[test]
    fn handles_raw_dart_strings_before_later_control_flow() {
        let function = FunctionSource {
            path: "lib/output.dart".to_owned(),
            name: "write".to_owned(),
            line: 1,
            end_line: 1,
            contract_signature: false,
            source: r#"Future<void> write() async { try { if (ready) run(); final normalized = path.replaceAll(r'\', '/'); } on Exception catch (error) { if (error != null) rethrow; } }"#.to_owned(),
        };

        assert_eq!(
            measure(&function, None),
            FunctionMetrics {
                cyclomatic: 4,
                cognitive: 3,
                length: 1,
                declarative_map: false,
            }
        );
    }

    #[test]
    fn ignores_python_multiline_strings_and_comments() {
        let function = FunctionSource {
            path: "src/api.py".to_owned(),
            name: "route".to_owned(),
            line: 1,
            end_line: 10,
            contract_signature: false,
            source: "def route(value):\n\
    \"\"\"Explain if values are ready.\n\
    For callers that use this function.\n\
    while examples remain readable.\n\
    \"\"\"\n\
    details = '''case and catch are prose'''\n\
    # if fallback and retry\n\
    if value:\n\
        return details\n\
    return None"
                .to_owned(),
        };

        assert_eq!(
            measure(&function, None),
            FunctionMetrics {
                cyclomatic: 2,
                cognitive: 1,
                length: 10,
                declarative_map: false,
            }
        );
    }

    #[test]
    fn groups_complex_localization_implementations_without_hiding_other_complexity() {
        let complex_source = "fn render() {\n  if (first) { run(); }\n}";
        let functions = [
            ("src/logic.rs", "logic"),
            ("locales/en.rs", "message"),
            ("locales/sv.rs", "message"),
        ]
        .into_iter()
        .map(|(path, name)| FunctionSource {
            path: path.to_owned(),
            name: name.to_owned(),
            line: 1,
            end_line: 3,
            contract_signature: false,
            source: complex_source.to_owned(),
        })
        .collect::<Vec<_>>();
        let mut config = Config::defaults(PathBuf::from("."));
        config.complexity_threshold = 1;
        config.cognitive_threshold = 100;

        let findings = analyze(&functions, &BTreeMap::new(), &config);
        assert_eq!(findings.len(), 2);
        let localization = findings
            .iter()
            .find(|finding| finding.path == "locales/en.rs")
            .expect("localization complexity must remain visible");
        assert_eq!(localization.related_files, ["locales/sv.rs:1"]);
        assert!(
            localization
                .message
                .contains("2 localization implementations")
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.path == "src/logic.rs")
        );
    }

    #[test]
    fn leaves_c_cleanup_gotos_to_language_specific_review() {
        let sources = BTreeMap::from([
            (
                "native/resource.c".to_owned(),
                "int load(void) {\n  if (failed()) goto cleanup;\ncleanup:\n  release();\n  return 0;\n}"
                    .to_owned(),
            ),
            (
                "src/Workflow.cs".to_owned(),
                "void Run() {\n  goto Finished;\nFinished:\n  return;\n}".to_owned(),
            ),
        ]);
        let findings = analyze(&[], &sources, &Config::defaults(PathBuf::from(".")));

        assert_eq!(
            findings
                .into_iter()
                .filter(|finding| finding.code == "goto-statement")
                .map(|finding| finding.path)
                .collect::<Vec<_>>(),
            ["src/Workflow.cs"]
        );
    }
}

#[cfg(test)]
mod script_tests;
