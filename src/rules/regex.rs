use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::dependency_graph::mask_python_strings_and_comments;
use crate::findings::{Finding, Severity};
use crate::function_sources::mask_javascript_strings_and_comments;
use crate::languages::go::rules::go_structure;
use crate::rule_catalog;
use crate::rust_rules::source_lexical_mask;
use crate::source_analysis_context::SourceAnalysisContext;
use crate::trivial_wrappers::mask_comments_and_strings;

pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let clean = crate::analysis_cache::CleanFiles::for_sources(context, "regex");
    let mut findings = Vec::new();
    for (path, source) in context.sources() {
        if !clean.contains(path) {
            analyze_file(path, source, &mut findings);
        }
    }
    clean.save(findings.iter().map(|finding| finding.path.as_str()));
    findings
}

fn analyze_file(path: &str, source: &str, findings: &mut Vec<Finding>) {
    let Some(syntax) = ConstructorSyntax::for_path(path) else {
        return;
    };
    let masked = source
        .contains(syntax.marker())
        .then(|| syntax.mask(source));
    if masked.is_none() && syntax != ConstructorSyntax::JavaScript {
        return;
    }
    let mut masked_lines = masked.as_deref().unwrap_or("").split('\n');
    let mut seen_patterns = BTreeMap::<String, usize>::new();
    let mut in_block_comment = false;

    for (index, line) in source.split('\n').enumerate() {
        let slash_code = (syntax == ConstructorSyntax::JavaScript).then(|| {
            let scan = without_comments(line, in_block_comment);
            in_block_comment = scan.in_block_comment;
            scan.code
        });
        let masked_line = masked_lines.next().unwrap_or("");
        for site in patterns(line, masked_line, syntax, slash_code.as_deref()) {
            let context = if site.constructor {
                masked_line
            } else {
                slash_code.as_deref().unwrap_or(line)
            };
            analyze_pattern(
                path,
                syntax,
                index + 1,
                context,
                site,
                &mut seen_patterns,
                findings,
            );
        }
    }
}

fn analyze_pattern(
    path: &str,
    syntax: ConstructorSyntax,
    line_number: usize,
    line: &str,
    site: PatternSite,
    seen_patterns: &mut BTreeMap<String, usize>,
    findings: &mut Vec<Finding>,
) {
    let pattern = site.pattern.as_str();
    if has_runtime_interpolation(pattern) {
        return;
    }
    if site.check_delimiters && !has_valid_delimiters(pattern, syntax) {
        findings.push(finding(
            "regex-invalid",
            path,
            line_number,
            "invalid regular expression",
            "high",
        ));
        return;
    }
    report_single_literal(path, line_number, pattern, findings);
    report_repeated_compile(path, line_number, &site, seen_patterns, findings);
    report_unanchored_validation(path, line_number, line, &site, findings);
    report_backtracking_risk(path, line_number, pattern, findings);
    report_leading_wildcard(path, line_number, pattern, findings);
    report_empty_alternative(path, line_number, pattern, findings);
    report_ascii_range(path, line_number, pattern, findings);
}

fn report_single_literal(
    path: &str,
    line_number: usize,
    pattern: &str,
    findings: &mut Vec<Finding>,
) {
    if pattern.len() == 1 && pattern.as_bytes()[0].is_ascii_alphanumeric() {
        findings.push(finding(
            "regex-single-literal",
            path,
            line_number,
            "single-literal regular expression",
            "medium",
        ));
    }
}

fn report_repeated_compile(
    path: &str,
    line_number: usize,
    site: &PatternSite,
    seen_patterns: &mut BTreeMap<String, usize>,
    findings: &mut Vec<Finding>,
) {
    if site.constructor && seen_patterns.get(&site.pattern).copied().unwrap_or(0) > 0 {
        findings.push(finding(
            "regex-repeated-compile",
            path,
            line_number,
            "regular expression compiled repeatedly",
            "medium",
        ));
    }
    if site.constructor {
        *seen_patterns.entry(site.pattern.clone()).or_default() += 1;
    }
}

fn report_unanchored_validation(
    path: &str,
    line_number: usize,
    line: &str,
    site: &PatternSite,
    findings: &mut Vec<Finding>,
) {
    if looks_validation(line, site)
        && !site.pattern.starts_with('^')
        && !site.pattern.starts_with(r"\A")
    {
        findings.push(finding(
            "regex-unanchored-validation",
            path,
            line_number,
            "validation regular expression is not anchored",
            "medium",
        ));
    }
}

fn report_backtracking_risk(
    path: &str,
    line_number: usize,
    pattern: &str,
    findings: &mut Vec<Finding>,
) {
    if has_ambiguous_nested_repetition(pattern) {
        findings.push(finding(
            "regex-catastrophic-backtracking-risk",
            path,
            line_number,
            "nested repetition may cause catastrophic backtracking",
            "medium",
        ));
    }
}

fn report_leading_wildcard(
    path: &str,
    line_number: usize,
    pattern: &str,
    findings: &mut Vec<Finding>,
) {
    let suffix = pattern
        .strip_prefix(".*")
        .or_else(|| pattern.strip_prefix(".+"));
    if suffix.is_some_and(|suffix| !matches!(suffix, "" | "$" | r"\z" | r"\Z")) {
        findings.push(finding(
            "regex-leading-dot-star",
            path,
            line_number,
            "regular expression starts with broad wildcard",
            "medium",
        ));
    }
}

fn report_empty_alternative(
    path: &str,
    line_number: usize,
    pattern: &str,
    findings: &mut Vec<Finding>,
) {
    if has_empty_alternative(pattern) {
        findings.push(finding(
            "regex-empty-alternative",
            path,
            line_number,
            "regular expression contains an empty alternative",
            "medium",
        ));
    }
}

fn report_ascii_range(path: &str, line_number: usize, pattern: &str, findings: &mut Vec<Finding>) {
    if pattern.contains("[A-z]") {
        findings.push(finding(
            "regex-a-z-range",
            path,
            line_number,
            "[A-z] includes punctuation between Z and a",
            "medium",
        ));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConstructorSyntax {
    Dart,
    JavaScript,
    Python,
    Java,
    Rust,
    Go,
}

impl ConstructorSyntax {
    fn for_path(path: &str) -> Option<Self> {
        match path.rsplit_once('.')?.1.to_ascii_lowercase().as_str() {
            "dart" => Some(Self::Dart),
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => Some(Self::JavaScript),
            "py" => Some(Self::Python),
            "java" => Some(Self::Java),
            "rs" => Some(Self::Rust),
            "go" => Some(Self::Go),
            _ => None,
        }
    }

    fn marker(self) -> &'static str {
        match self {
            Self::Dart | Self::JavaScript => "RegExp",
            Self::Python => "re.compile",
            Self::Java => "Pattern.compile",
            Self::Rust => "Regex::new",
            Self::Go => "regexp.",
        }
    }

    fn mask(self, source: &str) -> String {
        match self {
            Self::Dart | Self::Java => mask_comments_and_strings(source),
            Self::JavaScript => mask_javascript_strings_and_comments(source),
            Self::Python => mask_python_strings_and_comments(source),
            Self::Rust => source_lexical_mask(source),
            Self::Go => go_structure(source),
        }
    }

    fn owns_call(self, name: &str) -> bool {
        match self {
            Self::Dart | Self::JavaScript => name == "RegExp",
            Self::Python => name == "re.compile",
            Self::Java => matches!(name, "Pattern.compile" | "java.util.regex.Pattern.compile"),
            Self::Rust => matches!(name, "Regex::new" | "regex::Regex::new"),
            Self::Go => matches!(name, "regexp.Compile" | "regexp.MustCompile"),
        }
    }
}

#[derive(Clone)]
struct PatternSite {
    pattern: String,
    constructor: bool,
    check_delimiters: bool,
    start: usize,
    end: usize,
}

fn patterns(
    line: &str,
    masked_line: &str,
    syntax: ConstructorSyntax,
    slash_code: Option<&str>,
) -> Vec<PatternSite> {
    let mut result = if masked_line.contains(syntax.marker()) {
        CONSTRUCTOR_PATTERN
            .captures_iter(line)
            .filter_map(|capture| constructor_site(masked_line, syntax, capture))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    if let Some(line) = slash_code {
        let code = mask_quoted_strings_and_comments(line);
        result.extend(slash_literal_patterns(&code));
        result.sort_by_key(|site| site.start);
    }
    result
}

fn constructor_site(
    masked_line: &str,
    syntax: ConstructorSyntax,
    capture: regex::Captures<'_>,
) -> Option<PatternSite> {
    let callee = capture.name("callee")?;
    if !syntax.owns_call(callee.as_str()) || !is_constructor_anchor(&callee, masked_line) {
        return None;
    }
    let raw = capture.name("raw").is_some() || capture.name("backtick").is_some();
    let pattern = constructor_body(&capture, syntax)?;
    let cooked = if raw {
        Some(Cow::Borrowed(pattern))
    } else {
        cook_pattern(pattern)
    };
    let whole = capture.get(0)?;
    Some(PatternSite {
        check_delimiters: cooked.is_some()
            && (syntax != ConstructorSyntax::Dart || raw)
            && !capture
                .name("flags")
                .is_some_and(|flags| flags.as_str().contains('v')),
        pattern: cooked.unwrap_or(Cow::Borrowed(pattern)).into_owned(),
        constructor: true,
        start: whole.start(),
        end: whole.end(),
    })
}

fn is_constructor_anchor(callee: &regex::Match<'_>, masked_line: &str) -> bool {
    if masked_line.get(callee.range()) != Some(callee.as_str()) {
        return false;
    }
    let prefix = &masked_line[..callee.start()];
    let trimmed = prefix.trim_end();
    !trimmed.ends_with('.') && !trimmed.ends_with("::") && !prefix.ends_with('$')
}

fn constructor_body<'a>(
    capture: &regex::Captures<'a>,
    syntax: ConstructorSyntax,
) -> Option<&'a str> {
    if capture.name("raw").is_some()
        && !matches!(
            syntax,
            ConstructorSyntax::Rust | ConstructorSyntax::Python | ConstructorSyntax::Dart
        )
        || capture.name("flags").is_some() && syntax != ConstructorSyntax::JavaScript
    {
        return None;
    }
    if let Some(pattern) = capture.name("double") {
        return Some(pattern.as_str());
    }
    if matches!(
        syntax,
        ConstructorSyntax::Dart | ConstructorSyntax::JavaScript | ConstructorSyntax::Python
    ) {
        return capture.name("single").map(|pattern| pattern.as_str());
    }
    if syntax == ConstructorSyntax::Go {
        return capture.name("backtick").map(|pattern| pattern.as_str());
    }
    None
}

fn cook_pattern(pattern: &str) -> Option<Cow<'_, str>> {
    let Some((head, tail)) = pattern.split_once('\\') else {
        return Some(Cow::Borrowed(pattern));
    };
    let mut decoded = String::with_capacity(pattern.len());
    decoded.push_str(head);
    let mut tail = tail;
    loop {
        let escaped = *tail.as_bytes().first()?;
        if !matches!(escaped, b'\\' | b'\'' | b'"') {
            return None;
        }
        decoded.push(char::from(escaped));
        let Some((text, rest)) = tail[1..].split_once('\\') else {
            decoded.push_str(&tail[1..]);
            return Some(Cow::Owned(decoded));
        };
        decoded.push_str(text);
        tail = rest;
    }
}

fn slash_literal_patterns(line: &str) -> Vec<PatternSite> {
    let bytes = line.as_bytes();
    let mut result = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if !is_slash_literal_candidate(bytes, index) {
            index += 1;
            continue;
        }
        let start = index;
        let Some(body) = scan_slash_literal_body(bytes, start) else {
            index += 1;
            continue;
        };
        let (end, pattern) = finish_slash_literal(line, start, body);
        if let Some(pattern) = pattern {
            result.push(pattern);
        }
        index = end;
    }
    result
}

fn is_slash_literal_candidate(bytes: &[u8], index: usize) -> bool {
    bytes[index] == b'/'
        && (index == 0 || bytes[index - 1] != b'/')
        && !matches!(bytes.get(index + 1), Some(b'/') | Some(b'*') | None)
}

#[derive(Clone, Copy)]
struct SlashLiteralBody {
    closing: usize,
    units: usize,
}

#[derive(Clone, Copy)]
enum SlashLiteralBodyTransition {
    EscapedPair,
    Closing,
    Unit,
}

fn slash_literal_body_transition(bytes: &[u8], cursor: usize) -> SlashLiteralBodyTransition {
    if bytes[cursor] == b'\\' && cursor + 1 < bytes.len() {
        SlashLiteralBodyTransition::EscapedPair
    } else if bytes[cursor] == b'/' {
        SlashLiteralBodyTransition::Closing
    } else {
        SlashLiteralBodyTransition::Unit
    }
}

fn scan_slash_literal_body(bytes: &[u8], start: usize) -> Option<SlashLiteralBody> {
    let mut cursor = start + 1;
    let mut units = 0usize;
    while cursor < bytes.len() {
        match slash_literal_body_transition(bytes, cursor) {
            SlashLiteralBodyTransition::EscapedPair => {
                units += 1;
                cursor += 2;
            }
            SlashLiteralBodyTransition::Closing => {
                return Some(SlashLiteralBody {
                    closing: cursor,
                    units,
                });
            }
            SlashLiteralBodyTransition::Unit => {
                units += 1;
                cursor += 1;
            }
        }
    }
    None
}

fn finish_slash_literal(
    line: &str,
    start: usize,
    body: SlashLiteralBody,
) -> (usize, Option<PatternSite>) {
    let bytes = line.as_bytes();
    let mut end = body.closing + 1;
    while end < bytes.len() && b"gimsuy".contains(&bytes[end]) {
        end += 1;
    }
    let pattern = (body.units >= 2 && can_start_slash_literal(line, start)).then(|| PatternSite {
        pattern: line[start + 1..body.closing].to_owned(),
        constructor: false,
        check_delimiters: false,
        start,
        end,
    });
    (end, pattern)
}

fn can_start_slash_literal(line: &str, offset: usize) -> bool {
    let prefix = line[..offset].trim_end();
    if prefix.is_empty() {
        return true;
    }
    if matches!(
        prefix.as_bytes().last(),
        Some(b'=')
            | Some(b'(')
            | Some(b'[')
            | Some(b'{')
            | Some(b',')
            | Some(b':')
            | Some(b';')
            | Some(b'!')
            | Some(b'?')
    ) {
        return true;
    }
    ["return", "case", "throw", "yield", "=>"]
        .iter()
        .any(|keyword| prefix.ends_with(keyword))
}

struct CommentScan {
    code: String,
    in_block_comment: bool,
}

fn without_comments(line: &str, in_block_comment: bool) -> CommentScan {
    let bytes = line.as_bytes();
    let mut scan = CommentScan {
        code: String::with_capacity(bytes.len()),
        in_block_comment,
    };
    let mut quote = QuoteMaskState::Code;
    let mut copy_start = 0usize;
    let mut index = 0usize;

    while index < bytes.len() {
        if scan.in_block_comment {
            index = scan.mask_block_comment(line, index);
            copy_start = index;
        } else if quote.consume_quoted(bytes[index]) {
            index += 1;
        } else if bytes[index..].starts_with(b"/*") {
            scan.code.push_str(&line[copy_start..index]);
            scan.code.push_str("  ");
            index += 2;
            copy_start = index;
            scan.in_block_comment = true;
        } else if bytes[index..].starts_with(b"//") {
            scan.code.push_str(&line[copy_start..index]);
            copy_start = bytes.len();
            break;
        } else {
            index += 1;
        }
    }
    scan.code.push_str(&line[copy_start..]);
    scan
}

impl CommentScan {
    fn mask_block_comment(&mut self, line: &str, start: usize) -> usize {
        if let Some(end) = line[start..].find("*/") {
            self.code.extend(std::iter::repeat_n(' ', end + 2));
            self.in_block_comment = false;
            start + end + 2
        } else {
            self.code
                .extend(std::iter::repeat_n(' ', line.len() - start));
            line.len()
        }
    }
}

#[derive(Clone, Copy)]
enum QuoteMaskState {
    Code,
    Quoted { delimiter: u8, escaped: bool },
}

enum QuoteMaskTransition {
    Preserve,
    Mask,
    MaskRemainder,
}

impl QuoteMaskState {
    fn consume_quoted(&mut self, byte: u8) -> bool {
        match *self {
            Self::Quoted { delimiter, escaped } => {
                let next_escaped = !escaped && byte == b'\\';
                if !escaped && byte == delimiter {
                    *self = Self::Code;
                } else {
                    *self = Self::Quoted {
                        delimiter,
                        escaped: next_escaped,
                    };
                }
                true
            }
            Self::Code if matches!(byte, b'"' | b'\'' | b'`') => {
                *self = Self::Quoted {
                    delimiter: byte,
                    escaped: false,
                };
                true
            }
            Self::Code => false,
        }
    }

    fn transition(&mut self, byte: u8, next: Option<u8>) -> QuoteMaskTransition {
        if self.consume_quoted(byte) {
            QuoteMaskTransition::Mask
        } else if byte == b'/' && next == Some(b'/') {
            QuoteMaskTransition::MaskRemainder
        } else {
            QuoteMaskTransition::Preserve
        }
    }
}

fn mask_quoted_strings_and_comments(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut result = bytes.to_vec();
    let mut state = QuoteMaskState::Code;
    let mut index = 0usize;
    while index < bytes.len() {
        match state.transition(bytes[index], bytes.get(index + 1).copied()) {
            QuoteMaskTransition::Preserve => {}
            QuoteMaskTransition::Mask => result[index] = b' ',
            QuoteMaskTransition::MaskRemainder => {
                result[index..].fill(b' ');
                break;
            }
        }
        index += 1;
    }
    String::from_utf8(result).expect("quoted-string mask must remain UTF-8")
}

fn has_runtime_interpolation(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    (0..bytes.len()).any(|index| {
        bytes[index] == b'$'
            && (index == 0 || bytes[index - 1] != b'\\')
            && bytes
                .get(index + 1)
                .is_some_and(|next| *next == b'{' || next.is_ascii_alphabetic() || *next == b'_')
    })
}

fn has_valid_delimiters(pattern: &str, syntax: ConstructorSyntax) -> bool {
    let non_ecmascript = !matches!(
        syntax,
        ConstructorSyntax::Dart | ConstructorSyntax::JavaScript
    );
    if non_ecmascript && has_dialect_sensitive_syntax(pattern, syntax) {
        return true;
    }
    balanced_delimiters(pattern)
        && (syntax == ConstructorSyntax::Dart
            || !matches!(pattern.as_bytes().first(), Some(b'*' | b'+' | b'?')))
}

fn has_dialect_sensitive_syntax(pattern: &str, syntax: ConstructorSyntax) -> bool {
    if pattern.contains(r"\Q")
        || pattern.contains('#') && pattern.contains("(?")
        || matches!(syntax, ConstructorSyntax::Python | ConstructorSyntax::Go)
            && (pattern.contains("[]") || pattern.contains("[^]"))
    {
        return true;
    }
    let mut lexical = PatternLexicalState::default();
    pattern.bytes().any(|byte| {
        let nested = lexical.in_class && !lexical.escaped && byte == b'[';
        lexical.consume_syntax(byte);
        nested
    })
}

fn balanced_delimiters(pattern: &str) -> bool {
    let mut lexical = PatternLexicalState::default();
    let mut parentheses = 0usize;
    for byte in pattern.bytes() {
        if !lexical.consume_syntax(byte) {
            continue;
        }
        match byte {
            b'(' => parentheses += 1,
            b')' if parentheses == 0 => return false,
            b')' => parentheses -= 1,
            _ => {}
        }
    }
    !lexical.escaped && !lexical.in_class && parentheses == 0
}

fn looks_validation(line: &str, site: &PatternSite) -> bool {
    let mut without_pattern = line.as_bytes().to_vec();
    let Some(pattern_bytes) = without_pattern.get_mut(site.start..site.end) else {
        return false;
    };
    pattern_bytes.fill(b' ');
    let Ok(without_pattern) = std::str::from_utf8(&without_pattern) else {
        return false;
    };
    let code = mask_quoted_strings_and_comments(without_pattern);
    if TO_MATCH.is_match(&code) {
        return false;
    }
    if !VALIDATION_NAME.is_match(&code) {
        return false;
    }
    MATCH_METHOD.is_match(&code) || VALIDATION_ASSIGNMENT.is_match(&code)
}

fn has_ambiguous_nested_repetition(pattern: &str) -> bool {
    if REPEATED_WILDCARD.is_match(pattern) {
        return true;
    }
    for (inner, quantifier) in quantified_groups(pattern) {
        if FIXED_QUANTIFIER.is_match(quantifier) || quantifier == "{0,1}" {
            continue;
        }
        let inner = inner.strip_prefix("?:").unwrap_or(inner);
        if ESCAPED_LITERAL_DELIMITER.is_match(inner) {
            continue;
        }
        if inner.contains(".*") || inner.contains(".+") || is_repeated_single_atom(inner) {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct PatternLexicalState {
    escaped: bool,
    in_class: bool,
}

impl PatternLexicalState {
    fn consume_syntax(&mut self, byte: u8) -> bool {
        if self.escaped {
            self.escaped = false;
            return false;
        }
        match byte {
            b'\\' => self.escaped = true,
            b'[' if !self.in_class => self.in_class = true,
            b']' if self.in_class => self.in_class = false,
            _ => return !self.in_class,
        }
        false
    }
}

#[derive(Default)]
struct QuantifiedGroupScanner {
    starts: Vec<usize>,
    lexical: PatternLexicalState,
}

impl QuantifiedGroupScanner {
    fn close_group(&mut self, index: usize, byte: u8) -> Option<usize> {
        if !self.lexical.consume_syntax(byte) {
            return None;
        }
        match byte {
            b'(' => self.starts.push(index),
            b')' => return self.starts.pop(),
            _ => {}
        }
        None
    }
}

fn quantified_groups(pattern: &str) -> Vec<(&str, &str)> {
    let mut scanner = QuantifiedGroupScanner::default();
    let mut result = Vec::new();
    for (index, byte) in pattern.bytes().enumerate() {
        let Some(start) = scanner.close_group(index, byte) else {
            continue;
        };
        if let Some(group) = finish_quantified_group(pattern, start, index) {
            result.push(group);
        }
    }
    result
}

fn finish_quantified_group(pattern: &str, start: usize, closing: usize) -> Option<(&str, &str)> {
    let quantifier_start = closing + 1;
    match pattern.as_bytes().get(quantifier_start) {
        Some(b'+' | b'*') => Some((
            &pattern[start + 1..closing],
            &pattern[quantifier_start..quantifier_start + 1],
        )),
        Some(b'{') => {
            let relative_end = pattern[quantifier_start + 1..].find('}')?;
            let quantifier_end = quantifier_start + 1 + relative_end;
            let quantifier = &pattern[quantifier_start..=quantifier_end];
            BRACED_QUANTIFIER
                .is_match(quantifier)
                .then_some((&pattern[start + 1..closing], quantifier))
        }
        _ => None,
    }
}

fn is_repeated_single_atom(inner: &str) -> bool {
    let bytes = inner.as_bytes();
    if bytes.len() < 2 || !matches!(bytes[bytes.len() - 1], b'+' | b'*') {
        return false;
    }
    let atom = &inner[..inner.len() - 1];
    atom.len() == 1 && atom.as_bytes()[0] != b'\\'
        || atom.len() == 2 && atom.starts_with('\\')
        || atom.starts_with('[') && atom.ends_with(']') && !atom[1..atom.len() - 1].contains(']')
}

#[derive(Default)]
enum EmptyAlternativeLexicalState {
    #[default]
    Expression,
    EscapedExpression,
    CharacterClass,
    EscapedCharacterClass,
}

#[derive(Default)]
enum EmptyAlternativeGroupState {
    #[default]
    Start,
    Occupied,
    AfterAlternative,
}

#[derive(Default)]
struct EmptyAlternativeScanner {
    lexical: EmptyAlternativeLexicalState,
    group: EmptyAlternativeGroupState,
}

impl EmptyAlternativeScanner {
    fn consume(&mut self, byte: u8) -> bool {
        match self.lexical {
            EmptyAlternativeLexicalState::Expression => self.consume_expression(byte),
            EmptyAlternativeLexicalState::EscapedExpression => {
                self.lexical = EmptyAlternativeLexicalState::Expression;
                false
            }
            EmptyAlternativeLexicalState::CharacterClass => {
                self.consume_character_class(byte);
                false
            }
            EmptyAlternativeLexicalState::EscapedCharacterClass => {
                self.lexical = EmptyAlternativeLexicalState::CharacterClass;
                false
            }
        }
    }

    fn consume_expression(&mut self, byte: u8) -> bool {
        match byte {
            b'\\' => {
                self.lexical = EmptyAlternativeLexicalState::EscapedExpression;
                self.group = EmptyAlternativeGroupState::Occupied;
                false
            }
            b'[' => {
                self.lexical = EmptyAlternativeLexicalState::CharacterClass;
                self.group = EmptyAlternativeGroupState::Occupied;
                false
            }
            b'|' => self.consume_alternative(),
            _ => {
                self.group = EmptyAlternativeGroupState::Occupied;
                false
            }
        }
    }

    fn consume_character_class(&mut self, byte: u8) {
        match byte {
            b'\\' => self.lexical = EmptyAlternativeLexicalState::EscapedCharacterClass,
            b']' => self.lexical = EmptyAlternativeLexicalState::Expression,
            _ => {}
        }
    }

    fn consume_alternative(&mut self) -> bool {
        match self.group {
            EmptyAlternativeGroupState::Start | EmptyAlternativeGroupState::AfterAlternative => {
                true
            }
            EmptyAlternativeGroupState::Occupied => {
                self.group = EmptyAlternativeGroupState::AfterAlternative;
                false
            }
        }
    }

    fn ends_with_alternative(&self) -> bool {
        matches!(self.group, EmptyAlternativeGroupState::AfterAlternative)
    }
}

fn has_empty_alternative(pattern: &str) -> bool {
    let mut scanner = EmptyAlternativeScanner::default();
    pattern.bytes().any(|byte| scanner.consume(byte)) || scanner.ends_with_alternative()
}

fn finding(code: &str, path: &str, line: usize, message: &str, confidence: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("regex rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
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

static CONSTRUCTOR_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?P<callee>RegExp|re\.compile|(?:java\.util\.regex\.)?Pattern\.compile|(?:regex::)?Regex::new|regexp\.(?:Compile|MustCompile))\s*\(\s*(?P<raw>[rR])?(?:"(?P<double>(?:\\.|[^"\\\r\n])*)"|'(?P<single>(?:\\.|[^'\\\r\n])*)'|`(?P<backtick>[^`\r\n]*)`)(?P<flags>\s*,\s*(?:"[dgimsuvy]*"|'[dgimsuvy]*'))?\s*\)"#,
    )
    .expect("constructor regex pattern must compile")
});
static VALIDATION_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:validation|validator|validate|isValid)\w*").unwrap());
static TO_MATCH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.toMatch\s*\(").unwrap());
static MATCH_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\.(?:test|hasMatch|firstMatch|allMatches|matches|match)\s*\(").unwrap()
});
static VALIDATION_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:validation|validator|validate|isValid)\w*\s*=").unwrap()
});
static REPEATED_WILDCARD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\.\*){2,}|(?:\.\+){2,}").unwrap());
static FIXED_QUANTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\{\d+\}$").unwrap());
static BRACED_QUANTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\{\d*,?\d*\}$").unwrap());
static ESCAPED_LITERAL_DELIMITER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\\[^A-Za-z0-9]$").unwrap());

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn analyze(sources: &BTreeMap<String, String>) -> Vec<Finding> {
        super::analyze(&SourceAnalysisContext::unmasked(sources))
    }

    #[test]
    fn reports_complete_regex_rule_family() {
        let source = r#"final invalid = RegExp(r'[');
final literal = RegExp('x');
final first = RegExp('[A-z]+');
final second = RegExp('[A-z]+');
if (RegExp('ordinary').hasMatch(input)) {}
final RegExpMatch? ordinaryMatch = RegExp('ordinary').firstMatch(input);
final validationEmail = RegExp('.*(a+)+|');"#;
        let codes = analyze(&BTreeMap::from([(
            "patterns.dart".to_owned(),
            source.to_owned(),
        )]))
        .into_iter()
        .map(|finding| finding.code)
        .collect::<BTreeSet<_>>();
        assert_eq!(
            codes,
            BTreeSet::from([
                "regex-a-z-range".to_owned(),
                "regex-catastrophic-backtracking-risk".to_owned(),
                "regex-empty-alternative".to_owned(),
                "regex-invalid".to_owned(),
                "regex-leading-dot-star".to_owned(),
                "regex-repeated-compile".to_owned(),
                "regex-single-literal".to_owned(),
                "regex-unanchored-validation".to_owned(),
            ])
        );
    }

    #[test]
    fn preserves_comment_scan_quotes_unicode_and_continuations() {
        let scan = without_comments(r#"é "a\"//b" `#--`/**/next //tail"#, false);
        assert_eq!(scan.code, r#"é "a\"//b" `#--`    next "#);
        assert!(!scan.in_block_comment);
        let scan = without_comments("/*naïve\r", false);
        assert_eq!(scan.code, " ".repeat(9));
        assert!(scan.in_block_comment);
        let scan = without_comments("*/é\r", scan.in_block_comment);
        assert_eq!(scan.code, "  é\r");
        assert!(!scan.in_block_comment);
    }

    #[test]
    fn preserves_pattern_escape_and_character_class_boundaries() {
        for (pattern, valid) in [
            (r"\(", true),
            (r"[\]()]", true),
            ("([()])", true),
            (r"[\]", false),
            (r"é\", false),
            ("é)", false),
            ("(é", false),
        ] {
            assert_eq!(balanced_delimiters(pattern), valid, "{pattern}");
        }
        assert_eq!(
            quantified_groups(r"(\(é\))+[()](a)+"),
            vec![(r"\(é\)", "+"), ("a", "+")]
        );
    }

    #[test]
    fn ignores_regexes_that_only_match_an_unrestricted_value() {
        let mut findings = Vec::new();
        report_leading_wildcard("patterns.py", 1, ".*", &mut findings);
        report_leading_wildcard("patterns.py", 2, ".+$", &mut findings);
        report_leading_wildcard("patterns.py", 3, ".*required", &mut findings);

        assert_eq!(
            findings
                .into_iter()
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![3]
        );
    }

    #[test]
    fn distinguishes_escaped_pipes_and_javascript_division() {
        let source = r#"const shell = /\bcommand\s+-v\b|&&|\|\||>\/dev\/null|2>&1/;
const classPipe = /[|]/;
const ratio = total / count;
const leading = /|value/;
const trailing = /value|/;
const adjacent = /value||other/;"#;
        let lines = analyze(&BTreeMap::from([(
            "patterns.js".to_owned(),
            source.to_owned(),
        )]))
        .into_iter()
        .filter(|finding| finding.code == "regex-empty-alternative")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
        assert_eq!(lines, vec![4, 5, 6]);
    }

    #[test]
    fn ignores_comments_interpolation_and_safe_repetition() {
        let sources = BTreeMap::from([
            (
                "patterns.dart".to_owned(),
                r"final dynamic = RegExp('^$typeName\\(');\n// RegExp(r'[');".to_owned(),
            ),
            (
                "patterns.js".to_owned(),
                "const path = /(?:[\\w@.+-]+\\/)+[\\w@.+-]+\\.[A-Za-z]\\w*/g;\n/* RegExp(r'['); */"
                    .to_owned(),
            ),
        ]);
        assert!(analyze(&sources).into_iter().all(|finding| {
            finding.code != "regex-invalid"
                && finding.code != "regex-catastrophic-backtracking-risk"
        }));
    }

    #[test]
    fn malformed_constructor_patterns_do_not_abort_analysis() {
        let source = r#"final openClass = RegExp(r'[abc');
final openGroup = RegExp(r'(abc');
final extraClose = RegExp(r'abc)');
final unicodeOpenGroup = RegExp(r"(é");
final literal = RegExp('x');"#;
        let findings = analyze(&BTreeMap::from([(
            "malformed.dart".to_owned(),
            source.to_owned(),
        )]))
        .into_iter()
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();

        assert_eq!(
            findings,
            vec![
                ("regex-invalid".to_owned(), 1),
                ("regex-invalid".to_owned(), 2),
                ("regex-invalid".to_owned(), 3),
                ("regex-invalid".to_owned(), 4),
                ("regex-single-literal".to_owned(), 5),
            ]
        );
    }

    #[test]
    fn malformed_slash_literals_do_not_abort_analysis() {
        let source = "const closeOnly = /)+/;\n\
            const unicodeOpenGroup = /(é/;\n\
            const openGroup = /(abc/;\n\
            const nestedOpenGroup = /((a+)+/;\n\
            const unterminated = /abc\\\n\
            const range = /[A-z]/;";
        let findings = analyze(&BTreeMap::from([(
            "malformed.js".to_owned(),
            source.to_owned(),
        )]))
        .into_iter()
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();

        assert_eq!(
            findings,
            vec![
                ("regex-catastrophic-backtracking-risk".to_owned(), 4),
                ("regex-a-z-range".to_owned(), 6),
            ]
        );
    }

    #[test]
    fn reports_invalid_constructor_regexes_across_non_dart_languages() {
        let sources = BTreeMap::from([
            (
                "app.py".to_owned(),
                "pattern = re.compile(r'[abc')\nvalid = re.compile(r'(?P<id>[0-9]+)')\n".to_owned(),
            ),
            (
                "App.java".to_owned(),
                "Pattern p = Pattern.compile(\"(unclosed\");\n".to_owned(),
            ),
            (
                "app.ts".to_owned(),
                "const rx = new RegExp('+leading');\n".to_owned(),
            ),
        ]);
        let invalid = analyze(&sources)
            .into_iter()
            .filter(|finding| finding.code == "regex-invalid")
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>();
        assert_eq!(
            invalid,
            vec![
                ("App.java".to_owned(), 1),
                ("app.py".to_owned(), 1),
                ("app.ts".to_owned(), 1),
            ]
        );
    }
}
