use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::config::Config;
use crate::findings::{Finding, Severity};
use crate::languages::rust::rules::{function_lexical_facts, source_lexical_mask};
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;

const RULE_ORDER: [&str; 7] = [
    "todo-comment",
    "fixme-comment",
    "operation-on-same-value",
    "suspicious-command-arg-space",
    "large-number-ungrouped",
    "large-inline-list",
    "needless-bool-branch",
];

pub fn analyze(
    context: &SourceAnalysisContext<'_>,
    config: &Config,
    selected: Option<&str>,
) -> Vec<Finding> {
    let group_enabled = config.rule_groups.contains("suspicious");
    let enabled = RULE_ORDER.map(|code| {
        selected.is_none_or(|id| id == code)
            && (group_enabled || config.severity_overrides.contains_key(code))
    });
    if !enabled.contains(&true) {
        return Vec::new();
    }
    let mut buckets: [Vec<Finding>; 7] = Default::default();

    let restrict = context.has_changed_base() && !context.changed_paths().is_empty();
    let files = context
        .sources()
        .iter()
        .filter(|(path, _)| !restrict || context.changed_paths().contains(*path));
    let clean = crate::analysis_cache::CleanFiles::load(
        context.file_cache.as_ref(),
        "generic",
        files
            .clone()
            .map(|(path, source)| (path.as_str(), source.as_str(), false)),
    );
    for (path, _) in files {
        if !clean.contains(path) {
            append_source_findings(path, context, enabled, &mut buckets);
        }
    }
    clean.save(
        buckets
            .iter()
            .flatten()
            .map(|finding| finding.path.as_str()),
    );

    let mut findings = Vec::with_capacity(buckets.iter().map(Vec::len).sum());
    for bucket in buckets {
        findings.extend(bucket);
    }
    findings
}

fn append_source_findings(
    path: &str,
    context: &SourceAnalysisContext<'_>,
    enabled: [bool; 7],
    buckets: &mut [Vec<Finding>; 7],
) {
    let [
        todo_enabled,
        fixme_enabled,
        same_value_enabled,
        command_enabled,
        large_number_enabled,
        inline_list_enabled,
        bool_branch_enabled,
    ] = enabled;
    let [
        todo,
        fixme,
        same_value,
        command,
        large_number,
        inline_list,
        bool_branch,
    ] = buckets;
    let source = &context.sources()[path];
    let lines = GenericLines::new(source);
    if (todo_enabled || fixme_enabled) && COMMENT_MARKER.is_match(source) {
        append_comment_markers(todo, fixme, path, &lines.raw, todo_enabled, fixme_enabled);
    }
    if same_value_enabled && !path.ends_with(".css") {
        append_same_value_operations(same_value, path, &lines);
    }
    if command_enabled {
        append_suspicious_command_arguments(command, path, &lines.raw);
    }
    // Rust masking preserves offsets. Other languages can remove literals
    // and join previously separated digits.
    let large_number_enabled =
        large_number_enabled && (!path.ends_with(".rs") || LARGE_NUMBER.is_match(source));
    if large_number_enabled || inline_list_enabled {
        append_style_findings(
            path,
            context,
            &lines,
            large_number_enabled,
            inline_list_enabled,
            large_number,
            inline_list,
        );
    }
    if bool_branch_enabled {
        append_needless_bool_branches(bool_branch, path, &lines);
    }
}

fn append_style_findings(
    path: &str,
    context: &SourceAnalysisContext<'_>,
    lines: &GenericLines<'_>,
    large_number_enabled: bool,
    inline_list_enabled: bool,
    large_number: &mut Vec<Finding>,
    inline_list: &mut Vec<Finding>,
) {
    let source = &context.sources()[path];
    let (style_free, collections) =
        generic_syntax_sources(path, source, large_number_enabled, inline_list_enabled);
    let style_lines = style_free.as_deref().map(GenericLines::new);
    if large_number_enabled && !excludes_large_number_file(path, source) {
        let raw = style_lines
            .as_ref()
            .map_or(lines.raw.as_slice(), |styled| styled.raw.as_slice());
        append_large_numbers(large_number, path, raw, context);
    }
    if inline_list_enabled {
        let collection_lines = collections.as_deref().map(GenericLines::new);
        if let Some(alternate) = collection_lines.as_ref().or(style_lines.as_ref()) {
            append_large_inline_lists(inline_list, path, context, alternate);
        } else {
            append_large_inline_lists(inline_list, path, context, lines);
        }
    }
}

/// File-local legacy views: do not share these masks with language-specific scanners.
struct GenericLines<'a> {
    raw: Vec<&'a str>,
    stripped: OnceCell<Vec<Cow<'a, str>>>,
    code: OnceCell<Vec<Option<String>>>,
}

impl<'a> GenericLines<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            raw: source.split('\n').collect(),
            stripped: OnceCell::new(),
            code: OnceCell::new(),
        }
    }

    fn stripped(&self) -> &[Cow<'a, str>] {
        self.stripped.get_or_init(|| {
            self.raw
                .iter()
                .map(|&line| strip_generic_strings(line))
                .collect()
        })
    }

    fn code(&self, index: usize) -> &str {
        let code = self.code.get_or_init(|| {
            let mut in_block_comment = false;
            self.stripped()
                .iter()
                .map(|line| match strip_comments(line, &mut in_block_comment) {
                    Cow::Borrowed(_) => None,
                    Cow::Owned(code) => Some(code),
                })
                .collect()
        });
        code[index]
            .as_deref()
            .unwrap_or_else(|| self.stripped()[index].as_ref())
    }
}

fn append_large_numbers(
    findings: &mut Vec<Finding>,
    path: &str,
    raw_lines: &[&str],
    context: &SourceAnalysisContext<'_>,
) {
    let rust_masked = path
        .ends_with(".rs")
        .then(|| rust_number_mask(context, path, raw_lines));
    let cpp_digit_separators = uses_cpp_digit_separators(path);
    let mut in_block_comment = false;
    let mut language = LargeNumberLanguageExclusions::new(path);
    let first_finding = findings.len();
    let mut protocol_enum_catalog = true;

    for (index, raw_line, line) in large_number_lines(raw_lines, path, rust_masked.as_deref()) {
        if language.excludes_line(&line) {
            continue;
        }
        let code = language.code_without_comments(&line, &mut in_block_comment);
        let code_without_hash_comment = if language.python {
            code.split_once('#')
                .map_or(code.as_ref(), |(before, _)| before)
        } else {
            code.as_ref()
        };
        if cpp_digit_separators
            && CPP_GROUPED_DECIMAL.is_match(raw_line)
            && large_number_candidates(raw_line).next().is_none()
        {
            continue;
        }
        if large_number_candidates(code_without_hash_comment).any(|candidate| {
            !excludes_large_number_candidate(
                &language,
                raw_line,
                code_without_hash_comment,
                candidate,
            )
        }) {
            protocol_enum_catalog &= PROTOCOL_ENUM_VALUE.is_match(code_without_hash_comment);
            findings.push(large_number_finding(path, index + 1));
        }
    }

    if protocol_enum_catalog && findings.len() - first_finding >= 20 {
        findings.truncate(first_finding);
    }
}

fn rust_number_mask<'a>(
    context: &'a SourceAnalysisContext<'_>,
    path: &str,
    raw_lines: &[&str],
) -> Cow<'a, [String]> {
    if raw_lines
        .iter()
        .any(|line| classify_preprocessor_directive(line).is_some())
    {
        let preprocessed = mask_inactive_preprocessor_branches(raw_lines);
        Cow::Owned(mask_generic_rule_strings(&preprocessed.join("\n"), path))
    } else {
        Cow::Borrowed(context.masked_lines(path))
    }
}

fn large_number_lines<'a>(
    raw_lines: &'a [&'a str],
    path: &str,
    rust_masked: Option<&'a [String]>,
) -> impl Iterator<Item = (usize, &'a str, Cow<'a, str>)> {
    let mut preprocessor = PreprocessorBranchState::default();
    let mut string_masker = MultilineStringMasker {
        mask_comments: path.ends_with(".dart"),
        ..Default::default()
    };
    let multiline_strings = path.ends_with(".dart") || path.ends_with(".py");
    raw_lines
        .iter()
        .copied()
        .enumerate()
        .map(move |(index, raw_line)| {
            let line = if let Some(masked) = rust_masked {
                Cow::Borrowed(masked[index].as_str())
            } else {
                let preprocessed = preprocessor.mask_line(raw_line);
                if multiline_strings {
                    string_masker.mask_line(preprocessed)
                } else {
                    strip_generic_strings(preprocessed)
                }
            };
            (index, raw_line, line)
        })
}

#[derive(Clone, Copy)]
struct LargeNumberCandidate<'a> {
    literal: &'a str,
    start: usize,
    end: usize,
}

fn large_number_candidates(code: &str) -> impl Iterator<Item = LargeNumberCandidate<'_>> {
    LARGE_NUMBER
        .find_iter(code)
        .filter_map(move |number| parse_large_number_candidate(code, number))
}

fn parse_large_number_candidate<'a>(
    code: &'a str,
    number: regex::Match<'a>,
) -> Option<LargeNumberCandidate<'a>> {
    let literal = number.as_str();
    let previous = code[..number.start()].chars().next_back();
    let next = code.as_bytes().get(number.end()).copied();
    if previous.is_some_and(|character| {
        character.is_alphanumeric() || matches!(character, '_' | '.' | '$')
    }) || matches!(next, Some(b'0'..=b'9' | b'.'))
        || is_legacy_octal(literal)
        || has_non_decimal_base_prefix(code, number.start())
    {
        return None;
    }
    Some(LargeNumberCandidate {
        literal,
        start: number.start(),
        end: number.end(),
    })
}

fn has_non_decimal_base_prefix(code: &str, number_start: usize) -> bool {
    let bytes = code.as_bytes();
    let mut token_start = number_start;
    while token_start > 0
        && matches!(
            bytes[token_start - 1],
            b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b'x' | b'X' | b'_'
        )
    {
        token_start -= 1;
    }
    bytes.get(token_start).copied() == Some(b'0')
        && matches!(
            bytes.get(token_start + 1).copied(),
            Some(b'x' | b'X' | b'b' | b'B')
        )
}

fn excludes_large_number_candidate(
    language: &LargeNumberLanguageExclusions<'_>,
    raw_line: &str,
    code: &str,
    candidate: LargeNumberCandidate<'_>,
) -> bool {
    inside_url(raw_line, candidate.start, candidate.end)
        || is_commit_hash_link_label(raw_line, candidate.literal)
        || language.excludes_candidate(code, candidate.literal)
}

fn excludes_large_number_file(path: &str, source: &str) -> bool {
    is_dependency_metadata(path)
        || uses_unavailable_digit_grouping(path)
        || uses_html_text_syntax(path)
        || crate::languages::shell::is_shell_source(path, source)
}

fn uses_cpp_digit_separators(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|extension| {
            matches!(
                extension,
                "C" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx" | "ipp" | "mm"
            )
        })
}

fn uses_c_family_braced_collections(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|extension| {
            matches!(
                extension,
                "c" | "C" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx" | "ipp" | "m" | "mm"
            )
        })
}

struct LargeNumberLanguageExclusions<'a> {
    path: &'a str,
    python: bool,
    dart: bool,
    python_docstring: Option<&'static str>,
}

impl<'a> LargeNumberLanguageExclusions<'a> {
    fn new(path: &'a str) -> Self {
        Self {
            path,
            python: path.ends_with(".py"),
            dart: path.ends_with(".dart"),
            python_docstring: None,
        }
    }

    fn code_without_comments<'b>(
        &self,
        line: &'b str,
        in_block_comment: &mut bool,
    ) -> Cow<'b, str> {
        if self.dart {
            // Numeric masking has already removed Dart comments with nested depth.
            Cow::Borrowed(line)
        } else {
            strip_comments(line, in_block_comment)
        }
    }

    fn excludes_line(&mut self, line: &str) -> bool {
        if !self.python {
            return false;
        }
        let trimmed = line.trim_start();
        if let Some(delimiter) = self.python_docstring {
            if trimmed.contains(delimiter) {
                self.python_docstring = None;
            }
            return true;
        }
        let delimiter = if trimmed.starts_with("\"\"\"") {
            Some("\"\"\"")
        } else if trimmed.starts_with("'''") {
            Some("'''")
        } else {
            None
        };
        if let Some(delimiter) = delimiter {
            if trimmed.matches(delimiter).count() % 2 == 1 {
                self.python_docstring = Some(delimiter);
            }
            return true;
        }
        false
    }

    fn excludes_candidate(&self, code: &str, literal: &str) -> bool {
        is_java_serial_version_uid(self.path, code, literal)
    }
}

fn large_number_finding(path: &str, line: usize) -> Finding {
    finding(
        "large-number-ungrouped",
        path,
        line,
        "large numeric literal is not digit-grouped",
        "high",
    )
}

#[derive(Clone, Copy)]
enum PreprocessorDirective<'a> {
    Begin(Option<&'a str>),
    Next(Option<&'a str>),
    End,
}

fn classify_preprocessor_directive(line: &str) -> Option<PreprocessorDirective<'_>> {
    if !line.contains('#') {
        return None;
    }
    let captures = PREPROCESSOR_DIRECTIVE.captures(line)?;
    let name = captures.name("name")?.as_str();
    let expression = captures.name("expression")?.as_str();
    match name {
        "if" => Some(PreprocessorDirective::Begin(Some(expression))),
        "ifdef" | "ifndef" => Some(PreprocessorDirective::Begin(None)),
        "elif" => Some(PreprocessorDirective::Next(Some(expression))),
        "else" => Some(PreprocessorDirective::Next(None)),
        "endif" => Some(PreprocessorDirective::End),
        _ => None,
    }
}

fn false_preprocessor_expression(expression: Option<&str>) -> bool {
    expression.is_some_and(|value| FALSE_PREPROCESSOR_EXPRESSION.is_match(value))
}

#[derive(Default)]
struct PreprocessorBranchState {
    parents: Vec<bool>,
    disabled: bool,
}

impl PreprocessorBranchState {
    fn transition(&mut self, directive: PreprocessorDirective<'_>) {
        match directive {
            PreprocessorDirective::Begin(expression) => {
                self.parents.push(self.disabled);
                self.disabled = self.disabled || false_preprocessor_expression(expression);
            }
            PreprocessorDirective::Next(expression) => {
                if let Some(parent) = self.parents.last() {
                    self.disabled = *parent || false_preprocessor_expression(expression);
                }
            }
            PreprocessorDirective::End => {
                if let Some(parent) = self.parents.pop() {
                    self.disabled = parent;
                }
            }
        }
    }

    fn mask_line<'a>(&mut self, line: &'a str) -> &'a str {
        if let Some(directive) = classify_preprocessor_directive(line) {
            self.transition(directive);
            ""
        } else if self.disabled {
            ""
        } else {
            line
        }
    }
}

pub(crate) fn mask_inactive_preprocessor_branches(lines: &[&str]) -> Vec<String> {
    let mut result = Vec::with_capacity(lines.len());
    let mut state = PreprocessorBranchState::default();
    for line in lines {
        result.push(state.mask_line(line).to_owned());
    }
    result
}

pub(crate) fn mask_generic_rule_strings(source: &str, path: &str) -> Vec<String> {
    if path.ends_with(".rs") {
        return source_lexical_mask(source)
            .split('\n')
            .map(str::to_owned)
            .collect();
    }
    if !path.ends_with(".dart") && !path.ends_with(".py") {
        return source
            .split('\n')
            .map(|line| strip_generic_strings(line).into_owned())
            .collect();
    }
    let mut masker = MultilineStringMasker::default();
    source
        .split('\n')
        .map(|line| masker.mask_line(line).into_owned())
        .collect()
}

#[derive(Default)]
struct MultilineStringMasker {
    quote: Option<&'static str>,
    raw: bool,
    block_comment_depth: usize,
    mask_comments: bool,
}

impl MultilineStringMasker {
    fn mask_line<'a>(&mut self, line: &'a str) -> Cow<'a, str> {
        if self.quote.is_none() && self.block_comment_depth == 0 && !line.contains(['\'', '"', '/'])
        {
            return Cow::Borrowed(line);
        }
        let bytes = line.as_bytes();
        let mut masked = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if self.quote.is_some() {
                self.consume_quoted(line, &mut index, &mut masked);
            } else if self.block_comment_depth > 0 {
                self.consume_block_comment(bytes, &mut index, &mut masked);
            } else if self.consume_code(line, &mut index, &mut masked) {
                break;
            }
        }
        if self.quote.is_some_and(|delimiter| delimiter.len() == 1) {
            self.quote = None;
            self.raw = false;
        }
        Cow::Owned(String::from_utf8(masked).expect("masked source must remain UTF-8"))
    }

    fn consume_quoted(&mut self, line: &str, index: &mut usize, masked: &mut Vec<u8>) {
        let Some(delimiter) = self.quote else {
            return;
        };
        let bytes = line.as_bytes();
        let width = line[*index..]
            .find([char::from(delimiter.as_bytes()[0]), '\\'])
            .unwrap_or(bytes.len() - *index);
        if width > 0 {
            Self::mask_width(masked, index, width);
            return;
        }
        if !self.raw && bytes[*index] == b'\\' {
            Self::mask_width(masked, index, 1);
            if *index < bytes.len() {
                Self::mask_width(masked, index, character_width(line, *index));
            }
            return;
        }
        if line[*index..].starts_with(delimiter) {
            Self::mask_width(masked, index, delimiter.len());
            self.quote = None;
            self.raw = false;
            return;
        }
        Self::mask_width(masked, index, character_width(line, *index));
    }

    fn consume_block_comment(&mut self, bytes: &[u8], index: &mut usize, masked: &mut Vec<u8>) {
        let width = if bytes[*index..].starts_with(b"/*") {
            self.block_comment_depth += 1;
            2
        } else if bytes[*index..].starts_with(b"*/") {
            self.block_comment_depth -= 1;
            2
        } else {
            1
        };
        self.consume_comment_bytes(bytes, index, masked, width);
    }

    fn consume_code(&mut self, line: &str, index: &mut usize, masked: &mut Vec<u8>) -> bool {
        let bytes = line.as_bytes();
        let width = line[*index..]
            .find(['\'', '"', '/'])
            .unwrap_or(bytes.len() - *index);
        if width > 0 {
            masked.extend_from_slice(&bytes[*index..*index + width]);
            *index += width;
            return false;
        }
        if bytes[*index..].starts_with(b"//") {
            let width = bytes.len() - *index;
            self.consume_comment_bytes(bytes, index, masked, width);
            return true;
        }
        if bytes[*index..].starts_with(b"/*") {
            self.block_comment_depth = 1;
            self.consume_comment_bytes(bytes, index, masked, 2);
            return false;
        }
        if matches!(bytes[*index], b'\'' | b'\"') {
            self.open_quote(bytes, *index);
            let width = self.quote.map_or(1, str::len);
            Self::mask_width(masked, index, width);
            return false;
        }
        let width = character_width(line, *index);
        masked.extend_from_slice(&bytes[*index..*index + width]);
        *index += width;
        false
    }

    fn open_quote(&mut self, bytes: &[u8], index: usize) {
        let quote = bytes[index];
        let triple = bytes.get(index + 1) == Some(&quote) && bytes.get(index + 2) == Some(&quote);
        self.quote = Some(match (quote, triple) {
            (b'\'', true) => "'''",
            (b'"', true) => "\"\"\"",
            (b'\'', false) => "'",
            _ => "\"",
        });
        self.raw = index > 0
            && matches!(bytes[index - 1], b'r' | b'R')
            && (index == 1 || !is_identifier_byte(bytes[index - 2]));
    }

    fn consume_comment_bytes(
        &self,
        bytes: &[u8],
        index: &mut usize,
        masked: &mut Vec<u8>,
        width: usize,
    ) {
        if self.mask_comments {
            Self::mask_width(masked, index, width);
        } else {
            masked.extend_from_slice(&bytes[*index..*index + width]);
            *index += width;
        }
    }

    fn mask_width(masked: &mut Vec<u8>, index: &mut usize, width: usize) {
        masked.extend(std::iter::repeat_n(b' ', width));
        *index += width;
    }
}

fn character_width(line: &str, index: usize) -> usize {
    line[index..].chars().next().map_or(1, char::len_utf8)
}

fn inside_url(line: &str, start: usize, end: usize) -> bool {
    URL.find_iter(line)
        .any(|url| start >= url.start() && end <= url.end())
}

fn is_commit_hash_link_label(line: &str, literal: &str) -> bool {
    let Ok(pattern) = COMMIT_LINK.as_ref() else {
        return false;
    };
    pattern.captures_iter(line).any(|link| {
        let Some(hash) = link.name("hash").map(|value| value.as_str()) else {
            return false;
        };
        let Some(label) = link.name("label").map(|value| value.as_str()) else {
            return false;
        };
        literal.eq_ignore_ascii_case(label)
            && hash
                .get(..label.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(label))
    })
}

fn is_java_serial_version_uid(path: &str, code: &str, literal: &str) -> bool {
    if !path.ends_with(".java") {
        return false;
    }
    let Ok(pattern) = JAVA_SERIAL_VERSION_UID.as_ref() else {
        return false;
    };
    pattern.captures_iter(code).any(|assignment| {
        assignment
            .name("literal")
            .is_some_and(|value| value.as_str() == literal)
    })
}

fn is_legacy_octal(literal: &str) -> bool {
    literal.len() >= 2
        && literal.starts_with('0')
        && literal.as_bytes()[1..]
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'7'))
}

fn is_dependency_metadata(path: &str) -> bool {
    let basename = path.rsplit(['/', '\\']).next().unwrap_or(path);
    DEPENDENCY_METADATA.contains(basename)
}

fn uses_unavailable_digit_grouping(path: &str) -> bool {
    let Some(extension) = Path::new(path).extension().and_then(|value| value.to_str()) else {
        return false;
    };
    let extension_with_dot = format!(".{extension}");
    extension_with_dot != ".C"
        && matches!(
            extension_with_dot.to_ascii_lowercase().as_str(),
            ".c" | ".css" | ".h" | ".lua" | ".sql" | ".m"
        )
}

fn uses_html_text_syntax(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|extension| matches!(extension.to_ascii_lowercase().as_str(), "htm" | "html"))
}

fn append_large_inline_lists(
    findings: &mut Vec<Finding>,
    path: &str,
    context: &SourceAnalysisContext<'_>,
    lines: &GenericLines<'_>,
) {
    let source = &context.sources()[path];
    if skips_inline_lists(path)
        || source
            .lines()
            .take(10)
            .any(|line| GENERATED_HEADER.is_match(line))
    {
        return;
    }
    let rust_test_lines = path.ends_with(".rs").then(|| &context.rust_facts(path).1);
    let mut in_block_comment = false;
    for index in 0..lines.raw.len() {
        if rust_test_lines.is_some_and(|tests| tests.contains(&index)) {
            continue;
        }
        // Skipped test lines must not advance this consumer's block-comment state.
        let code = if rust_test_lines.is_none_or(BTreeSet::is_empty) {
            Cow::Borrowed(lines.code(index))
        } else {
            strip_comments(&lines.stripped()[index], &mut in_block_comment)
        };
        if has_large_collection(path, &code)
            && !is_java_constant_collection(path, &lines.raw, index)
        {
            findings.push(finding(
                "large-inline-list",
                path,
                index + 1,
                "large inline collection literal",
                "medium",
            ));
        }
    }
}

fn skips_inline_lists(path: &str) -> bool {
    (uses_c_family_braced_collections(path) && !path.ends_with(".m") && !path.ends_with(".mm"))
        || Path::new(path)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("css"))
        || crate::function_sources::ambient_declaration_module(path)
}

fn has_large_collection(path: &str, code: &str) -> bool {
    if code.matches(',').nth(11).is_none() {
        return false;
    }
    COLLECTION.captures_iter(code).any(|collection| {
        let brace_delimited = collection
            .get(0)
            .is_some_and(|value| value.as_str().starts_with('{'));
        !(brace_delimited && (uses_c_family_braced_collections(path) || path.ends_with(".rs")))
            && collection
                .name("contents")
                .is_some_and(|contents| contents.as_str().matches(',').nth(11).is_some())
    })
}

fn is_java_constant_collection(path: &str, lines: &[&str], line_index: usize) -> bool {
    if !path.ends_with(".java") {
        return false;
    }
    let mut context = String::new();
    for (offset, line) in lines[..=line_index].iter().rev().take(512).enumerate() {
        let code = line.split_once("//").map_or(*line, |(code, _)| code);
        context.insert_str(0, code);
        context.insert(0, ' ');
        if JAVA_CONSTANT_COLLECTION.is_match(&context) {
            return true;
        }
        if offset > 0 && code.contains(';') {
            return false;
        }
    }
    false
}

pub(crate) fn mask_rust_test_regions(path: &str, source: &str) -> String {
    if !path.ends_with(".rs") {
        return source.to_owned();
    }
    let test_lines = function_lexical_facts(source).1;
    if test_lines.is_empty() {
        return source.to_owned();
    }
    crate::rust_rules::blank_test_lines(source, &test_lines)
}

fn append_needless_bool_branches(
    findings: &mut Vec<Finding>,
    path: &str,
    lines: &GenericLines<'_>,
) {
    for (index, line) in lines.stripped().iter().enumerate() {
        if TRUE_BRANCH.is_match(line) && followed_by_false_return(lines, index) {
            findings.push(finding(
                "needless-bool-branch",
                path,
                index + 1,
                "boolean branch can return its condition directly",
                "medium",
            ));
        }
    }
}

fn followed_by_false_return(lines: &GenericLines<'_>, line_index: usize) -> bool {
    for index in line_index + 1..(line_index + 5).min(lines.raw.len()) {
        let raw_line = lines.raw[index];
        let raw = raw_line.trim();
        if raw.is_empty() {
            continue;
        }
        // Trim only the original indentation, not whitespace exposed by masking.
        let indentation = raw_line.len() - raw_line.trim_start().len();
        return !CONDITIONAL_BOOLEAN_RETURN.is_match(raw)
            && FALSE_RETURN.is_match(&lines.stripped()[index][indentation..]);
    }
    false
}

fn strip_generic_strings(line: &str) -> Cow<'_, str> {
    QUOTED_LITERAL.replace_all(line, "")
}

fn strip_comments<'a>(line: &'a str, in_block_comment: &mut bool) -> Cow<'a, str> {
    if !*in_block_comment && !line.contains("/*") && !line.contains("//") {
        return Cow::Borrowed(line);
    }
    let bytes = line.as_bytes();
    let mut code = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if *in_block_comment {
            if bytes[index..].starts_with(b"*/") {
                *in_block_comment = false;
                code.push(b' ');
                index += 2;
            } else {
                code.push(b' ');
                index += 1;
            }
        } else if bytes[index..].starts_with(b"/*") {
            *in_block_comment = true;
            code.push(b' ');
            index += 2;
        } else if bytes[index..].starts_with(b"//") {
            break;
        } else {
            code.push(bytes[index]);
            index += 1;
        }
    }
    Cow::Owned(String::from_utf8(code).expect("stripped source must remain UTF-8"))
}

fn strip_command_comments<'a>(line: &'a str, in_block_comment: &mut bool) -> Cow<'a, str> {
    if !*in_block_comment && !line.contains(['/', '#']) {
        return Cow::Borrowed(line);
    }
    let bytes = line.as_bytes();
    let mut code = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if *in_block_comment {
            if bytes[index..].starts_with(b"*/") {
                *in_block_comment = false;
                code.push(b' ');
                index += 2;
            } else {
                code.push(b' ');
                index += 1;
            }
        } else if matches!(byte, b'\'' | b'\"') {
            let end = index + quoted_end(&bytes[index..]);
            code.extend_from_slice(&bytes[index..end]);
            index = end;
        } else if bytes[index..].starts_with(b"/*") {
            *in_block_comment = true;
            code.push(b' ');
            index += 2;
        } else if bytes[index..].starts_with(b"//") || byte == b'#' {
            break;
        } else {
            code.push(byte);
            index += 1;
        }
    }
    Cow::Owned(String::from_utf8(code).expect("stripped command source must remain UTF-8"))
}

fn quoted_end(bytes: &[u8]) -> usize {
    let quote = bytes[0];
    let mut escaped = false;
    for (index, byte) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
        } else if *byte == b'\\' {
            escaped = true;
        } else if *byte == quote {
            return index + 1;
        }
    }
    bytes.len()
}

#[derive(Clone, Copy, Default)]
struct CommentSyntax {
    slash_line: bool,
    slash_block: bool,
    hash_line: bool,
    dash_line: bool,
    semicolon_line: bool,
    percent_line: bool,
}

impl CommentSyntax {
    fn for_path(path: &str) -> Self {
        let lower = path.to_ascii_lowercase();
        let extension = Path::new(&lower)
            .extension()
            .and_then(|value| value.to_str())
            .map(|value| format!(".{value}"))
            .unwrap_or_default();
        let basename = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
        let slash_line = matches!(
            extension.as_str(),
            ".c" | ".cc"
                | ".cpp"
                | ".cs"
                | ".cxx"
                | ".dart"
                | ".go"
                | ".groovy"
                | ".h"
                | ".hh"
                | ".hpp"
                | ".java"
                | ".js"
                | ".jsx"
                | ".kt"
                | ".kts"
                | ".m"
                | ".mjs"
                | ".mm"
                | ".mojo"
                | ".php"
                | ".rs"
                | ".scala"
                | ".scss"
                | ".swift"
                | ".ts"
                | ".tsx"
                | ".vue"
                | ".wren"
        );
        let slash_block = slash_line || matches!(extension.as_str(), ".css" | ".less" | ".sql");
        let hash_line = matches!(
            extension.as_str(),
            ".bash"
                | ".fish"
                | ".jl"
                | ".nim"
                | ".pl"
                | ".pm"
                | ".ps1"
                | ".py"
                | ".pyi"
                | ".r"
                | ".rb"
                | ".sh"
                | ".toml"
                | ".yaml"
                | ".yml"
                | ".zsh"
        ) || matches!(basename, "dockerfile" | "gemfile" | "makefile");
        Self {
            slash_line,
            slash_block,
            hash_line,
            dash_line: matches!(extension.as_str(), ".hs" | ".lua" | ".luau" | ".sql"),
            semicolon_line: matches!(
                extension.as_str(),
                ".clj" | ".cljc" | ".cljs" | ".el" | ".lisp"
            ),
            percent_line: matches!(extension.as_str(), ".erl" | ".hrl" | ".tex"),
        }
    }
}

#[derive(Default)]
struct CommentState {
    in_block_comment: bool,
    multiline_string: Option<&'static str>,
}

fn extract_comments(line: &str, syntax: CommentSyntax, state: &mut CommentState) -> String {
    let mut comments = String::new();
    let mut remaining = line;
    while let Some(character) = remaining.chars().next() {
        if state.multiline_string.is_some() {
            let Some(after) = state.finish_multiline_string(remaining) else {
                break;
            };
            remaining = after;
            continue;
        }
        if state.in_block_comment {
            let Some(after) = state.finish_block_comment(remaining, &mut comments) else {
                break;
            };
            remaining = after;
            continue;
        }
        if let Some(after) = state.start_string(remaining) {
            remaining = after;
        } else if syntax.slash_block && remaining.starts_with("/*") {
            state.in_block_comment = true;
            remaining = &remaining[2..];
        } else if let Some(comment) = syntax.line_comment(remaining) {
            append_comment(&mut comments, comment);
            break;
        } else {
            remaining = &remaining[character.len_utf8()..];
        }
    }
    comments
}

impl CommentState {
    fn start_string<'a>(&mut self, remaining: &'a str) -> Option<&'a str> {
        if let Some(delimiter) = ["\"\"\"", "'''", "`"]
            .into_iter()
            .find(|delimiter| remaining.starts_with(delimiter))
        {
            self.multiline_string = Some(delimiter);
            Some(&remaining[delimiter.len()..])
        } else if matches!(remaining.as_bytes().first(), Some(b'\'' | b'"')) {
            Some(&remaining[quoted_end(remaining.as_bytes())..])
        } else {
            None
        }
    }

    fn finish_multiline_string<'a>(&mut self, remaining: &'a str) -> Option<&'a str> {
        let delimiter = self.multiline_string?;
        let end = remaining.find(delimiter)?;
        self.multiline_string = None;
        Some(&remaining[end + delimiter.len()..])
    }

    fn finish_block_comment<'a>(
        &mut self,
        remaining: &'a str,
        comments: &mut String,
    ) -> Option<&'a str> {
        let Some(end) = remaining.find("*/") else {
            append_comment(comments, remaining);
            return None;
        };
        append_comment(comments, &remaining[..end]);
        self.in_block_comment = false;
        Some(&remaining[end + 2..])
    }
}

impl CommentSyntax {
    fn line_comment(self, remaining: &str) -> Option<&str> {
        let prefixes = [
            ("//", self.slash_line),
            ("#", self.hash_line),
            ("--", self.dash_line),
            (";", self.semicolon_line),
            ("%", self.percent_line),
        ];
        prefixes.into_iter().find_map(|(prefix, enabled)| {
            if enabled {
                remaining.strip_prefix(prefix)
            } else {
                None
            }
        })
    }
}

fn append_comment(comments: &mut String, comment: &str) {
    if !comments.is_empty() {
        comments.push('\n');
    }
    comments.push_str(comment);
}

fn finding(code: &str, path: &str, line: usize, message: &str, confidence: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("generic rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("generic rule severity must be valid"),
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

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

static COMMENT_MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)todo|fixme").unwrap());
static TODO_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*\*?\s*todo(?:$|[\s:(])").unwrap());
static FIXME_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*\*?\s*fixme(?:$|[\s:(])").unwrap());
static QUOTED_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\b[bB])?(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')|`(?:\\.|[^`\\])*`"#)
        .unwrap()
});
static COMPARISON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?P<left>[A-Za-z_]\w*)\s+(?P<operator>==|!=|<=|>=|<|>)\s+(?P<right>[A-Za-z_]\w*)\b",
    )
    .unwrap()
});
static LEADING_CAST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\(\s*(?:(?:const|volatile|signed|unsigned|struct)\s+)*[A-Za-z_]\w*(?:\s*[*&]\s*)*\)\s*)+$").unwrap()
});
static NAN_CONTEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:\bnan\b|(?:isnan|isfinite)\b)").unwrap());
static FOLLOWING_NAN_GUARD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:unexpected\s+nan|nan\s+cannot\s+equal)\b").unwrap());
static NO_SELF_COMPARE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bno-self-compare\b").unwrap());
static CLOSING_BRACE_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*}\s*$").unwrap());
static COMMAND_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:Process\.(?:run|start)|subprocess\.(?:run|Popen))\s*\(").unwrap()
});
static ARGUMENT_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[\[(,])\s*[rRuUbBfF]{0,2}(?:\"(?P<double>(?:\\.|[^\"\\])*)\"|'(?P<single>(?:\\.|[^'\\])*)')"#).unwrap()
});
static LARGE_NUMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{7,}").unwrap());
static CPP_GROUPED_DECIMAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{1,3}(?:'\d{3}){2,}\b").unwrap());
static PROTOCOL_ENUM_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*[A-Z][A-Za-z0-9_]*\s*=\s*-?\d{7,}[uUlL]*\s*,?\s*$").unwrap());
static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:[a-z][a-z0-9+.-]*://|www\.)[^\s<>\"']+"#).unwrap());
static COMMIT_LINK: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)<a\b[^>]*\bhref\s*=\s*[\"'][^\"']*/commit/(?P<hash>[0-9a-f]{7,40})(?:[/?#][^\"']*)?[\"'][^>]*>\s*(?P<label>[0-9a-f]{7,40})\s*</a>"#,
    )
});
static JAVA_SERIAL_VERSION_UID: LazyLock<Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(r"\bserialVersionUID\s*=\s*[+-]?(?P<literal>\d+)[Ll]?\b"));
static PREPROCESSOR_DIRECTIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*#\s*(?P<name>if|ifdef|ifndef|elif|else|endif)\b(?P<expression>.*)$").unwrap()
});
static FALSE_PREPROCESSOR_EXPRESSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:\(\s*)*0+[uUlL]*(?:\s*\))*\s*(?:(?://.*)|(?:/\*.*\*/\s*))?$").unwrap()
});
static GENERATED_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bcode generated\b.*\bdo not edit\b").unwrap());
static COLLECTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\[{](?P<contents>[^\]}]+)[\]}]").unwrap());
static JAVA_CONSTANT_COLLECTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bstatic\s+final\s+[A-Za-z_$][\w$]*(?:\s*<[^;=]+>)?\s*(?:(?:\[\s*\]\s*)+[A-Za-z_$][\w$]*|[A-Za-z_$][\w$]*(?:\s*\[\s*\])+)\s*=\s*(?:new\s+[A-Za-z_$][\w$]*(?:\s*<[^;=]+>)?(?:\s*\[\s*\])+\s*)?\{",
    )
    .unwrap()
});
static TRUE_BRANCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*if\s*\([^)]*\)\s*(?:return\s+true|\{\s*return\s+true)").unwrap()
});
static FALSE_RETURN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:}\s*)*(?:else\s+)?return\s+false\b").unwrap());
static CONDITIONAL_BOOLEAN_RETURN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:}\s*)*(?:else\s+)?if\b.*\breturn\s+(?:true|false)\b").unwrap()
});

static DEPENDENCY_METADATA: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
    [
        "Cargo.lock",
        "Cargo.toml",
        "Gemfile",
        "Gemfile.lock",
        "Package.resolved",
        "Package.swift",
        "Pipfile",
        "Pipfile.lock",
        "Podfile",
        "Podfile.lock",
        "composer.json",
        "composer.lock",
        "go.mod",
        "go.sum",
        "gradle.lockfile",
        "gradle.properties",
        "npm-shrinkwrap.json",
        "package-lock.json",
        "package.json",
        "packages.lock.json",
        "pnpm-lock.yaml",
        "poetry.lock",
        "pom.xml",
        "pubspec.lock",
        "pubspec.yaml",
        "pyproject.toml",
        "uv.lock",
        "yarn.lock",
    ]
    .into_iter()
    .collect()
});

include!("generic/suspicious.rs");
include!("generic/syntax.rs");
include!("generic/tests.rs");
