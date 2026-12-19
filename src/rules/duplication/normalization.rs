use super::dart::dart_forwarding_constructor_lines;
use super::declarations::{java_excluded_lines, rust_declaration_lines, script_declaration_lines};
use super::lua::without_lua_long_comments;
use super::{NormalizedLine, WHITESPACE, slice_line};
use crate::source_analysis_context::SourceAnalysisContext;
use std::borrow::Cow;
use std::collections::BTreeSet;

enum LineTreatment {
    Skip,
    Unique(String),
    Normalize,
}

struct NormalizationExclusions<'a> {
    source_path: &'a str,
    dart_forwarding: &'a BTreeSet<usize>,
    script_declarations: &'a BTreeSet<usize>,
    java_directives: &'a BTreeSet<usize>,
    java_accessors: &'a BTreeSet<usize>,
    rust_tests: Option<&'a BTreeSet<usize>>,
    rust_masked_lines: Option<&'a [&'a str]>,
}

impl NormalizationExclusions<'_> {
    fn line_treatment(&self, index: usize, raw_line: &str) -> LineTreatment {
        let number = index + 1;
        if self.java_directives.contains(&number) {
            return LineTreatment::Skip;
        }
        if self.java_accessors.contains(&number) {
            return LineTreatment::Unique(format!(
                "__code_buster_java_override_accessor__{}:{number}",
                self.source_path
            ));
        }
        if self.dart_forwarding.contains(&number) {
            return LineTreatment::Unique(format!(
                "__code_buster_dart_forwarding_constructor__{}:{number}",
                self.source_path
            ));
        }
        if self.script_declarations.contains(&number) {
            return LineTreatment::Unique(format!(
                "__code_buster_script_declaration__{}:{number}",
                self.source_path
            ));
        }
        if self.rust_tests.is_some_and(|tests| tests.contains(&index)) {
            return LineTreatment::Skip;
        }
        if self.rust_masked_lines.is_some_and(|lines| {
            excluded_trimmed_line(lines[index].trim()) && !excluded_trimmed_line(raw_line.trim())
        }) {
            return LineTreatment::Unique(format!(
                "__code_buster_rust_literal__{}:{number}",
                self.source_path
            ));
        }
        LineTreatment::Normalize
    }
}

struct NormalizationPolicy {
    hash_comments: bool,
    html_comments: bool,
    lua_comments: bool,
    python: bool,
}

impl NormalizationPolicy {
    fn for_source(source_path: &str, source: &str) -> Self {
        let lowercase_path = source_path.to_ascii_lowercase();
        let python = lowercase_path.ends_with(".py") || lowercase_path.ends_with(".pyw");
        let shell = ["sh", "bash", "zsh", "ksh"]
            .iter()
            .any(|extension| lowercase_path.ends_with(&format!(".{extension}")))
            || source
                .lines()
                .next()
                .is_some_and(|line| is_shell_shebang(line.trim_start()));
        Self {
            hash_comments: python || shell,
            html_comments: lowercase_path.ends_with(".html") || lowercase_path.ends_with(".htm"),
            lua_comments: lowercase_path.ends_with(".lua") || lowercase_path.ends_with(".luau"),
            python,
        }
    }

    fn normalize<'a>(
        &self,
        raw_line: &'a str,
        comment_state: &mut CommentNormalizationState,
    ) -> Option<Cow<'a, str>> {
        if self.python
            && masks_python_standalone_string(raw_line, &mut comment_state.python_triple_quote)
        {
            return None;
        }
        if self.hash_comments && raw_line.trim_start().starts_with('#') {
            return None;
        }
        let mut line = Cow::Borrowed(raw_line);
        if self.lua_comments {
            line = without_lua_long_comments(line, &mut comment_state.lua_end);
        }
        if self.html_comments {
            line = without_html_comments(line, &mut comment_state.in_html_comment)?;
        }
        line = without_block_comments(line, &mut comment_state.in_block_comment)?;
        let normalized = normalize_line(line);
        (!normalized.is_empty()).then_some(normalized)
    }
}

#[derive(Default)]
struct CommentNormalizationState {
    lua_end: Option<String>,
    in_block_comment: bool,
    in_html_comment: bool,
    python_triple_quote: Option<&'static str>,
}

fn masks_python_standalone_string(line: &str, active_delimiter: &mut Option<&'static str>) -> bool {
    if let Some(delimiter) = active_delimiter {
        if line.contains(*delimiter) {
            *active_delimiter = None;
        }
        return true;
    }
    let trimmed = line.trim_start();
    let prefix_length = trimmed
        .bytes()
        .take_while(|byte| matches!(byte, b'b' | b'B' | b'f' | b'F' | b'r' | b'R' | b'u' | b'U'))
        .count();
    if prefix_length > 2 {
        return false;
    }
    let quoted = &trimmed[prefix_length..];
    let delimiter = if quoted.starts_with("\"\"\"") {
        "\"\"\""
    } else if quoted.starts_with("'''") {
        "'''"
    } else {
        return false;
    };
    if !quoted[delimiter.len()..].contains(delimiter) {
        *active_delimiter = Some(delimiter);
    }
    true
}

fn without_block_comments<'a>(
    mut line: Cow<'a, str>,
    in_block_comment: &mut bool,
) -> Option<Cow<'a, str>> {
    if *in_block_comment {
        let end = line.find("*/")?;
        let length = line.len();
        line = slice_line(line, end + 2, length);
        *in_block_comment = false;
    }
    if let Some(comment_start) = line.find("/*") {
        if let Some(relative_end) = line[comment_start + 2..].find("*/") {
            let comment_end = comment_start + 2 + relative_end;
            line.to_mut()
                .replace_range(comment_start..comment_end + 2, " ");
        } else {
            line = slice_line(line, 0, comment_start);
            *in_block_comment = true;
        }
    }
    Some(line)
}

fn without_html_comments<'a>(
    mut line: Cow<'a, str>,
    in_comment: &mut bool,
) -> Option<Cow<'a, str>> {
    if *in_comment {
        let end = line.find("-->")?;
        let length = line.len();
        line = slice_line(line, end + 3, length);
        *in_comment = false;
    }
    while let Some(start) = line.find("<!--") {
        if let Some(relative_end) = line[start + 4..].find("-->") {
            let end = start + 4 + relative_end;
            line.to_mut().replace_range(start..end + 3, " ");
        } else {
            line = slice_line(line, 0, start);
            *in_comment = true;
            break;
        }
    }
    Some(line)
}

fn is_shell_shebang(line: &str) -> bool {
    line.starts_with("#!")
        && ["sh", "bash", "zsh", "ksh"]
            .iter()
            .any(|shell| line.split(['/', ' ', '\t']).any(|part| part == *shell))
}

pub(super) fn normalized_lines<'a>(
    source: &'a str,
    source_path: &str,
    context: &SourceAnalysisContext<'_>,
) -> Vec<NormalizedLine<'a>> {
    let raw_lines: Vec<&str> = source.split('\n').collect();
    let dart_forwarding = dart_forwarding_constructor_lines(&raw_lines, source_path);
    let script_declarations = script_declaration_lines(source, source_path);
    let (java_directives, java_accessors) = java_excluded_lines(source, source_path);
    let rust_facts = source_path
        .ends_with(".rs")
        .then(|| context.rust_facts(source_path));
    let rust_masked_lines = rust_facts.map(|(masked, _)| masked.split('\n').collect::<Vec<_>>());
    let rust_declarations = rust_facts
        .map(|(masked, _)| rust_declaration_lines(masked))
        .unwrap_or_default();
    let exclusions = NormalizationExclusions {
        source_path,
        dart_forwarding: &dart_forwarding,
        script_declarations: &script_declarations,
        java_directives: &java_directives,
        java_accessors: &java_accessors,
        rust_tests: rust_facts.map(|(_, tests)| tests),
        rust_masked_lines: rust_masked_lines.as_deref(),
    };
    let policy = NormalizationPolicy::for_source(source_path, source);
    let mut comment_state = CommentNormalizationState::default();
    let mut result = Vec::new();
    for (index, raw_line) in raw_lines.iter().copied().enumerate() {
        let text = match exclusions.line_treatment(index, raw_line) {
            LineTreatment::Skip => continue,
            LineTreatment::Unique(text) => Cow::Owned(text),
            LineTreatment::Normalize => {
                let Some(text) = policy.normalize(raw_line, &mut comment_state) else {
                    continue;
                };
                text
            }
        };
        result.push(NormalizedLine {
            number: index + 1,
            text,
            declaration: rust_declarations.contains(&(index + 1)),
        });
    }
    result
}

fn normalize_line(line: Cow<'_, str>) -> Cow<'_, str> {
    let end = line.trim_end().len();
    let start = end - line[..end].trim_start().len();
    if excluded_trimmed_line(&line[start..end]) {
        return Cow::Borrowed("");
    }
    let line = slice_line(line, start, end);
    // Only bypass the Unicode regex when every whitespace run is already one ASCII space.
    let mut previous_space = false;
    let canonical_ascii = line.bytes().all(|byte| {
        let canonical =
            byte.is_ascii() && !matches!(byte, b'\t'..=b'\r') && !(byte == b' ' && previous_space);
        previous_space = byte == b' ';
        canonical
    });
    if canonical_ascii {
        return line;
    }
    match WHITESPACE.replace_all(&line, " ") {
        Cow::Borrowed(_) => line,
        Cow::Owned(normalized) => Cow::Owned(normalized),
    }
}

fn excluded_trimmed_line(line: &str) -> bool {
    line.is_empty()
        || line.starts_with("--")
        || line.starts_with("//")
        || starts_with_spaced_keyword(line, "using")
        || starts_with_spaced_keyword(line, "namespace")
        || line.starts_with("#nullable")
        || line.starts_with("#pragma")
        || ["{", "}", "{}"].contains(&line)
}

fn starts_with_spaced_keyword(line: &str, keyword: &str) -> bool {
    let Some(rest) = line.strip_prefix(keyword) else {
        return false;
    };
    match rest.as_bytes().first() {
        Some(b' ' | b'\t'..=b'\r') => true,
        Some(byte) if !byte.is_ascii() => WHITESPACE
            .find(rest)
            .is_some_and(|matched| matched.start() == 0),
        _ => false,
    }
}
