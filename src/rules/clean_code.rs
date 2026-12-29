mod commented_code;
mod functions;
mod mutable_state;
mod peer_naming;
mod placeholders;
mod policy_literals;

#[cfg(test)]
mod tests;

use crate::analysis_cache::CleanFiles;
use crate::findings::{Finding, Severity};
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;
use commented_code::commented_out_code;
use functions::{
    changed_complexity_regressions, changed_public_api_without_test,
    mixed_boundary_responsibilities,
};
use mutable_state::public_mutable_state;
use peer_naming::inconsistent_peer_file_naming;
use placeholders::placeholder_identifiers;
use policy_literals::repeated_policy_literals;
use regex::Regex;
use std::borrow::Cow;
use std::path::Path;
use std::sync::LazyLock;

#[cfg(test)]
fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    analyze_selected(context, None)
}

pub(crate) fn analyze_selected(
    context: &SourceAnalysisContext<'_>,
    selected: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let clean = CleanFiles::load(
        context.file_cache.as_ref(),
        "clean-code",
        context
            .sources()
            .iter()
            .map(|(path, source)| (path.as_str(), source.as_str(), false)),
    );
    let mut local =
        |ids: &[&str], analyze: fn(&SourceAnalysisContext<'_>, &CleanFiles<'_>) -> Vec<Finding>| {
            if selected.is_none_or(|id| ids.contains(&id)) {
                findings.extend(analyze(context, &clean));
            }
        };
    local(&["public-mutable-state"], public_mutable_state);
    local(&["commented-out-code"], commented_out_code);
    local(&["placeholder-identifier"], placeholder_identifiers);
    local(
        &[
            "mixed-boundary-responsibility",
            "mixed-file-responsibilities",
        ],
        mixed_boundary_responsibilities,
    );
    clean.save(findings.iter().map(|finding| finding.path.as_str()));

    // Peer naming, policy groups and diff checks require the complete project.
    let mut run = |ids: &[&str], analyze: fn(&SourceAnalysisContext<'_>) -> Vec<Finding>| {
        if selected.is_none_or(|id| ids.contains(&id)) {
            findings.extend(analyze(context));
        }
    };
    run(&["repeated-policy-literal"], repeated_policy_literals);
    run(
        &["inconsistent-peer-file-naming"],
        inconsistent_peer_file_naming,
    );
    run(
        &["changed-public-api-without-test"],
        changed_public_api_without_test,
    );
    run(
        &["changed-complexity-regression"],
        changed_complexity_regressions,
    );
    findings
}

#[derive(Default)]
struct SlashCommentMasker {
    block_depth: usize,
}

impl SlashCommentMasker {
    fn code<'a>(&mut self, line: &'a str) -> Cow<'a, str> {
        if self.block_depth == 0 && !line.contains("//") && !line.contains("/*") {
            return Cow::Borrowed(line);
        }
        let bytes = line.as_bytes();
        let mut output = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if self.mask_next(bytes, &mut output, &mut index) {
                break;
            }
        }
        Cow::Owned(String::from_utf8(output).expect("masked source must remain UTF-8"))
    }

    fn mask_next(&mut self, bytes: &[u8], output: &mut Vec<u8>, index: &mut usize) -> bool {
        if self.block_depth > 0 {
            self.mask_block_byte(bytes, output, index);
            return false;
        }
        if bytes[*index..].starts_with(b"//") {
            output.resize(bytes.len(), b' ');
            return true;
        }
        if bytes[*index..].starts_with(b"/*") {
            self.block_depth = 1;
            output.extend_from_slice(b"  ");
            *index += 2;
            return false;
        }
        output.push(bytes[*index]);
        *index += 1;
        false
    }

    fn mask_block_byte(&mut self, bytes: &[u8], output: &mut Vec<u8>, index: &mut usize) {
        if bytes[*index..].starts_with(b"/*") {
            self.block_depth += 1;
            output.extend_from_slice(b"  ");
            *index += 2;
        } else if bytes[*index..].starts_with(b"*/") {
            self.block_depth -= 1;
            output.extend_from_slice(b"  ");
            *index += 2;
        } else {
            output.push(b' ');
            *index += 1;
        }
    }
}

fn comment_only_lines(lines: &[String], supports_hash: bool) -> Vec<bool> {
    let mut in_block = false;
    lines
        .iter()
        .map(|line| {
            let trimmed = line.trim_start();
            if in_block {
                if trimmed.contains("*/") {
                    in_block = false;
                }
                return true;
            }
            if trimmed.starts_with("/*") {
                in_block = !trimmed.contains("*/");
                return true;
            }
            trimmed.starts_with("//") || (supports_hash && trimmed.starts_with('#'))
        })
        .collect()
}

fn brace_delta(source: &str) -> isize {
    count_byte(source, b'{') - count_byte(source, b'}')
}

fn pending_production_files<'a>(
    context: &'a SourceAnalysisContext<'_>,
    clean: &'a CleanFiles<'_>,
) -> impl Iterator<Item = (&'a String, &'a String)> {
    context
        .sources()
        .iter()
        .filter(|(path, _)| !clean.contains(path) && is_production_source(path))
}

fn is_production_source(path: &str) -> bool {
    is_source(path) && !is_test(path)
}

fn is_source(path: &str) -> bool {
    matches!(
        extension(path).as_str(),
        ".c" | ".cc"
            | ".cpp"
            | ".cs"
            | ".dart"
            | ".go"
            | ".h"
            | ".hpp"
            | ".java"
            | ".js"
            | ".jsx"
            | ".kt"
            | ".kts"
            | ".lua"
            | ".m"
            | ".mm"
            | ".mojo"
            | ".nim"
            | ".php"
            | ".py"
            | ".rs"
            | ".swift"
            | ".ts"
            | ".tsx"
            | ".wren"
    )
}

fn is_test(path: &str) -> bool {
    TEST_PATH.is_match(&path.replace('\\', "/"))
}

fn extension(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| format!(".{}", value.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn starts_keyword(source: &str, keyword: &str) -> bool {
    source == keyword
        || source
            .strip_prefix(keyword)
            .and_then(|tail| tail.chars().next())
            .is_some_and(char::is_whitespace)
}

fn contains_identifier(source: &str, identifier: &str) -> bool {
    source
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .any(|candidate| candidate == identifier)
}

fn is_script_path(path: &str) -> bool {
    matches!(extension(path).as_str(), ".js" | ".jsx" | ".ts" | ".tsx")
}

fn count_byte(source: &str, byte: u8) -> isize {
    source
        .bytes()
        .filter(|candidate| *candidate == byte)
        .count() as isize
}

fn posix_directory(path: &str) -> &str {
    path.rsplit_once('/')
        .map_or(".", |(directory, _)| directory)
}

fn finding(
    code: &str,
    path: &str,
    line: usize,
    message: String,
    confidence: &str,
    related_files: Vec<String>,
) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("clean-code rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("clean-code rule severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: 0,
        message,
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files,
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static TEST_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(^|/)(?:test|tests|spec|specs|__tests__)(/|$)|(?:_test|\.test|\.spec)\.")
        .unwrap()
});
