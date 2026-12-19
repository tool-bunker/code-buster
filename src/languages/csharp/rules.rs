mod archives;
mod aspnet_lifetimes;
mod interop;
mod loops;
mod masking;
mod runtime;
mod security;
mod structure;

#[cfg(test)]
mod tests;

use crate::config::Config;
use crate::findings::{Finding, Severity};
use crate::rule_catalog;
use archives::{find_archive_extraction_wrappers, track_archive_paths};
use interop::analyze_legacy_apis;
use loops::analyze_loop;
use masking::{CommentScanner, strip_strings, without_comments};
use regex::Regex;
use runtime::analyze_runtime;
use security::analyze_security;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::LazyLock;
use structure::{analyze_structure, lines_for_type_aliases};

pub(crate) fn code_mask(source: &str) -> String {
    CommentScanner::dependency_mask(source)
}

pub fn analyze(sources: &BTreeMap<String, String>, config: &Config) -> Vec<Finding> {
    let prefers_file_scoped_namespaces = fs::read_to_string(config.root.join(".editorconfig"))
        .ok()
        .is_some_and(|source| FILE_SCOPED_PREFERENCE.is_match(&source));
    let mut findings = Vec::new();
    for (path, source) in sources.iter().filter(|(path, _)| path.ends_with(".cs")) {
        findings.extend(analyze_source(path, source, prefers_file_scoped_namespaces));
    }
    findings
}

struct State<'a> {
    path: &'a str,
    lines: Vec<&'a str>,
    comment_free: Vec<String>,
    structural: Vec<String>,
    findings: Vec<Finding>,
    readonly_http_client_fields: BTreeSet<String>,
    archive_path_variables: BTreeSet<String>,
    validated_archive_path_variables: BTreeSet<String>,
    archive_extraction_wrappers: BTreeSet<String>,
    reported_once: BTreeSet<String>,
    namespace_depth: i32,
    loop_starts: Vec<usize>,
    prefers_file_scoped_namespaces: bool,
    type_aliases: BTreeSet<String>,
}

fn analyze_source(path: &str, source: &str, prefers_file_scoped_namespaces: bool) -> Vec<Finding> {
    let lines = source.split('\n').collect::<Vec<_>>();
    let comment_free_source = without_comments(source);
    let comment_free = comment_free_source
        .split('\n')
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let structural = comment_free
        .iter()
        .map(|line| strip_strings(line))
        .collect::<Vec<_>>();
    let archive_extraction_wrappers = find_archive_extraction_wrappers(&lines);
    let mut state = State {
        path,
        lines,
        comment_free,
        structural,
        findings: Vec::new(),
        readonly_http_client_fields: BTreeSet::new(),
        archive_path_variables: BTreeSet::new(),
        validated_archive_path_variables: BTreeSet::new(),
        archive_extraction_wrappers,
        reported_once: BTreeSet::new(),
        namespace_depth: 0,
        loop_starts: Vec::new(),
        prefers_file_scoped_namespaces,
        type_aliases: lines_for_type_aliases(&comment_free_source),
    };
    for index in 0..state.lines.len() {
        let line = state.line(index);
        let legacy_line = state.legacy_line(index);
        analyze_structure(&mut state, index, &line, &legacy_line);
        analyze_loop(&mut state, index, &line);
        analyze_runtime(&mut state, index, &line, &legacy_line);
        analyze_legacy_apis(&mut state, index, &line, &legacy_line);
        track_archive_paths(&mut state, index, &legacy_line);
        analyze_security(&mut state, index, &line);
    }
    aspnet_lifetimes::analyze(&mut state, source);
    state.findings
}

impl State<'_> {
    fn raw(&self, index: usize) -> &str {
        self.lines[index]
    }

    fn line(&self, index: usize) -> String {
        strip_strings(self.raw(index)).trim().to_owned()
    }

    fn legacy_line(&self, index: usize) -> String {
        self.structural[index].trim().to_owned()
    }

    fn add(&mut self, code: &str, index: usize, message: &str, once_per_file: bool) {
        if once_per_file && !self.reported_once.insert(code.to_owned()) {
            return;
        }
        let metadata = rule_catalog::metadata(code).expect("C# rule metadata must exist");
        self.findings.push(Finding {
            code: code.to_owned(),
            severity: Severity::parse(metadata.default_severity)
                .expect("catalog severity must be valid"),
            path: self.path.to_owned(),
            line: index + 1,
            end_line: index + 1,
            message: message.to_owned(),
            confidence: "medium".to_owned(),
            why: metadata.why.to_owned(),
            suggestion: metadata.suggestion.to_owned(),
            related_files: Vec::new(),
            snippet: String::new(),
            code_flow: Vec::new(),
        });
    }
}

fn csharp_variable_declaration_before<'state>(
    state: &'state State<'_>,
    index: usize,
    target: &str,
) -> Option<(usize, &'state str)> {
    state.structural[..=index]
        .iter()
        .enumerate()
        .rev()
        .find_map(|(line, source)| {
            CSHARP_VARIABLE_DECLARATION
                .captures_iter(source)
                .find(|capture| &capture[2] == target)
                .and_then(|capture| {
                    capture
                        .get(1)
                        .map(|variable_type| (line, variable_type.as_str().trim()))
                })
        })
}

fn next_non_blank<'a>(lines: &'a [&str], start: usize) -> &'a str {
    lines[start..]
        .iter()
        .find(|line| !line.trim().is_empty())
        .copied()
        .unwrap_or("")
}

fn contains_identifier(source: &str, identifier: &str) -> bool {
    source.match_indices(identifier).any(|(offset, _)| {
        !is_identifier_byte(
            offset
                .checked_sub(1)
                .and_then(|i| source.as_bytes().get(i).copied()),
        ) && !is_identifier_byte(source.as_bytes().get(offset + identifier.len()).copied())
    })
}

fn is_identifier_byte(byte: Option<u8>) -> bool {
    byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

static FILE_SCOPED_PREFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*csharp_style_namespace_declarations\s*=\s*file_scoped\b").unwrap()
});

static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*$").unwrap());

static CSHARP_VARIABLE_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b([A-Za-z_][\w.]*(?:\s*<[^;(){}=>\n]+>)?(?:\s*\[\])?)\s+([A-Za-z_]\w*)\s*(?:=|,|\)|;)",
    )
    .unwrap()
});
