use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::config::Config;
use crate::dependency_graph::python_source_with_markers;
use crate::findings::{Finding, Severity, read_baseline};
use crate::function_sources::visit_javascript_comments;
use crate::languages::rust::rules::rust_comment_ranges;
use crate::options::PreviewOptions;
use crate::rule_catalog;

const UNKNOWN_SUPPRESSION: &str = "unknown-inline-suppression";

pub struct ControlledFindings {
    pub active: Vec<Finding>,
    pub actionable: Vec<Finding>,
    pub actionable_count: usize,
    pub advisory_summary: BTreeMap<String, usize>,
}

impl ControlledFindings {
    fn record(&mut self, finding: Finding, mode: &str, group: &str) {
        match mode {
            "off" => {}
            "count" => {
                *self.advisory_summary.entry(group.to_owned()).or_insert(0) += 1;
                self.active.push(finding.enrich());
            }
            _ => {
                let finding = finding.enrich();
                self.actionable_count += 1;
                self.actionable.push(finding.clone());
                self.active.push(finding);
            }
        }
    }
}

pub fn apply(
    findings: Vec<Finding>,
    options: &PreviewOptions,
    config: &Config,
    sources: &BTreeMap<String, String>,
    taxonomy_group: fn(&str) -> &'static str,
) -> Result<ControlledFindings, String> {
    let baseline = read_baseline(options.baseline.as_deref())?;
    let has_baseline = !baseline.is_empty();
    let mut suppressions = SuppressionIndex::new(sources);
    let mut controlled = ControlledFindings {
        active: Vec::new(),
        actionable: Vec::new(),
        actionable_count: 0,
        advisory_summary: BTreeMap::new(),
    };
    for mut finding in findings {
        if !options.only.is_empty() && finding.code != options.only {
            continue;
        }
        if config.disabled_rules.contains(&finding.code)
            || (has_baseline
                && (baseline.contains(&finding.key()) || baseline.contains(&finding.fingerprint())))
            || suppressions.suppresses(&finding)
        {
            continue;
        }
        if let Some(severity) = config
            .severity_overrides
            .get(&finding.code)
            .and_then(|value| Severity::parse(value))
        {
            finding.severity = severity;
        }
        let group = taxonomy_group(&finding.code);
        let mode = mode_for_code(&finding.code, config, group);
        controlled.record(finding, mode, group);
    }
    Ok(controlled)
}

pub fn detailed(
    controlled: ControlledFindings,
    options: &PreviewOptions,
    taxonomy_group: fn(&str) -> &'static str,
) -> (Vec<Finding>, usize, BTreeMap<String, usize>) {
    let findings = if options.finding_group.is_empty() {
        controlled.active
    } else {
        controlled
            .active
            .into_iter()
            .filter(|finding| taxonomy_group(&finding.code) == options.finding_group)
            .collect()
    };
    (
        findings,
        controlled.actionable_count,
        controlled.advisory_summary,
    )
}

struct SuppressionIndex<'source> {
    sources: &'source BTreeMap<String, String>,
    directives: BTreeMap<&'source str, Vec<SuppressionDirective>>,
}

impl<'source> SuppressionIndex<'source> {
    fn new(sources: &'source BTreeMap<String, String>) -> Self {
        Self {
            sources,
            directives: BTreeMap::new(),
        }
    }

    fn suppresses(&mut self, finding: &Finding) -> bool {
        if finding.code == UNKNOWN_SUPPRESSION {
            return false;
        }
        let Some((path, source)) = self.sources.get_key_value(&finding.path) else {
            return false;
        };
        let directives = self
            .directives
            .entry(path)
            .or_insert_with(|| suppression_directives(path, source));
        directives_suppress(directives, finding)
    }
}

struct SuppressionDirective {
    line: usize,
    file: bool,
    target: String,
}

pub(crate) fn unknown_suppressions(
    sources: &BTreeMap<String, String>,
    config: &Config,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        if SuppressionSyntax::for_path(path).is_none() {
            continue;
        }
        for directive in suppression_directives(path, source) {
            let mut unknown = BTreeSet::new();
            for id in target_ids(&directive.target) {
                if rule_catalog::metadata(id).is_some()
                    || config.pattern_rules.iter().any(|rule| rule.id == id)
                    || !unknown.insert(id)
                {
                    continue;
                }
                findings.push(unknown_suppression(path, directive.line, id));
            }
        }
    }
    findings
}

fn unknown_suppression(path: &str, line: usize, id: &str) -> Finding {
    let mut finding = Finding::structure(
        UNKNOWN_SUPPRESSION,
        path.to_owned(),
        format!("Inline suppression names unknown rule `{id}`"),
        "",
        Vec::new(),
    );
    finding.line = line;
    finding.end_line = line;
    finding.confidence = "high".to_owned();
    finding
}

#[derive(Clone, Copy)]
enum SuppressionSyntax {
    Rust,
    Javascript,
    Python,
}

impl SuppressionSyntax {
    fn for_path(path: &str) -> Option<Self> {
        match path.rsplit_once('.')?.1 {
            "rs" => Some(Self::Rust),
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => Some(Self::Javascript),
            "py" | "pyi" => Some(Self::Python),
            _ => None,
        }
    }
}

fn suppression_directives(path: &str, source: &str) -> Vec<SuppressionDirective> {
    if !source.contains("code-buster-ignore") {
        return Vec::new();
    }
    let mut directives = Vec::new();
    match SuppressionSyntax::for_path(path) {
        Some(SuppressionSyntax::Rust) => {
            let mut visit = slash_suppression_visitor(source, &mut directives);
            rust_comment_ranges(source).for_each(&mut visit);
        }
        Some(SuppressionSyntax::Javascript) => {
            visit_javascript_comments(source, slash_suppression_visitor(source, &mut directives));
        }
        Some(SuppressionSyntax::Python) => {
            let masked = python_source_with_markers(source);
            for (index, (line, mask)) in source.lines().zip(masked.lines()).enumerate() {
                if let Some(start) = mask.find('#') {
                    directives.extend(parse_suppression(&line[start + 1..], index + 1));
                }
            }
        }
        None => directives.extend(
            source
                .lines()
                .enumerate()
                .filter_map(|(index, line)| parse_suppression(&comment_text(line)?, index + 1)),
        ),
    }
    directives
}

fn slash_suppression_visitor<'a>(
    source: &'a str,
    directives: &'a mut Vec<SuppressionDirective>,
) -> impl FnMut(std::ops::Range<usize>) + 'a {
    let mut lines = source.match_indices('\n').peekable();
    let mut line = 1;
    move |range| {
        let Some(comment) = source[range.clone()].get(2..) else {
            return;
        };
        let comment = comment.lines().next().unwrap_or_default();
        if !comment.contains("code-buster-ignore") {
            return;
        }
        while lines.next_if(|(end, _)| *end < range.start).is_some() {
            line += 1;
        }
        directives.extend(parse_suppression(comment, line));
    }
}

fn parse_suppression(comment: &str, line: usize) -> Option<SuppressionDirective> {
    let comment = comment.trim_end();
    let comment = comment.strip_suffix("*/").unwrap_or(comment);
    let comment = comment.trim_start_matches(|character: char| {
        character.is_whitespace() || matches!(character, '/' | '*' | '#' | '-')
    });
    let rest = comment.strip_prefix("code-buster-ignore")?;
    let (file, rest) = rest
        .strip_prefix("-file")
        .map_or((false, rest), |rest| (true, rest));
    if !rest.is_empty() && !rest.starts_with(|c: char| c.is_whitespace() || c == ':') {
        return None;
    }
    let target = rest
        .split_once(':')
        .map_or(rest, |(target, _)| target)
        .trim();
    Some(SuppressionDirective {
        line,
        file,
        target: target.to_owned(),
    })
}

fn directives_suppress(directives: &[SuppressionDirective], finding: &Finding) -> bool {
    directives.iter().any(|directive| {
        (directive.file || directive.line.abs_diff(finding.line) <= 1)
            && (directive.target.is_empty()
                || target_ids(&directive.target).any(|target| target == finding.code))
    })
}

fn target_ids(target: &str) -> impl Iterator<Item = &str> {
    target
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|id| !id.is_empty())
}

fn comment_text(line: &str) -> Option<String> {
    let masked = STRING_LITERAL.replace_all(line, " ");
    let (index, marker) = ["//", "/*", "#", "--"]
        .into_iter()
        .filter_map(|marker| masked.find(marker).map(|index| (index, marker)))
        .min_by_key(|(index, _)| *index)?;
    Some(
        masked[index + marker.len()..]
            .trim_start_matches(|character: char| {
                character.is_whitespace() || matches!(character, '/' | '*' | '#' | '-')
            })
            .to_owned(),
    )
}

static STRING_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"#)
        .expect("finding-control string literal regex must compile")
});

pub(crate) fn mode_for_code<'a>(code: &str, config: &'a Config, group: &str) -> &'a str {
    if let Some(mode) = config.rule_modes.get(code) {
        return mode;
    }
    if config.severity_overrides.contains_key(code) {
        return "report";
    }
    if let Some(mode) = config.group_modes.get(group) {
        return mode;
    }
    // Explicit function limits were actionable before the advisory default.
    if code == "long-function" && !config.function_limit_configured {
        return "count";
    }
    if matches!(
        code,
        "flutter-gesture-semantic-gap"
            | "flutter-listener-without-remove"
            | "py-exception-swallowed"
            | "py-raise-destroys-traceback"
            | "py-resource-not-closed"
            | "py-subprocess-no-timeout"
            | "py-unbounded-retry-loop"
            | "py-unsafe-archive-extract"
            | "java-empty-catch"
            | "shell-ignored-command-failure"
            | "shell-unquoted-expansion"
            | "react-interval-without-cleanup"
            | "spring-transactional-self-invocation"
            | "spring-async-self-invocation"
    ) {
        return "count";
    }
    if code.starts_with("dart-")
        && matches!(group, "correctness" | "reliability")
        && code != "dart-unreachable-statement"
    {
        return "count";
    }
    default_mode(group)
}

fn default_mode(group: &str) -> &'static str {
    match group {
        "core" | "correctness" | "security" | "reliability" | "accessibility" => "report",
        "architecture" | "game-engine" | "domain" | "experimental" => "off",
        _ => "count",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_adjacent_targeted_and_file_suppressions() {
        let source = "// code-buster-ignore complex-function\nvoid large() {}\n\
                      // code-buster-ignore-file dart-print\nvoid other() {}\n";

        assert!(suppressed(source, &finding("complex-function", 2)));
        assert!(suppressed(source, &finding("dart-print", 40)));
        assert!(!suppressed(source, &finding("duplicate-block", 2)));
    }

    #[test]
    fn ignores_directive_text_inside_strings() {
        let source = "const value = '// code-buster-ignore';\nrun();\n";

        assert!(!suppressed(source, &finding("complex-function", 2)));
    }

    #[test]
    fn applies_new_python_rule_groups_and_default_modes() {
        let mut config = Config::defaults(std::path::PathBuf::new());
        for (code, expected_group, expected_mode) in [
            ("py-coroutine-not-awaited", "correctness", "report"),
            ("py-exception-swallowed", "reliability", "count"),
            ("py-resource-not-closed", "reliability", "count"),
            ("py-finally-control-flow", "correctness", "report"),
            ("py-unsafe-archive-extract", "security", "count"),
            ("py-insecure-random-token", "security", "report"),
            ("py-query-in-loop", "performance", "count"),
            ("py-subprocess-no-timeout", "reliability", "count"),
            ("py-unbounded-retry-loop", "reliability", "count"),
            ("py-raise-destroys-traceback", "correctness", "count"),
            ("py-sensitive-data-logging", "security", "report"),
            ("py-test-mocked-target-wrong", "correctness", "report"),
        ] {
            let group = crate::rule_catalog::descriptor(code)
                .expect("new Python rule must be registered")
                .group;
            assert_eq!(group, expected_group, "{code}");
            assert_eq!(mode_for_code(code, &config, group), expected_mode, "{code}");
        }

        config
            .rule_modes
            .insert("py-subprocess-no-timeout".to_owned(), "report".to_owned());
        assert_eq!(
            mode_for_code("py-subprocess-no-timeout", &config, "reliability"),
            "report"
        );
    }

    #[test]
    fn keeps_intent_dependent_advice_out_of_actionable_findings_by_default() {
        let mut config = Config::defaults(std::path::PathBuf::new());
        for code in [
            "java-empty-catch",
            "shell-ignored-command-failure",
            "shell-unquoted-expansion",
            "spring-transactional-self-invocation",
            "spring-async-self-invocation",
        ] {
            let group = crate::rule_catalog::descriptor(code)
                .expect("rule must be registered")
                .group;
            assert_eq!(mode_for_code(code, &config, group), "count", "{code}");
        }

        config
            .rule_modes
            .insert("shell-unquoted-expansion".to_owned(), "report".to_owned());
        assert_eq!(
            mode_for_code("shell-unquoted-expansion", &config, "correctness"),
            "report"
        );
    }

    #[test]
    fn spring_advisory_defaults_preserve_explicit_configuration_precedence() {
        for code in [
            "spring-transactional-self-invocation",
            "spring-async-self-invocation",
        ] {
            let mut config = Config::defaults(std::path::PathBuf::new());
            assert_eq!(mode_for_code(code, &config, "reliability"), "count");
            config
                .group_modes
                .insert("reliability".to_owned(), "off".to_owned());
            assert_eq!(mode_for_code(code, &config, "reliability"), "off");
            config
                .severity_overrides
                .insert(code.to_owned(), "warn".to_owned());
            assert_eq!(mode_for_code(code, &config, "reliability"), "report");
            config
                .rule_modes
                .insert(code.to_owned(), "count".to_owned());
            assert_eq!(mode_for_code(code, &config, "reliability"), "count");
        }
        let config = Config::defaults(std::path::PathBuf::new());
        for code in [
            "spring-async-return-type",
            "spring-scheduled-parameters",
            "spring-async-post-construct",
        ] {
            assert_eq!(mode_for_code(code, &config, "reliability"), "report");
        }
    }

    fn suppressed(source: &str, finding: &Finding) -> bool {
        directives_suppress(&suppression_directives(&finding.path, source), finding)
    }

    fn finding(code: &str, line: usize) -> Finding {
        Finding {
            code: code.to_owned(),
            severity: Severity::Warn,
            path: "lib/main.dart".to_owned(),
            line,
            end_line: line,
            message: String::new(),
            confidence: String::new(),
            why: String::new(),
            suggestion: String::new(),
            related_files: Vec::new(),
            snippet: String::new(),
            code_flow: Vec::new(),
        }
    }
}
