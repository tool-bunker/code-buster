mod async_usage;
mod child_process;
mod expression_arrows;
mod json_parsing;
mod jsx_inner_html;
mod loop_waits;
mod masking;
mod performance;
mod policy;
mod scopes;
mod security;
mod style;
mod syntax;
mod test_harness;

#[cfg(test)]
mod tests;

use crate::findings::{Finding, Severity};
use crate::languages::functions::{
    mask_javascript_strings_and_comments, mask_javascript_strings_and_comments_with_interpolations,
};
use crate::languages::line_at as line_number;
use crate::languages::strip_quoted_literals as strip_literals;
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;
use async_usage::{analyze_async_usage, async_foreach_findings, imported_event_waits};
use child_process::child_process_shell_findings;
use json_parsing::analyze_json_parsing;
pub(crate) use masking::without_comments;
use masking::{source_comments, without_string_literal_text, without_template_literals};
use performance::{PerformanceFacts, analyze_performance, node_fs_constant_imports};
use policy::{
    is_javascript, is_node_command_line, is_tooling_source, is_typescript,
    package_script_entrypoints, style_policies, style_policy_for_path,
};
use regex::Regex;
use scopes::scopes_by_line;
use security::{analyze_execution_sinks, analyze_hardcoded_secret};
use std::collections::BTreeMap;
use std::sync::LazyLock;
use style::{analyze_style, deno_lint_suppressions, eslint_no_console_suppressions};
use syntax::{matching_delimiter, split_top_level};
use test_harness::is_test_harness_source;

pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let script_entrypoints = package_script_entrypoints(context);
    let mut html_helpers = jsx_inner_html::Helpers::index(context.sources());
    let style_policies = style_policies(context);
    let mut findings = Vec::new();
    for (path, source) in context
        .sources()
        .iter()
        .filter(|(path, _)| is_javascript(path))
    {
        let style_policy = style_policy_for_path(path, &style_policies);
        let command_line = script_entrypoints.contains(path);
        findings.extend(node_fs_constant_imports(path, source));
        findings.extend(source_findings(
            path,
            source,
            style_policy,
            command_line,
            &mut html_helpers,
        ));
    }
    coalesce_repeated_findings(findings)
}

fn coalesce_repeated_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut result: Vec<Finding> = Vec::with_capacity(findings.len());
    let mut groups = BTreeMap::<(String, String), usize>::new();
    for finding in findings {
        let Some(group) = repeated_finding_group(&finding) else {
            result.push(finding);
            continue;
        };
        let key = (finding.code.clone(), group);
        if let Some(index) = groups.get(&key).copied() {
            result[index]
                .related_files
                .push(format!("{}:{}", finding.path, finding.line));
            continue;
        }
        groups.insert(key, result.len());
        result.push(finding);
    }
    for finding in result
        .iter_mut()
        .filter(|finding| !finding.related_files.is_empty())
    {
        let count = finding.related_files.len() + 1;
        finding.message = match finding.code.as_str() {
            "js-string-concat-in-loop" => {
                format!("{count} immutable string concatenations occur inside loops")
            }
            "ts-any" => format!("{count} explicit any types used"),
            "ts-console" => format!("{count} console calls left in code"),
            "ts-non-null-assertion" => format!("{count} non-null assertions used"),
            "ts-await-in-loop" => format!("{count} awaits occur inside loops"),
            _ => continue,
        };
    }
    result
}

fn repeated_finding_group(finding: &Finding) -> Option<String> {
    match finding.code.as_str() {
        "ts-console" => Some(console_group_key(&finding.path).to_owned()),
        "js-string-concat-in-loop" | "ts-any" | "ts-await-in-loop" | "ts-non-null-assertion" => {
            Some(finding.path.clone())
        }
        _ => None,
    }
}

fn console_group_key(path: &str) -> &str {
    path.rsplit_once('.')
        .filter(|(_, extension)| {
            matches!(
                *extension,
                "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts"
            )
        })
        .map_or(path, |(stem, _)| stem)
}

#[derive(Clone, Copy, Default)]
struct TypeScriptStylePolicy {
    suppress_explicit_any: bool,
    suppress_non_null_assertion: bool,
    suppress_console: bool,
}

struct SourceLine<'a> {
    path: &'a str,
    raw: &'a str,
    line: &'a str,
    syntax_line: &'a str,
    syntax_source: &'a str,
    runtime_line: &'a str,
    sink_line: &'a str,
    uncommented_line: &'a str,
    code_line: &'a str,
    uncommented_lines: &'a [&'a str],
    code_lines: &'a [&'a str],
    sink_lines: &'a [&'a str],
    index: usize,
    inside_loop: bool,
    iteration_item: Option<&'a str>,
    sequential_loop: bool,
    event_wait: bool,
    sequential_await: bool,
    tooling: bool,
    json: &'a json_parsing::ParseLines,
    command_line: bool,
    typescript: bool,
    inside_async: bool,
}

impl SourceLine<'_> {
    fn add(&self, findings: &mut Vec<Finding>, code: &str, message: &str) {
        findings.push(self.finding(code, message));
    }

    fn finding(&self, code: &str, message: &str) -> Finding {
        finding(
            code,
            self.path,
            self.index + 1,
            self.index + 1,
            message,
            "medium",
        )
    }
}

fn source_findings(
    path: &str,
    source: &str,
    style_policy: TypeScriptStylePolicy,
    package_script_entrypoint: bool,
    html_helpers: &mut jsx_inner_html::Helpers<'_>,
) -> Vec<Finding> {
    let text = SourceText::new(path, source, package_script_entrypoint);
    let syntax_lines = text.syntax.split('\n').collect::<Vec<_>>();
    let scopes = scopes_by_line(&syntax_lines);
    let performance =
        PerformanceFacts::from_source(source, &text.uncommented, &text.syntax, &scopes.inside_loop);
    let mut findings = Vec::new();
    jsx_inner_html::analyze(
        path,
        &text.uncommented,
        &text.sink,
        html_helpers,
        &mut findings,
    );
    findings.extend(async_foreach_findings(path, &text.sink));
    findings.extend(child_process_shell_findings(path, &text.uncommented));
    performance.collect_source_findings(
        path,
        &text.sink,
        &text.uncommented,
        &scopes.inside_loop,
        &mut findings,
    );
    text.analyze_lines(
        &syntax_lines,
        &scopes,
        &performance,
        style_policy,
        &mut findings,
    );
    findings
}

struct SourceText<'a> {
    path: &'a str,
    raw: &'a str,
    uncommented: String,
    sink: String,
    syntax: String,
    tooling: bool,
    command_line: bool,
    typescript: bool,
}

impl<'a> SourceText<'a> {
    fn new(path: &'a str, raw: &'a str, package_script_entrypoint: bool) -> Self {
        let uncommented = without_comments(raw);
        Self {
            path,
            raw,
            sink: without_string_literal_text(&uncommented),
            syntax: mask_javascript_strings_and_comments(raw),
            uncommented,
            tooling: is_tooling_source(path),
            command_line: package_script_entrypoint || is_node_command_line(raw),
            typescript: is_typescript(path),
        }
    }

    fn line_policies(
        &self,
        syntax_lines: &[&str],
        base: TypeScriptStylePolicy,
    ) -> Vec<TypeScriptStylePolicy> {
        let comments = source_comments(self.raw, &self.uncommented);
        let lines = comments.split('\n').collect::<Vec<_>>();
        let console = eslint_no_console_suppressions(&comments, &lines);
        let mut policies = deno_lint_suppressions(&lines, syntax_lines);
        for (policy, suppress_console) in policies.iter_mut().zip(console) {
            policy.merge(base);
            policy.suppress_console |= suppress_console;
        }
        policies
    }

    fn analyze_lines(
        &self,
        syntax_lines: &[&str],
        scopes: &scopes::LineScopes<'_>,
        performance: &PerformanceFacts,
        style_policy: TypeScriptStylePolicy,
        findings: &mut Vec<Finding>,
    ) {
        let uncommented_lines = self.uncommented.split('\n').collect::<Vec<_>>();
        let code = without_template_literals(&self.uncommented);
        let code_lines = code.split('\n').collect::<Vec<_>>();
        let sink_lines = self.sink.split('\n').collect::<Vec<_>>();
        let format_selector = self.typescript
            && self.raw.contains("Format")
            && self.raw.contains("token")
            && security::format_selector(&sink_lines);
        // Type assertions can execute inside template expressions. Keep their
        // positions without exposing template prose or changing loop scope.
        let interpolated = (self.typescript && self.raw.contains("${"))
            .then(|| mask_javascript_strings_and_comments_with_interpolations(self.raw));
        let type_lines = interpolated
            .as_ref()
            .map(|code| code.split('\n').collect::<Vec<_>>());
        let type_lines = type_lines.as_deref().unwrap_or(syntax_lines);
        let runtime = mask_javascript_strings_and_comments(&self.sink);
        let runtime_lines = runtime.split('\n').collect::<Vec<_>>();
        let policies = self.line_policies(syntax_lines, style_policy);
        let event_waits = imported_event_waits(&self.uncommented, &self.syntax);
        let sequential_awaits = loop_waits::sequential_await_lines(self.raw, &self.syntax);
        let json = json_parsing::parse_lines(
            &runtime,
            &runtime_lines,
            !self.tooling && !is_test_harness_source(self.path, &self.uncommented, &self.syntax),
            &self.uncommented,
            &self.syntax,
        );
        for (index, raw) in self.raw.split('\n').enumerate() {
            let stripped_code = strip_literals(code_lines[index]);
            let stripped_sink = strip_literals(sink_lines[index]);
            let line = SourceLine {
                path: self.path,
                raw,
                line: stripped_code.trim(),
                syntax_line: syntax_lines[index].trim(),
                syntax_source: &self.syntax,
                runtime_line: runtime_lines[index].trim(),
                sink_line: stripped_sink.trim(),
                uncommented_line: uncommented_lines[index],
                code_line: code_lines[index],
                uncommented_lines: &uncommented_lines,
                code_lines: &code_lines,
                sink_lines: &sink_lines,
                index,
                inside_loop: scopes.inside_loop[index],
                iteration_item: scopes.iteration_item[index],
                sequential_loop: scopes.sequential_loop[index],
                event_wait: is_event_wait(syntax_lines[index], &event_waits),
                sequential_await: sequential_awaits.contains(&index),
                inside_async: scopes.inside_async[index],
                tooling: self.tooling,
                json: &json,
                command_line: self.command_line,
                typescript: self.typescript,
            };
            analyze_style(&line, type_lines, policies[index], findings);
            analyze_execution_sinks(&line, findings);
            analyze_async_usage(&line, findings);
            analyze_hardcoded_secret(&line, format_selector, findings);
            analyze_json_parsing(&line, findings);
            analyze_performance(&line, performance, findings);
        }
    }
}

fn is_event_wait(line: &str, imports: &BTreeMap<String, std::ops::Range<usize>>) -> bool {
    line.trim()
        .strip_prefix("await ")
        .and_then(|expression| CALL_EXPRESSION.captures(expression))
        .is_some_and(|call| {
            call.get(0).is_some_and(|whole| whole.start() == 0)
                && call.get(2).is_none()
                && imports.contains_key(&call[1])
        })
}

fn finding(
    code: &str,
    path: &str,
    line: usize,
    end_line: usize,
    message: &str,
    confidence: &str,
) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("TypeScript rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: path.to_owned(),
        line,
        end_line,
        message: message.to_owned(),
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static JAVASCRIPT_IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_$][\w$]*$").unwrap());

static CALL_EXPRESSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_$][\w$]*)(?:\s*\.\s*([A-Za-z_$][\w$]*))?\s*\(").unwrap()
});

static NEW_FUNCTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bnew\s+Function\s*\(").unwrap());

static AS_ALIAS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+as\s+").unwrap());

static JAVASCRIPT_IDENTIFIERS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z_$][\w$]*").unwrap());

static JAVASCRIPT_IDENTIFIER_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_$][\w$]*").unwrap());
