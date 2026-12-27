mod control_flow;
mod language_checks;
mod loop_closure_capture;
mod mock_targets;
mod performance;
mod policy;
mod resource_transfer;
mod return_closed_resource;
mod runtime;
mod scan;
mod security;
mod statement_scopes;
mod style;
mod syntax;

#[cfg(test)]
mod tests;

use crate::findings::{Finding, Severity};
#[cfg(test)]
use crate::function_sources;
use crate::function_sources::FunctionSource;
use crate::object_soup_rules;
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;
use control_flow::analyze_structured_python_rules;
use language_checks::{analyze_language_constructs, monkey_patch_replacements};
use mock_targets::{
    ImportedPythonSymbol, PythonMockTargets, analyze_mock_targets, collect_python_mock_facts,
};
use performance::analyze_performance;
use policy::{PythonProjectPolicy, is_test_path, python_project_policy};
use rayon::prelude::*;
use regex::Regex;
use runtime::analyze_runtime;
use security::analyze_security;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;
use style::analyze_style;

#[cfg(test)]
pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let functions = function_sources::extract(context.sources());
    analyze_with_functions(context, &functions, None)
}

pub fn analyze_with_functions(
    context: &SourceAnalysisContext<'_>,
    functions: &[FunctionSource],
    selected_rule: Option<&str>,
) -> Vec<Finding> {
    let mut policy = python_project_policy(context);
    if let Some(selected) = selected_rule {
        policy.disabled.extend(
            rule_catalog::RULE_METADATA
                .iter()
                .filter(|rule| rule.packs.contains(&"python") && rule.id != selected)
                .map(|rule| rule.id),
        );
    }
    let sources = context
        .sources()
        .iter()
        .filter(|(path, _)| path.ends_with(".py"))
        .collect::<Vec<_>>();
    policy.collect_mock_facts = !policy.disabled.contains("py-test-mocked-target-wrong")
        && sources.iter().any(|(path, _)| is_test_path(path));
    let mut findings = if policy.disabled.contains("py-object-soup")
        && policy.disabled.contains("py-repeated-dictionary-shape")
    {
        Vec::new()
    } else {
        object_soup_rules::python(functions)
    };
    // Indexed collection preserves source order independently of worker scheduling.
    // Only per-file state runs concurrently; repository-wide matching stays below.
    let results = if sources.len() > 1 {
        sources
            .par_iter()
            .map(|(path, source)| analyze_source(path, source, &policy))
            .collect::<Vec<_>>()
    } else {
        sources
            .iter()
            .map(|(path, source)| analyze_source(path, source, &policy))
            .collect()
    };
    let mut imported_symbols = Vec::new();
    let mut mock_targets = Vec::new();
    for result in results {
        findings.extend(result.findings);
        imported_symbols.extend(result.imported_symbols);
        mock_targets.extend(result.mock_targets);
    }
    analyze_mock_targets(
        &mock_targets,
        &imported_symbols,
        &policy.disabled,
        &mut findings,
    );
    findings
}

#[derive(Default)]
struct PythonFileAnalysis {
    findings: Vec<Finding>,
    imported_symbols: Vec<ImportedPythonSymbol>,
    mock_targets: Option<PythonMockTargets>,
}

fn analyze_source(path: &str, source: &str, policy: &PythonProjectPolicy) -> PythonFileAnalysis {
    let mut analysis = PythonFileAnalysis::default();
    let findings = &mut analysis.findings;
    let lines = source.split('\n').collect::<Vec<_>>();
    let monkey_patch_replacements = if policy.disabled.contains("py-function-naming") {
        BTreeSet::new()
    } else {
        monkey_patch_replacements(&lines)
    };
    let mut state = PythonScanState::default();
    let mut sanitized = Vec::with_capacity(lines.len());
    let mut expression_continuations = Vec::with_capacity(lines.len());
    let mut declarations = Vec::new();
    let mut mock_code = policy
        .collect_mock_facts
        .then(|| String::with_capacity(source.len()));

    for (index, raw) in lines.iter().enumerate() {
        let current = state.scan(index, raw);
        state.update_performance_facts(&current);
        analyze_style(path, &current, &policy.disabled, findings);
        analyze_language_constructs(
            path,
            &PythonSourceLines {
                raw: &lines,
                sanitized: &sanitized,
            },
            &current,
            &monkey_patch_replacements,
            &policy.disabled,
            &mut state,
            findings,
        );
        analyze_security(path, &lines, &sanitized, &current, policy, findings);
        analyze_runtime(
            path,
            &lines,
            &current,
            &policy.disabled,
            &mut state,
            findings,
        );
        analyze_performance(
            path,
            &lines,
            &mut state,
            &current,
            &policy.disabled,
            findings,
        );
        state.finish(&current);
        if let Some(name) = &current.function_name {
            declarations.push((index, name.clone()));
        }
        if let Some(code) = &mut mock_code {
            code.push_str(&current.code);
            code.push('\n');
        }
        expression_continuations.push(current.in_expression_continuation);
        sanitized.push(current.stripped);
    }
    analyze_structured_python_rules(
        path,
        &lines,
        &sanitized,
        &expression_continuations,
        &declarations,
        &policy.disabled,
        findings,
    );
    if let Some(code) = mock_code {
        collect_python_mock_facts(path, &code, &sanitized, &mut analysis);
    }
    analysis
}

struct PythonSourceLines<'a> {
    raw: &'a [&'a str],
    sanitized: &'a [String],
}

#[derive(Default)]
struct PythonScanState {
    saw_code: bool,
    import_continuation_depth: isize,
    expression_depth: isize,
    expression_start: Option<usize>,
    type_checking_indent: Option<usize>,
    function_scopes: Vec<(usize, bool)>,
    loop_indents: Vec<usize>,
    loop_suspension_indents: Vec<usize>,
    list_variables: BTreeSet<String>,
    immutable_sequence_variables: BTreeSet<String>,
    numpy_aliases: BTreeSet<String>,
    string_variables: BTreeMap<String, usize>,
    logging_bindings: BTreeMap<String, (usize, bool)>,
    sequence_variable_indents: BTreeMap<String, usize>,
    variable_assignment_indents: BTreeMap<String, usize>,
    continued_string_quote: Option<char>,
    triple_quoted_string_delimiter: Option<String>,
    runtime_assert_reported: bool,
    subprocess_timeout_reported: bool,
    eager_logging_reported: bool,
    broad_exception_reported: bool,
    function_capture_locations: Option<regex::CaptureLocations>,
    assignment_capture_locations: Option<regex::CaptureLocations>,
}

struct PythonLine<'a> {
    index: usize,
    raw: &'a str,
    code: Cow<'a, str>,
    stripped: String,
    comment: &'a str,
    indent: usize,
    in_import_continuation: bool,
    in_expression_continuation: bool,
    expression_start: Option<usize>,
    in_type_checking_block: bool,
    in_async_function: bool,
    in_loop: bool,
    saw_code: bool,
    function_name: Option<Range<usize>>,
}

impl PythonLine<'_> {
    fn line(&self) -> &str {
        self.stripped.trim()
    }

    fn function_name(&self) -> Option<&str> {
        self.function_name
            .as_ref()
            .map(|range| &self.line()[range.clone()])
    }

    fn number(&self) -> usize {
        self.index + 1
    }
}

fn add_finding(
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
    path: &str,
    id: &'static str,
    line: usize,
    message: &'static str,
) {
    if !disabled.contains(id) {
        findings.push(finding(id, path, line, message));
    }
}

fn finding(code: &str, path: &str, line: usize, message: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Python rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: line,
        message: message.to_owned(),
        confidence: "medium".to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static PYTHON_SIMPLE_ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*([A-Za-z_]\w*)\s*=").unwrap());

static PYTHON_NUMPY_GROW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\.(?:append|concatenate|vstack|hstack)\s*\(",
    )
    .unwrap()
});

static COMPOUND_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:if|for|while|try|except|finally)\b").unwrap());

static FUNCTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_]\w*)").unwrap());

static PYTHON_IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*\b").unwrap());

static QUOTED_STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`"#).unwrap()
});
