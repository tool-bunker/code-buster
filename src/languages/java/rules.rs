mod credentials;
mod exceptions;
mod futures;
mod line_checks;
mod methods;
mod packages;
mod performance;
mod security;
mod syntax;

#[cfg(test)]
mod tests;

use crate::findings::{Finding, Severity};
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;
use credentials::{hardcoded_secrets, weak_crypto};
use exceptions::catch_findings;
use futures::ignored_future_results;
use line_checks::line_findings;
use methods::method_findings;
use packages::package_cycles;
use performance::loop_performance_findings;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(crate) use syntax::java_source_without_comments as java_references;

pub(crate) fn java_structure(source: &str) -> String {
    syntax::mask_quoted_text(&syntax::java_source_without_comments(source))
}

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
    let (resources, parameters) = method_findings(&sources);
    findings.extend(resources);
    findings.extend(loop_performance_findings(&sources));
    findings.extend(parameters);
    findings.extend(weak_crypto(&sources));
    findings.extend(security_findings);
    findings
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

static JAVA_VARIABLE_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b([A-Za-z_$][\w$.]*(?:\s*<[^;(){}=>\n]+>)?(?:\s*\[\])?)\s+([A-Za-z_$][\w$]*)\s*(?:=|,|\)|;|:)",
    )
    .unwrap()
});
