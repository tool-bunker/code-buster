mod model_output;
mod prompt_injection;
mod untrusted_prompt;

#[cfg(test)]
mod tests;

use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{CodeFlowStep, Finding, Severity};
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;

use model_output::model_output_executions;
use prompt_injection::prompt_injection_instructions;
use untrusted_prompt::untrusted_prompt_constructions;

pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let clean = crate::analysis_cache::CleanFiles::for_sources(context, "ai-security");
    let candidates = context
        .sources()
        .iter()
        .filter(|(path, source)| !clean.contains(path) && AI_CONTEXT.is_match(source))
        .map(|(path, source)| (path.as_str(), source.as_str()))
        .collect::<Vec<_>>();
    let mut findings = prompt_injection_instructions(&candidates);
    findings.extend(untrusted_prompt_constructions(&candidates));
    findings.extend(model_output_executions(&candidates));
    clean.save(findings.iter().map(|finding| finding.path.as_str()));
    // A provider edit can change the result for a locally clean caller.
    model_output::imports::extend(context.sources(), &mut findings);
    findings
}

fn execution_source<'a>(path: &str, source: &'a str) -> std::borrow::Cow<'a, str> {
    use std::borrow::Cow;
    match crate::trivial_wrappers::source_language(path) {
        Some("python") => Cow::Owned(crate::languages::python::executable_source(source)),
        Some("javascript" | "typescript") => Cow::Owned(
            crate::function_sources::mask_javascript_strings_and_comments_with_interpolations(
                source,
            ),
        ),
        Some("java") => Cow::Owned(crate::java_rules::java_structure(source)),
        Some("dart") => {
            let masked = crate::generic_rules::mask_generic_rule_strings(source, path);
            Cow::Owned(
                crate::languages::dart::comments::masked_lines_with_interpolations(source, &masked)
                    .join("\n"),
            )
        }
        _ => Cow::Borrowed(source),
    }
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with('#')
}

fn finding(
    code: &str,
    path: &str,
    line: usize,
    message: String,
    confidence: &str,
    snippet: String,
    code_flow: Vec<CodeFlowStep>,
) -> Finding {
    let end_line = code_flow.last().map_or(line, |step| step.line);
    let metadata = rule_catalog::metadata(code).expect("AI security metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("AI security severity must be valid"),
        path: path.to_owned(),
        line,
        end_line,
        message,
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet,
        code_flow,
    }
}

static AI_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^A-Za-z0-9])(?:openai|anthropic|claude|gemini|generativeai|langchain|semantic.?kernel|chatcompletion|chat.?completion|systemprompt|system_prompt|llm|language.?model)(?:$|[^A-Za-z0-9])").unwrap()
});
