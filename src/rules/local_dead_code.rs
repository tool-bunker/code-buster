mod branches;
mod flow;
mod members;
mod methods;
mod native;
mod private;
mod simplify;

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::findings::{Finding, Severity};
use crate::function_sources::{
    FunctionSource, mask_javascript_strings_and_comments_with_interpolations,
};
use crate::source_analysis_context::SourceAnalysisContext;
use crate::trivial_wrappers::source_language;

pub(crate) fn analyze(
    context: &SourceAnalysisContext<'_>,
    functions: &[FunctionSource],
    only: Option<&str>,
) -> Vec<Finding> {
    let included = native::included_files(context, functions, only);
    let clean = reusable_files(context, &included);
    let by_path = private_declarations(context, functions, only);
    let mut findings = native::unused(context, functions, only, &included, &clean);
    for (path, source) in context.sources() {
        if clean.contains(path) {
            continue;
        }
        let declarations = by_path.get(path.as_str());
        let checks = Checks::for_source(path, source, only);
        if declarations.is_none() && checks == Checks::default() {
            continue;
        }
        let Some(masked) = masked_source(context, path, source) else {
            continue;
        };
        if let Some(declarations) = declarations {
            members::check(path, source, &masked, declarations, only, &mut findings);
        }
        if checks.methods {
            methods::check(path, source, &masked, &mut findings);
        }
        if checks.flow_needed() {
            flow::check(path, source, &masked, &checks, only, &mut findings);
        }
        if checks.branches {
            branches::check(path, &masked, &mut findings);
        }
    }
    clean.save(findings.iter().map(|finding| finding.path.as_str()));
    findings
}

fn reusable_files<'a>(
    context: &'a SourceAnalysisContext<'_>,
    included: &std::collections::BTreeSet<String>,
) -> crate::analysis_cache::CleanFiles<'a> {
    // Rust test references depend on raw text. Includes, C-family headers
    // and Go package references can change without an edit to this file.
    crate::analysis_cache::CleanFiles::load(
        context.file_cache.as_ref(),
        "local-dead-code",
        context
            .raw_sources()
            .iter()
            .filter(|(path, _)| {
                !included.contains(*path)
                    && !crate::function_sources::extraction_depends_on_project(path)
                    && !path.ends_with(".go")
            })
            .map(|(path, source)| (path.as_str(), source.as_str(), false)),
    )
}

fn masked_source<'a>(
    context: &'a SourceAnalysisContext<'_>,
    path: &str,
    source: &str,
) -> Option<Cow<'a, str>> {
    Some(match source_language(path) {
        Some("javascript" | "typescript") => Cow::Owned(
            mask_javascript_strings_and_comments_with_interpolations(source),
        ),
        Some("cpp") => Cow::Owned(cpp_mask(source)),
        Some("csharp") => Cow::Owned(crate::csharp_rules::code_mask(source)),
        Some("dart") => Cow::Owned(
            crate::languages::dart::comments::mask_comments(context.masked_lines(path)).join("\n"),
        ),
        Some("python") => Cow::Owned(crate::dependency_graph::mask_python_strings_and_comments(
            source,
        )),
        Some("java") => Cow::Owned(crate::java_rules::java_structure(source)),
        Some("go") => Cow::Owned(crate::go_rules::go_structure(source)),
        Some("rust") => Cow::Borrowed(&context.rust_facts(path).0),
        _ => return None,
    })
}

fn private_declarations<'a>(
    context: &SourceAnalysisContext<'_>,
    functions: &'a [FunctionSource],
    only: Option<&str>,
) -> BTreeMap<&'a str, Vec<&'a FunctionSource>> {
    if only.is_some_and(|id| !matches!(id, "unused-private-function" | "unused-private-method")) {
        return BTreeMap::new();
    }
    let mut by_path = BTreeMap::<_, Vec<_>>::new();
    for function in functions {
        if (only != Some("unused-private-method") && private::supported(&function.path))
            || members::candidate(function, only)
        {
            by_path
                .entry(function.path.as_str())
                .or_default()
                .push(function);
        }
    }
    by_path.retain(|path, _| members::has_local_headers(context, path));
    by_path
}

fn cpp_mask(source: &str) -> String {
    let code = crate::cpp_rules::mask_cpp_source_non_code(source);
    if !code.contains('#') {
        return code;
    }
    let lines = code.split('\n').collect::<Vec<_>>();
    let mut active = crate::generic_rules::mask_inactive_preprocessor_branches(&lines);
    for (line, original) in active.iter_mut().zip(lines) {
        if line.is_empty() {
            // Keep a statement boundary between alternative compilation branches.
            if original.trim_start().starts_with('#') {
                line.push('#');
            }
            line.extend(std::iter::repeat_n(' ', original.len() - line.len()));
        }
    }
    active.join("\n")
}

fn branch_candidate(source: &str) -> bool {
    source.contains("if")
        && (source.contains("false")
            || source.contains("False")
            || (source.contains("else") && (source.contains("true") || source.contains("True"))))
}

fn finding(code: &str, path: &str, line: usize, end_line: usize, message: String) -> Finding {
    let metadata = crate::rule_catalog::metadata(code).expect("local dead code rule metadata");
    Finding {
        code: code.to_owned(),
        severity: Severity::Info,
        path: path.to_owned(),
        line,
        end_line,
        message,
        confidence: "medium".to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

#[derive(Default, PartialEq)]
struct Checks {
    branches: bool,
    methods: bool,
    returns: bool,
    identical: bool,
    simplify: bool,
}

impl Checks {
    fn flow_needed(&self) -> bool {
        self.returns || self.identical || self.simplify
    }

    fn for_source(path: &str, source: &str, only: Option<&str>) -> Self {
        let enabled = |id| only.is_none_or(|rule| rule == id);
        let language = source_language(path);
        if path.ends_with(".c")
            || !matches!(
                language,
                Some(
                    "javascript"
                        | "typescript"
                        | "python"
                        | "rust"
                        | "go"
                        | "java"
                        | "csharp"
                        | "dart"
                        | "cpp"
                )
            )
        {
            return Self::default();
        }
        let script = matches!(language, Some("javascript" | "typescript"));
        Self {
            branches: enabled("unreachable-branch") && branch_candidate(source),
            methods: script && enabled("unused-private-method") && methods::candidate(source),
            returns: language != Some("dart")
                && enabled("unreachable-statement")
                && source.contains("return"),
            simplify: simplify::candidate(source, only),
            identical: enabled("identical-branches") && source.contains("else"),
        }
    }
}
