use super::{FunctionBlock, function_blocks};
use crate::dependency_graph::mask_python_strings_and_comments;
use crate::languages::functions::{
    javascript_function_regions, javascript_function_syntax, python_body_lines,
};
use crate::source_analysis_context::SourceAnalysisContext;

pub(super) fn blocks(context: &SourceAnalysisContext<'_>, path: &str) -> Vec<FunctionBlock> {
    match super::super::extension(path).as_str() {
        ".js" | ".jsx" | ".ts" | ".tsx" | ".mjs" | ".cjs" | ".mts" | ".cts" => javascript(
            javascript_function_syntax(&context.sources()[path]),
            ScriptPurpose::Boundaries,
        ),
        ".py" => python(&context.sources()[path]),
        _ if super::super::is_source(path) => function_blocks(context.masked_lines(path), true),
        _ => Vec::new(),
    }
}

fn python(source: &str) -> Vec<FunctionBlock> {
    let masked = mask_python_strings_and_comments(source);
    let lines = masked.lines().collect::<Vec<_>>();
    let mut visible = lines.clone();
    let mut blocks = Vec::new();
    for start in (0..lines.len()).rev() {
        let Some((name, body)) = python_body_lines(&lines, start) else {
            continue;
        };
        let end = body.end;
        if end - start >= super::MIN_LINES {
            blocks.push(FunctionBlock {
                name: name.to_owned(),
                line: start + 1,
                lines: end - start,
                body: visible[body].join("\n"),
            });
        }
        visible[start..end].fill("");
    }
    blocks.reverse();
    blocks
}

enum ScriptPurpose {
    Boundaries,
    Complexity,
}

pub(super) fn script_complexity(source: &str) -> Vec<FunctionBlock> {
    let masked = crate::complexity::script_complexity_source(source);
    javascript(masked, ScriptPurpose::Complexity)
}

fn javascript(masked: String, purpose: ScriptPurpose) -> Vec<FunctionBlock> {
    let regions = javascript_function_regions(&masked);
    let breaks = masked
        .match_indices('\n')
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    let line_at = |offset| breaks.partition_point(|&i| i < offset) + 1;
    let mut visible = masked.into_bytes();
    let mut blocks = Vec::new();
    // Work inside out. Inline callbacks contribute to an operation's
    // external calls but own their decisions for complexity comparisons.
    for region in regions.into_iter().rev() {
        if region.name == "<anonymous>" {
            if matches!(purpose, ScriptPurpose::Complexity) {
                visible[region.start..=region.body.end].fill(b' ');
            }
            continue;
        }
        let line = line_at(region.start);
        let lines = line_at(region.body.end) + 1 - line;
        if (lines >= super::MIN_LINES || matches!(purpose, ScriptPurpose::Complexity))
            && let Ok(body) = std::str::from_utf8(&visible[region.body.clone()])
        {
            blocks.push(FunctionBlock {
                name: region.name,
                line,
                lines,
                body: body.to_owned(),
            });
        }
        visible[region.start..=region.body.end].fill(b' ');
    }
    blocks.reverse();
    blocks
}
