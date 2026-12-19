use super::scan::{is_python_function_header, is_python_loop_header};
use super::syntax::{
    continued_call, indented_block_end, inline_suite, leading_indent, mask_strings,
    parenthesized_body, suffix_after_matching_delimiter,
};
use super::{add_finding, loop_closure_capture, return_closed_resource};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::LazyLock;

pub(super) fn analyze_structured_python_rules(
    path: &str,
    lines: &[&str],
    sanitized: &[String],
    expression_continuations: &[bool],
    declarations: &[(usize, Range<usize>)],
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    report_unawaited_coroutines(
        path,
        sanitized,
        expression_continuations,
        declarations,
        disabled,
        findings,
    );
    let scopes = std::cell::LazyCell::new(|| {
        return_closed_resource::ScopeIndex::new(
            lines,
            sanitized,
            expression_continuations,
            declarations,
        )
    });
    report_unclosed_resources(path, lines, sanitized, disabled, findings, || &scopes);
    if !declarations.is_empty() {
        let closed_resource = return_closed_resource::is_candidate(sanitized, disabled);
        let loop_capture =
            loop_closure_capture::is_candidate(sanitized, declarations.len(), disabled);
        if closed_resource {
            return_closed_resource::report(path, &scopes, findings);
        }
        if loop_capture {
            loop_closure_capture::report(path, lines, expression_continuations, &scopes, findings);
        }
    }
    report_finally_control_flow(path, lines, sanitized, disabled, findings);
    report_unbounded_retry_loops(path, lines, sanitized, disabled, findings);
    report_destroyed_tracebacks(path, lines, sanitized, disabled, findings);
}

fn report_unawaited_coroutines(
    path: &str,
    sanitized: &[String],
    expression_continuations: &[bool],
    declarations: &[(usize, Range<usize>)],
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-coroutine-not-awaited") {
        return;
    }
    let mut async_functions = declarations
        .iter()
        .filter(|(index, _)| ASYNC_FUNCTION.is_match(sanitized[*index].trim()))
        .map(|(index, name)| &sanitized[*index].trim()[name.clone()])
        .collect::<BTreeSet<_>>();
    for (index, name) in declarations {
        let line = sanitized[*index].trim();
        if line.starts_with("def ") {
            async_functions.remove(&line[name.clone()]);
        }
    }
    if async_functions.is_empty() {
        return;
    }
    for (index, line) in sanitized.iter().enumerate() {
        if expression_continuations[index] {
            continue;
        }
        let Some(captures) = DIRECT_CALL_STATEMENT.captures(line.trim()) else {
            continue;
        };
        if async_functions.contains(&captures[1]) {
            add_finding(
                disabled,
                findings,
                path,
                "py-coroutine-not-awaited",
                index + 1,
                "coroutine call is neither awaited, returned, nor scheduled",
            );
        }
    }
}

fn report_unclosed_resources<'a>(
    path: &str,
    lines: &[&str],
    sanitized: &[String],
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
    scopes: impl Fn() -> &'a return_closed_resource::ScopeIndex<'a> + Copy,
) {
    if disabled.contains("py-resource-not-closed") {
        return;
    }
    for (index, line) in sanitized.iter().enumerate() {
        let Some(captures) = RESOURCE_ASSIGNMENT.captures(line) else {
            continue;
        };
        let variable = &captures[1];
        let constructor = &captures[2];
        if constructor == "Session" && !imports_closeable_session(sanitized) {
            continue;
        }
        let constructor_open = captures.get(0).unwrap().end() - 1;
        if resource_constructor_is_chained(lines, index, constructor_open) {
            continue;
        }
        let indent = leading_indent(lines[index]);
        let Some(end) = enclosing_function_end(lines, sanitized, index, indent) else {
            continue;
        };
        let function_lines = &sanitized[index + 1..end];
        if resource_is_released_or_transferred(function_lines, variable)
            || invokes_close_alias(function_lines, variable)
            || resource_owner_is_closed(function_lines, constructor)
            || super::resource_transfer::stored_by_helper(function_lines, scopes, index, variable)
        {
            continue;
        }
        add_finding(
            disabled,
            findings,
            path,
            "py-resource-not-closed",
            index + 1,
            "locally created resource has no visible close or ownership transfer",
        );
    }
}

fn imports_closeable_session(lines: &[String]) -> bool {
    lines
        .iter()
        .any(|line| CLOSEABLE_SESSION_IMPORT.is_match(line))
}

fn resource_constructor_is_chained(lines: &[&str], index: usize, open: usize) -> bool {
    let call = continued_call(lines, index);
    suffix_after_matching_parenthesis(&call, open)
        .is_some_and(|suffix| suffix.trim_start().starts_with('.'))
}

fn suffix_after_matching_parenthesis(source: &str, open: usize) -> Option<&str> {
    let masked = mask_strings(source);
    let mut depth = 0;
    for (relative, character) in masked[open..].char_indices() {
        match character {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return source.get(open + relative + 1..);
                }
            }
            _ => {}
        }
    }
    None
}

fn enclosing_function_end(
    lines: &[&str],
    sanitized: &[String],
    index: usize,
    indent: usize,
) -> Option<usize> {
    let (function_index, function_indent) = (0..index).rev().find_map(|candidate| {
        let candidate_line = sanitized[candidate].trim();
        let candidate_indent = leading_indent(lines[candidate]);
        (candidate_indent < indent && is_python_function_header(candidate_line))
            .then_some((candidate, candidate_indent))
    })?;
    let end = sanitized
        .iter()
        .enumerate()
        .skip(function_index + 1)
        .find(|(candidate, line)| {
            !line.trim().is_empty() && leading_indent(lines[*candidate]) <= function_indent
        })
        .map_or(sanitized.len(), |(candidate, _)| candidate);
    (index < end).then_some(end)
}

fn resource_is_released_or_transferred(lines: &[String], variable: &str) -> bool {
    let contained_markers = [
        format!("{variable}.close("),
        format!("closing({variable})"),
        format!(".append({variable})"),
        format!(".add({variable})"),
    ];
    let exact_markers = [format!("return {variable}"), format!("yield {variable}")];
    let prefix_markers = [
        format!("with {variable}"),
        format!("async with {variable}"),
        format!("return {variable},"),
        format!("yield {variable},"),
    ];

    lines.iter().any(|line| {
        let line = line.trim();
        contained_markers
            .iter()
            .any(|marker| line.contains(marker.as_str()))
            || exact_markers.iter().any(|marker| line == marker)
            || prefix_markers.iter().any(|marker| line.starts_with(marker))
            || transfers_to_attribute(line, variable)
    })
}

fn invokes_close_alias(lines: &[String], variable: &str) -> bool {
    let close = format!("{variable}.close");
    let mut aliases = BTreeSet::new();
    for line in lines {
        let trimmed = line.trim();
        if is_python_function_header(trimmed) || trimmed.starts_with("class ") {
            return false;
        }
        if let Some(assignment) = super::PYTHON_SIMPLE_ASSIGNMENT.captures(trimmed) {
            let (prefix, [name]) = assignment.extract();
            let value = trimmed[prefix.len()..].trim();
            if value == close {
                aliases.insert(name);
            } else if !value.starts_with('=') {
                aliases.remove(name);
            }
        } else if let Some(call) = DIRECT_CALL_STATEMENT.captures(trimmed)
            && aliases.contains(&call[1])
        {
            return true;
        }
    }
    false
}

fn resource_owner_is_closed(lines: &[String], constructor: &str) -> bool {
    constructor.strip_suffix(".cursor").is_some_and(|owner| {
        let close_call = format!("{owner}.close(");
        lines.iter().any(|line| line.contains(&close_call))
    })
}

fn transfers_to_attribute(line: &str, variable: &str) -> bool {
    let Some((target, value)) = line.split_once('=') else {
        return false;
    };
    target.trim().contains('.') && value.trim() == variable
}

fn report_finally_control_flow(
    path: &str,
    lines: &[&str],
    sanitized: &[String],
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-finally-control-flow") {
        return;
    }
    for index in 0..sanitized.len() {
        if let Some(line) = finally_control_flow_line(lines, sanitized, index) {
            add_finally_control_flow_finding(path, line, disabled, findings);
        }
    }
}

fn finally_control_flow_line(lines: &[&str], sanitized: &[String], index: usize) -> Option<usize> {
    let header = sanitized[index].trim();
    if !header.starts_with("finally:") {
        return None;
    }
    if inline_suite(header).is_some_and(is_finally_control_flow) {
        return Some(index + 1);
    }
    let header_indent = leading_indent(lines[index]);
    let end = indented_block_end(lines, sanitized, index, header_indent);
    let mut state = FinallySuiteState::default();
    sanitized
        .iter()
        .enumerate()
        .take(end)
        .skip(index + 1)
        .find_map(|(candidate, line)| {
            state
                .suppresses_exception(line.trim(), leading_indent(lines[candidate]))
                .then_some(candidate + 1)
        })
}

#[derive(Default)]
struct FinallySuiteState {
    nested_definition_indent: Option<usize>,
    nested_loop_indents: Vec<usize>,
}

impl FinallySuiteState {
    fn suppresses_exception(&mut self, line: &str, indent: usize) -> bool {
        if line.is_empty() {
            return false;
        }
        if self
            .nested_definition_indent
            .is_some_and(|nested| indent <= nested)
        {
            self.nested_definition_indent = None;
        }
        if self.nested_definition_indent.is_some() {
            return false;
        }
        if is_python_function_header(line) || line.starts_with("class ") {
            self.nested_definition_indent = Some(indent);
            return false;
        }
        while self
            .nested_loop_indents
            .last()
            .is_some_and(|loop_indent| indent <= *loop_indent)
        {
            self.nested_loop_indents.pop();
        }
        let keyword = line.split_whitespace().next();
        let suppresses = keyword == Some("return")
            || (matches!(keyword, Some("break" | "continue"))
                && self.nested_loop_indents.is_empty());
        if is_python_loop_header(line) {
            self.nested_loop_indents.push(indent);
        }
        suppresses
    }
}

fn add_finally_control_flow_finding(
    path: &str,
    line: usize,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    add_finding(
        disabled,
        findings,
        path,
        "py-finally-control-flow",
        line,
        "control flow in finally can suppress an active exception",
    );
}

fn is_finally_control_flow(line: &str) -> bool {
    matches!(
        line.split_whitespace().next(),
        Some("return" | "break" | "continue")
    )
}

fn report_unbounded_retry_loops(
    path: &str,
    lines: &[&str],
    sanitized: &[String],
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    for (index, line) in sanitized.iter().enumerate() {
        if !matches!(line.trim(), "while True:" | "while 1:") {
            continue;
        }
        let indent = leading_indent(lines[index]);
        let end = indented_block_end(lines, sanitized, index, indent);
        let body = &sanitized[index + 1..end];
        let has_try = body.iter().any(|line| line.trim() == "try:");
        let retries_without_exit =
            exception_handler_retries_without_exit(lines, sanitized, index + 1, end);
        if has_try
            && retries_without_exit
            && !retry_loop_has_guarded_exit(lines, sanitized, index + 1, end)
        {
            add_finding(
                disabled,
                findings,
                path,
                "py-unbounded-retry-loop",
                index + 1,
                "retry handler can repeat without a visible attempt limit, deadline, or cancellation guard",
            );
        }
    }
}

fn retry_loop_has_guarded_exit(
    lines: &[&str],
    sanitized: &[String],
    start: usize,
    end: usize,
) -> bool {
    (start..end).any(|guard| {
        let header = sanitized[guard].trim();
        if !header.starts_with("if ") || !RETRY_BOUND_GUARD.is_match(header) {
            return false;
        }
        let guard_indent = leading_indent(lines[guard]);
        let guard_end = indented_block_end(lines, sanitized, guard, guard_indent).min(end);
        let direct_indent = (guard + 1..guard_end)
            .find(|candidate| !sanitized[*candidate].trim().is_empty())
            .map(|candidate| leading_indent(lines[candidate]));
        (guard + 1..guard_end).any(|candidate| {
            direct_indent.is_some_and(|indent| leading_indent(lines[candidate]) == indent)
                && matches!(
                    sanitized[candidate].split_whitespace().next(),
                    Some("break" | "return" | "raise")
                )
        })
    })
}

fn exception_handler_retries_without_exit(
    lines: &[&str],
    sanitized: &[String],
    start: usize,
    end: usize,
) -> bool {
    (start..end).any(|handler| {
        let line = sanitized[handler].trim();
        if !line.starts_with("except")
            || is_interactive_validation_handler(lines, sanitized, start, handler)
        {
            return false;
        }
        if let Some(suite) = inline_suite(line) {
            return suite == "continue";
        }
        handler_body_retries_without_exit(lines, sanitized, handler, end)
    })
}

fn handler_body_retries_without_exit(
    lines: &[&str],
    sanitized: &[String],
    handler: usize,
    end: usize,
) -> bool {
    let handler_indent = leading_indent(lines[handler]);
    let handler_end = indented_block_end(lines, sanitized, handler, handler_indent).min(end);
    let mut direct_indent = None;
    let mut retries = false;
    let mut exits = false;
    for candidate in handler + 1..handler_end {
        let statement = sanitized[candidate].trim();
        if statement.is_empty() {
            continue;
        }
        let indent = leading_indent(lines[candidate]);
        if indent != *direct_indent.get_or_insert(indent) {
            continue;
        }
        match statement.split_whitespace().next() {
            Some("continue") => retries = true,
            Some("break" | "return" | "raise") => exits = true,
            _ => {}
        }
    }
    retries && !exits
}

fn is_interactive_validation_handler(
    lines: &[&str],
    sanitized: &[String],
    start: usize,
    handler: usize,
) -> bool {
    let Some(error) = INTERACTIVE_VALIDATION_ERROR.captures(sanitized[handler].trim()) else {
        return false;
    };
    let indent = leading_indent(lines[handler]);
    let Some(try_index) = (start..handler).rev().find(|index| {
        leading_indent(lines[*index]) == indent && sanitized[*index].trim() == "try:"
    }) else {
        return false;
    };
    let Some(prompt_index) = (start..try_index)
        .rev()
        .find(|index| !sanitized[*index].trim().is_empty())
    else {
        return false;
    };
    if leading_indent(lines[prompt_index]) != indent {
        return false;
    }
    let Some(prompt) = INTERACTIVE_INPUT_ASSIGNMENT.captures(sanitized[prompt_index].trim()) else {
        return false;
    };
    let body = sanitized[try_index + 1..handler].join("\n");
    let body = body.trim();
    let Some(validation) = INTERACTIVE_VALIDATION_CALL.captures(body) else {
        return false;
    };
    if &error[1] == "ValueError" && !matches!(&validation[1], "int" | "float" | "complex") {
        return false;
    }
    let Some(matched) = validation.get(0) else {
        return false;
    };
    let open = matched.end() - 1;
    if parenthesized_body(body, open).map(|argument| argument.trim().trim_end_matches(',').trim())
        != Some(&prompt[1])
    {
        return false;
    }
    suffix_after_matching_delimiter(body, open).is_some_and(|suffix| {
        let suffix = suffix.trim();
        suffix.is_empty()
            || suffix
                .strip_prefix("if ")
                .and_then(|condition| condition.split_once(" else "))
                .is_some_and(|(condition, fallback)| condition == &prompt[1] && fallback == "None")
    })
}

fn report_destroyed_tracebacks(
    path: &str,
    lines: &[&str],
    sanitized: &[String],
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    for (index, line) in sanitized.iter().enumerate() {
        let Some(captures) = EXCEPTION_ALIAS.captures(line.trim()) else {
            continue;
        };
        let alias = &captures[1];
        let indent = leading_indent(lines[index]);
        let end = indented_block_end(lines, sanitized, index, indent);
        let destructive_raise = format!("raise {alias}");
        for (candidate, line) in sanitized.iter().enumerate().take(end).skip(index + 1) {
            if line.trim() == destructive_raise {
                add_finding(
                    disabled,
                    findings,
                    path,
                    "py-raise-destroys-traceback",
                    candidate + 1,
                    "raising the caught exception by name resets traceback context",
                );
            }
        }
    }
}

static ASYNC_FUNCTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*async\s+def\s+([A-Za-z_]\w*)\s*\(").unwrap());

static DIRECT_CALL_STATEMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z_]\w*)\s*\(").unwrap());

static RESOURCE_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*([A-Za-z_]\w*)\s*=\s*(open|socket\.(?:socket|create_connection)|requests\.Session|httpx\.(?:Client|AsyncClient)|aiohttp\.ClientSession|[A-Za-z_]\w*\.cursor|Session|SessionLocal|AsyncSession)\s*\(",
    )
    .unwrap()
});

static CLOSEABLE_SESSION_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*from\s+(?:requests|sqlalchemy(?:\.[A-Za-z_]\w*)*|sqlmodel)\s+import\b.*\bSession\b",
    )
    .unwrap()
});

static EXCEPTION_ALIAS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*except\s+[^:]+\s+as\s+([A-Za-z_]\w*)\s*:\s*$").unwrap());

static RETRY_BOUND_GUARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b\w*(?:attempts?|retries|retry_count|deadline|timeout|shutdown|stop|cancel|max_retries|max_attempts)\b",
    )
    .unwrap()
});

static INTERACTIVE_VALIDATION_ERROR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^except\s+(SyntaxError|ValueError)(?:\s+as\s+[A-Za-z_]\w*)?\s*:").unwrap()
});

static INTERACTIVE_INPUT_ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z_]\w*)\s*=\s*input\s*\([^;]*\)\s*$").unwrap());

static INTERACTIVE_VALIDATION_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:return\s+|[A-Za-z_]\w*\s*=\s*)?([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(")
        .unwrap()
});
