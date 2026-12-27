mod callbacks;

use super::statement_scopes::{
    Scope, ScopeIndex, Statement, dynamic_execution, for_target_and_iterable, inline_statement,
    is_identifier, logical_statement_end, may_bind_name, returned_identifier, strip_parentheses,
};
use super::syntax::{
    code_before_comment, identifier_token_occurs, is_early_exit_statement, is_raise_statement,
    mask_strings, python_call_arguments,
};
use super::{BTreeSet, Cow, Finding, Range, finding};
use crate::findings::CodeFlowStep;
use callbacks::{appended_callback, lambda_captures, named_capture};

const RULE: &str = "py-loop-closure-capture";

pub(super) fn is_candidate(
    sanitized: &[String],
    declaration_count: usize,
    disabled: &BTreeSet<&'static str>,
) -> bool {
    !disabled.contains(RULE)
        && sanitized
            .iter()
            .any(|line| line.trim_start().starts_with("for "))
        && sanitized.iter().any(|line| line.contains("append"))
        && sanitized
            .iter()
            .any(|line| line.trim_start().starts_with("return"))
        && (declaration_count > 1 || sanitized.iter().any(|line| line.contains("lambda")))
}

pub(super) fn report(
    path: &str,
    raw: &[&str],
    continuations: &[bool],
    index: &ScopeIndex<'_>,
    findings: &mut Vec<Finding>,
) {
    for (start, header) in index.statements.iter().enumerate() {
        if !index.scopes[header.scope].function {
            continue;
        }
        let Some(binding) = loop_binding(header.code.trim(), raw, continuations, header.line)
            .filter(|binding| !index.escaped_bindings.contains(*binding))
        else {
            continue;
        };
        let end = start
            + 1
            + index.statements[start + 1..]
                .iter()
                .take_while(|statement| statement.indent > header.indent)
                .count();
        let Some(escape) = escaped_list(index, header, start..end, binding) else {
            continue;
        };
        if let Some(captures) = escaped_captures(index, &escape, start..end, binding)
            && let Some(result) = capture_finding(path, header.line, binding, &escape, captures)
        {
            findings.push(result);
        }
    }
}

struct EscapedList<'a> {
    container: &'a str,
    lifetime: Range<usize>,
    return_line: usize,
}

fn escaped_list<'a>(
    index: &'a ScopeIndex<'_>,
    header: &Statement<'_>,
    loop_range: Range<usize>,
    binding: &str,
) -> Option<EscapedList<'a>> {
    let statements = &index.statements;
    let (offset, container) = direct_list_escape(&statements[loop_range.end..], header)?;
    let return_index = loop_range.end + offset;
    if container == binding || index.escaped_bindings.contains(container) {
        return None;
    }
    let initializer = statements[..loop_range.start]
        .iter()
        .rposition(|statement| {
            statement.scope == header.scope && may_bind_name(&statement.code, container)
        })?;
    let initialized = &statements[initializer];
    if initialized.indent != header.indent
        || !fresh_list(&initialized.code, container)
        || statements[..initializer].iter().any(|statement| {
            scope_descends_from(&index.scopes, statement.scope, header.scope)
                && identifier_token_occurs(&statement.code, container)
        })
    {
        return None;
    }
    Some(EscapedList {
        container,
        lifetime: initializer + 1..return_index,
        return_line: statements[return_index].line + 1,
    })
}

fn direct_list_escape<'a>(
    statements: &'a [Statement<'_>],
    header: &Statement<'_>,
) -> Option<(usize, &'a str)> {
    // A direct return after the loop is an observable deferred-use boundary.
    // Conditional returns and further compound suites are intentionally unresolved.
    let (offset, candidate) = statements
        .iter()
        .take_while(|statement| {
            statement.scope == header.scope && statement.indent == header.indent
        })
        .enumerate()
        .find(|(_, statement)| {
            statement.code.starts_with("return") || statement.code.ends_with(':')
        })?;
    Some((offset, returned_identifier(&candidate.code)?))
}

fn capture_finding(
    path: &str,
    loop_line: usize,
    binding: &str,
    escape: &EscapedList<'_>,
    captures: Vec<usize>,
) -> Option<Finding> {
    let &first_capture = captures.first()?;
    let container = escape.container;
    let mut result = finding(
        RULE,
        path,
        first_capture,
        &format!("deferred callbacks capture the shared for-loop binding `{binding}`"),
    );
    result.code_flow.push(CodeFlowStep {
        path: path.to_owned(),
        line: loop_line + 1,
        message: format!("for-loop iterations update the same `{binding}` binding"),
    });
    for line in captures {
        result.code_flow.push(CodeFlowStep {
            path: path.to_owned(),
            line,
            message: format!("callback stored in `{container}` reads `{binding}` when called"),
        });
    }
    result.code_flow.push(CodeFlowStep {
        path: path.to_owned(),
        line: escape.return_line,
        message: format!("`{container}` escapes after the loop for deferred use"),
    });
    Some(result)
}

fn loop_binding<'a>(
    code: &'a str,
    raw: &[&str],
    continuations: &[bool],
    line: usize,
) -> Option<&'a str> {
    let header = code.strip_prefix("for ")?.strip_suffix(':')?;
    let (target, iterable) = for_target_and_iterable(header)?;
    let target = target.trim();
    if !is_identifier(target) {
        return None;
    }
    // Comprehensions, destructuring and known zero/singleton literal iterables
    // do not establish this rule's changing, ordinary for-loop binding.
    if list_elements(iterable).is_some_and(has_at_most_one_element) {
        // The binding view removes string literals altogether. Recover only this
        // logical header with the literal mask so values still occupy their slots.
        let literal_header = literal_loop_header(raw, continuations, line);
        let (_, iterable) = for_target_and_iterable(&literal_header)?;
        let iterable = iterable.trim().strip_suffix(':')?;
        if has_at_most_one_element(list_elements(iterable)?) {
            return None;
        }
    }
    Some(target)
}

fn list_elements(iterable: &str) -> Option<&str> {
    strip_parentheses(iterable.trim())
        .strip_prefix('[')?
        .strip_suffix(']')
}

fn has_at_most_one_element(elements: &str) -> bool {
    !elements.contains(" for ") && python_call_arguments(elements).nth(1).is_none()
}

fn literal_loop_header<'a>(raw: &[&'a str], continuations: &[bool], start: usize) -> Cow<'a, str> {
    let end = logical_statement_end(start, continuations, |line| {
        code_before_comment(raw[line]).trim_end().ends_with('\\')
    });
    if end == start + 1 {
        return mask_strings(code_before_comment(raw[start]));
    }
    let mut header = String::new();
    for line in &raw[start..end] {
        header.push_str(code_before_comment(line).trim().trim_end_matches('\\'));
        header.push(' ');
    }
    match mask_strings(&header) {
        Cow::Borrowed(_) => Cow::Owned(header),
        Cow::Owned(masked) => Cow::Owned(masked),
    }
}

fn fresh_list(code: &str, container: &str) -> bool {
    code.split_once('=').is_some_and(|(target, value)| {
        target.trim() == container && strip_parentheses(value.trim()) == "[]"
    })
}

fn scope_descends_from(scopes: &[Scope], mut scope: usize, owner: usize) -> bool {
    loop {
        if scope == owner {
            return true;
        }
        let Some(parent) = scopes[scope].parent else {
            return false;
        };
        scope = parent;
    }
}

fn escaped_captures(
    index: &ScopeIndex<'_>,
    escape: &EscapedList<'_>,
    loop_range: Range<usize>,
    binding: &str,
) -> Option<Vec<usize>> {
    let statements = &index.statements;
    let owner = statements[loop_range.start].scope;
    let container = escape.container;
    let mut captures = Vec::new();
    for position in escape.lifetime.clone() {
        let statement = &statements[position];
        let code = statement.code.trim();
        let inside_loop = statement.scope == owner && loop_range.contains(&position);
        let can_rebind_loop_binding =
            position != loop_range.start && statement.binding_scope == owner;
        if invalidates_capture_lifetime(code, binding, can_rebind_loop_binding, inside_loop) {
            return None;
        }
        if !identifier_token_occurs(code, container) {
            continue;
        }
        // Other list uses may consume, clear, alias, replace, or expose it.
        // Even a recognized append outside this loop cannot prove ownership.
        if !inside_loop {
            return None;
        }
        let argument = appended_callback(code, container)?;
        if identifier_token_occurs(argument, container) {
            return None;
        }
        if lambda_captures(argument, binding) {
            captures.push(statement.line + 1);
        } else if let Some(line) =
            named_capture(index, loop_range.start, position, argument, binding)
        {
            captures.push(line);
        }
    }
    captures.sort_unstable();
    captures.dedup();
    Some(captures)
}

fn invalidates_capture_lifetime(
    code: &str,
    binding: &str,
    can_rebind_loop_binding: bool,
    inside_loop: bool,
) -> bool {
    has_unresolved_side_effects(code)
        || (can_rebind_loop_binding && may_bind_name(code, binding))
        || (inside_loop && exits_iteration(code))
}

fn has_unresolved_side_effects(code: &str) -> bool {
    code.contains(';')
        || code.contains(":=")
        || dynamic_execution(code)
        || (identifier_token_occurs(code, "eval") && code.contains('('))
}

fn exits_iteration(code: &str) -> bool {
    let executable = inline_statement(code).unwrap_or(code);
    is_early_exit_statement(executable)
        || is_raise_statement(executable)
        || executable.starts_with("return(")
        || executable.starts_with("raise(")
}

#[cfg(test)]
mod tests;
