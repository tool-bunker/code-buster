use super::syntax::{
    code_before_comment, continued_call, first_call_argument, identifier_token_occurs,
    leading_indent, mask_strings, parenthesized_body, strip_quoted_strings,
    suffix_after_matching_delimiter, top_level_second_argument,
};
use super::{PYTHON_NUMPY_GROW, PythonLine, PythonScanState, QUOTED_STRING, add_finding};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn analyze_performance(
    path: &str,
    lines: &[&str],
    state: &mut PythonScanState,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    report_eager_any_all(path, lines, current, disabled, findings);
    report_quadratic_list_flattening(path, lines, current, disabled, findings);
    report_eager_logging_format(path, lines, current, disabled, state, findings);

    if !current.in_loop {
        return;
    }
    report_regex_compilation(path, current, disabled, findings);
    report_linear_list_membership(path, state, current, disabled, findings);
    report_repeated_list_search(path, lines, state, current, disabled, findings);
    report_list_front_removal(path, state, current, disabled, findings);
    report_string_concatenation(path, lines, state, current, disabled, findings);
    report_sequence_rebuild(path, lines, state, current, disabled, findings);
    report_numpy_growth(path, lines, state, current, disabled, findings);
    report_loop_query(path, lines, current, disabled, findings);
}

fn report_regex_compilation(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-regex-compile-in-loop") {
        return;
    }
    if PYTHON_CONSTANT_REGEX.is_match(&current.code) && !current.line().contains("lambda") {
        add_finding(
            disabled,
            findings,
            path,
            "py-regex-compile-in-loop",
            current.number(),
            "constant regular expression is compiled inside a loop",
        );
    }
}

fn report_linear_list_membership(
    path: &str,
    state: &PythonScanState,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-linear-membership-in-loop") {
        return;
    }
    if has_linear_list_membership(current.line(), state) {
        add_finding(
            disabled,
            findings,
            path,
            "py-linear-membership-in-loop",
            current.number(),
            "linear list membership is checked inside a loop",
        );
    }
}

fn report_repeated_list_search(
    path: &str,
    lines: &[&str],
    state: &PythonScanState,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-list-search-in-loop") {
        return;
    }
    if has_repeated_list_search(current.line(), state) && !next_statement_is_break(lines, current) {
        add_finding(
            disabled,
            findings,
            path,
            "py-list-search-in-loop",
            current.number(),
            "linear list search is repeated inside a loop",
        );
    }
}

fn report_list_front_removal(
    path: &str,
    state: &PythonScanState,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-list-front-removal-in-loop") {
        return;
    }
    if PYTHON_LIST_FRONT_REMOVAL
        .captures_iter(&current.code)
        .any(|capture| state.list_variables.contains(&capture[1]))
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-list-front-removal-in-loop",
            current.number(),
            "removing the first list element repeatedly shifts the remaining elements",
        );
    }
}

fn report_string_concatenation(
    path: &str,
    lines: &[&str],
    state: &PythonScanState,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-string-concat-in-loop") {
        return;
    }
    if PYTHON_IN_PLACE_CONCAT
        .captures(current.line())
        .is_some_and(|capture| {
            state
                .string_variables
                .get(&capture[1])
                .is_some_and(|indent| {
                    state
                        .loop_indents
                        .last()
                        .is_some_and(|loop_indent| indent <= loop_indent)
                })
        })
        && !next_statement_is_break(lines, current)
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-string-concat-in-loop",
            current.number(),
            "immutable string is concatenated inside a loop",
        );
    }
}

fn report_loop_query(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-query-in-loop") {
        return;
    }
    if PYTHON_LOOP_QUERY.is_match(current.line())
        || (PYTHON_SESSION_GET_OPEN.is_match(current.line())
            && PYTHON_LOOP_QUERY
                .is_match(strip_quoted_strings(&continued_call(lines, current.index)).trim()))
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-query-in-loop",
            current.number(),
            "database query executes inside a loop",
        );
    }
}

fn report_eager_any_all(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-eager-any-all-comprehension") {
        return;
    }
    if !EAGER_ANY_ALL_OPEN.is_match(current.line()) {
        return;
    }
    let raw_call = continued_call(lines, current.index);
    let call = strip_quoted_strings(&raw_call);
    if has_eager_any_all_list_comprehension(&call)
        && !identifier_token_occurs(&call, "await")
        && !has_eager_evaluation_rationale(lines, current.index, raw_call.lines().count())
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-eager-any-all-comprehension",
            current.number(),
            "list comprehension prevents any or all from short-circuiting",
        );
    }
}

fn has_eager_evaluation_rationale(lines: &[&str], index: usize, call_lines: usize) -> bool {
    let start = index.saturating_sub(2);
    let end = (index + call_lines).min(lines.len());
    lines[start..end].iter().any(|line| {
        let code = code_before_comment(line);
        code.len() < line.len() && EAGER_EVALUATION_RATIONALE.is_match(&line[code.len()..])
    })
}

fn report_quadratic_list_flattening(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-quadratic-list-flattening") {
        return;
    }
    if !SUM_CALL_OPEN.is_match(current.line()) {
        return;
    }
    let call = strip_quoted_strings(&continued_call(lines, current.index));
    if sum_uses_empty_list_start(&call) {
        add_finding(
            disabled,
            findings,
            path,
            "py-quadratic-list-flattening",
            current.number(),
            "sum with an empty list repeatedly copies the accumulated prefix",
        );
    }
}

fn report_eager_logging_format(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    state: &mut PythonScanState,
    findings: &mut Vec<Finding>,
) {
    if state.eager_logging_reported || state.logging_bindings.is_empty() {
        return;
    }
    let Some(candidate) = EAGER_LOGGING_CALL.captures(current.line()) else {
        return;
    };
    if !state.logging_bindings.contains_key(&candidate[1]) {
        return;
    }
    let call = continued_call(lines, current.index);
    let masked = mask_strings(&call);
    let Some(call_open) = EAGER_LOGGING_CALL.find(&masked) else {
        return;
    };
    let argument = first_call_argument(&call[call_open.end()..]).trim();
    let eager = EAGER_FSTRING_ARGUMENT.is_match(argument)
        || STRING_FORMAT_ARGUMENT.is_match(argument)
        || (QUOTED_STRING.is_match(argument) && contains_top_level_plus(argument));
    if eager {
        state.eager_logging_reported = true;
        add_finding(
            disabled,
            findings,
            path,
            "py-logging-eager-format",
            current.number(),
            "debug or info logging eagerly formats its message",
        );
    }
}

fn has_repeated_list_search(line: &str, state: &PythonScanState) -> bool {
    PYTHON_LIST_SEARCH
        .captures_iter(line)
        .any(|capture| state.list_variables.contains(&capture[1]))
}

fn report_sequence_rebuild(
    path: &str,
    lines: &[&str],
    state: &PythonScanState,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    let assigned_rebuild = PYTHON_SEQUENCE_REBUILD
        .captures(current.line())
        .is_some_and(|capture| {
            capture[1] == capture[2]
                && sequence_declared_before_loop(state, &capture[1])
                && (state.list_variables.contains(&capture[1])
                    || state.immutable_sequence_variables.contains(&capture[1]))
        });
    let immutable_in_place = PYTHON_IN_PLACE_SEQUENCE_CONCAT
        .captures(current.line())
        .is_some_and(|capture| {
            state.immutable_sequence_variables.contains(&capture[1])
                && sequence_declared_before_loop(state, &capture[1])
        });
    if (assigned_rebuild || immutable_in_place) && !next_statement_is_break(lines, current) {
        add_finding(
            disabled,
            findings,
            path,
            "py-sequence-rebuild-in-loop",
            current.number(),
            "growing sequence is rebuilt and copied inside a loop",
        );
    }
}

fn sequence_declared_before_loop(state: &PythonScanState, variable: &str) -> bool {
    state
        .sequence_variable_indents
        .get(variable)
        .zip(state.loop_indents.last())
        .is_some_and(|(declaration, loop_indent)| declaration <= loop_indent)
}

fn report_numpy_growth(
    path: &str,
    lines: &[&str],
    state: &PythonScanState,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if !PYTHON_NUMPY_GROW.is_match(current.line()) {
        return;
    }
    let call = strip_quoted_strings(&continued_call(lines, current.index));
    let call = call.trim();
    let Some(capture) = PYTHON_NUMPY_GROW.captures(call) else {
        return;
    };
    let Some(matched) = capture.get(0) else {
        return;
    };
    let accumulator = &capture[1];
    if state.numpy_aliases.contains(&capture[2])
        && variable_assigned_before_loop(state, accumulator)
        && parenthesized_body(call, matched.end() - 1)
            .is_some_and(|body| identifier_token_occurs(body, accumulator))
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-numpy-grow-in-loop",
            current.number(),
            "NumPy array is repeatedly reallocated while growing inside a loop",
        );
    }
}

fn variable_assigned_before_loop(state: &PythonScanState, variable: &str) -> bool {
    state
        .variable_assignment_indents
        .get(variable)
        .zip(state.loop_indents.last())
        .is_some_and(|(assignment, loop_indent)| assignment <= loop_indent)
}

fn has_eager_any_all_list_comprehension(source: &str) -> bool {
    EAGER_ANY_ALL_OPEN.find_iter(source).any(|matched| {
        parenthesized_body(source, matched.end() - 1)
            .map(first_call_argument)
            .is_some_and(is_direct_list_comprehension)
    })
}

fn is_direct_list_comprehension(argument: &str) -> bool {
    let argument = argument.trim();
    if !argument.starts_with('[') {
        return false;
    }
    parenthesized_body(argument, 0).is_some_and(|body| {
        top_level_identifier_occurs(body, "for")
            && suffix_after_matching_delimiter(argument, 0)
                .is_some_and(|suffix| suffix.trim().is_empty())
    })
}

fn top_level_identifier_occurs(source: &str, identifier: &str) -> bool {
    let masked = mask_strings(source);
    let mut depth = 0_isize;
    let mut token_start = None;
    for (offset, character) in masked.char_indices() {
        if character.is_ascii_alphanumeric() || character == '_' {
            if depth == 0 && token_start.is_none() {
                token_start = Some(offset);
            }
            continue;
        }
        if token_start
            .take()
            .is_some_and(|start| &masked[start..offset] == identifier)
        {
            return true;
        }
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    token_start.is_some_and(|start| &masked[start..] == identifier)
}

fn sum_uses_empty_list_start(source: &str) -> bool {
    SUM_CALL_OPEN.find_iter(source).any(|matched| {
        parenthesized_body(source, matched.end() - 1)
            .and_then(top_level_second_argument)
            .is_some_and(|argument| EMPTY_LIST_SUM_START.is_match(argument.trim()))
    })
}

fn contains_top_level_plus(source: &str) -> bool {
    let masked = mask_strings(source);
    let mut depth = 0_isize;
    masked.chars().any(|character| match character {
        '(' | '[' | '{' => {
            depth += 1;
            false
        }
        ')' | ']' | '}' => {
            depth -= 1;
            false
        }
        '+' => depth == 0,
        _ => false,
    })
}

fn has_linear_list_membership(line: &str, state: &PythonScanState) -> bool {
    !line.starts_with("for ")
        && !line.starts_with("async for ")
        && PYTHON_MEMBERSHIP.captures_iter(line).any(|capture| {
            state.list_variables.contains(&capture[1])
                && sequence_declared_before_loop(state, &capture[1])
                && !is_iteration_clause(line, capture.get(0).unwrap().start())
        })
}

fn is_iteration_clause(line: &str, membership_start: usize) -> bool {
    line[..membership_start]
        .trim_end()
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .next_back()
        == Some("for")
}

fn next_statement_is_break(lines: &[&str], current: &PythonLine<'_>) -> bool {
    lines[current.index + 1..]
        .iter()
        .map(|line| (leading_indent(line), line.trim()))
        .find(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .is_some_and(|(indent, line)| indent == current.indent && line == "break")
}

static PYTHON_LOOP_QUERY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:[A-Za-z_]\w*\s*=\s*)?(?:await\s+)?(?:[A-Za-z_]\w*\.)*(?:\w*(?:cursor|cur|connection|conn|database|db|session|engine|repository|repo|store)\.(?:execute|query|scalar|scalars)\s*\(|\w*session\.get\s*\(\s*(?:[A-Za-z_]\w*\.)*[A-Z]\w*\s*,)",
    )
    .unwrap()
});

static PYTHON_SESSION_GET_OPEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\w*session\.get\s*\(").unwrap());

static EAGER_ANY_ALL_OPEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[^\w.])(?:any|all)\s*\(").unwrap());

static EAGER_EVALUATION_RATIONALE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\bensure(?:s)?\b[^\n]{0,80}\b(?:called|evaluated|run)\b[^\n]{0,40}\b(?:all|every)\b|\b(?:does\s+not|do\s+not|don't|without)\s+short[- ]?circuit)",
    )
    .unwrap()
});

static SUM_CALL_OPEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bsum\s*\(").unwrap());

static EMPTY_LIST_SUM_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:start\s*=\s*)?\[\s*\]\s*,?$").unwrap());

static EAGER_LOGGING_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*)\.(?:debug|info)\s*\(").unwrap()
});

static EAGER_FSTRING_ARGUMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)^(?:f|fr|rf)\s*(?:"|')"#).unwrap());

static STRING_FORMAT_ARGUMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)^[rub]{0,2}(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')\s*\.format\s*\("#)
        .unwrap()
});

static PYTHON_LIST_SEARCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^\w.])([A-Za-z_]\w*)\s*\.\s*(?:count|index)\s*\(").unwrap()
});

static PYTHON_SEQUENCE_REBUILD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\+").unwrap());

static PYTHON_CONSTANT_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bre\.compile\s*\(\s*[rRuUbB]{0,2}(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"#)
        .unwrap()
});

static PYTHON_MEMBERSHIP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*\s+(?:not\s+)?in\s+([A-Za-z_]\w*)\b").unwrap());

static PYTHON_LIST_FRONT_REMOVAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*pop\s*\(\s*0\s*\)").unwrap());

static PYTHON_IN_PLACE_CONCAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*\+=").unwrap());

static PYTHON_IN_PLACE_SEQUENCE_CONCAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*([A-Za-z_]\w*)\s*\+=").unwrap());
