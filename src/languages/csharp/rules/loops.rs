use super::{IDENTIFIER, State, csharp_variable_declaration_before};
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn analyze_loop(state: &mut State<'_>, index: usize, line: &str) {
    let starts_loop = LOOP_START.is_match(line);
    if starts_loop {
        state.loop_starts.push(index);
    }
    if concatenates_in_loop(state, index, line) {
        state.add(
            "cs-string-concat-loop",
            index,
            "possible string concatenation inside loop",
            false,
        );
    }
    if !state.loop_starts.is_empty()
        && !starts_loop
        && CSHARP_CONSTANT_REGEX.is_match(&state.comment_free[index])
    {
        state.add(
            "cs-regex-created-in-loop",
            index,
            "constant regular expression is compiled inside a loop",
            false,
        );
    }
    if !state.loop_starts.is_empty()
        && CSHARP_LINEAR_MEMBERSHIP
            .captures_iter(line)
            .any(|capture| csharp_linear_collection_in_scope(state, index, &capture[1]))
    {
        state.add(
            "cs-linear-membership-in-loop",
            index,
            "linear list membership is checked inside a loop",
            false,
        );
    }
    if !state.loop_starts.is_empty() && line == "}" {
        state.loop_starts.pop();
    }
}

fn concatenates_in_loop(state: &State<'_>, index: usize, line: &str) -> bool {
    if state.loop_starts.is_empty() || (!line.contains(" + ") && !line.contains(" += ")) {
        return false;
    }
    let target = if let Some(plus_equals) = line.find(" += ") {
        let candidate = line[..plus_equals].trim();
        IDENTIFIER.is_match(candidate).then_some(candidate)
    } else {
        SELF_CONCAT.captures(line).and_then(|capture| {
            let left = capture.get(1)?;
            let right = capture.get(2)?;
            (left.as_str() == right.as_str()).then_some(left.as_str())
        })
    };
    let Some(target) = target else {
        return false;
    };
    let Some(loop_start) = state.loop_starts.last() else {
        return false;
    };
    csharp_variable_declaration_before(state, index, target).is_some_and(
        |(declaration, variable_type)| {
            declaration < *loop_start
                && matches!(variable_type, "string" | "String" | "System.String")
        },
    )
}

fn csharp_linear_collection_in_scope(state: &State<'_>, index: usize, target: &str) -> bool {
    let Some(loop_start) = state.loop_starts.last() else {
        return false;
    };
    csharp_variable_declaration_before(state, index, target).is_some_and(
        |(declaration, variable_type)| {
            declaration < *loop_start
                && variable_type
                    .split('<')
                    .next()
                    .and_then(|base| base.trim().rsplit('.').next())
                    .is_some_and(|base| {
                        matches!(base, "List" | "IList" | "IReadOnlyList" | "ArrayList")
                    })
        },
    )
}

static LOOP_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:for|foreach|while|do)\b").unwrap());

static SELF_CONCAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\+").unwrap());

static CSHARP_LINEAR_MEMBERSHIP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*Contains\s*\(").unwrap());

static CSHARP_CONSTANT_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bnew\s+(?:System\.Text\.RegularExpressions\.)?Regex\s*\(\s*@?\""#).unwrap()
});
