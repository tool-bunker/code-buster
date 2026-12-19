use super::FunctionSource;
use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

pub(crate) fn is_script(path: &str) -> bool {
    matches!(
        crate::trivial_wrappers::source_language(path),
        Some("javascript" | "typescript")
    )
}

static CONTROL_KEY: LazyLock<Regex> = LazyLock::new(|| {
    let keyword = "(?:if|elseif|for|foreach|while|case|catch|switch)";
    // Invariant: both alternatives interpolate only the fixed keyword pattern above.
    Regex::new(&format!(r"(\.[ \t]*){keyword}\b|\b{keyword}([ \t]*:)"))
        .expect("fixed control key pattern")
});

// Remove only literal property names before masking strings. After masking,
// a real switch label such as case "ready": would also look like a key.
pub(crate) fn script_complexity_source(source: &str) -> String {
    let code = if source.contains([':', '.']) {
        CONTROL_KEY.replace_all(source, "${1}key${2}")
    } else {
        Cow::Borrowed(source)
    };
    let masked = crate::function_sources::javascript_function_syntax(&code);
    let mut result = None;
    let mut switch_end = 0;
    for token in SCRIPT_CONTROL.find_iter(&masked) {
        let tail = masked[token.end()..].trim_start();
        if token.as_str() == "switch" && token.start() >= switch_end {
            switch_end = switch_body_end(&masked, tail).unwrap_or(0);
        }
        let control = match token.as_str() {
            "case" => token.start() < switch_end && has_case_label(tail),
            "catch" => tail.starts_with(['(', '{']),
            "for" => tail
                .strip_prefix("await")
                .unwrap_or(tail)
                .trim_start()
                .starts_with('('),
            _ => tail.starts_with('('),
        };
        if control {
            continue;
        }
        // JSX prose can contain control words. Preserve byte offsets and
        // newlines for both ordinary metrics and changed-function comparisons.
        let code = result.get_or_insert_with(|| masked.clone());
        code.replace_range(token.range(), &" ".repeat(token.len()));
    }
    result.unwrap_or(masked)
}

// A label needs a colon before the next statement or closing JSX tag.
// A decimal point or comparison operator can be part of a case expression.
fn has_case_label(tail: &str) -> bool {
    for (offset, token) in tail.match_indices([':', ';', '<']) {
        match token {
            ":" => return true,
            ";" => return false,
            "<" if tail[offset..].starts_with("</") => return false,
            _ => {}
        }
    }
    false
}

fn switch_body_end(source: &str, tail: &str) -> Option<usize> {
    use crate::trivial_wrappers::matching_delimiter;
    if !tail.starts_with('(') {
        return None;
    }
    let close = matching_delimiter(tail, 0, b'(', b')')?;
    let body = tail[close + 1..].trim_start();
    if !body.starts_with('{') {
        return None;
    }
    matching_delimiter(source, source.len() - body.len(), b'{', b'}')
}

static SCRIPT_CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:if|for|while|catch|switch|case)\b").unwrap());

pub(super) fn python_source<'a>(
    function: &'a FunctionSource,
    following: &[FunctionSource],
) -> Cow<'a, str> {
    // Extraction returns each file's declarations in source order. Keep the
    // physical lines for long-function and leave the shared source intact.
    let mut lines = None;
    let mut covered = function.line;
    for child in following {
        if child.path != function.path || child.line > function.end_line {
            break;
        }
        if child.line <= covered || child.end_line > function.end_line {
            continue;
        }
        let visible =
            lines.get_or_insert_with(|| function.source.split_inclusive('\n').collect::<Vec<_>>());
        let start = child.line - function.line;
        let end = (child.end_line - function.line + 1).min(visible.len());
        if let Some(span) = visible.get_mut(start..end) {
            span.fill("\n");
            covered = child.end_line;
        }
    }
    match lines {
        Some(visible) => Cow::Owned(visible.concat()),
        None => Cow::Borrowed(&function.source),
    }
}
