use super::super::syntax::{
    code_before_comment, delimited_parts, leading_indent, mask_strings, python_call_arguments,
};
use super::{LazyLock, OPEN_CALL, Regex};

pub(super) fn missing_encoding(call: &str, lines: &[&str], index: usize) -> bool {
    let first = call.lines().next().unwrap_or_default();
    let masked = mask_strings(first);
    OPEN_CALL.find_iter(&masked).any(|site| {
        let Some((arguments, suffix)) = delimited_parts(call, site.end() - 1) else {
            return true;
        };
        // Probing whether a file can be opened does not read or write text.
        if CLOSE.is_match(suffix) {
            return false;
        }
        let (mode, encoding) = options(arguments);
        if encoding.is_some_and(|value| !matches!(value, "" | "None")) {
            return false;
        }
        !mode.is_some_and(|value| {
            BINARY.is_match(value)
                || (!masked[..site.end()].contains(';')
                    && !call.contains(":=")
                    && binary_guard(lines, index, value))
        })
    })
}

fn options(arguments: &str) -> (Option<&str>, Option<&str>) {
    let mut mode = None;
    let mut encoding = None;
    for (position, argument) in python_call_arguments(arguments).enumerate() {
        let argument = argument.trim();
        if let Some((key, value)) = argument.split_once('=') {
            match key.trim() {
                "mode" => mode = Some(value.trim()),
                "encoding" => encoding = Some(value.trim()),
                _ => {}
            }
        } else if position == 1 {
            mode = Some(argument);
        } else if position == 3 && !argument.starts_with('*') {
            encoding = Some(argument);
        }
    }
    (mode, encoding)
}

fn binary_guard(lines: &[&str], index: usize, mode: &str) -> bool {
    let Some(previous) = index.checked_sub(1).map(|i| lines[i]) else {
        return false;
    };
    if leading_indent(previous) >= leading_indent(lines[index]) {
        return false;
    }
    let header = code_before_comment(previous).trim();
    let Some(guard) = GUARD.captures(header) else {
        return false;
    };
    if let Some(variable) = guard.get(1) {
        return variable.as_str() == mode;
    }
    guard
        .get(2)
        .is_some_and(|variable| variable.as_str() == mode)
        && guard
            .get(3)
            .is_some_and(|value| BINARY.is_match(value.as_str()))
}

static CLOSE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\.\s*close\s*\(\s*\)").unwrap());
static BINARY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^["'][rwa+x]*b[rwa+x]*["']$"#).unwrap());
static GUARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?:if|elif)\s+(?:["']b["']\s+in\s+(\w+)|(\w+)\s*==\s*(["'][a-z+]+["']))\s*:$"#)
        .unwrap()
});
