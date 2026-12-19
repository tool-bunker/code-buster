use super::policy::has_noqa_for;
use super::syntax::{
    continued_call, delimited_parts, leading_indent, mask_strings, parenthesized_body,
    python_call_arguments,
};
use super::{FUNCTION, PythonLine, PythonScanState, add_finding};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn analyze_runtime(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    state: &mut PythonScanState,
    findings: &mut Vec<Finding>,
) {
    report_open_without_encoding(path, lines, current, disabled, findings);
    report_printed_exception(path, lines, current, disabled, findings);
    report_async_blocking_call(path, current, disabled, findings);
    report_dangling_asyncio_task(path, current, disabled, findings);
    report_subprocess_safety(path, lines, current, disabled, state, findings);
}

fn report_dangling_asyncio_task(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if !current.in_expression_continuation
        && !has_noqa_for(current.comment, "RUF006")
        && (current.line().starts_with("asyncio.create_task(")
            || current.line().starts_with("asyncio.ensure_future("))
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-asyncio-dangling-task",
            current.number(),
            "asyncio task is created without retaining its handle",
        );
    }
}

fn report_subprocess_safety(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    state: &mut PythonScanState,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-subprocess-run-unchecked")
        && disabled.contains("py-subprocess-no-timeout")
    {
        return;
    }
    if current.in_expression_continuation || !current.line().contains("subprocess.run") {
        return;
    }
    let call = continued_call(lines, current.index);
    let call = mask_strings(&call);
    let Some(run) = SUBPROCESS_RUN_CALL.find(&call) else {
        return;
    };
    let Some((arguments, suffix)) = delimited_parts(&call, run.end() - 1) else {
        return;
    };
    let (explicit_check, bounded) = subprocess_safety_keywords(arguments);
    let checks_returncode = suffix.trim_start().starts_with(".check_returncode(");
    let unchecked_discard =
        call[..run.start()].trim().is_empty() && !explicit_check && !checks_returncode;
    // A discarded unchecked result takes precedence, even when that rule is disabled.
    let (rule, message) = if unchecked_discard {
        (
            "py-subprocess-run-unchecked",
            "discarded subprocess result does not make exit-code handling explicit",
        )
    } else if !bounded && !state.subprocess_timeout_reported {
        state.subprocess_timeout_reported = true;
        (
            "py-subprocess-no-timeout",
            "subprocess call has no execution timeout",
        )
    } else {
        return;
    };
    add_finding(disabled, findings, path, rule, current.number(), message);
}

fn subprocess_safety_keywords(arguments: &str) -> (bool, bool) {
    let mut explicit_check = false;
    let mut bounded = false;
    for (name, value) in python_call_arguments(arguments).filter_map(|arg| arg.split_once('=')) {
        match name.trim() {
            "check" => explicit_check = true,
            "timeout" => bounded = value.trim() != "None",
            _ => {}
        }
    }
    (explicit_check, bounded)
}

fn report_open_without_encoding(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-open-no-encoding") {
        return;
    }
    if defines_function_named(current.line(), "open")
        || !OPEN_CALL.is_match(current.line())
        || expects_open_failure(lines, current.index)
    {
        return;
    }
    let call = continued_call(lines, current.index);
    if !call.contains("encoding=") && !BINARY_OPEN_MODE.is_match(&call) {
        add_finding(
            disabled,
            findings,
            path,
            "py-open-no-encoding",
            current.number(),
            "text file opened without explicit encoding",
        );
    }
}

fn report_printed_exception(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-logging-exception") {
        return;
    }
    let line = current.line();
    let is_exception = line.starts_with("except ") || line == "except:";
    if !is_exception || current.index + 1 >= lines.len() {
        return;
    }
    let handler_call = continued_call(lines, current.index + 1);
    let handler_output = mask_strings(&handler_call);
    let handler_output = handler_output.trim();
    if !handler_output.starts_with("print(")
        || parenthesized_body(handler_call.trim(), "print".len())
            .is_some_and(|arguments| arguments.trim().is_empty())
        || prints_to_stderr(handler_output)
        || exception_handler_terminates(lines, current.index)
    {
        return;
    }
    add_finding(
        disabled,
        findings,
        path,
        "py-logging-exception",
        current.index + 2,
        "exception handler prints instead of logging",
    );
}

fn prints_to_stderr(call: &str) -> bool {
    let Some(arguments) = parenthesized_body(call, "print".len()) else {
        return false;
    };
    python_call_arguments(arguments).any(|argument| STDERR_PRINT_TARGET.is_match(argument))
}

fn report_async_blocking_call(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-async-blocking-call") {
        return;
    }
    if current.in_async_function && ASYNC_BLOCKING_CALL.is_match(current.line()) {
        add_finding(
            disabled,
            findings,
            path,
            "py-async-blocking-call",
            current.number(),
            "blocking call inside async function",
        );
    }
}

fn exception_handler_terminates(lines: &[&str], except_index: usize) -> bool {
    let handler_indent = leading_indent(lines[except_index]);
    let mut body_indent = None;
    for raw in lines.iter().skip(except_index + 1) {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let indent = leading_indent(raw);
        if indent <= handler_indent {
            break;
        }
        let body_indent = *body_indent.get_or_insert(indent);
        if indent == body_indent && TERMINATING_HANDLER.is_match(line) {
            return true;
        }
    }
    false
}

fn defines_function_named(line: &str, expected: &str) -> bool {
    FUNCTION.captures(line).is_some_and(|captures| {
        captures
            .get(1)
            .is_some_and(|name| name.as_str() == expected)
    })
}

fn expects_open_failure(lines: &[&str], index: usize) -> bool {
    index > 0 && EXPECTED_OPEN_FAILURE.is_match(lines[index - 1].trim())
}

static SUBPROCESS_RUN_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsubprocess\.run\s*\(").unwrap());

static OPEN_CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|[^\w.])open\s*\(").unwrap());

static BINARY_OPEN_MODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)["'][rwa+x]*b[rwa+x]*["']"#).unwrap());

static STDERR_PRINT_TARGET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*file\s*=\s*sys\.stderr\s*$").unwrap());

static ASYNC_BLOCKING_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:time\.sleep|requests\.(?:get|post)|subprocess\.run)\(").unwrap()
});

static TERMINATING_HANDLER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:return\b|raise\b|(?:sys\.)?exit\s*\()").unwrap());

static EXPECTED_OPEN_FAILURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:with\s+)?(?:(?:self\.)?assertRaises|pytest\.raises)\(\s*(?:FileNotFoundError|PermissionError|IsADirectoryError)\s*\)\s*:\s*$").unwrap()
});
