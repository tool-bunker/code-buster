use super::policy::{has_noqa_for, has_pylint_disable, is_test_path};
use super::syntax::{
    code_before_comment, inline_suite, is_early_exit_statement, is_raise_statement, leading_indent,
    mask_strings, strip_quoted_strings,
};
use super::{
    PYTHON_IDENTIFIER, PythonLine, PythonScanState, PythonSourceLines, add_finding, finding,
};
use crate::findings::Finding;
use crate::languages::bracket_delta;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn analyze_language_constructs(
    path: &str,
    lines: &PythonSourceLines<'_>,
    current: &PythonLine<'_>,
    monkey_patch_replacements: &BTreeSet<String>,
    disabled: &BTreeSet<&'static str>,
    state: &mut PythonScanState,
    findings: &mut Vec<Finding>,
) {
    let function = current.function_name();
    report_function_name(
        path,
        lines,
        current,
        function,
        monkey_patch_replacements,
        disabled,
        findings,
    );
    report_mutable_default(path, current, function, disabled, findings);
    report_exception_handler(path, lines.raw, current, disabled, state, findings);
    report_dynamic_execution(path, current, function, disabled, findings);
    report_shell_execution(path, current, disabled, findings);
    report_runtime_assert(path, current, disabled, state, findings);
}

fn report_function_name(
    path: &str,
    lines: &PythonSourceLines<'_>,
    current: &PythonLine<'_>,
    function: Option<&str>,
    monkey_patch_replacements: &BTreeSet<String>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-function-naming") {
        return;
    }
    let Some(name) = function else {
        return;
    };
    if !name.chars().any(|character| character.is_ascii_uppercase())
        || CONVENTIONAL_FUNCTION_NAME.is_match(name)
    {
        return;
    }
    if is_com_interface_method(lines, current.index, current.indent)
        || has_naming_contract_decorator(lines, current.indent, name)
        || monkey_patch_replacements.contains(name)
        || has_noqa_for(current.comment, "N802")
        || has_pylint_disable(current.comment, &["invalid-name", "c0103"])
    {
        return;
    }
    findings.push(finding(
        "py-function-naming",
        path,
        current.number(),
        "function name is not lower_snake_case",
    ));
}

fn report_mutable_default(
    path: &str,
    current: &PythonLine<'_>,
    function: Option<&str>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if function.is_some() && MUTABLE_DEFAULT.is_match(current.line()) {
        add_finding(
            disabled,
            findings,
            path,
            "py-mutable-default",
            current.number(),
            "mutable default argument used",
        );
    }
}

fn report_exception_handler(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    state: &mut PythonScanState,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-exception-swallowed")
        && disabled.contains("py-bare-except")
        && disabled.contains("py-broad-except")
    {
        return;
    }
    let line = current.line();
    if !catches_broad_exception(line) {
        return;
    }
    if exception_handler_is_swallowed(lines, current) {
        add_finding(
            disabled,
            findings,
            path,
            "py-exception-swallowed",
            current.number(),
            "exception handler silently discards the failure",
        );
        return;
    }
    if line.starts_with("except:")
        && !broad_handler_unconditionally_raises(lines, current)
        && !has_noqa_for(current.comment, "E722")
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-bare-except",
            current.number(),
            "bare except catches all exceptions",
        );
    }
    if reviewed_broad_exception_handler(lines, current, state.broad_exception_reported) {
        return;
    }
    add_finding(
        disabled,
        findings,
        path,
        "py-broad-except",
        current.number(),
        "broad exception handler",
    );
    state.broad_exception_reported = true;
}

fn reviewed_broad_exception_handler(
    lines: &[&str],
    current: &PythonLine<'_>,
    already_reported: bool,
) -> bool {
    current.line().starts_with("except:")
        || broad_handler_unconditionally_raises(lines, current)
        || has_noqa_for(current.comment, "BLE001")
        || has_pylint_disable(current.comment, &["broad-except", "broad-exception-caught"])
        || already_reported
}

fn report_dynamic_execution(
    path: &str,
    current: &PythonLine<'_>,
    function: Option<&str>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-eval-exec") {
        return;
    }
    let line = current.line();
    if function.is_none()
        && (DYNAMIC_EXECUTION.is_match(line) || BUILTINS_DYNAMIC_EXECUTION.is_match(line))
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-eval-exec",
            current.number(),
            "dynamic code execution used",
        );
    }
}

fn report_shell_execution(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    let line = current.line();
    if (line.contains("subprocess.") && line.contains("shell=True"))
        || line.contains("os.system(")
        || line.contains("popen(")
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-subprocess-shell",
            current.number(),
            "shell command execution needs review",
        );
    }
}

fn report_runtime_assert(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    state: &mut PythonScanState,
    findings: &mut Vec<Finding>,
) {
    if current.line().starts_with("assert ")
        && !is_test_path(path)
        && !state.runtime_assert_reported
    {
        state.runtime_assert_reported = true;
        add_finding(
            disabled,
            findings,
            path,
            "py-assert-runtime",
            current.number(),
            "assert used outside tests",
        );
    }
}

fn catches_broad_exception(line: &str) -> bool {
    if line == "except:" || line.starts_with("except:") {
        return true;
    }
    ["except Exception", "except BaseException"]
        .iter()
        .any(|prefix| {
            line.strip_prefix(prefix).is_some_and(|rest| {
                rest.starts_with(':')
                    || rest
                        .strip_prefix(" as ")
                        .is_some_and(|alias| alias.contains(':'))
            })
        })
}

fn exception_handler_is_swallowed(lines: &[&str], current: &PythonLine<'_>) -> bool {
    if let Some(suite) = inline_suite(current.line()) {
        return matches!(suite, "pass" | "continue");
    }
    let mut body_indent = None;
    let mut saw_statement = false;
    for raw in lines.iter().skip(current.index + 1) {
        let code = strip_quoted_strings(code_before_comment(raw));
        let line = code.trim();
        if line.is_empty() {
            continue;
        }
        let indent = leading_indent(raw);
        if indent <= current.indent {
            break;
        }
        let direct_indent = *body_indent.get_or_insert(indent);
        if indent != direct_indent {
            continue;
        }
        saw_statement = true;
        if !matches!(line, "pass" | "continue") {
            return false;
        }
    }
    saw_statement
}

fn is_com_interface_method(
    lines: &PythonSourceLines<'_>,
    method_index: usize,
    method_indent: usize,
) -> bool {
    for index in (0..method_index).rev() {
        let candidate = lines.sanitized[index].trim();
        if candidate.is_empty() {
            continue;
        }
        let candidate_indent = leading_indent(lines.raw[index]);
        if candidate_indent >= method_indent {
            continue;
        }
        if !COM_INTERFACE_CLASS.is_match(candidate) {
            return false;
        }
        return lines.sanitized[index + 1..method_index]
            .iter()
            .zip(&lines.raw[index + 1..method_index])
            .any(|(line, raw)| {
                leading_indent(raw) == method_indent
                    && COM_INTERFACE_ASSIGNMENT.is_match(line.trim())
            });
    }
    false
}

fn has_naming_contract_decorator(
    lines: &PythonSourceLines<'_>,
    method_indent: usize,
    method_name: &str,
) -> bool {
    let mut end = lines.sanitized.len();
    while let Some((index, decorator)) = preceding_decorator(lines, end, method_indent) {
        match naming_contract_decorator(decorator, method_name) {
            Some(true) => return true,
            None => return false,
            Some(false) => {}
        }
        end = index;
    }
    false
}

fn preceding_decorator<'a>(
    lines: &'a PythonSourceLines<'_>,
    end: usize,
    method_indent: usize,
) -> Option<(usize, &'a str)> {
    let mut continuation_depth = 0;
    for (index, code) in lines.sanitized[..end].iter().enumerate().rev() {
        let raw = lines.raw[index];
        let candidate = code.trim();
        if candidate.is_empty() {
            if raw.trim().is_empty() || raw.trim_start().starts_with('#') || continuation_depth > 0
            {
                continue;
            }
            return None;
        }
        continuation_depth -= bracket_delta(candidate);
        if continuation_depth > 0 {
            continue;
        }
        if continuation_depth < 0
            || leading_indent(raw) != method_indent
            || !candidate.starts_with('@')
        {
            return None;
        }
        return Some((index, &candidate[1..]));
    }
    None
}

fn naming_contract_decorator(decorator: &str, method_name: &str) -> Option<bool> {
    let decorator = decorator.trim();
    let (target, configured) = decorator
        .split_once('(')
        .map_or((decorator, false), |(target, _)| (target.trim(), true));
    if !QUALIFIED_PYTHON_IDENTIFIER.is_match(target) {
        return None;
    }
    let name = target.rsplit('.').next().unwrap_or(target);
    let direct_override = !configured && matches!(target, "override" | "typing.override");
    let descriptor = matches!(name, "property" | "classproperty" | "cached_property");
    let accessor = !configured
        && matches!(name, "getter" | "setter" | "deleter")
        && target
            .rsplit_once('.')
            .and_then(|(attribute, _)| attribute.rsplit('.').next())
            == Some(method_name);
    Some(direct_override || descriptor || accessor)
}

pub(super) fn monkey_patch_replacements(lines: &[&str]) -> BTreeSet<String> {
    let mut replacements = BTreeSet::new();
    let mut scanner = PythonScanState::default();
    for raw in lines {
        let starts_in_continued_string = scanner.continued_string_quote.is_some();
        let code = scanner.scan_code(raw, starts_in_continued_string);
        let line = mask_strings(&code);
        if let Some(assignment) = MONKEY_PATCH_ASSIGNMENT.captures(&line) {
            replacements.insert(assignment[1].to_owned());
        }
        for patch in MONKEY_PATCH_CALL.captures_iter(&line) {
            replacements.extend(
                PYTHON_IDENTIFIER
                    .find_iter(&patch[1])
                    .map(|identifier| identifier.as_str().to_owned()),
            );
        }
    }
    replacements
}

fn broad_handler_unconditionally_raises(lines: &[&str], current: &PythonLine<'_>) -> bool {
    if let Some(suite) = inline_suite(current.line()) {
        return is_raise_statement(suite);
    }
    let mut body_indent = None;
    for raw in lines.iter().skip(current.index + 1) {
        let line = code_before_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        let indent = leading_indent(raw);
        if indent <= current.indent {
            break;
        }
        let direct_indent = *body_indent.get_or_insert(indent);
        if is_early_exit_statement(line) {
            return false;
        }
        if indent == direct_indent && is_raise_statement(line) {
            return true;
        }
    }
    false
}

static MUTABLE_DEFAULT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"=\s*(?:\[\]|\{}|set\(|dict\(|list\()").unwrap());

static DYNAMIC_EXECUTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[^\w.])(?:eval|exec)\s*\(").unwrap());

static BUILTINS_DYNAMIC_EXECUTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bbuiltins\.(?:eval|exec)\s*\(").unwrap());

static COM_INTERFACE_CLASS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^class\s+\w+\s*\([^)]*\bcomtypes\.COMObject\b[^)]*\)\s*:").unwrap()
});

static COM_INTERFACE_ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^_com_interfaces_\s*(?::[^=\n]+)?=").unwrap());

static MONKEY_PATCH_ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.[A-Za-z_]\w*\s*=\s*([A-Za-z_]\w*)\b").unwrap());

static MONKEY_PATCH_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bpatch(?:es)?\.patch\s*\(([^#\n]*)").unwrap());

static QUALIFIED_PYTHON_IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$").unwrap());

static CONVENTIONAL_FUNCTION_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:do_(?:GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS|CONNECT|TRACE)$|(?:setUp|tearDown)(?:Class|Module)?$|(?:visit|leave)_[A-Z])",
    )
    .unwrap()
});
