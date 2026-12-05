use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use super::{
    LogicalCommand, command_substitution_end, consume_shell_quote, finding, is_assignment_word,
    is_shell_escape, parameter_expansion_end,
};
use crate::findings::{CodeFlowStep, Finding};
use crate::languages::shell::interpreter_from_shebang;

const RULE: &str = "shell-pipeline-subshell-update";

struct Statement<'a> {
    code: &'a str,
    masked: &'a str,
    line: usize,
    piped: bool,
    subshell: bool,
}

pub(super) fn analyze(path: &str, source: &str, commands: &[LogicalCommand]) -> Vec<Finding> {
    if !source.contains('|') || !source.contains("while") {
        return Vec::new();
    }
    let interpreter = source
        .lines()
        .next()
        .and_then(interpreter_from_shebang)
        .unwrap_or_else(|| {
            if path.ends_with(".bash") {
                "bash"
            } else {
                "sh"
            }
        });
    if !matches!(interpreter, "bash" | "sh" | "dash" | "ash")
        || (interpreter == "sh" && path.ends_with(".zsh"))
        || (interpreter == "sh" && path.ends_with(".ksh"))
    {
        return Vec::new();
    }
    let statements = statements(commands);
    let launch_lastpipe = source
        .lines()
        .next()
        .filter(|line| line.starts_with("#!"))
        .is_some_and(|line| line.split_whitespace().any(|word| word == "lastpipe"));
    if interpreter == "bash" && (launch_lastpipe || uncertain_lastpipe(&statements)) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for (index, statement) in statements.iter().enumerate() {
        if !statement.piped || statement.masked.split_whitespace().next() != Some("while") {
            continue;
        }
        let Some(end) = loop_end(&statements, index) else {
            continue;
        };
        if let Some(result) = loop_update_finding(
            path,
            statement,
            &statements[index + 1..end],
            &statements[end + 1..],
        ) {
            findings.push(result);
        }
    }
    findings
}

fn loop_update_finding(
    path: &str,
    header: &Statement<'_>,
    body: &[Statement<'_>],
    following: &[Statement<'_>],
) -> Option<Finding> {
    let mut writes = BTreeMap::new();
    for statement in body {
        if statement.subshell {
            continue;
        }
        if let Some(name) = assigned_name(statement.code, statement.masked) {
            writes.entry(name).or_insert(statement.line);
        }
    }
    let mut evidence = Vec::new();
    let mut names = Vec::new();
    for (name, write_line) in writes {
        if let Some(read_line) = parent_read(following, name) {
            names.push(name);
            evidence.push(CodeFlowStep {
                path: path.to_owned(),
                line: write_line,
                message: format!("`{name}` is updated inside the pipeline loop"),
            });
            evidence.push(CodeFlowStep {
                path: path.to_owned(),
                line: read_line,
                message: format!("the parent shell reads `{name}` after the loop"),
            });
        }
    }
    if evidence.is_empty() {
        return None;
    }
    let mut result = finding(
        RULE,
        path,
        header.line,
        &format!(
            "pipeline loop updates to `{}` do not reliably reach the parent shell",
            names.join("`, `")
        ),
        "high",
    );
    result.code_flow = evidence;
    Some(result)
}

fn uncertain_lastpipe(statements: &[Statement<'_>]) -> bool {
    statements.iter().any(|statement| {
        let code = without_control_prefix(statement.code);
        let end = super::declaration_status::declaration_word_end(code);
        let code = if matches!(&code[..end], "builtin" | "command") {
            code[end..].trim_start()
        } else {
            code
        };
        let end = super::declaration_status::declaration_word_end(code);
        if &code[..end] != "shopt" {
            return false;
        }
        let arguments = code[end..].trim_start();
        if arguments.contains(['$', '`', '\\']) {
            return true;
        }
        let words = arguments
            .split_whitespace()
            .map(|word| word.trim_matches(['\'', '"']))
            .collect::<Vec<_>>();
        if words.iter().any(|word| word.contains(['\'', '"'])) {
            return true;
        }
        words.contains(&"lastpipe") && words.as_slice() != ["-u", "lastpipe"]
    })
}

fn loop_end(statements: &[Statement<'_>], start: usize) -> Option<usize> {
    let mut depth = 1;
    for (offset, statement) in statements[start + 1..].iter().enumerate() {
        let code = without_control_prefix(statement.masked);
        if FUNCTION.is_match(code) || matches!(code, "{" | "}") {
            return None;
        }
        match code.split_whitespace().next().unwrap_or("") {
            "while" | "until" | "for" | "select" => depth += 1,
            "done" => {
                depth -= 1;
                if depth == 0 {
                    return Some(start + offset + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn parent_read(statements: &[Statement<'_>], name: &str) -> Option<usize> {
    for statement in statements {
        if statement.subshell {
            continue;
        }
        let code = without_control_prefix(statement.masked);
        if FUNCTION.is_match(code)
            || matches!(code, "{" | "}")
            || matches!(code.split_whitespace().next(), Some("return" | "exit"))
        {
            break;
        }
        if reads_variable(statement.code, name, 0) {
            return Some(statement.line);
        }
        if assigned_name(statement.code, statement.masked) == Some(name)
            || read_binds_name(code, name)
            || code.strip_prefix("unset ").is_some_and(|arguments| {
                !arguments.split_whitespace().any(|word| word == "-f")
                    && arguments.split_whitespace().any(|word| word == name)
            })
        {
            break;
        }
    }
    None
}
fn without_control_prefix(code: &str) -> &str {
    ["do ", "then ", "else ", "if ", "elif ", "! "]
        .iter()
        .find_map(|prefix| code.strip_prefix(prefix))
        .unwrap_or(code)
        .trim_start()
}

fn assigned_name<'a>(code: &'a str, masked: &str) -> Option<&'a str> {
    let original = code;
    let mut code = without_control_prefix(code);
    let masked = &masked[original.len() - code.len()..];
    let first_end = super::declaration_status::declaration_word_end(code);
    if matches!(
        &code[..first_end],
        "local" | "declare" | "typeset" | "readonly" | "export"
    ) {
        code = code[first_end..].trim_start();
        while code.starts_with('-') {
            let end = super::declaration_status::declaration_word_end(code);
            code = code[end..].trim_start();
        }
    }
    let end = super::declaration_status::declaration_word_end(code);
    let word = &code[..end];
    if code[end..].trim().is_empty() && is_assignment_word(word) {
        let name = word.split_once('=')?.0.trim_end_matches('+');
        if IDENTIFIER.is_match(name) {
            return Some(name);
        }
    }
    let capture = ARITHMETIC_WRITE.captures(masked)?;
    let name = capture.name("name")?;
    original
        .get(
            original.len() - masked.len() + name.start()
                ..original.len() - masked.len() + name.end(),
        )
        .filter(|name| IDENTIFIER.is_match(name))
}

fn read_binds_name(mut code: &str, name: &str) -> bool {
    while code.starts_with("IFS=") {
        let end = super::declaration_status::declaration_word_end(code);
        code = code[end..].trim_start();
    }
    code.strip_prefix("read ").is_some_and(|arguments| {
        arguments
            .split_whitespace()
            .any(|argument| argument == name)
    })
}

fn reads_variable(code: &str, name: &str, depth: usize) -> bool {
    if depth >= 32 {
        return false;
    }
    let bytes = code.as_bytes();
    let mut quote = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if is_shell_escape(byte, quote) {
            index += 2;
            continue;
        }
        if quote != Some(b'\'') && byte == b'`' {
            let Some(end) = super::declaration_status::backtick_end(bytes, index) else {
                return false;
            };
            if reads_variable(&code[index + 1..end - 1], name, depth + 1) {
                return true;
            }
            index = end;
            continue;
        }
        if quote != Some(b'\'') && bytes.get(index..index + 2) == Some(b"$(") {
            let Some(end) = command_substitution_end(bytes, index) else {
                return false;
            };
            if reads_variable(&code[index + 2..end - 1], name, depth + 1) {
                return true;
            }
            index = end;
            continue;
        }
        if quote != Some(b'\'') && byte == b'$' {
            let start = index
                + if bytes.get(index + 1) == Some(&b'{') {
                    2
                } else {
                    1
                };
            let end = bytes[start..]
                .iter()
                .position(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_')
                .map_or(bytes.len(), |offset| start + offset);
            if code.get(start..end) == Some(name) {
                return true;
            }
        }
        consume_shell_quote(byte, &mut quote);
        index += 1;
    }
    false
}

fn statements(commands: &[LogicalCommand]) -> Vec<Statement<'_>> {
    let mut result = Vec::new();
    let mut piped = false;
    let mut parentheses = 0usize;
    let mut subshell = false;
    for command in commands {
        let code = command.code.trim();
        let masked = &command.outside_quotes;
        let mut start = 0;
        let mut index = 0;
        let mut quote = None;
        while index < code.len() {
            let bytes = code.as_bytes();
            let byte = bytes[index];
            if is_shell_escape(byte, quote) {
                index += 2;
                continue;
            }
            if quote != Some(b'\'') {
                let opaque = match bytes.get(index..index + 2) {
                    Some(b"$(") => command_substitution_end(bytes, index),
                    Some(b"${") => parameter_expansion_end(bytes, index),
                    _ => None,
                };
                if let Some(end) = opaque {
                    index = end;
                    continue;
                }
            }
            if consume_shell_quote(byte, &mut quote) {
                index += 1;
                continue;
            }
            match byte {
                b'(' => {
                    if parentheses == 0
                        && bytes.get(index + 1) != Some(&b'(')
                        && without_control_prefix(&code[start..index])
                            .trim()
                            .is_empty()
                    {
                        subshell = true;
                    }
                    parentheses += 1;
                }
                b')' => parentheses = parentheses.saturating_sub(1),
                b';' | b'|' | b'&' if parentheses == 0 => {
                    push_statement(
                        &mut result,
                        code,
                        masked,
                        start..index,
                        command.line,
                        piped,
                        subshell,
                    );
                    subshell = false;
                    let doubled = bytes.get(index + 1) == Some(&byte);
                    piped = byte == b'|' && !doubled;
                    index += if doubled || (byte == b'|' && bytes.get(index + 1) == Some(&b'&')) {
                        2
                    } else {
                        1
                    };
                    start = index;
                    continue;
                }
                _ => {}
            }
            index += 1;
        }
        push_statement(
            &mut result,
            code,
            masked,
            start..code.len(),
            command.line,
            piped,
            subshell,
        );
        subshell &= parentheses > 0;
        if start < code.len() {
            piped = false;
        }
    }
    result
}

fn push_statement<'a>(
    statements: &mut Vec<Statement<'a>>,
    code: &'a str,
    masked: &'a str,
    range: std::ops::Range<usize>,
    line: usize,
    piped: bool,
    subshell: bool,
) {
    let start = range.start;
    let raw = &code[range];
    if !raw.trim().is_empty() {
        let leading = raw.len() - raw.trim_start().len();
        let trailing = raw.trim_end().len();
        statements.push(Statement {
            code: raw.trim(),
            masked: masked[start + leading..start + trailing].trim(),
            line,
            piped,
            subshell,
        });
    }
}

static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_][A-Za-z_0-9]*$").expect("shell scalar name regex must compile")
});
static FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:function\s+[A-Za-z_]\w*|[A-Za-z_]\w*\s*\(\s*\)\s*\{)")
        .expect("shell function boundary regex must compile")
});
static ARITHMETIC_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?:\(\(\s*|let\s+["']?)(?P<name>[A-Za-z_]\w*)\s*(?:\+\+|--|[+*/%\-]=|=[^=])"#)
        .expect("shell arithmetic write regex must compile")
});

#[cfg(test)]
mod tests;
