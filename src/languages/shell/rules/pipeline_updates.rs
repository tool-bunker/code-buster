use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use super::declaration_status::{backtick_end, declaration_word_end, unquoted_word_bytes};
use super::{LogicalCommand, WordCursor, command_substitution_end, finding, is_assignment_word};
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
    let first_line = source.lines().next().unwrap_or_default();
    let Some(interpreter) = pipeline_interpreter(path, first_line) else {
        return Vec::new();
    };
    let statements = statements(commands);
    if interpreter == "bash"
        && ((first_line.starts_with("#!")
            && first_line.split_whitespace().any(|word| word == "lastpipe"))
            || uncertain_lastpipe(&statements))
    {
        return Vec::new();
    }
    statements
        .iter()
        .enumerate()
        .filter(|(_, statement)| {
            statement.piped && statement.masked.split_whitespace().next() == Some("while")
        })
        .filter_map(|(index, statement)| {
            let end = loop_end(&statements, index)?;
            loop_update_finding(
                path,
                statement,
                &statements[index + 1..end],
                &statements[end + 1..],
            )
        })
        .collect()
}

fn pipeline_interpreter<'a>(path: &str, first_line: &'a str) -> Option<&'a str> {
    let interpreter = interpreter_from_shebang(first_line).unwrap_or_else(|| {
        if path.ends_with(".bash") {
            "bash"
        } else {
            "sh"
        }
    });
    match interpreter {
        "bash" | "dash" | "ash" => Some(interpreter),
        "sh" if !path.ends_with(".zsh") && !path.ends_with(".ksh") => Some(interpreter),
        _ => None,
    }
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
            writes.entry(name).or_insert(LoopUpdate {
                write_line: statement.line,
                state: UpdateState::Pending,
            });
        }
    }
    find_parent_reads(following, &mut writes);
    let mut evidence = Vec::new();
    let mut names = Vec::new();
    for (name, update) in writes {
        if let UpdateState::ReadAt(read_line) = update.state {
            names.push(name);
            evidence.push(CodeFlowStep {
                path: path.to_owned(),
                line: update.write_line,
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
        let mut code = without_control_prefix(statement.code);
        let mut end = declaration_word_end(code);
        if matches!(&code[..end], "builtin" | "command") {
            code = code[end..].trim_start();
            end = declaration_word_end(code);
        }
        if &code[..end] != "shopt" {
            return false;
        }
        let arguments = code[end..].trim_start();
        if arguments.contains(['$', '`', '\\']) {
            return true;
        }
        let mut words = arguments
            .split_whitespace()
            .map(|word| word.trim_matches(['\'', '"']));
        match (words.next(), words.next()) {
            (Some("-u"), Some("lastpipe")) => words.next().is_some(),
            (first, second) => first
                .into_iter()
                .chain(second)
                .chain(words)
                .any(|word| word == "lastpipe" || word.contains(['\'', '"'])),
        }
    })
}

fn loop_end(statements: &[Statement<'_>], start: usize) -> Option<usize> {
    let mut depth = 1;
    for (offset, statement) in statements[start + 1..].iter().enumerate() {
        let code = without_control_prefix(statement.masked);
        if crosses_block_boundary(code) {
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

enum UpdateState {
    Pending,
    Overwritten,
    ReadAt(usize),
}

struct LoopUpdate {
    write_line: usize,
    state: UpdateState,
}

fn find_parent_reads(statements: &[Statement<'_>], updates: &mut BTreeMap<&str, LoopUpdate>) {
    let mut pending = updates.len();
    for statement in statements.iter().filter(|statement| !statement.subshell) {
        if pending == 0 {
            break;
        }
        let code = without_control_prefix(statement.masked);
        if crosses_block_boundary(code)
            || matches!(code.split_whitespace().next(), Some("return" | "exit"))
        {
            break;
        }

        // The current statement can read the old value before replacing it.
        if visit_variable_reads(statement.code, 0, &mut |name| {
            pending -= usize::from(resolve_update(
                updates,
                name,
                UpdateState::ReadAt(statement.line),
            ));
            pending == 0
        }) {
            break;
        }
        let mut overwrite = |name: &str| {
            pending -= usize::from(resolve_update(updates, name, UpdateState::Overwritten));
        };
        if let Some(name) = assigned_name(statement.code, statement.masked) {
            overwrite(name);
        }
        if let Some(arguments) = read_binding_arguments(code) {
            arguments.split_whitespace().for_each(&mut overwrite);
        }
        if let Some(arguments) = code.strip_prefix("unset ")
            && !arguments.split_whitespace().any(|word| word == "-f")
        {
            arguments.split_whitespace().for_each(overwrite);
        }
    }
}

fn resolve_update(
    updates: &mut BTreeMap<&str, LoopUpdate>,
    name: &str,
    state: UpdateState,
) -> bool {
    if let Some(update) = updates.get_mut(name)
        && matches!(update.state, UpdateState::Pending)
    {
        update.state = state;
        return true;
    }
    false
}

fn crosses_block_boundary(code: &str) -> bool {
    FUNCTION.is_match(code) || matches!(code, "{" | "}")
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
    let mut end = declaration_word_end(code);
    if matches!(
        &code[..end],
        "local" | "declare" | "typeset" | "readonly" | "export"
    ) {
        code = code[end..].trim_start();
        while code.starts_with('-') {
            let option_end = declaration_word_end(code);
            code = code[option_end..].trim_start();
        }
        end = declaration_word_end(code);
    }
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

fn read_binding_arguments(mut code: &str) -> Option<&str> {
    while code.starts_with("IFS=") {
        let end = declaration_word_end(code);
        code = code[end..].trim_start();
    }
    code.strip_prefix("read ")
}

fn visit_variable_reads(code: &str, depth: usize, visit: &mut impl FnMut(&str) -> bool) -> bool {
    if depth >= 32 {
        return false;
    }
    let mut cursor = WordCursor::new(code);
    while let Some(token) = cursor.next() {
        if !token.expands() {
            continue;
        }
        let at = token.index;
        let (opening_len, end) = match token.byte {
            b'`' => (1, backtick_end(cursor.bytes, at)),
            b'$' if cursor.bytes.get(at + 1) == Some(&b'(') => {
                (2, command_substitution_end(cursor.bytes, at))
            }
            b'$' => {
                if referenced_parameter(&code[at + 1..]).is_some_and(&mut *visit) {
                    return true;
                }
                continue;
            }
            _ => continue,
        };
        let Some(end) = end else {
            return false;
        };
        if visit_variable_reads(&code[at + opening_len..end - 1], depth + 1, visit) {
            return true;
        }
        // The nested command has its own quote state, including backticks.
        cursor.quote = token.quote;
        cursor.index = end;
    }
    false
}

fn referenced_parameter(tail: &str) -> Option<&str> {
    let name = tail.strip_prefix('{').unwrap_or(tail);
    let end = name
        .bytes()
        .position(|byte| !byte.is_ascii_alphanumeric() && byte != b'_')
        .unwrap_or(name.len());
    (end > 0).then(|| &name[..end])
}

fn statements(commands: &[LogicalCommand]) -> Vec<Statement<'_>> {
    let mut result = Vec::new();
    let mut boundaries = StatementBoundaries::default();
    for command in commands {
        boundaries.append(command, &mut result);
    }
    result
}

#[derive(Default)]
struct StatementBoundaries {
    parentheses: usize,
    piped: bool,
    subshell: bool,
}

impl StatementBoundaries {
    fn append<'a>(&mut self, command: &'a LogicalCommand, result: &mut Vec<Statement<'a>>) {
        let code = command.code.trim();
        let mut start = 0;
        // No physical newlines remain inside a LogicalCommand. Feed its end
        // through the same emission path as a shell separator.
        for (end, byte) in unquoted_word_bytes(code, false).chain([(code.len(), b'\n')]) {
            if end < start || !self.is_boundary(code, start, end, byte) {
                continue;
            }
            result.extend(self.statement(command, code, start..end));
            start = self.advance(code, start, end, byte);
        }
    }

    fn is_boundary(&mut self, code: &str, start: usize, end: usize, byte: u8) -> bool {
        match byte {
            b'(' => {
                self.subshell |= self.parentheses == 0
                    && code.as_bytes().get(end + 1) != Some(&b'(')
                    && without_control_prefix(&code[start..end]).trim().is_empty();
                self.parentheses += 1;
                false
            }
            b')' => {
                self.parentheses = self.parentheses.saturating_sub(1);
                false
            }
            b';' | b'|' | b'&' => self.parentheses == 0,
            b'\n' => true,
            _ => false,
        }
    }

    fn advance(&mut self, code: &str, start: usize, end: usize, separator: u8) -> usize {
        if separator == b'\n' {
            self.subshell &= self.parentheses > 0;
            self.piped &= start == end;
            return end;
        }
        self.subshell = false;
        let next = code.as_bytes().get(end + 1).copied();
        let doubled = next == Some(separator);
        self.piped = separator == b'|' && !doubled;
        end + 1 + usize::from(doubled || self.piped && next == Some(b'&'))
    }

    fn statement<'a>(
        &self,
        command: &'a LogicalCommand,
        code: &'a str,
        span: std::ops::Range<usize>,
    ) -> Option<Statement<'a>> {
        let base = span.start;
        let raw = &code[span];
        let trimmed_start = raw.trim_start();
        let code = trimmed_start.trim_end();
        if code.is_empty() {
            return None;
        }
        let start = base + raw.len() - trimmed_start.len();
        Some(Statement {
            code,
            masked: command.outside_quotes[start..start + code.len()].trim(),
            line: command.line,
            piped: self.piped,
            subshell: self.subshell,
        })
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
