use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use super::is_shell_source;
use crate::findings::{Finding, Severity};
use crate::rule_catalog;

mod commands;
mod declaration_status;
#[cfg(test)]
mod declaration_status_tests;
mod pipeline_updates;

use commands::{LogicalCommand, logical_commands};

#[derive(Default)]
struct ShellScanState {
    unquoted_expansion_reported: bool,
    custom_ifs: bool,
    ignored_failure_reported: bool,
    declaration_mask_reported: bool,
}

pub fn analyze(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources
        .iter()
        .filter(|(path, source)| is_shell_source(path, source))
    {
        findings.extend(analyze_source(path, source));
    }
    findings
}

fn analyze_source(path: &str, source: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut state = ShellScanState::default();
    let commands = logical_commands(source);
    for command in &commands {
        analyze_command(path, command, &mut state, &mut findings);
    }
    findings.extend(pipeline_updates::analyze(path, source, &commands));
    findings
}

fn analyze_command(
    path: &str,
    command: &LogicalCommand,
    state: &mut ShellScanState,
    findings: &mut Vec<Finding>,
) {
    let code = command.code.trim();
    if code.is_empty() || code.starts_with("#!") {
        return;
    }
    let outside_quotes = &command.outside_quotes;
    let dangerous_rm = report_security_findings(path, command, code, outside_quotes, findings);
    report_general_findings(
        path,
        command,
        code,
        outside_quotes,
        dangerous_rm,
        state,
        findings,
    );
}

fn report_security_findings(
    path: &str,
    command: &LogicalCommand,
    code: &str,
    outside_quotes: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if CURL_PIPE_SHELL.is_match(outside_quotes) {
        findings.push(finding(
            "shell-download-pipe-execution",
            path,
            command.line,
            "downloaded content is piped directly to a shell interpreter",
            "high",
        ));
    }
    if EVAL_COMMAND
        .captures(code)
        .and_then(|captures| captures.name("argument"))
        .is_some_and(|argument| dynamic_shell_text(argument.as_str()))
    {
        findings.push(finding(
            "shell-dynamic-eval",
            path,
            command.line,
            "eval executes dynamically constructed shell text",
            "high",
        ));
    }
    let dangerous_rm = dangerous_recursive_remove(code, outside_quotes);
    if dangerous_rm {
        findings.push(finding(
            "shell-unguarded-recursive-remove",
            path,
            command.line,
            "recursive forced removal uses an expansion that can widen the target",
            "high",
        ));
    }
    if MKTEMP_DRY_RUN.is_match(outside_quotes) || predictable_temp_creation(code) {
        findings.push(finding(
            "shell-predictable-temp-file",
            path,
            command.line,
            "temporary path can be predicted before it is safely created",
            "high",
        ));
    }
    if contains_exposed_secret_argument(code, outside_quotes) {
        findings.push(finding(
            "shell-secret-command-argument",
            path,
            command.line,
            "secret is passed through a process argument",
            "high",
        ));
    }
    dangerous_rm
}

fn splitting_advisory(command: &LogicalCommand, state: &ShellScanState) -> bool {
    if command.suppress_splitting && !command.outside_quotes.contains([';', '|', '&']) {
        return false;
    }
    command_argument_region(command.code.trim())
        .is_some_and(|args| has_splitting_risk(args, !state.custom_ifs))
}

fn report_general_findings(
    path: &str,
    command: &LogicalCommand,
    code: &str,
    outside_quotes: &str,
    dangerous_rm: bool,
    state: &mut ShellScanState,
    findings: &mut Vec<Finding>,
) {
    state.custom_ifs |= IFS_REFERENCE.is_match(outside_quotes);
    if !dangerous_rm && !state.unquoted_expansion_reported && splitting_advisory(command, state) {
        findings.push(finding(
            "shell-unquoted-expansion",
            path,
            command.line,
            "unquoted expansion can trigger word splitting or pathname expansion",
            "medium",
        ));
        state.unquoted_expansion_reported = true;
    }
    if !state.ignored_failure_reported && IGNORED_FAILURE.is_match(outside_quotes) {
        findings.push(finding(
            "shell-ignored-command-failure",
            path,
            command.line,
            "command failure is unconditionally discarded",
            "medium",
        ));
        state.ignored_failure_reported = true;
    }
    if !state.declaration_mask_reported && declaration_status::masks_status(code, outside_quotes) {
        findings.push(finding(
            "shell-declaration-masks-status",
            path,
            command.line,
            "declaration hides the exit status of its command substitution",
            "high",
        ));
        state.declaration_mask_reported = true;
    }
}

fn dynamic_shell_text(argument: &str) -> bool {
    let argument = argument.trim();
    let statically_quoted = argument
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''))
        .is_some_and(|value| !value.contains('\''));
    !statically_quoted
        && (argument.contains('$') || argument.contains('`') || argument.contains("$("))
}

fn dangerous_recursive_remove(command: &str, outside_quotes: &str) -> bool {
    RM_COMMAND.captures_iter(outside_quotes).any(|captures| {
        let Some(masked_arguments) = captures.name("arguments") else {
            return false;
        };
        let arguments = &command[masked_arguments.start()..masked_arguments.end()];
        has_rm_flag(arguments, 'r')
            && has_rm_flag(arguments, 'f')
            && (contains_unquoted_parameter_expansion(arguments)
                || variable_followed_by_glob(arguments))
    })
}

fn has_rm_flag(arguments: &str, flag: char) -> bool {
    arguments.split_whitespace().any(|word| {
        word == match flag {
            'r' => "--recursive",
            'f' => "--force",
            _ => "",
        } || word
            .strip_prefix('-')
            .filter(|flags| !flags.starts_with('-'))
            .is_some_and(|flags| flags.contains(flag))
    })
}

fn variable_followed_by_glob(arguments: &str) -> bool {
    VARIABLE_PATH_GLOB.captures_iter(arguments).any(|captures| {
        captures
            .name("braced")
            .is_none_or(|value| !value.as_str().contains('?'))
    })
}

fn predictable_temp_creation(command: &str) -> bool {
    TEMP_CREATION
        .captures_iter(command)
        .chain(TEMP_REDIRECTION.captures_iter(command))
        .filter_map(|captures| captures.name("path"))
        .any(|path| !path.as_str().contains('$'))
}

fn command_argument_region(mut command: &str) -> Option<&str> {
    command = command.trim_start();
    if is_standalone_assignment(command) {
        return None;
    }
    loop {
        let word_end = shell_word_end(command);
        let word = &command[..word_end];
        if !is_assignment_word(word) {
            break;
        }
        command = command[word_end..].trim_start();
        if command.is_empty() {
            return None;
        }
    }
    if command.is_empty() || NON_SPLITTING_CONTEXT.is_match(command) {
        None
    } else {
        Some(command)
    }
}

fn shell_word_end(command: &str) -> usize {
    let mut cursor = WordCursor::new(command);
    while let Some(token) = cursor.next_argument_byte() {
        if token.byte.is_ascii_whitespace() {
            return token.index;
        }
    }
    command.len()
}

fn is_assignment_word(word: &str) -> bool {
    let Some(equals) = word.find('=') else {
        return false;
    };
    let raw_name = word[..equals]
        .split_once('[')
        .map_or(&word[..equals], |pair| pair.0);
    let name = raw_name.strip_suffix('+').unwrap_or(raw_name);
    !name.is_empty()
        && is_identifier_start(name.as_bytes()[0])
        && name
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

fn is_standalone_assignment(command: &str) -> bool {
    let Some(equals) = command.find('=') else {
        return false;
    };
    if command[..equals]
        .bytes()
        .any(|byte| byte.is_ascii_whitespace())
        || !is_assignment_word(&command[..=equals])
    {
        return false;
    }
    let value = command[equals + 1..].trim();
    if !value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return true;
    }
    matches!(
        (value.as_bytes().first(), value.as_bytes().last()),
        (Some(b'\''), Some(b'\'')) | (Some(b'"'), Some(b'"')) | (Some(b'$'), Some(b')'))
    )
}

enum ParameterExpansion {
    Absent,
    Safe(usize),
    Risk(usize),
}

fn contains_unquoted_parameter_expansion(line: &str) -> bool {
    has_splitting_risk(line, false)
}

fn has_splitting_risk(line: &str, allow_fixed_flags: bool) -> bool {
    let mut cursor = WordCursor::new(line);
    while let Some(token) = cursor.next_argument_byte() {
        if let Some(end) = non_splitting_region_end(cursor.bytes, token.index) {
            cursor.index = end;
            continue;
        }
        match classify_parameter_expansion(cursor.bytes, token.index) {
            ParameterExpansion::Risk(end)
                if allow_fixed_flags && fixed_optional_flag(line, token.index, end) =>
            {
                cursor.index = end
            }
            ParameterExpansion::Risk(_) => return true,
            ParameterExpansion::Safe(end) => cursor.index = end,
            ParameterExpansion::Absent => {}
        }
    }
    false
}

// Only an entire argument can disappear or become one literal flag.
// Dynamic replacements and attached prefixes or suffixes still need review.
fn fixed_optional_flag(line: &str, start: usize, end: usize) -> bool {
    let bytes = line.as_bytes();
    (start == 0 || bytes[start - 1].is_ascii_whitespace())
        && bytes.get(end).is_none_or(u8::is_ascii_whitespace)
        && FIXED_FLAG.is_match(&line[start..end])
}

fn classify_parameter_expansion(bytes: &[u8], index: usize) -> ParameterExpansion {
    if bytes.get(index) != Some(&b'$') {
        return ParameterExpansion::Absent;
    }
    let Some(end) = unquoted_parameter_end(bytes, index + 1) else {
        return ParameterExpansion::Absent;
    };
    if expansion_is_in_assignment_word(bytes, index)
        || expansion_is_redirection_operand(bytes, index)
    {
        ParameterExpansion::Safe(end)
    } else {
        ParameterExpansion::Risk(end)
    }
}

struct WordByte {
    index: usize,
    byte: u8,
    quote: Option<u8>,
    unquoted: bool,
}

impl WordByte {
    fn expands(&self) -> bool {
        self.quote != Some(b'\'')
    }
}

struct WordCursor<'a> {
    bytes: &'a [u8],
    quote: Option<u8>,
    index: usize,
}

impl<'a> WordCursor<'a> {
    fn new(word: &'a str) -> Self {
        Self {
            bytes: word.as_bytes(),
            quote: None,
            index: 0,
        }
    }

    fn next_unquoted(&mut self) -> Option<WordByte> {
        while let Some(token) = self.next() {
            if token.unquoted {
                return Some(token);
            }
        }
        None
    }

    // Inside a double-quoted argument, quotes within a substitution belong
    // to that substitution. Leave unquoted expansions visible to the caller.
    fn next_argument_byte(&mut self) -> Option<WordByte> {
        while let Some(token) = self.next() {
            if token.unquoted {
                return Some(token);
            }
            if token.quote == Some(b'"')
                && token.byte == b'$'
                && let Some(end) = dollar_expansion_end(self.bytes, token.index, None)
            {
                self.index = end;
            }
        }
        None
    }

    fn next(&mut self) -> Option<WordByte> {
        while let Some(&byte) = self.bytes.get(self.index) {
            let index = self.index;
            self.index += 1;
            if is_shell_escape(byte, self.quote) {
                self.index += 1;
                continue;
            }
            return Some(WordByte {
                index,
                byte,
                quote: self.quote,
                unquoted: !consume_shell_quote(byte, &mut self.quote),
            });
        }
        None
    }
}

fn is_shell_escape(byte: u8, quote: Option<u8>) -> bool {
    byte == b'\\' && quote != Some(b'\'')
}

fn consume_shell_quote(byte: u8, quote: &mut Option<u8>) -> bool {
    if let Some(delimiter) = quote {
        if byte == *delimiter {
            *quote = None;
        }
        return true;
    }
    if matches!(byte, b'\'' | b'"' | b'`') {
        *quote = Some(byte);
        return true;
    }
    false
}

fn dollar_expansion_end(bytes: &[u8], at: usize, incomplete: Option<usize>) -> Option<usize> {
    match bytes.get(at..at + 2) {
        Some(b"$(") => command_substitution_end(bytes, at),
        Some(b"${") => parameter_expansion_end(bytes, at),
        _ => return None,
    }
    .or(incomplete)
}

fn parameter_expansion_end(bytes: &[u8], opening: usize) -> Option<usize> {
    let mut index = opening + 2;
    let mut depth = 1usize;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }
        if bytes.get(index..index + 2) == Some(b"${") {
            depth += 1;
            index += 2;
            continue;
        }
        if bytes[index] == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(index + 1);
            }
        }
        index += 1;
    }
    None
}

fn command_substitution_end(bytes: &[u8], opening: usize) -> Option<usize> {
    let mut cursor = WordCursor {
        bytes,
        index: opening + 2,
        quote: None,
    };
    let mut depth = 1usize;
    while let Some(token) = cursor.next_unquoted() {
        match token.byte {
            b'(' => depth += 1,
            b')' if depth == 1 => return Some(cursor.index),
            b')' => depth -= 1,
            _ => {}
        }
    }
    None
}

fn non_splitting_region_end(bytes: &[u8], opening: usize) -> Option<usize> {
    let closing = if bytes.get(opening..opening + 2) == Some(b"[[") {
        b"]]".as_slice()
    } else if bytes.get(opening..opening + 2) == Some(b"((") {
        b"))".as_slice()
    } else {
        return None;
    };
    Some(
        bytes[opening + 2..]
            .windows(2)
            .rposition(|window| window == closing)
            .map_or(bytes.len(), |offset| opening + offset + 4),
    )
}

fn expansion_is_in_assignment_word(bytes: &[u8], expansion: usize) -> bool {
    let segment_start = bytes[..expansion]
        .iter()
        .rposition(|byte| matches!(byte, b';' | b'&' | b'|' | b'(' | b')' | b'{'))
        .map_or(0, |index| index + 1);
    let token_start = bytes[segment_start..expansion]
        .iter()
        .rposition(|byte| byte.is_ascii_whitespace() || matches!(byte, b'<' | b'>'))
        .map_or(segment_start, |offset| segment_start + offset + 1);
    let token_end = bytes[expansion..]
        .iter()
        .position(|byte| is_shell_token_boundary(*byte))
        .map_or(bytes.len(), |offset| expansion + offset);
    let Ok(token) = std::str::from_utf8(&bytes[token_start..token_end]) else {
        return false;
    };
    if !is_assignment_word(token) {
        return false;
    }
    let Ok(prefix) = std::str::from_utf8(&bytes[segment_start..token_start]) else {
        return false;
    };
    prefix.split_whitespace().all(|word| {
        is_assignment_word(word)
            || matches!(
                word,
                "then" | "do" | "else" | "elif" | "!" | "export" | "local" | "readonly"
            )
    })
}

fn expansion_is_redirection_operand(bytes: &[u8], expansion: usize) -> bool {
    bytes[..expansion]
        .iter()
        .rfind(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| matches!(byte, b'<' | b'>'))
}

fn is_shell_token_boundary(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>')
}

fn unquoted_parameter_end(bytes: &[u8], start: usize) -> Option<usize> {
    let first = *bytes.get(start)?;
    if matches!(first, b'@' | b'*') {
        return Some(start + 1);
    }
    if first == b'{' {
        let name_start = start + 1;
        if matches!(bytes.get(name_start), Some(b'@' | b'*')) {
            return (bytes.get(name_start + 1) == Some(&b'}')).then_some(name_start + 2);
        }
        if !is_identifier_start(*bytes.get(name_start)?) {
            return None;
        }
        return bytes[name_start + 1..]
            .iter()
            .position(|byte| *byte == b'}')
            .map(|offset| name_start + 2 + offset);
    }
    if !is_identifier_start(first) {
        return None;
    }
    let length = bytes[start + 1..]
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
        .count();
    Some(start + 1 + length)
}

fn is_identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn finding(code: &str, path: &str, line: usize, message: &str, confidence: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("shell rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: line,
        message: message.to_owned(),
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static CURL_PIPE_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[;&|(][ \t]*)(?:command[ \t]+)?(?:curl|wget)\b[^|]*\|[ \t]*(?:sudo[ \t]+)?(?:(?:/usr/bin/)?env[ \t]+)?(?:/bin/|/usr/bin/)?(?:sh|bash|dash|ash|zsh|ksh|mksh|yash)\b",
    )
    .expect("download pipe shell regex must compile")
});
static EVAL_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[;&|][ \t]*)(?:command[ \t]+)?eval[ \t]+(?P<argument>.+)$")
        .expect("shell eval regex must compile")
});
static RM_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[;&|()][ \t]*)(?:command[ \t]+)?rm[ \t]+(?P<arguments>[^;&|]+)")
        .expect("recursive remove regex must compile")
});
static VARIABLE_PATH_GLOB: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""?(?:\$\{(?P<braced>[^}]+)\}|\$[A-Za-z_]\w*)"?/\*"#)
        .expect("variable path glob regex must compile")
});
static MKTEMP_DRY_RUN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[;&|][ \t]*)mktemp\b[^;&|]*(?:^|[ \t])-[A-Za-z]*u[A-Za-z]*(?:[ \t]|$)")
        .expect("mktemp dry-run regex must compile")
});
static TEMP_CREATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[;&|][ \t]*)(?:touch|tee|mkfifo)[ \t]+(?:-[^ \t]+[ \t]+)*["']?(?P<path>/tmp/[^\s"';&|<>]+)"#)
        .expect("temporary creation regex must compile")
});
static TEMP_REDIRECTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[ \t])(?:[0-9]*>>?|<>)[ \t]*["']?(?P<path>/tmp/[^\s"';&|<>]+)"#)
        .expect("temporary redirection regex must compile")
});
fn contains_exposed_secret_argument(code: &str, outside_quotes: &str) -> bool {
    SECRET_ARGUMENT.is_match(outside_quotes) && !PASSWORD_LOCK_ARGUMENT.is_match(code)
}

static SECRET_ARGUMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:^|[ \t])--(?:password|passwd|token|secret|api[-_]?key)(?:=[^\s;&|]+|[ \t]+(?:""|''|[^'\s;&|-][^\s;&|]*))"#,
    )
    .expect("secret argument regex must compile")
});
static PASSWORD_LOCK_ARGUMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[ \t])--(?:password|passwd)(?:=|[ \t]+)["']?[!*]["']?(?:[ \t]|$)"#)
        .expect("password lock argument regex must compile")
});
static IGNORED_FAILURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\|\|[ \t]*(?:true|:)(?:[ \t]*(?:[;&]|$))")
        .expect("ignored failure regex must compile")
});
static NON_SPLITTING_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:case|for|select|let|typeset|declare|local|readonly|export|unset|alias|trap)\b")
        .expect("non-splitting shell context regex must compile")
});

static IFS_REFERENCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bIFS\b").expect("IFS regex must compile"));
static FIXED_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:?\+--?[A-Za-z0-9][A-Za-z0-9_-]*\}$")
        .expect("fixed shell flag regex must compile")
});

#[cfg(test)]
mod tests;
