use super::{LazyLock, Regex, WordCursor};

#[derive(Debug)]
pub(super) struct LogicalCommand {
    pub(super) line: usize,
    pub(super) code: String,
    pub(super) outside_quotes: String,
    pub(super) suppress_splitting: bool,
}

impl LogicalCommand {
    fn new(line: usize, code: String, suppress_splitting: bool) -> Self {
        let outside_quotes = mask_quoted_content(code.trim());
        Self {
            line,
            code,
            outside_quotes,
            suppress_splitting,
        }
    }
}

#[derive(Default)]
struct LogicalCommandBuilder {
    current: String,
    start_line: usize,
    heredoc: Option<(String, bool)>,
    lexer: ShellLexer,
    suppress_splitting: bool,
}

impl LogicalCommandBuilder {
    fn push_line(&mut self, index: usize, raw: &str) -> Option<LogicalCommand> {
        if self.consume_heredoc_line(raw) || self.consume_comment(raw) {
            return None;
        }
        let mut code = strip_shell_comment(raw, &mut self.lexer);
        if self.current.is_empty() {
            self.start_line = index + 1;
        }
        let continued = ends_with_unescaped_backslash(&code);
        if continued {
            code.pop();
            self.lexer.finish_line_continuation();
        }
        if !self.current.is_empty() {
            self.current.push(' ');
        }
        self.current.push_str(code.trim());
        if continued
            || self.lexer.in_quote()
            || has_unclosed_non_splitting_region(&self.current)
            || self.current.trim().is_empty()
        {
            return None;
        }
        self.heredoc = heredoc_delimiter(&self.current);
        Some(LogicalCommand::new(
            self.start_line,
            std::mem::take(&mut self.current),
            std::mem::take(&mut self.suppress_splitting),
        ))
    }

    fn consume_comment(&mut self, raw: &str) -> bool {
        if !self.current.is_empty() || self.lexer.in_quote() || !raw.trim_start().starts_with('#') {
            return false;
        }
        self.suppress_splitting |= DISABLE_SPLITTING.is_match(raw.trim());
        true
    }

    fn consume_heredoc_line(&mut self, raw: &str) -> bool {
        let Some((delimiter, strip_tabs)) = self.heredoc.as_ref() else {
            return false;
        };
        let candidate = if *strip_tabs {
            raw.trim_start_matches('\t')
        } else {
            raw
        };
        if candidate.trim_end() == delimiter {
            self.heredoc = None;
        }
        true
    }

    fn finish(self) -> Option<LogicalCommand> {
        (!self.current.trim().is_empty())
            .then(|| LogicalCommand::new(self.start_line, self.current, self.suppress_splitting))
    }
}

pub(super) fn logical_commands(source: &str) -> Vec<LogicalCommand> {
    let mut commands = Vec::new();
    let mut builder = LogicalCommandBuilder::default();
    for (index, raw) in source.lines().enumerate() {
        commands.extend(builder.push_line(index, raw));
    }
    commands.extend(builder.finish());
    commands
}

#[derive(Clone, Copy)]
enum ShellCharacter {
    Unquoted(char),
    Quoted,
    QuoteDelimiter(char),
}

#[derive(Default)]
struct ShellLexer {
    quote: Option<char>,
    escaped: bool,
}

impl ShellLexer {
    fn in_quote(&self) -> bool {
        self.quote.is_some()
    }

    fn finish_line_continuation(&mut self) {
        self.escaped = false;
    }

    fn consume(&mut self, character: char) -> ShellCharacter {
        if self.escaped {
            self.escaped = false;
            return if self.quote.is_some() {
                ShellCharacter::Quoted
            } else {
                ShellCharacter::Unquoted(character)
            };
        }
        if character == '\\' && self.quote != Some('\'') {
            self.escaped = true;
            return if self.quote.is_some() {
                ShellCharacter::Quoted
            } else {
                ShellCharacter::Unquoted(character)
            };
        }
        if self.quote == Some(character) {
            self.quote = None;
            return ShellCharacter::QuoteDelimiter(character);
        }
        if self.quote.is_some() {
            return ShellCharacter::Quoted;
        }
        if matches!(character, '\'' | '"' | '`') {
            self.quote = Some(character);
            ShellCharacter::QuoteDelimiter(character)
        } else {
            ShellCharacter::Unquoted(character)
        }
    }
}

fn strip_shell_comment(line: &str, lexer: &mut ShellLexer) -> String {
    let mut output = String::with_capacity(line.len());
    let mut word_boundary = !lexer.in_quote();
    for character in line.chars() {
        match lexer.consume(character) {
            ShellCharacter::Unquoted('#') if word_boundary => break,
            ShellCharacter::Unquoted(value) => {
                output.push(value);
                word_boundary =
                    value.is_whitespace() || matches!(value, ';' | '&' | '|' | '(' | ')');
            }
            ShellCharacter::QuoteDelimiter(value) => {
                output.push(value);
                word_boundary = false;
            }
            ShellCharacter::Quoted => output.push(character),
        }
    }
    output
}

fn ends_with_unescaped_backslash(line: &str) -> bool {
    let count = line
        .trim_end()
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'\\')
        .count();
    count % 2 == 1
}

fn heredoc_delimiter(command: &str) -> Option<(String, bool)> {
    let captures = HEREDOC.captures(command)?;
    let matched = captures.get(0)?;
    if command.as_bytes().get(matched.start() + 2) == Some(&b'<') {
        return None;
    }
    let delimiter = captures.get(2)?.as_str().to_owned();
    let strip_tabs = captures.get(1).is_some_and(|value| value.as_str() == "-");
    Some((delimiter, strip_tabs))
}

fn has_unclosed_non_splitting_region(code: &str) -> bool {
    let mut cursor = WordCursor::new(code);
    let mut test_depth = 0usize;
    let mut arithmetic_depth = 0usize;
    while let Some(token) = cursor.next_unquoted() {
        match cursor.bytes.get(token.index..token.index + 2) {
            Some(b"[[") => test_depth += 1,
            Some(b"]]") => test_depth = test_depth.saturating_sub(1),
            Some(b"((") => arithmetic_depth += 1,
            Some(b"))") => arithmetic_depth = arithmetic_depth.saturating_sub(1),
            _ => continue,
        }
        cursor.index += 1;
    }
    test_depth > 0 || arithmetic_depth > 0
}

fn mask_quoted_content(line: &str) -> String {
    let mut output = String::with_capacity(line.len());
    let mut lexer = ShellLexer::default();
    for character in line.chars() {
        match lexer.consume(character) {
            ShellCharacter::Unquoted(value) | ShellCharacter::QuoteDelimiter(value) => {
                output.push(value);
            }
            ShellCharacter::Quoted => {
                output.extend(std::iter::repeat_n(' ', character.len_utf8()));
            }
        }
    }
    output
}

static HEREDOC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<<(?P<strip>-)?[ \t]*["']?(?P<delimiter>[A-Za-z_][A-Za-z0-9_]*)["']?"#)
        .expect("heredoc regex must compile")
});

static DISABLE_SPLITTING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^#[ \t]*shellcheck[ \t]+disable=(?:SC[0-9]{4},)*SC2086(?:,SC[0-9]{4})*$")
        .expect("ShellCheck directive regex must compile")
});
