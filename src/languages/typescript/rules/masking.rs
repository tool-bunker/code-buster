use super::jsx_inner_html;
use crate::languages::functions::javascript_regex_literal_end;

pub(super) fn source_comments(source: &str, uncommented: &str) -> String {
    let mut comments = String::with_capacity(source.len());
    for (offset, character) in source.char_indices() {
        let end = offset + character.len_utf8();
        if source[offset..end] != uncommented[offset..end] || character == '\n' {
            comments.push(character);
        } else {
            CommentMaskState::push_mask(character, &mut comments);
        }
    }
    comments
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum CommentMaskState {
    Code,
    Quoted { delimiter: char, escaped: bool },
    LineComment,
    BlockComment,
}

impl CommentMaskState {
    fn consume(self, character: char, next: Option<char>, result: &mut String) -> (Self, bool) {
        match self {
            Self::Code => Self::consume_code(character, next, result),
            Self::Quoted { delimiter, escaped } => {
                result.push(character);
                (Self::quoted_state(delimiter, escaped, character), false)
            }
            Self::LineComment => {
                Self::consume_line_comment(character, result);
                (
                    if character == '\n' {
                        Self::Code
                    } else {
                        Self::LineComment
                    },
                    false,
                )
            }
            Self::BlockComment => Self::consume_block_comment(character, next, result),
        }
    }

    fn consume_code(character: char, next: Option<char>, result: &mut String) -> (Self, bool) {
        match (character, next) {
            ('/', Some('/')) => {
                result.push_str("  ");
                (Self::LineComment, true)
            }
            ('/', Some('*')) => {
                result.push_str("  ");
                (Self::BlockComment, true)
            }
            (delimiter @ ('"' | '\'' | '`'), _) => {
                result.push(character);
                (
                    Self::Quoted {
                        delimiter,
                        escaped: false,
                    },
                    false,
                )
            }
            _ => {
                result.push(character);
                (Self::Code, false)
            }
        }
    }

    fn quoted_state(delimiter: char, escaped: bool, character: char) -> Self {
        if escaped {
            Self::Quoted {
                delimiter,
                escaped: false,
            }
        } else if character == '\\' {
            Self::Quoted {
                delimiter,
                escaped: true,
            }
        } else if character == delimiter {
            Self::Code
        } else {
            Self::Quoted {
                delimiter,
                escaped: false,
            }
        }
    }

    fn consume_line_comment(character: char, result: &mut String) {
        if character == '\n' {
            result.push('\n');
        } else {
            Self::push_mask(character, result);
        }
    }

    fn consume_block_comment(
        character: char,
        next: Option<char>,
        result: &mut String,
    ) -> (Self, bool) {
        if character == '*' && next == Some('/') {
            result.push_str("  ");
            (Self::Code, true)
        } else {
            Self::consume_line_comment(character, result);
            (Self::BlockComment, false)
        }
    }

    fn push_mask(character: char, result: &mut String) {
        for _ in 0..character.len_utf8() {
            result.push(' ');
        }
    }
}

pub(crate) fn without_comments(source: &str) -> String {
    let mut result = String::with_capacity(source.len());
    let mut state = CommentMaskState::Code;
    let mut index = 0;
    while let Some(character) = source[index..].chars().next() {
        if matches!(state, CommentMaskState::Code)
            && let Some(end) = javascript_or_jsx_regex_literal_end(source, index)
        {
            result.push_str(&source[index..end]);
            index = end;
            continue;
        }
        index += character.len_utf8();
        let next = source[index..].chars().next();
        let (next_state, consume_next) = state.consume(character, next, &mut result);
        state = next_state;
        if consume_next {
            index += next.map_or(0, char::len_utf8);
        }
    }
    result
}

fn javascript_or_jsx_regex_literal_end(source: &str, index: usize) -> Option<usize> {
    if source.as_bytes()[index] == b'/'
        && index > 0
        && source.as_bytes()[index - 1] == b'<'
        && jsx_inner_html::is_closing_tag(&source[index + 1..])
    {
        // A JSX closing tag is not a regex extending across following code.
        return None;
    }
    javascript_regex_literal_end(source, index)
}

#[derive(Clone, Copy)]
struct TemplateLiteralMaskState {
    in_template: bool,
    escaped: bool,
}

impl TemplateLiteralMaskState {
    fn new() -> Self {
        Self {
            in_template: false,
            escaped: false,
        }
    }

    fn consume(&mut self, character: char, result: &mut String) {
        if self.in_template {
            self.consume_template(character, result);
        } else {
            self.consume_code(character, result);
        }
    }

    fn consume_code(&mut self, character: char, result: &mut String) {
        if character == '`' {
            self.in_template = true;
            result.push(' ');
        } else {
            result.push(character);
        }
    }

    fn consume_template(&mut self, character: char, result: &mut String) {
        if character == '\n' {
            result.push('\n');
            self.escaped = false;
            return;
        }
        result.push(' ');
        if self.escaped {
            self.escaped = false;
        } else if character == '\\' {
            self.escaped = true;
        } else if character == '`' {
            self.in_template = false;
        }
    }
}

pub(super) fn without_template_literals(source: &str) -> String {
    let mut result = String::with_capacity(source.len());
    let mut state = TemplateLiteralMaskState::new();
    for character in source.chars() {
        state.consume(character, &mut result);
    }
    result
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum LiteralMaskMode {
    Code,
    SingleQuoted,
    DoubleQuoted,
    Template,
    Comment(CommentMaskState),
}

struct LiteralMaskState {
    mode: LiteralMaskMode,
    template_return_depths: Vec<usize>,
    interpolation_depth: usize,
    escaped: bool,
}

impl LiteralMaskState {
    fn new() -> Self {
        Self {
            mode: LiteralMaskMode::Code,
            template_return_depths: Vec::new(),
            interpolation_depth: 0,
            escaped: false,
        }
    }

    fn consume(&mut self, character: char, next: Option<char>, result: &mut String) -> usize {
        match self.mode {
            LiteralMaskMode::Code => self.consume_code(character, next, result),
            LiteralMaskMode::SingleQuoted => {
                self.consume_quoted(character, '\'', result);
                1
            }
            LiteralMaskMode::DoubleQuoted => {
                self.consume_quoted(character, '"', result);
                1
            }
            LiteralMaskMode::Template => self.consume_template(character, next, result),
            LiteralMaskMode::Comment(state) => {
                let (state, consume_next) = state.consume(character, next, result);
                self.mode = if state == CommentMaskState::Code {
                    LiteralMaskMode::Code
                } else {
                    LiteralMaskMode::Comment(state)
                };
                if consume_next { 2 } else { 1 }
            }
        }
    }

    fn consume_code(&mut self, character: char, next: Option<char>, result: &mut String) -> usize {
        match (character, next) {
            ('/', Some('/' | '*')) => {
                let (state, _) = CommentMaskState::consume_code(character, next, result);
                self.mode = LiteralMaskMode::Comment(state);
                return 2;
            }
            ('\'', _) => {
                self.mode = LiteralMaskMode::SingleQuoted;
                result.push(' ');
            }
            ('"', _) => {
                self.mode = LiteralMaskMode::DoubleQuoted;
                result.push(' ');
            }
            ('`', _) => {
                self.template_return_depths.push(self.interpolation_depth);
                self.mode = LiteralMaskMode::Template;
                result.push(' ');
            }
            ('{', _) if self.interpolation_depth > 0 => {
                self.interpolation_depth += 1;
                result.push(character);
            }
            ('}', _) if self.interpolation_depth > 0 => {
                self.interpolation_depth -= 1;
                if self.interpolation_depth == 0 {
                    self.mode = LiteralMaskMode::Template;
                    result.push(' ');
                } else {
                    result.push(character);
                }
            }
            _ => result.push(character),
        }
        1
    }

    fn consume_quoted(&mut self, character: char, delimiter: char, result: &mut String) {
        if character == '\n' {
            result.push('\n');
            self.escaped = false;
            return;
        }
        result.push(' ');
        if self.escaped {
            self.escaped = false;
        } else if character == '\\' {
            self.escaped = true;
        } else if character == delimiter {
            self.mode = LiteralMaskMode::Code;
        }
    }

    fn consume_template(
        &mut self,
        character: char,
        next: Option<char>,
        result: &mut String,
    ) -> usize {
        if character == '\n' {
            result.push('\n');
            self.escaped = false;
            return 1;
        }
        if !self.escaped && character == '$' && next == Some('{') {
            result.push_str("  ");
            self.mode = LiteralMaskMode::Code;
            self.interpolation_depth = 1;
            return 2;
        }
        result.push(' ');
        if self.escaped {
            self.escaped = false;
        } else if character == '\\' {
            self.escaped = true;
        } else if character == '`' {
            self.mode = LiteralMaskMode::Code;
            self.interpolation_depth = self.template_return_depths.pop().unwrap_or(0);
        }
        1
    }
}

pub(super) fn without_string_literal_text(source: &str) -> String {
    let mut result = String::with_capacity(source.len());
    let mut state = LiteralMaskState::new();
    let mut index = 0;
    while let Some(character) = source[index..].chars().next() {
        if state.mode == LiteralMaskMode::Code
            && let Some(end) = javascript_or_jsx_regex_literal_end(source, index)
        {
            result.extend(std::iter::repeat_n(' ', end - index));
            index = end;
            continue;
        }
        index += character.len_utf8();
        let next = source[index..].chars().next();
        if state.consume(character, next, &mut result) == 2 {
            index += 1;
        }
    }
    result
}
