use super::JAVA_VARIABLE_DECLARATION;

pub(super) fn matching_delimiter(
    source: &str,
    open: usize,
    opening: char,
    closing: char,
) -> Option<usize> {
    let mut depth = 0;
    for (offset, character) in source[open..].char_indices() {
        if character == opening {
            depth += 1;
        } else if character == closing {
            depth -= 1;
            if depth == 0 {
                return Some(open + offset);
            }
        }
    }
    None
}

pub(super) fn java_source_without_comments(source: &str) -> String {
    let mut in_block_comment = false;
    source
        .split('\n')
        .map(|line| {
            let (code, next) = java_code_without_comments(line, in_block_comment);
            in_block_comment = next;
            code
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Clone, Copy)]
enum JavaCommentScanState {
    Code,
    BlockComment,
    LineComment,
    Quoted(char),
}

impl JavaCommentScanState {
    fn consume(self, character: char, next: Option<char>, result: &mut String) -> (Self, bool) {
        match self {
            Self::Code => Self::consume_code(character, next, result),
            Self::BlockComment => Self::consume_block_comment(character, next, result),
            Self::LineComment => {
                push_masked_character(character, result);
                (Self::LineComment, false)
            }
            Self::Quoted(delimiter) => Self::consume_quoted(character, next, delimiter, result),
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
            (delimiter @ ('"' | '\''), _) => {
                result.push(delimiter);
                (Self::Quoted(delimiter), false)
            }
            _ => {
                result.push(character);
                (Self::Code, false)
            }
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
            push_masked_character(character, result);
            (Self::BlockComment, false)
        }
    }

    fn consume_quoted(
        character: char,
        next: Option<char>,
        delimiter: char,
        result: &mut String,
    ) -> (Self, bool) {
        result.push(character);
        match (character, next) {
            ('\\', Some(escaped)) => {
                result.push(escaped);
                (Self::Quoted(delimiter), true)
            }
            _ if character == delimiter => (Self::Code, false),
            _ => (Self::Quoted(delimiter), false),
        }
    }
}

pub(super) fn java_code_without_comments(line: &str, in_block_comment: bool) -> (String, bool) {
    let mut result = String::with_capacity(line.len());
    let mut state = if in_block_comment {
        JavaCommentScanState::BlockComment
    } else {
        JavaCommentScanState::Code
    };
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        let (next_state, consume_next) =
            state.consume(character, characters.peek().copied(), &mut result);
        state = next_state;
        if consume_next {
            let _ = characters.next();
        }
    }
    (result, matches!(state, JavaCommentScanState::BlockComment))
}

#[derive(Clone, Copy)]
enum JavaQuoteScanState {
    Code,
    Quoted(char),
}

impl JavaQuoteScanState {
    fn consume(self, character: char, next: Option<char>, result: &mut String) -> (Self, bool) {
        match self {
            Self::Code => Self::consume_code(character, result),
            Self::Quoted(delimiter) => Self::consume_quoted(character, next, delimiter, result),
        }
    }

    fn consume_code(character: char, result: &mut String) -> (Self, bool) {
        if matches!(character, '"' | '\'') {
            result.push(' ');
            (Self::Quoted(character), false)
        } else {
            result.push(character);
            (Self::Code, false)
        }
    }

    fn consume_quoted(
        character: char,
        next: Option<char>,
        delimiter: char,
        result: &mut String,
    ) -> (Self, bool) {
        push_masked_character(character, result);
        if character == '\\' {
            return Self::consume_escape(next, delimiter, result);
        }
        if character == delimiter {
            (Self::Code, false)
        } else {
            (Self::Quoted(delimiter), false)
        }
    }

    fn consume_escape(escaped: Option<char>, delimiter: char, result: &mut String) -> (Self, bool) {
        if let Some(escaped) = escaped {
            push_masked_character(escaped, result);
            (Self::Quoted(delimiter), true)
        } else {
            (Self::Quoted(delimiter), false)
        }
    }
}

fn push_masked_character(character: char, result: &mut String) {
    if character == '\n' {
        result.push('\n');
    } else {
        result.extend(std::iter::repeat_n(' ', character.len_utf8()));
    }
}

pub(super) fn mask_quoted_text(source: &str) -> String {
    let mut result = String::with_capacity(source.len());
    let mut state = JavaQuoteScanState::Code;
    let mut characters = source.chars().peekable();
    while let Some(character) = characters.next() {
        let (next_state, consume_next) =
            state.consume(character, characters.peek().copied(), &mut result);
        state = next_state;
        if consume_next {
            let _ = characters.next();
        }
    }
    result
}

pub(super) fn line_at(source: &str, offset: usize) -> usize {
    source[..offset].matches('\n').count() + 1
}

pub(super) fn is_java_identifier(value: &str) -> bool {
    let mut characters = value.chars();
    characters
        .next()
        .is_some_and(|character| character == '$' || character == '_' || character.is_alphabetic())
        && characters
            .all(|character| character == '$' || character == '_' || character.is_alphanumeric())
}

pub(super) fn java_variable_type_before<'source>(
    code: &'source str,
    variable: &str,
    offset: usize,
) -> Option<(usize, &'source str)> {
    JAVA_VARIABLE_DECLARATION
        .captures_iter(&code[..offset])
        .filter(|capture| &capture[2] == variable)
        .last()
        .and_then(|capture| Some((capture.get(0)?.start(), capture.get(1)?.as_str().trim())))
}

pub(super) fn java_linear_collection_type(variable_type: &str) -> bool {
    variable_type
        .split('<')
        .next()
        .and_then(|base| base.trim().rsplit('.').next())
        .is_some_and(|base| matches!(base, "List" | "ArrayList" | "LinkedList" | "Vector"))
}
