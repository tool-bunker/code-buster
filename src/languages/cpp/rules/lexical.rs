fn mask_cpp_character(result: &mut String, character: char) {
    if character == '\n' {
        result.push('\n');
    } else {
        result.extend(std::iter::repeat_n(' ', character.len_utf8()));
    }
}

pub(crate) fn mask_cpp_source_non_code(source: &str) -> String {
    let mut result = String::with_capacity(source.len());
    let mut state = MaskState::Code;
    let mut characters = source.char_indices().peekable();
    while let Some((offset, character)) = characters.next() {
        if matches!(state, MaskState::Code)
            && character == 'R'
            && try_mask_cpp_raw_string(source, offset, &mut characters, &mut result)
        {
            continue;
        }
        let next = characters.peek().map(|(_, character)| *character);
        let (next_state, action) = mask_transition(state, character, next);
        state = next_state;
        match action {
            MaskAction::Copy => result.push(character),
            MaskAction::Mask => mask_cpp_character(&mut result, character),
            MaskAction::MaskPair => {
                result.push_str("  ");
                characters.next();
            }
            MaskAction::Stop => {
                result.push(' ');
                mask_cpp_line_comment(&mut characters, &mut result);
            }
        }
    }
    result
}

fn try_mask_cpp_raw_string(
    source: &str,
    start: usize,
    characters: &mut std::iter::Peekable<impl Iterator<Item = (usize, char)>>,
    result: &mut String,
) -> bool {
    let Some(end) = cpp_raw_string_end(source, start) else {
        return false;
    };
    result.push(' ');
    while let Some((_, character)) = characters.next_if(|(offset, _)| *offset < end) {
        mask_cpp_character(result, character);
    }
    true
}

fn mask_cpp_line_comment(
    characters: &mut impl Iterator<Item = (usize, char)>,
    result: &mut String,
) {
    let mut previous = None;
    for (_, character) in characters.by_ref() {
        if character == '\n' {
            result.push('\n');
            if previous != Some('\\') {
                break;
            }
            previous = None;
        } else {
            mask_cpp_character(result, character);
            if character != '\r' {
                previous = Some(character);
            }
        }
    }
}

fn cpp_raw_string_end(source: &str, start: usize) -> Option<usize> {
    let tail = source[start..].strip_prefix("R\"")?;
    let open = tail.find('(')?;
    let delimiter = &tail[..open];
    if delimiter.len() > 16
        || delimiter
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'\\' | b')'))
    {
        return None;
    }
    let body = start + 2 + open + 1;
    source[body..].match_indices(')').find_map(|(offset, _)| {
        let after_close = body + offset + 1;
        source[after_close..]
            .strip_prefix(delimiter)
            .is_some_and(|tail| tail.starts_with('"'))
            .then_some(after_close + delimiter.len() + 1)
    })
}

#[derive(Clone, Copy)]
enum BraceLexicalState {
    Code,
    Quoted(char),
    Escaped(char),
}

struct BraceLexicalScanner {
    state: BraceLexicalState,
    delta: isize,
}

impl BraceLexicalScanner {
    fn scan(line: &str) -> isize {
        let mut scanner = Self {
            state: BraceLexicalState::Code,
            delta: 0,
        };
        let mut characters = line.chars().peekable();
        while let Some(character) = characters.next() {
            if !scanner.advance(character, characters.peek().copied()) {
                break;
            }
        }
        scanner.delta
    }

    fn advance(&mut self, character: char, next: Option<char>) -> bool {
        match self.state {
            BraceLexicalState::Code => self.advance_code(character, next),
            BraceLexicalState::Quoted(delimiter) => {
                self.advance_quoted(character, delimiter);
                true
            }
            BraceLexicalState::Escaped(delimiter) => {
                self.state = BraceLexicalState::Quoted(delimiter);
                true
            }
        }
    }

    fn advance_code(&mut self, character: char, next: Option<char>) -> bool {
        match character {
            '"' | '\'' | '`' => self.state = BraceLexicalState::Quoted(character),
            '/' if next == Some('/') => return false,
            '{' => self.delta += 1,
            '}' => self.delta -= 1,
            _ => {}
        }
        true
    }

    fn advance_quoted(&mut self, character: char, delimiter: char) {
        self.state = if character == '\\' {
            BraceLexicalState::Escaped(delimiter)
        } else if character == delimiter {
            BraceLexicalState::Code
        } else {
            BraceLexicalState::Quoted(delimiter)
        };
    }
}

pub(super) fn brace_delta(line: &str) -> isize {
    BraceLexicalScanner::scan(line)
}

#[derive(Clone, Copy)]
enum MaskState {
    Code,
    Quoted { delimiter: char, escaped: bool },
    BlockComment,
}

enum MaskAction {
    Copy,
    Mask,
    MaskPair,
    Stop,
}

pub(super) fn mask_non_code(line: &str, in_block_comment: &mut bool) -> String {
    let mut result = String::new();
    let characters = line.chars().collect::<Vec<_>>();
    let mut state = if *in_block_comment {
        MaskState::BlockComment
    } else {
        MaskState::Code
    };
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        let next = characters.get(index + 1).copied();
        let (next_state, action) = mask_transition(state, character, next);
        state = next_state;
        match action {
            MaskAction::Copy => result.push(character),
            MaskAction::Mask => result.push(' '),
            MaskAction::MaskPair => {
                result.push(' ');
                index += 1;
            }
            MaskAction::Stop => break,
        }
        index += 1;
    }
    *in_block_comment = matches!(state, MaskState::BlockComment);
    result
}

fn mask_transition(
    state: MaskState,
    character: char,
    next: Option<char>,
) -> (MaskState, MaskAction) {
    match state {
        MaskState::Code => code_mask_transition(character, next),
        MaskState::Quoted { delimiter, escaped } => {
            quoted_mask_transition(character, delimiter, escaped)
        }
        MaskState::BlockComment => block_comment_mask_transition(character, next),
    }
}

fn code_mask_transition(character: char, next: Option<char>) -> (MaskState, MaskAction) {
    match (character, next) {
        ('"' | '\'' | '`', _) => (
            MaskState::Quoted {
                delimiter: character,
                escaped: false,
            },
            MaskAction::Mask,
        ),
        ('/', Some('*')) => (MaskState::BlockComment, MaskAction::MaskPair),
        ('/', Some('/')) => (MaskState::Code, MaskAction::Stop),
        _ => (MaskState::Code, MaskAction::Copy),
    }
}

fn quoted_mask_transition(
    character: char,
    delimiter: char,
    escaped: bool,
) -> (MaskState, MaskAction) {
    let state = if escaped {
        MaskState::Quoted {
            delimiter,
            escaped: false,
        }
    } else if character == '\\' {
        MaskState::Quoted {
            delimiter,
            escaped: true,
        }
    } else if character == delimiter {
        MaskState::Code
    } else {
        MaskState::Quoted {
            delimiter,
            escaped: false,
        }
    };
    (state, MaskAction::Mask)
}

fn block_comment_mask_transition(character: char, next: Option<char>) -> (MaskState, MaskAction) {
    if character == '*' && next == Some('/') {
        (MaskState::Code, MaskAction::MaskPair)
    } else {
        (MaskState::BlockComment, MaskAction::Mask)
    }
}
