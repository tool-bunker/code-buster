#[derive(Clone, Copy)]
enum StringScanState {
    Code,
    Regular { delimiter: char, escaped: bool },
    Verbatim,
}

enum StringScanAction {
    Keep,
    Mask,
    MaskPair,
}

impl StringScanState {
    fn advance(
        &mut self,
        character: char,
        next: Option<char>,
        previous: Option<char>,
    ) -> StringScanAction {
        match *self {
            Self::Code => self.advance_code(character, previous),
            Self::Regular { delimiter, escaped } => {
                self.advance_regular(character, delimiter, escaped)
            }
            Self::Verbatim => self.advance_verbatim(character, next),
        }
    }

    fn advance_code(&mut self, character: char, previous: Option<char>) -> StringScanAction {
        if character != '"' && character != '\'' {
            return StringScanAction::Keep;
        }
        *self = if character == '"' && previous == Some('@') {
            Self::Verbatim
        } else {
            Self::Regular {
                delimiter: character,
                escaped: false,
            }
        };
        StringScanAction::Mask
    }

    fn advance_regular(
        &mut self,
        character: char,
        delimiter: char,
        escaped: bool,
    ) -> StringScanAction {
        if escaped {
            *self = Self::Regular {
                delimiter,
                escaped: false,
            };
        } else if character == '\\' {
            *self = Self::Regular {
                delimiter,
                escaped: true,
            };
        } else if character == delimiter {
            *self = Self::Code;
        }
        StringScanAction::Mask
    }

    fn advance_verbatim(&mut self, character: char, next: Option<char>) -> StringScanAction {
        if character != '"' {
            return StringScanAction::Mask;
        }
        if next == Some('"') {
            return StringScanAction::MaskPair;
        }
        *self = Self::Code;
        StringScanAction::Mask
    }
}

pub(super) struct CodeCharacters<'a> {
    characters: std::iter::Peekable<std::str::Chars<'a>>,
    state: StringScanState,
    previous: Option<char>,
}

impl<'a> CodeCharacters<'a> {
    pub(super) fn new(source: &'a str) -> Self {
        Self {
            characters: source.chars().peekable(),
            state: StringScanState::Code,
            previous: None,
        }
    }
}

impl Iterator for CodeCharacters<'_> {
    type Item = char;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let character = self.characters.next()?;
            let action =
                self.state
                    .advance(character, self.characters.peek().copied(), self.previous);
            self.previous = Some(character);
            match action {
                StringScanAction::Keep => return Some(character),
                StringScanAction::Mask => {}
                StringScanAction::MaskPair => self.previous = self.characters.next(),
            }
        }
    }
}

pub(super) fn strip_strings(line: &str) -> String {
    let mut result = String::with_capacity(line.len());
    result.extend(CodeCharacters::new(line));
    result
}

pub(super) fn without_comments(source: &str) -> String {
    CommentScanner::new(source).scan()
}

#[derive(Clone, Copy)]
enum CommentScanState {
    Code,
    BlockComment,
    LineComment,
    Quoted { delimiter: char, verbatim: bool },
    Raw { width: usize },
}

struct Interpolation {
    literal: CommentScanState,
    width: usize,
    depth: usize,
}

pub(super) struct CommentScanner {
    characters: Vec<char>,
    result: String,
    state: CommentScanState,
    index: usize,
    mask_strings: bool,
    keep_expressions: bool,
    brace_width: usize,
    expressions: Vec<Interpolation>,
}

impl CommentScanner {
    fn new(source: &str) -> Self {
        Self {
            characters: source.chars().collect(),
            result: String::with_capacity(source.len()),
            state: CommentScanState::Code,
            index: 0,
            mask_strings: false,
            keep_expressions: false,
            brace_width: 0,
            expressions: Vec::new(),
        }
    }

    pub(super) fn code_mask(source: &str) -> String {
        let mut scanner = Self::new(source);
        scanner.mask_strings = true;
        scanner.scan()
    }

    pub(super) fn dependency_mask(source: &str) -> String {
        let mut scanner = Self::new(source);
        scanner.mask_strings = true;
        scanner.keep_expressions = true;
        scanner.scan()
    }

    fn scan(mut self) -> String {
        while self.index < self.characters.len() {
            let character = self.characters[self.index];
            let next = self.characters.get(self.index + 1).copied();
            if self.keep_expressions && self.interpolation_boundary(character, next) {
                continue;
            }
            match self.state {
                CommentScanState::Code => self.scan_code(character, next),
                CommentScanState::BlockComment => self.scan_block_comment(character, next),
                CommentScanState::LineComment => self.scan_line_comment(character),
                CommentScanState::Quoted {
                    delimiter,
                    verbatim,
                } => self.scan_quoted(character, next, delimiter, verbatim),
                CommentScanState::Raw { width } => self.scan_raw(character, width),
            }
            self.index += 1;
        }
        self.result
    }

    // Keep expressions executable without exposing the surrounding literal.
    // The stack lets nested strings and comments reuse the normal scanner.
    fn interpolation_boundary(&mut self, character: char, next: Option<char>) -> bool {
        match self.state {
            CommentScanState::Code => self.expression_brace(character),
            CommentScanState::Quoted { delimiter: '"', .. } | CommentScanState::Raw { .. }
                if character == '{' && self.brace_width > 0 =>
            {
                let width = self.brace_width;
                if !matches!(self.state, CommentScanState::Raw { .. }) && next == Some('{') {
                    self.result.push_str("  ");
                    self.index += 2;
                    return true;
                }
                if !self.characters[self.index..]
                    .get(..width)
                    .is_some_and(|run| run.iter().all(|&c| c == '{'))
                {
                    return false;
                }
                self.expressions.push(Interpolation {
                    literal: self.state,
                    width,
                    depth: 0,
                });
                self.state = CommentScanState::Code;
                self.result.extend(std::iter::repeat_n(' ', width));
                self.index += width;
                true
            }
            _ => false,
        }
    }

    fn expression_brace(&mut self, character: char) -> bool {
        let Some(expression) = self.expressions.last_mut() else {
            return false;
        };
        match character {
            '{' => expression.depth += 1,
            '}' if expression.depth > 0 => expression.depth -= 1,
            '}' => {
                self.state = expression.literal;
                self.brace_width = expression.width;
                self.expressions.pop();
                self.result.push(' ');
                self.index += 1;
                return true;
            }
            _ => {}
        }
        false
    }

    fn push_quoted(&mut self, character: char) {
        if self.mask_strings && !matches!(character, '\n' | '\r') {
            self.result
                .extend(std::iter::repeat_n(' ', character.len_utf8()));
        } else {
            self.result.push(character);
        }
    }

    fn scan_raw(&mut self, character: char, width: usize) {
        if character == '"'
            && self.characters[self.index..]
                .iter()
                .take_while(|candidate| **candidate == '"')
                .count()
                >= width
        {
            for _ in 0..width {
                self.push_quoted('"');
            }
            self.index += width - 1;
            self.state = CommentScanState::Code;
        } else if matches!(character, '\n' | '\r') {
            self.result.push(character);
        } else {
            // Legacy line-based consumers cannot carry a multiline raw-literal
            // state. Keep its contents opaque in both scanner views.
            self.result
                .extend(std::iter::repeat_n(' ', character.len_utf8()));
        }
    }

    fn scan_block_comment(&mut self, character: char, next: Option<char>) {
        if character == '*' && next == Some('/') {
            self.state = CommentScanState::Code;
            self.index += 1;
            if self.mask_strings {
                self.result.push_str("  ");
            }
        } else if character == '\n' {
            self.result.push('\n');
        } else if self.mask_strings {
            self.result
                .extend(std::iter::repeat_n(' ', character.len_utf8()));
        }
    }

    fn scan_line_comment(&mut self, character: char) {
        if character == '\n' {
            self.state = CommentScanState::Code;
            self.result.push('\n');
        } else if self.mask_strings {
            self.result
                .extend(std::iter::repeat_n(' ', character.len_utf8()));
        }
    }

    fn scan_quoted(
        &mut self,
        character: char,
        next: Option<char>,
        delimiter: char,
        verbatim: bool,
    ) {
        self.push_quoted(character);
        if !verbatim && character == '\\' {
            if let Some(escaped) = next {
                self.push_quoted(escaped);
                self.index += 1;
            }
        } else if character == delimiter {
            if verbatim && next == Some(delimiter) {
                self.push_quoted(delimiter);
                self.index += 1;
            } else {
                self.state = CommentScanState::Code;
            }
        }
    }

    fn scan_code(&mut self, character: char, next: Option<char>) {
        if character == '/' && next == Some('/') {
            self.state = CommentScanState::LineComment;
            self.index += 1;
            if self.mask_strings {
                self.result.push_str("  ");
            }
            return;
        }
        if character == '/' && next == Some('*') {
            self.state = CommentScanState::BlockComment;
            self.index += 1;
            if self.mask_strings {
                self.result.push_str("  ");
            }
            return;
        }
        if character == '"' {
            self.scan_double_quote();
        } else if character == '\'' {
            self.state = CommentScanState::Quoted {
                delimiter: character,
                verbatim: false,
            };
        }
        if matches!(character, '"' | '\'') {
            self.push_quoted(character);
        } else {
            self.result.push(character);
        }
    }

    fn scan_double_quote(&mut self) {
        let prefix = &self.characters[..self.index];
        if self.keep_expressions {
            self.brace_width = prefix
                .strip_suffix(&['@'])
                .unwrap_or(prefix)
                .iter()
                .rev()
                .take_while(|&&ch| ch == '$')
                .count();
        }
        let width = self.characters[self.index..]
            .iter()
            .take_while(|candidate| **candidate == '"')
            .count();
        if width >= 3 {
            for _ in 1..width {
                self.push_quoted('"');
            }
            self.index += width - 1;
            self.state = CommentScanState::Raw { width };
        } else {
            self.state = CommentScanState::Quoted {
                delimiter: '"',
                verbatim: prefix.ends_with(&['@'])
                    || (self.keep_expressions && prefix.ends_with(&['@', '$'])),
            };
        }
    }
}
