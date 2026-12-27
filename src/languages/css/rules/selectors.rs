#[derive(Clone, Copy)]
enum UniversalSelectorLexicalState {
    Selector,
    Quoted(u8),
}

struct UniversalSelectorScanner<'a> {
    bytes: &'a [u8],
    index: usize,
    brackets: usize,
    state: UniversalSelectorLexicalState,
}

impl<'a> UniversalSelectorScanner<'a> {
    fn new(selector: &'a str) -> Self {
        Self {
            bytes: selector.as_bytes(),
            index: 0,
            brackets: 0,
            state: UniversalSelectorLexicalState::Selector,
        }
    }

    fn consume_selector_byte(&mut self, byte: u8) -> bool {
        match byte {
            delimiter @ (b'"' | b'\'') => {
                self.state = UniversalSelectorLexicalState::Quoted(delimiter);
            }
            b'[' => self.brackets += 1,
            b']' => self.brackets = self.brackets.saturating_sub(1),
            b'*' => return self.brackets == 0,
            _ => {}
        }
        false
    }

    fn consume_quoted_byte(&mut self, byte: u8, delimiter: u8) {
        if byte == b'\\' && self.index < self.bytes.len() {
            self.index += 1;
        } else if byte == delimiter {
            self.state = UniversalSelectorLexicalState::Selector;
        }
    }
}

impl Iterator for UniversalSelectorScanner<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(&byte) = self.bytes.get(self.index) {
            let index = self.index;
            self.index += 1;
            match self.state {
                UniversalSelectorLexicalState::Selector => {
                    if self.consume_selector_byte(byte) {
                        return Some(index);
                    }
                }
                UniversalSelectorLexicalState::Quoted(delimiter) => {
                    self.consume_quoted_byte(byte, delimiter);
                }
            }
        }
        None
    }
}

fn qualifies_as_universal_selector(bytes: &[u8], index: usize) -> bool {
    index == 0
        || matches!(
            bytes[index - 1],
            b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'+' | b'~' | b',' | b'(' | b'|'
        )
}

pub(super) fn has_universal_selector_token(selector: &str) -> bool {
    let bytes = selector.as_bytes();
    UniversalSelectorScanner::new(selector)
        .any(|index| qualifies_as_universal_selector(bytes, index))
}

pub(super) fn selector_list(selector: &str) -> Vec<&str> {
    let bytes = selector.as_bytes();
    let mut parentheses = 0usize;
    let mut brackets = 0usize;
    let mut start = 0usize;
    let mut result = Vec::new();
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' => parentheses += 1,
            b')' => parentheses = parentheses.saturating_sub(1),
            b'[' => brackets += 1,
            b']' => brackets = brackets.saturating_sub(1),
            b',' if parentheses == 0 && brackets == 0 => {
                result.push(selector[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    result.push(selector[start..].trim());
    result
}

#[derive(Clone, Copy)]
enum SelectorDepthToken {
    ExplicitCombinator,
    Whitespace {
        preceding: Option<u8>,
        following: Option<u8>,
    },
}

impl SelectorDepthToken {
    fn increases_depth(self) -> bool {
        match self {
            Self::ExplicitCombinator => true,
            Self::Whitespace {
                preceding,
                following,
            } => {
                preceding.is_some_and(is_compound_selector_edge)
                    && following.is_some_and(is_compound_selector_edge)
            }
        }
    }
}

fn is_compound_selector_edge(byte: u8) -> bool {
    !is_css_combinator(byte) && byte != b','
}

struct SelectorDepthScanner<'a> {
    bytes: &'a [u8],
    index: usize,
    parentheses: usize,
    brackets: usize,
}

impl<'a> SelectorDepthScanner<'a> {
    fn new(selector: &'a str) -> Self {
        Self {
            bytes: selector.as_bytes(),
            index: 0,
            parentheses: 0,
            brackets: 0,
        }
    }

    fn consume_nested_byte(&mut self, byte: u8) -> bool {
        if self.brackets > 0 {
            if byte == b']' {
                self.brackets -= 1;
            }
            return true;
        }
        if self.parentheses > 0 {
            match byte {
                b'(' => self.parentheses += 1,
                b')' => self.parentheses -= 1,
                b'[' => self.brackets += 1,
                _ => {}
            }
            return true;
        }
        match byte {
            b'(' => self.parentheses += 1,
            b'[' => self.brackets += 1,
            _ => return false,
        }
        true
    }

    fn consume_whitespace(&mut self, start: usize) -> SelectorDepthToken {
        while self
            .bytes
            .get(self.index)
            .is_some_and(|byte| is_css_whitespace(*byte))
        {
            self.index += 1;
        }
        SelectorDepthToken::Whitespace {
            preceding: start.checked_sub(1).map(|index| self.bytes[index]),
            following: self.bytes.get(self.index).copied(),
        }
    }
}

impl Iterator for SelectorDepthScanner<'_> {
    type Item = SelectorDepthToken;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(&byte) = self.bytes.get(self.index) {
            let index = self.index;
            self.index += 1;
            if self.consume_nested_byte(byte) {
                continue;
            }
            if is_css_combinator(byte) {
                return Some(SelectorDepthToken::ExplicitCombinator);
            }
            if is_css_whitespace(byte) {
                return Some(self.consume_whitespace(index));
            }
        }
        None
    }
}

pub(super) fn selector_depth(selector: &str) -> usize {
    SelectorDepthScanner::new(selector)
        .filter(|token| token.increases_depth())
        .count()
}

pub(super) fn is_css_whitespace(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

fn is_css_combinator(byte: u8) -> bool {
    matches!(byte, b'+' | b'>' | b'~')
}
