use super::Analyzer;

impl Analyzer<'_> {
    pub(super) fn is_bare_identifier(&self, index: usize) -> bool {
        let tokens = &self.parsed.tokens;
        if index == 0 {
            return true;
        }
        !(tokens[index - 1].is_symbol(b'.')
            || index >= 2 && tokens[index - 1].is_symbol(b':') && tokens[index - 2].is_symbol(b':'))
    }

    pub(super) fn find_control_body(&self, start: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        let mut index = start;
        while index < tokens.len() {
            if tokens[index].is_symbol(b'{') {
                return self.parsed.matching(index).map(|_| index);
            }
            if tokens[index].is_symbol(b';') {
                return None;
            }
            if matches!(tokens[index].symbol(), Some(b'(' | b'[')) {
                index = self.parsed.matching(index)? + 1;
            } else {
                index += 1;
            }
        }
        None
    }

    pub(super) fn find_top_level_ident(&self, start: usize, expected: &str) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        let mut index = start;
        while index < tokens.len() {
            if tokens[index].is_ident(expected) {
                return Some(index);
            }
            if tokens[index].is_symbol(b';') {
                return None;
            }
            if matches!(tokens[index].symbol(), Some(b'(' | b'[' | b'{')) {
                index = self.parsed.matching(index)? + 1;
            } else {
                index += 1;
            }
        }
        None
    }

    pub(super) fn find_statement_semicolon(&self, start: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        let mut index = start;
        while index < tokens.len() {
            if tokens[index].is_symbol(b';') {
                return Some(index);
            }
            if matches!(tokens[index].symbol(), Some(b'(' | b'[' | b'{')) {
                index = self.parsed.matching(index)? + 1;
            } else {
                index += 1;
            }
        }
        None
    }

    pub(super) fn find_top_level_symbol(
        &self,
        start: usize,
        end: usize,
        symbol: u8,
    ) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        let mut index = start;
        while index < end {
            if tokens[index].is_symbol(symbol) {
                return Some(index);
            }
            if matches!(tokens[index].symbol(), Some(b'(' | b'[' | b'{')) {
                let close = self.parsed.matching(index)?;
                if close >= end {
                    return None;
                }
                index = close + 1;
            } else {
                index += 1;
            }
        }
        None
    }

    pub(super) fn top_level_segments(&self, start: usize, end: usize) -> Vec<(usize, usize)> {
        let tokens = &self.parsed.tokens;
        let mut segments = Vec::new();
        let mut segment_start = start;
        let mut index = start;
        while index < end {
            if tokens[index].is_symbol(b',') {
                segments.push((segment_start, index));
                segment_start = index + 1;
                index += 1;
            } else if matches!(tokens[index].symbol(), Some(b'(' | b'[' | b'{')) {
                let Some(close) = self.parsed.matching(index) else {
                    break;
                };
                index = close + 1;
            } else {
                index += 1;
            }
        }
        segments.push((segment_start, end));
        segments
    }
}
