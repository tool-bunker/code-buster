pub(crate) fn masked_lines_with_interpolations(
    source: &str,
    masked_lines: &[String],
) -> Vec<String> {
    let code = super::dart_source_with_interpolations(source, &masked_lines.join("\n"));
    mask_comments(code.split('\n'))
}

pub(crate) fn mask_comments(lines: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<String> {
    let mut masker = LineCommentMasker::default();
    lines
        .into_iter()
        .map(|line| masker.mask_line(line.as_ref()))
        .collect()
}

#[derive(Default)]
struct LineCommentMasker {
    block_depth: usize,
}

enum CommentTransition {
    OpenBlock,
    CloseBlock,
    LineComment,
    MaskByte,
    Advance,
}

impl LineCommentMasker {
    fn mask_line(&mut self, line: &str) -> String {
        let bytes = line.as_bytes();
        let mut masked = bytes.to_vec();
        let mut index = 0usize;
        while index < bytes.len() {
            match self.transition(&bytes[index..]) {
                CommentTransition::OpenBlock => {
                    self.block_depth += 1;
                    masked[index..index + 2].fill(b' ');
                    index += 2;
                }
                CommentTransition::CloseBlock => {
                    self.block_depth -= 1;
                    masked[index..index + 2].fill(b' ');
                    index += 2;
                }
                CommentTransition::LineComment => {
                    masked[index..].fill(b' ');
                    break;
                }
                CommentTransition::MaskByte => {
                    masked[index] = b' ';
                    index += 1;
                }
                CommentTransition::Advance => index += 1,
            }
        }
        String::from_utf8(masked).expect("ASCII comment masking preserves UTF-8")
    }

    fn transition(&self, remaining: &[u8]) -> CommentTransition {
        if self.block_depth > 0 {
            if remaining.starts_with(b"/*") {
                CommentTransition::OpenBlock
            } else if remaining.starts_with(b"*/") {
                CommentTransition::CloseBlock
            } else {
                CommentTransition::MaskByte
            }
        } else if remaining.starts_with(b"//") {
            CommentTransition::LineComment
        } else if remaining.starts_with(b"/*") {
            CommentTransition::OpenBlock
        } else {
            CommentTransition::Advance
        }
    }
}

pub(crate) fn mask_comments_preserving_strings(source: &str) -> String {
    DartCommentMasker::new(source).mask(false)
}

// Flatten newlines inside literals so a line-anchored directive cannot
// start inside one. Keep URI contents and original byte offsets available.
pub(crate) fn directive_source(source: &str) -> String {
    DartCommentMasker::new(source).mask(true)
}

struct DartCommentMasker<'a> {
    bytes: &'a [u8],
    masked: Vec<u8>,
    block_depth: usize,
    quote: Option<u8>,
    triple: bool,
    raw: bool,
    index: usize,
}

impl<'a> DartCommentMasker<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            masked: source.as_bytes().to_vec(),
            block_depth: 0,
            quote: None,
            triple: false,
            raw: false,
            index: 0,
        }
    }

    fn mask(mut self, flatten_literals: bool) -> String {
        while self.index < self.bytes.len() {
            if self.block_depth > 0 {
                self.consume_block_comment();
            } else if self.quote.is_some() {
                if flatten_literals && self.triple && self.bytes[self.index] == b'\n' {
                    self.masked[self.index] = b' ';
                }
                self.consume_quoted_byte();
            } else {
                self.consume_code_byte();
            }
        }
        String::from_utf8(self.masked).expect("ASCII comment masking preserves UTF-8")
    }

    fn consume_block_comment(&mut self) {
        if self.bytes[self.index..].starts_with(b"/*") {
            self.block_depth += 1;
            self.masked[self.index..self.index + 2].fill(b' ');
            self.index += 2;
        } else if self.bytes[self.index..].starts_with(b"*/") {
            self.block_depth -= 1;
            self.masked[self.index..self.index + 2].fill(b' ');
            self.index += 2;
        } else {
            if self.bytes[self.index] != b'\n' {
                self.masked[self.index] = b' ';
            }
            self.index += 1;
        }
    }

    fn consume_quoted_byte(&mut self) {
        let current_quote = self.quote.unwrap_or_default();
        if self.triple && self.bytes[self.index..].starts_with(&[current_quote; 3]) {
            self.close_quote(3);
        } else if !self.triple
            && !self.raw
            && self.bytes[self.index] == b'\\'
            && self.index + 1 < self.bytes.len()
        {
            self.index += 2;
        } else if !self.triple && self.bytes[self.index] == current_quote {
            self.close_quote(1);
        } else {
            self.index += 1;
        }
    }

    fn close_quote(&mut self, width: usize) {
        self.quote = None;
        self.raw = false;
        self.index += width;
    }

    fn consume_code_byte(&mut self) {
        if self.bytes[self.index..].starts_with(b"//") {
            self.consume_line_comment();
        } else if self.bytes[self.index..].starts_with(b"/*") {
            self.block_depth = 1;
            self.masked[self.index..self.index + 2].fill(b' ');
            self.index += 2;
        } else if matches!(self.bytes[self.index], b'\'' | b'"') {
            self.open_quote();
        } else {
            self.index += 1;
        }
    }

    fn consume_line_comment(&mut self) {
        while self.index < self.bytes.len() && self.bytes[self.index] != b'\n' {
            self.masked[self.index] = b' ';
            self.index += 1;
        }
    }

    fn open_quote(&mut self) {
        let current_quote = self.bytes[self.index];
        self.raw = self.index > 0
            && matches!(self.bytes[self.index - 1], b'r' | b'R')
            && (self.index == 1
                || !(self.bytes[self.index - 2].is_ascii_alphanumeric()
                    || self.bytes[self.index - 2] == b'_'));
        self.triple = self.bytes[self.index..].starts_with(&[current_quote; 3]);
        self.quote = Some(current_quote);
        self.index += if self.triple { 3 } else { 1 };
    }
}

#[cfg(test)]
mod tests {
    use super::mask_comments_preserving_strings;

    #[test]
    fn masks_comments_after_raw_strings_without_masking_urls() {
        let source = "final slash = r'\\'; // remove me\nfinal url = 'https://example.test/path';";
        let masked = mask_comments_preserving_strings(source);

        assert!(masked.contains("r'\\'"));
        assert!(masked.contains("https://example.test/path"));
        assert!(!masked.contains("remove me"));
    }

    #[test]
    fn masks_nested_comments_while_preserving_multiline_literals() {
        let source = "final fixture = '''// kept\n/* kept */'''; /* outer /* nested */ removed */\n\
final raw = r'// kept raw'; // gone";
        let masked = mask_comments_preserving_strings(source);

        assert_eq!(masked.len(), source.len());
        assert_eq!(masked.matches('\n').count(), source.matches('\n').count());
        assert!(masked.contains("// kept\n/* kept */"));
        assert!(masked.contains("r'// kept raw'"));
        assert!(!masked.contains("removed"));
        assert!(!masked.contains("gone"));
    }
}
