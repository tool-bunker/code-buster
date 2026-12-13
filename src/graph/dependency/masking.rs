pub(super) fn code_positions(source: &str) -> Vec<bool> {
    CodePositionMasker::new(source).mask()
}

struct CodePositionMasker<'a> {
    bytes: &'a [u8],
    code: Vec<bool>,
    index: usize,
}

impl<'a> CodePositionMasker<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            code: vec![true; source.len() + 1],
            index: 0,
        }
    }

    fn mask(mut self) -> Vec<bool> {
        while self.index < self.bytes.len() {
            if self.bytes[self.index..].starts_with(b"//") {
                self.mask_line_comment(2);
            } else if self.bytes[self.index..].starts_with(b"/*") {
                self.mask_block_comment();
            } else if self.bytes[self.index] == b'#' {
                self.mask_line_comment(1);
            } else if self.bytes[self.index..].starts_with(b"--") {
                self.mask_line_comment(2);
            } else if matches!(self.bytes[self.index], b'\'' | b'"') {
                self.mask_quoted_string();
            } else {
                self.index += 1;
            }
        }
        self.code
    }

    fn mask_line_comment(&mut self, delimiter_width: usize) {
        let start = self.index;
        self.index += delimiter_width;
        while self.index < self.bytes.len() && self.bytes[self.index] != b'\n' {
            self.index += 1;
        }
        self.code[start..self.index].fill(false);
    }

    fn mask_block_comment(&mut self) {
        let start = self.index;
        self.index += 2;
        while self.index + 1 < self.bytes.len() && !self.bytes[self.index..].starts_with(b"*/") {
            self.index += 1;
        }
        self.index = (self.index + 2).min(self.bytes.len());
        self.code[start..self.index].fill(false);
    }

    fn mask_quoted_string(&mut self) {
        let quote = self.bytes[self.index];
        let start = self.index;
        self.index += 1;
        while self.index < self.bytes.len() {
            if self.bytes[self.index] == b'\\' {
                self.index = (self.index + 2).min(self.bytes.len());
                continue;
            }
            self.index += 1;
            if self.bytes[self.index - 1] == quote {
                break;
            }
        }
        self.code[start..self.index].fill(false);
    }
}

#[derive(Default)]
struct HashCommentBoundary {
    quote: Option<u8>,
    previous_was_escape: bool,
}

impl HashCommentBoundary {
    fn is_comment_start(&mut self, byte: u8) -> bool {
        if matches!(byte, b'\'' | b'"') && !self.previous_was_escape {
            self.update_quote(byte);
        }
        self.previous_was_escape = byte == b'\\';
        byte == b'#' && self.quote.is_none()
    }

    fn update_quote(&mut self, quote: u8) {
        if self.quote == Some(quote) {
            self.quote = None;
        } else if self.quote.is_none() {
            self.quote = Some(quote);
        }
    }
}

pub(super) fn without_hash_comment(line: &str) -> &str {
    let mut boundary = HashCommentBoundary::default();
    for (index, byte) in line.bytes().enumerate() {
        if boundary.is_comment_start(byte) {
            return &line[..index];
        }
    }
    line
}
