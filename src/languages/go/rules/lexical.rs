pub(super) fn go_matching_brace(source: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match *byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(open + offset);
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn mask_non_code(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut result = Vec::with_capacity(bytes.len());
    let mut state = GoLineMaskState::from_block_comment(*in_block_comment);
    let mut index = 0;
    while index < bytes.len() {
        state = state.mask_next(bytes, &mut index, &mut result);
    }
    *in_block_comment = state.is_block_comment();
    String::from_utf8(result).expect("masked Go source must remain UTF-8")
}

#[derive(Clone, Copy)]
enum GoLineMaskState {
    Code,
    BlockComment,
    Quote { delimiter: u8, escaped: bool },
}

impl GoLineMaskState {
    fn from_block_comment(in_block_comment: bool) -> Self {
        if in_block_comment {
            Self::BlockComment
        } else {
            Self::Code
        }
    }

    fn is_block_comment(self) -> bool {
        matches!(self, Self::BlockComment)
    }

    fn mask_next(self, bytes: &[u8], index: &mut usize, result: &mut Vec<u8>) -> Self {
        match self {
            Self::Code => mask_go_line_code(bytes, index, result),
            Self::BlockComment => mask_go_line_block_comment(bytes, index, result),
            Self::Quote { delimiter, escaped } => {
                mask_go_line_quote(bytes, index, result, delimiter, escaped)
            }
        }
    }
}

fn mask_go_line_code(bytes: &[u8], index: &mut usize, result: &mut Vec<u8>) -> GoLineMaskState {
    let byte = bytes[*index];
    let next = bytes.get(*index + 1).copied();
    if matches!(byte, b'"' | b'\'' | b'`') {
        result.push(b' ');
        *index += 1;
        GoLineMaskState::Quote {
            delimiter: byte,
            escaped: false,
        }
    } else if byte == b'/' && next == Some(b'*') {
        result.extend_from_slice(b"  ");
        *index += 2;
        GoLineMaskState::BlockComment
    } else if byte == b'/' && next == Some(b'/') {
        *index = bytes.len();
        GoLineMaskState::Code
    } else {
        result.push(byte);
        *index += 1;
        GoLineMaskState::Code
    }
}

fn mask_go_line_block_comment(
    bytes: &[u8],
    index: &mut usize,
    result: &mut Vec<u8>,
) -> GoLineMaskState {
    if bytes[*index] == b'*' && bytes.get(*index + 1) == Some(&b'/') {
        result.extend_from_slice(b"  ");
        *index += 2;
        GoLineMaskState::Code
    } else {
        result.push(b' ');
        *index += 1;
        GoLineMaskState::BlockComment
    }
}

fn mask_go_line_quote(
    bytes: &[u8],
    index: &mut usize,
    result: &mut Vec<u8>,
    delimiter: u8,
    escaped: bool,
) -> GoLineMaskState {
    let byte = bytes[*index];
    result.push(b' ');
    *index += 1;
    if escaped {
        GoLineMaskState::Quote {
            delimiter,
            escaped: false,
        }
    } else if byte == b'\\' {
        GoLineMaskState::Quote {
            delimiter,
            escaped: true,
        }
    } else if byte == delimiter {
        GoLineMaskState::Code
    } else {
        GoLineMaskState::Quote {
            delimiter,
            escaped: false,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum GoStructureState {
    Code,
    LineComment,
    BlockComment,
    Quote(u8),
}

impl GoStructureState {
    pub(super) fn mask_next(
        self,
        bytes: &[u8],
        index: &mut usize,
        result: &mut Vec<u8>,
    ) -> GoStructureState {
        match self {
            GoStructureState::Code => mask_go_code(bytes, index, result),
            GoStructureState::LineComment => mask_go_line_comment(bytes, index, result),
            GoStructureState::BlockComment => mask_go_block_comment(bytes, index, result),
            GoStructureState::Quote(delimiter) => {
                mask_go_quoted_text(bytes, index, result, delimiter)
            }
        }
    }
}

pub(crate) fn go_structure(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut result = Vec::with_capacity(bytes.len());
    let mut state = GoStructureState::Code;
    let mut index = 0;
    while index < bytes.len() {
        state = state.mask_next(bytes, &mut index, &mut result);
    }
    String::from_utf8(result).expect("structured Go source must remain UTF-8")
}

fn mask_go_code(bytes: &[u8], index: &mut usize, result: &mut Vec<u8>) -> GoStructureState {
    let byte = bytes[*index];
    let next = bytes.get(*index + 1).copied();
    if byte == b'/' && next == Some(b'/') {
        result.extend_from_slice(b"  ");
        *index += 2;
        GoStructureState::LineComment
    } else if byte == b'/' && next == Some(b'*') {
        result.extend_from_slice(b"  ");
        *index += 2;
        GoStructureState::BlockComment
    } else if matches!(byte, b'"' | b'\'' | b'`') {
        result.push(b' ');
        *index += 1;
        GoStructureState::Quote(byte)
    } else {
        result.push(byte);
        *index += 1;
        GoStructureState::Code
    }
}

fn mask_go_line_comment(bytes: &[u8], index: &mut usize, result: &mut Vec<u8>) -> GoStructureState {
    let byte = bytes[*index];
    result.push(if byte == b'\n' { b'\n' } else { b' ' });
    *index += 1;
    if byte == b'\n' {
        GoStructureState::Code
    } else {
        GoStructureState::LineComment
    }
}

fn mask_go_block_comment(
    bytes: &[u8],
    index: &mut usize,
    result: &mut Vec<u8>,
) -> GoStructureState {
    let byte = bytes[*index];
    if byte == b'*' && bytes.get(*index + 1) == Some(&b'/') {
        result.extend_from_slice(b"  ");
        *index += 2;
        GoStructureState::Code
    } else {
        result.push(if byte == b'\n' { b'\n' } else { b' ' });
        *index += 1;
        GoStructureState::BlockComment
    }
}

fn mask_go_quoted_text(
    bytes: &[u8],
    index: &mut usize,
    result: &mut Vec<u8>,
    delimiter: u8,
) -> GoStructureState {
    let byte = bytes[*index];
    let next = bytes.get(*index + 1).copied();
    result.push(if byte == b'\n' { b'\n' } else { b' ' });
    if delimiter != b'`' && byte == b'\\' && next.is_some() {
        result.push(if next == Some(b'\n') { b'\n' } else { b' ' });
        *index += 2;
        GoStructureState::Quote(delimiter)
    } else {
        *index += 1;
        if byte == delimiter {
            GoStructureState::Code
        } else {
            GoStructureState::Quote(delimiter)
        }
    }
}
