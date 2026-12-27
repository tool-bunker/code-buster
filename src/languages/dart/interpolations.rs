pub(crate) fn dart_source_with_interpolations(source: &str, masked: &str) -> String {
    let mut output = masked.as_bytes().to_vec();
    scan_dart_code(source.as_bytes(), &mut output, 0, ScanMode::Masked, false);
    String::from_utf8(output).expect("interpolation masking must preserve UTF-8")
}

// Start with a blank buffer so comments and literal text cannot supply
// identifiers. Keep delimiters for string concatenation and both forms of
// interpolation for checks that track values passed to a call.
pub(super) fn argument_code(source: &str) -> String {
    let mut output = vec![b' '; source.len()];
    scan_dart_code(source.as_bytes(), &mut output, 0, ScanMode::Argument, false);
    String::from_utf8(output).expect("argument masking must preserve UTF-8")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Masked,
    Interpolation,
    Argument,
}

enum DartScanTransition {
    ContinueAt(usize),
    CompleteAt(usize),
}

fn scan_dart_code(
    source: &[u8],
    output: &mut [u8],
    mut index: usize,
    mode: ScanMode,
    stop_at_closing_brace: bool,
) -> usize {
    let mut brace_depth = 0usize;
    while index < source.len() {
        match dart_code_transition(
            source,
            output,
            index,
            mode,
            stop_at_closing_brace,
            &mut brace_depth,
        ) {
            DartScanTransition::ContinueAt(next) => index = next,
            DartScanTransition::CompleteAt(end) => return end,
        }
    }
    index
}

fn dart_code_transition(
    source: &[u8],
    output: &mut [u8],
    index: usize,
    mode: ScanMode,
    stop_at_closing_brace: bool,
    brace_depth: &mut usize,
) -> DartScanTransition {
    if source[index..].starts_with(b"//") {
        return DartScanTransition::ContinueAt(skip_dart_line_comment(source, index + 2));
    }
    if source[index..].starts_with(b"/*") {
        return DartScanTransition::ContinueAt(skip_dart_block_comment(source, index + 2));
    }
    if matches!(source[index], b'\'' | b'"') {
        return DartScanTransition::ContinueAt(scan_dart_string(source, output, index, mode));
    }
    if let Some(transition) = dart_brace_transition(
        source[index],
        output,
        index,
        mode,
        stop_at_closing_brace,
        brace_depth,
    ) {
        return transition;
    }
    if mode != ScanMode::Masked {
        output[index] = source[index];
    }
    DartScanTransition::ContinueAt(index + 1)
}

fn skip_dart_line_comment(source: &[u8], mut index: usize) -> usize {
    while index < source.len() && source[index] != b'\n' {
        index += 1;
    }
    index
}

fn skip_dart_block_comment(source: &[u8], mut index: usize) -> usize {
    let mut depth = 1usize;
    while index < source.len() && depth > 0 {
        if source[index..].starts_with(b"/*") {
            depth += 1;
            index += 2;
        } else if source[index..].starts_with(b"*/") {
            depth -= 1;
            index += 2;
        } else {
            index += 1;
        }
    }
    index
}

fn dart_brace_transition(
    byte: u8,
    output: &mut [u8],
    index: usize,
    mode: ScanMode,
    stop_at_closing_brace: bool,
    brace_depth: &mut usize,
) -> Option<DartScanTransition> {
    if !stop_at_closing_brace {
        return None;
    }
    match byte {
        b'{' => {
            *brace_depth += 1;
            None
        }
        b'}' => {
            if mode != ScanMode::Masked {
                output[index] = byte;
            }
            if *brace_depth == 0 {
                Some(DartScanTransition::CompleteAt(index + 1))
            } else {
                *brace_depth -= 1;
                Some(DartScanTransition::ContinueAt(index + 1))
            }
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct DartStringState {
    delimiter: u8,
    delimiter_width: usize,
    raw: bool,
}

impl DartStringState {
    fn at(source: &[u8], quote: usize) -> Self {
        let delimiter = source[quote];
        Self {
            delimiter,
            delimiter_width: dart_string_delimiter_width(source, quote, delimiter),
            raw: is_raw_dart_string(source, quote),
        }
    }

    fn closes_at(self, source: &[u8], index: usize) -> bool {
        source[index] == self.delimiter
            && (self.delimiter_width == 1
                || (source.get(index + 1) == Some(&self.delimiter)
                    && source.get(index + 2) == Some(&self.delimiter)))
    }
}

fn dart_string_delimiter_width(source: &[u8], quote: usize, delimiter: u8) -> usize {
    if source.get(quote + 1) == Some(&delimiter) && source.get(quote + 2) == Some(&delimiter) {
        3
    } else {
        1
    }
}

fn is_raw_dart_string(source: &[u8], quote: usize) -> bool {
    quote > 0
        && matches!(source[quote - 1], b'r' | b'R')
        && (quote == 1 || !(source[quote - 2].is_ascii_alphanumeric() || source[quote - 2] == b'_'))
}

fn scan_dart_string(source: &[u8], output: &mut [u8], quote: usize, mode: ScanMode) -> usize {
    let state = DartStringState::at(source, quote);
    output[quote..quote + state.delimiter_width].fill(if mode == ScanMode::Argument {
        state.delimiter
    } else {
        b' '
    });
    let mut index = quote + state.delimiter_width;
    while index < source.len() {
        match dart_string_transition(source, output, index, state, mode) {
            DartScanTransition::ContinueAt(next) => index = next,
            DartScanTransition::CompleteAt(end) => return end,
        }
    }
    index
}

fn dart_string_transition(
    source: &[u8],
    output: &mut [u8],
    index: usize,
    state: DartStringState,
    mode: ScanMode,
) -> DartScanTransition {
    if !state.raw && source[index] == b'\\' {
        let end = (index + 2).min(source.len());
        for byte in &mut output[index..end] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        return DartScanTransition::ContinueAt(end);
    }
    if state.closes_at(source, index) {
        output[index..index + state.delimiter_width].fill(if mode == ScanMode::Argument {
            state.delimiter
        } else {
            b' '
        });
        return DartScanTransition::CompleteAt(index + state.delimiter_width);
    }
    if !state.raw && source[index] == b'$' {
        return scan_interpolation(source, output, index, mode);
    }
    if source[index] != b'\n' {
        output[index] = b' ';
    }
    DartScanTransition::ContinueAt(index + 1)
}

fn scan_interpolation(
    source: &[u8],
    output: &mut [u8],
    index: usize,
    mode: ScanMode,
) -> DartScanTransition {
    if source.get(index + 1) == Some(&b'{') {
        output[index] = b'$';
        output[index + 1] = b'{';
        let nested = if mode == ScanMode::Argument {
            mode
        } else {
            ScanMode::Interpolation
        };
        let next = scan_dart_code(source, output, index + 2, nested, true);
        return DartScanTransition::ContinueAt(next);
    }
    if mode == ScanMode::Argument {
        // In "$name.field" only the name is evaluated.
        let mut end = index + 1;
        while source
            .get(end)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || !b.is_ascii())
        {
            end += 1;
        }
        output[index..end].copy_from_slice(&source[index..end]);
        return DartScanTransition::ContinueAt(end);
    }
    output[index] = b' ';
    DartScanTransition::ContinueAt(index + 1)
}
