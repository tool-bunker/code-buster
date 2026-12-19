pub(crate) fn ambient_declaration_module(path: &str) -> bool {
    [".d.ts", ".d.mts", ".d.cts"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

fn javascript_functions(path: &str, source: &str) -> Vec<FunctionSource> {
    let masked = javascript_function_syntax(source);
    let candidates = javascript_function_candidates(&masked);
    javascript_sources_from_candidates(path, source, &masked, &candidates)
}

pub(crate) struct JavascriptFunctionRegion {
    pub name: String,
    pub start: usize,
    pub body: std::ops::Range<usize>,
}

pub(crate) fn javascript_function_regions(masked: &str) -> Vec<JavascriptFunctionRegion> {
    let ends = javascript_matching_braces(masked);
    javascript_function_candidates(masked)
        .into_iter()
        .filter_map(|(opening, (start, name))| {
            Some(JavascriptFunctionRegion {
                name,
                start,
                body: opening + 1..*ends.get(&opening)?,
            })
        })
        .collect()
}

fn javascript_function_candidates(source: &str) -> BTreeMap<usize, (usize, String)> {
    let mut candidates = BTreeMap::new();
    javascript_keyword_function_candidates(source, &mut candidates);
    javascript_method_candidates(source, &mut candidates);
    // Private names are extracted separately for the private method rule.
    if source.contains('#') {
        candidates.retain(|_, (_, name)| !name.starts_with('#'));
    }
    javascript_arrow_candidates(source, &mut candidates);
    candidates
}

fn javascript_keyword_function_candidates(
    source: &str,
    candidates: &mut BTreeMap<usize, (usize, String)>,
) {
    let bytes = source.as_bytes();
    for (keyword, _) in source.match_indices("function") {
        let end = keyword + "function".len();
        if (keyword > 0 && is_javascript_identifier_byte(bytes[keyword - 1]))
            || (end < bytes.len() && is_javascript_identifier_byte(bytes[end]))
        {
            continue;
        }
        if let Some((opening, name)) = javascript_function_candidate(source, keyword) {
            candidates.entry(opening).or_insert((keyword, name));
        }
    }
}

fn javascript_method_candidates(
    source: &str,
    candidates: &mut BTreeMap<usize, (usize, String)>,
) {
    for captures in JS_BLOCK_METHOD.captures_iter(source) {
        let (Some(complete), Some(name)) = (captures.get(0), captures.name("name")) else {
            continue;
        };
        if is_control_keyword(name.as_str()) {
            continue;
        }
        let header = javascript_header(source, complete.start());
        if let Some(body) = javascript_function_body(header, complete.end() - 1, true) {
            candidates
                .entry(body)
                .or_insert((complete.start(), name.as_str().to_owned()));
        }
    }
}

fn javascript_arrow_candidates(
    source: &str,
    candidates: &mut BTreeMap<usize, (usize, String)>,
) {
    if !source.contains("=>") {
        return;
    }
    for captures in JS_ARROW.captures_iter(source) {
        let (Some(prefix), Some(name)) = (captures.get(0), captures.name("name")) else {
            continue;
        };
        let header = javascript_header(source, prefix.start());
        let Some(end) = javascript_arrow_body(header, prefix.end()) else {
            continue;
        };
        candidates
            .entry(end)
            .or_insert((prefix.start(), name.as_str().to_owned()));
    }
    for matched in JS_BLOCK_ARROW.find_iter(source) {
        candidates.entry(matched.end() - 1).or_insert_with(|| {
            let start = javascript_arrow_default_start(source, matched.start())
                .unwrap_or(matched.start());
            (start, "<anonymous>".to_owned())
        });
    }
}

// Match the whole parameter list. A grouped JSX initializer may contain
// another arrow, but that arrow is not the initializer itself.
fn javascript_arrow_body(header: &str, prefix_end: usize) -> Option<usize> {
    let end = if header.as_bytes().get(prefix_end - 1) == Some(&b'(') {
        matching_delimiter(header, prefix_end - 1, b'(', b')')? + 1
    } else {
        prefix_end
    };
    Some(end + JS_ARROW_TAIL.find(header.get(end..)?)?.end() - 1)
}

// Include defaults in a block callback's own score. Keep the existing arrow
// location when there is no initializer in the parameter list.
fn javascript_arrow_default_start(source: &str, arrow: usize) -> Option<usize> {
    let prefix = source[..arrow].trim_end();
    let close = prefix.rfind([')', ';', '{', '}'])?;
    if prefix.as_bytes()[close] != b')' || !JS_ARROW_RETURN.is_match(&prefix[close + 1..]) {
        return None;
    }
    let bytes = prefix.as_bytes();
    let mut depth = 1usize;
    for offset in (close.saturating_sub(64 * 1024)..close).rev() {
        match bytes[offset] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    let has_default = bytes[offset..close].windows(2)
                        .any(|pair| pair[0] == b'=' && pair[1] != b'>');
                    return has_default.then_some(offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn javascript_sources_from_candidates(
    path: &str,
    source: &str,
    masked: &str,
    candidates: &BTreeMap<usize, (usize, String)>,
) -> Vec<FunctionSource> {
    let ends = javascript_matching_braces(masked);
    candidates
        .iter()
        .filter_map(|(opening, (start, name))| {
            javascript_source_from_candidate(
                path, source, candidates, &ends, *opening, *start, name,
            )
        })
        .collect()
}

fn javascript_source_from_candidate(
    path: &str,
    source: &str,
    candidates: &BTreeMap<usize, (usize, String)>,
    ends: &BTreeMap<usize, usize>,
    opening: usize,
    start: usize,
    name: &str,
) -> Option<FunctionSource> {
    let end = *ends.get(&opening)?;
    let mut bytes = source.as_bytes()[start..=end].to_vec();
    for (nested_opening, (nested_start, _)) in candidates.range((opening + 1)..=end) {
        let Some(nested_end) = ends.get(nested_opening) else {
            continue;
        };
        if *nested_end > end {
            continue;
        }
        for byte in &mut bytes[(nested_start - start)..=(nested_end - start)] {
            if !matches!(*byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
    }
    Some(FunctionSource {
        path: path.to_owned(),
        name: name.to_owned(),
        line: line_at(source, start),
        end_line: line_at(source, end),
        contract_signature: false,
        source: String::from_utf8(bytes).expect("masked JavaScript functions remain UTF-8"),
    })
}

// Keep delimiter searches bounded even on incomplete editor input.
fn javascript_header(source: &str, start: usize) -> &str {
    let mut end = (start + 64 * 1024).min(source.len());
    while !source.is_char_boundary(end) {
        end -= 1;
    }
    &source[..end]
}

fn javascript_function_candidate(source: &str, keyword: usize) -> Option<(usize, String)> {
    let source = javascript_header(source, keyword);
    let bytes = source.as_bytes();
    let limit = bytes.len();
    let mut offset = skip_javascript_whitespace(bytes, keyword + "function".len(), limit);
    if bytes.get(offset) == Some(&b'*') {
        offset = skip_javascript_whitespace(bytes, offset + 1, limit);
    }
    let name_start = offset;
    while offset < limit && is_javascript_identifier_byte(bytes[offset]) {
        offset += 1;
    }
    let name = if offset == name_start {
        "<anonymous>"
    } else {
        &source[name_start..offset]
    };
    // A generic declaration or callback can put type parameters between
    // the function name (or generator star) and the parameter list.
    offset = skip_javascript_whitespace(bytes, offset, limit);
    if offset < limit && bytes[offset] == b'<' {
        offset = typescript_type_arguments_end(source, offset)? + 1;
    }
    let params = skip_javascript_whitespace(bytes, offset, limit);
    let opening = javascript_function_body(source, params, false)?;
    Some((opening, name.to_owned()))
}

fn javascript_function_body(source: &str, params: usize, method: bool) -> Option<usize> {
    let bytes = source.as_bytes();
    if bytes.get(params) != Some(&b'(') {
        return None;
    }
    let end = matching_delimiter(source, params, b'(', b')')? + 1;
    let next = skip_javascript_whitespace(bytes, end, bytes.len());
    match bytes.get(next)? {
        // A bare call may be followed by an independent statement block.
        b'{' if method && source[end..next].contains('\n') => None,
        b'{' => Some(next),
        b':' => typescript_body_after_return_type(source, next + 1),
        _ => None,
    }
}

// A return annotation can itself contain object literals, including unions
// and nested generic arguments. Only a brace after a complete type opens code.
fn typescript_body_after_return_type(source: &str, mut offset: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut needs_type = true;
    while let Some(&byte) = bytes.get(offset) {
        if byte == b'{' && !needs_type {
            return Some(offset);
        }
        if byte == b'\n' && !needs_type {
            let next = skip_javascript_whitespace(bytes, offset, bytes.len());
            if !matches!(bytes.get(next), Some(b'{' | b'|' | b'&')) {
                return None;
            }
        }
        if !byte.is_ascii_whitespace() {
            needs_type = matches!(byte, b'|' | b'&' | b'=' | b'?' | b':');
        }
        offset = typescript_type_token_end(source, offset, byte)? + 1;
    }
    None
}

fn typescript_type_token_end(source: &str, offset: usize, byte: u8) -> Option<usize> {
    match byte {
        b'{' => matching_delimiter(source, offset, b'{', b'}'),
        b'(' => matching_delimiter(source, offset, b'(', b')'),
        b'[' => matching_delimiter(source, offset, b'[', b']'),
        b'<' => typescript_type_arguments_end(source, offset),
        b'=' if source.as_bytes().get(offset + 1) == Some(&b'>') => Some(offset + 1),
        b';' | b'=' | b',' | b')' | b'}' | b']' | b'>' => None,
        _ => Some(offset),
    }
}

// A callback type's arrow does not close its enclosing generic argument.
fn typescript_type_arguments_end(source: &str, open: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 1usize;
    for offset in open + 1..bytes.len() {
        match bytes[offset] {
            b'<' => depth += 1,
            b'>' if bytes[offset - 1] != b'=' => {
                depth -= 1;
                if depth == 0 {
                    return Some(offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn skip_javascript_whitespace(bytes: &[u8], mut offset: usize, limit: usize) -> usize {
    while offset < limit && bytes[offset] <= b' ' {
        offset += 1;
    }
    offset
}

fn javascript_matching_braces(source: &str) -> BTreeMap<usize, usize> {
    let mut openings = Vec::new();
    let mut result = BTreeMap::new();
    for (offset, byte) in source.bytes().enumerate() {
        match byte {
            b'{' => openings.push(offset),
            b'}' => {
                if let Some(opening) = openings.pop() {
                    result.insert(opening, offset);
                }
            }
            _ => {}
        }
    }
    result
}

pub(crate) fn mask_javascript_strings_and_comments(source: &str) -> String {
    mask_javascript_source(source, JavascriptScan::OpaqueTemplates, false)
}

pub(crate) fn mask_javascript_strings_and_comments_with_interpolations(source: &str) -> String {
    mask_javascript_source(source, JavascriptScan::Interpolated, false)
}

pub(crate) fn visit_javascript_comments(
    source: &str,
    mut visit: impl FnMut(std::ops::Range<usize>),
) {
    scan_javascript_spans(source, JavascriptScan::Interpolated, |kind, span| {
        if kind == JavascriptSpan::Comment {
            visit(span);
        }
    });
}

pub(crate) fn javascript_braced_expression_end(
    source: &str,
    opening: usize,
    first_slash_is_directive: bool,
) -> Option<usize> {
    if source.as_bytes().get(opening) != Some(&b'{') {
        return None;
    }
    scan_javascript_spans(
        source,
        JavascriptScan::Expression {
            start: opening + 1,
            first_slash_is_directive,
        },
        |_, _| {},
    )
}

#[derive(Clone, Copy)]
enum JavascriptScan {
    OpaqueTemplates,
    Interpolated,
    Expression {
        start: usize,
        first_slash_is_directive: bool,
    },
}

impl JavascriptScan {
    fn expression_start(self) -> Option<usize> {
        match self {
            Self::Expression { start, .. } => Some(start),
            _ => None,
        }
    }

    fn allows_regex(self, source: &str, at: usize, token_allows_regex: bool) -> bool {
        match self {
            Self::OpaqueTemplates => starts_javascript_regex_literal(source, at),
            Self::Expression {
                start,
                first_slash_is_directive: true,
            } if at == start => false,
            _ => token_allows_regex,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum JavascriptSpan {
    Literal,
    Interpolation,
    Comment,
}

struct JavascriptBraces {
    expression: Option<usize>,
    interpolations: Vec<usize>,
}

enum ClosedJavascriptScope {
    Expression,
    Interpolation,
}

impl JavascriptBraces {
    fn active_depth(&mut self) -> Option<&mut usize> {
        self.interpolations.last_mut().or(self.expression.as_mut())
    }

    fn open(&mut self) {
        if let Some(depth) = self.active_depth() {
            *depth += 1;
        }
    }

    fn close(&mut self) -> Option<ClosedJavascriptScope> {
        let depth = self.active_depth()?;
        *depth -= 1;
        if *depth != 0 {
            return None;
        }
        Some(if self.interpolations.pop().is_some() {
            ClosedJavascriptScope::Interpolation
        } else {
            ClosedJavascriptScope::Expression
        })
    }
}

pub(crate) fn javascript_function_syntax(source: &str) -> String {
    mask_javascript_source(source, JavascriptScan::Interpolated, true)
}

fn mask_javascript_source(source: &str, mode: JavascriptScan, keep_literal_tokens: bool) -> String {
    let mut result = source.as_bytes().to_vec();
    scan_javascript_spans(source, mode, |kind, span| {
        let start = span.start;
        for line in result[span].split_mut(|byte| matches!(*byte, b'\n' | b'\r')) {
            line.fill(b' ');
        }
        // Keep a token for quoted literal types without exposing their text.
        // Otherwise a body after a string union looks like an object type.
        if keep_literal_tokens && kind == JavascriptSpan::Literal
            && matches!(source.as_bytes().get(start), Some(b'\'' | b'"' | b'`'))
        {
            result[start] = b'0';
        }
    });
    String::from_utf8(result).expect("masking preserves UTF-8 bytes")
}

// Only non-code spans reach the caller. Expression scans stop at their outer
// closing brace; full-source scans can keep or hide executable interpolations.
fn scan_javascript_spans(
    source: &str,
    mode: JavascriptScan,
    mut emit: impl FnMut(JavascriptSpan, std::ops::Range<usize>),
) -> Option<usize> {
    let bytes = source.as_bytes();
    let expression_start = mode.expression_start();
    let expression = expression_start.is_some();
    let scan_templates = !matches!(mode, JavascriptScan::OpaqueTemplates);
    let mut index = expression_start.unwrap_or_default();
    let mut braces = JavascriptBraces {
        expression: expression.then_some(1),
        interpolations: Vec::new(),
    };
    let mut regex_allowed = true;
    while let Some(&byte) = bytes.get(index) {
        let span = match byte {
            b'{' => {
                braces.open();
                None
            }
            b'}' => match braces.close() {
                Some(ClosedJavascriptScope::Expression) => return Some(index + 1),
                Some(ClosedJavascriptScope::Interpolation) => {
                    Some(javascript_template_span(bytes, index + 1))
                }
                None => None,
            },
            _ => javascript_opening_span(source, mode, index, byte, regex_allowed),
        };
        if let Some((end, kind)) = span {
            emit(kind, index..end);
            index = end;
            match kind {
                JavascriptSpan::Interpolation => {
                    braces.interpolations.push(1);
                    regex_allowed = true;
                }
                JavascriptSpan::Literal => regex_allowed = false,
                JavascriptSpan::Comment => {}
            }
        } else if scan_templates {
            index = advance_javascript_code_token(
                source,
                index,
                byte,
                expression,
                &mut regex_allowed,
            );
        } else {
            index += 1;
        }
    }
    None
}

fn javascript_opening_span(
    source: &str,
    mode: JavascriptScan,
    index: usize,
    byte: u8,
    regex_allowed: bool,
) -> Option<(usize, JavascriptSpan)> {
    let bytes = source.as_bytes();
    match byte {
        b'/' => javascript_slash_span(source, mode, index, regex_allowed),
        b'`' if !matches!(mode, JavascriptScan::OpaqueTemplates) => {
            Some(javascript_template_span(bytes, index + 1))
        }
        b'\'' | b'"' | b'`' => {
            Some((javascript_string_end(bytes, index, byte), JavascriptSpan::Literal))
        }
        _ => None,
    }
}

fn javascript_slash_span(
    source: &str,
    mode: JavascriptScan,
    index: usize,
    regex_allowed: bool,
) -> Option<(usize, JavascriptSpan)> {
    let bytes = source.as_bytes();
    match bytes.get(index + 1) {
        Some(b'/') => Some((
            source[index..].find('\n').map_or(bytes.len(), |end| index + end),
            JavascriptSpan::Comment,
        )),
        Some(b'*') => Some((
            source[index + 2..]
                .find("*/")
                .map_or(bytes.len(), |end| index + end + 4),
            JavascriptSpan::Comment,
        )),
        _ if mode.allows_regex(source, index, regex_allowed) && !is_jsx_closing_slash(source, index) => {
            Some((javascript_regex_end(bytes, index), JavascriptSpan::Literal))
        }
        _ => None,
    }
}

fn javascript_template_span(bytes: &[u8], mut index: usize) -> (usize, JavascriptSpan) {
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'\\' => {
                index = javascript_escape_end(bytes, index);
                continue;
            }
            b'$' if bytes.get(index + 1) == Some(&b'{') => {
                return (index + 2, JavascriptSpan::Interpolation);
            }
            b'`' => return (index + 1, JavascriptSpan::Literal),
            _ => {}
        }
        index += 1;
    }
    (index, JavascriptSpan::Literal)
}

fn advance_javascript_code_token(
    source: &str,
    start: usize,
    byte: u8,
    unicode_words: bool,
    regex_allowed: &mut bool,
) -> usize {
    let bytes = source.as_bytes();
    let word_byte =
        |byte: u8| is_javascript_identifier_byte(byte) || unicode_words && !byte.is_ascii();
    if word_byte(byte) {
        let mut end = start + 1;
        while bytes.get(end).copied().is_some_and(word_byte) {
            end += 1;
        }
        *regex_allowed = javascript_keyword_allows_regex(&source[start..end]);
        return end;
    }
    if matches!(byte, b'+' | b'-') && bytes.get(start + 1) == Some(&byte) {
        return start + 2;
    }
    if !byte.is_ascii_whitespace() {
        *regex_allowed = byte.is_ascii()
            && javascript_token_allows_regex(&source[start..start + 1], *regex_allowed);
    }
    start + 1
}

pub(crate) fn javascript_relative_imports(source: &str) -> impl Iterator<Item = &str> {
    let mut masked = None;
    JS_RELATIVE_IMPORT
        .captures_iter(source)
        .filter_map(move |capture| {
            let keyword = capture.name("keyword")?;
            let code = masked.get_or_insert_with(|| mask_javascript_strings_and_comments(source));
            if code.get(keyword.range()) != Some("import") {
                return None;
            }
            capture.name("source").map(|source| source.as_str())
        })
}

pub(crate) fn relative_javascript_module(path: &str, import: &str) -> Option<String> {
    let mut directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
    let mut relative = import;
    while let Some(parent) = relative.strip_prefix("../") {
        if directory.is_empty() {
            return None;
        }
        directory = directory
            .rsplit_once('/')
            .map_or("", |(directory, _)| directory);
        relative = parent;
    }
    let relative = relative.strip_prefix("./").unwrap_or(relative);
    if relative
        .split('/')
        .any(|part| matches!(part, "" | "." | ".."))
    {
        return None;
    }
    Some(if directory.is_empty() {
        relative.to_owned()
    } else {
        format!("{directory}/{relative}")
    })
}

pub(crate) static JSX_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_$][\w$-]*(?:[.:][A-Za-z_$][\w$-]*)*").unwrap());

fn is_jsx_closing_slash(source: &str, index: usize) -> bool {
    if index == 0 || source.as_bytes()[index - 1] != b'<' {
        return false;
    }
    let tail = &source[index + 1..];
    tail.starts_with('>')
        || JSX_NAME
            .find(tail)
            .is_some_and(|name| tail[name.end()..].trim_start().starts_with('>'))
}

pub(crate) fn javascript_regex_literal_end(source: &str, index: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    (bytes.get(index) == Some(&b'/')
        && !matches!(bytes.get(index + 1), Some(b'/' | b'*'))
        && !is_jsx_closing_slash(source, index)
        && starts_javascript_regex_literal(source, index))
    .then(|| javascript_regex_end(bytes, index))
}

fn javascript_regex_end(bytes: &[u8], mut index: usize) -> usize {
    let mut in_character_class = false;
    index += 1;
    while index < bytes.len() && bytes[index] != b'\n' {
        match bytes[index] {
            b'\\' => index = javascript_escape_end(bytes, index),
            b'[' => {
                in_character_class = true;
                index += 1;
            }
            b']' => {
                in_character_class = false;
                index += 1;
            }
            b'/' if !in_character_class => {
                index += 1;
                while index < bytes.len() && is_javascript_identifier_byte(bytes[index]) {
                    index += 1;
                }
                break;
            }
            _ => index += 1,
        }
    }
    index
}

fn javascript_string_end(bytes: &[u8], mut index: usize, quote: u8) -> usize {
    index += 1;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'\\' if bytes[index..].starts_with(b"\\\r\n") => index += 3,
            b'\\' => index = (index + 2).min(bytes.len()),
            // An apostrophe in JSX prose cannot open a multiline JS string.
            b'\r' | b'\n' if quote != b'`' => return index,
            byte if byte == quote => return index + 1,
            _ => index += 1,
        }
    }
    index
}

fn javascript_escape_end(bytes: &[u8], index: usize) -> usize {
    let next = index + 1;
    if bytes.get(next).is_some_and(|byte| *byte != b'\n') {
        next + 1
    } else {
        next
    }
}

fn starts_javascript_regex_literal(source: &str, slash: usize) -> bool {
    let bytes = source.as_bytes();
    let mut index = slash;
    while index > 0 && matches!(bytes[index - 1], b' ' | b'\t' | b'\n' | b'\r') {
        index -= 1;
    }
    if index == 0 {
        return true;
    }
    let previous = bytes[index - 1];
    if matches!(
        previous,
        b'!' | b'%'
            | b'&'
            | b'('
            | b'*'
            | b'+'
            | b','
            | b'-'
            | b':'
            | b';'
            | b'<'
            | b'='
            | b'>'
            | b'?'
            | b'['
            | b'^'
            | b'{'
            | b'|'
            | b'~'
    ) {
        return true;
    }
    if !is_javascript_identifier_byte(previous) {
        return false;
    }
    let end = index;
    while index > 0 && is_javascript_identifier_byte(bytes[index - 1]) {
        index -= 1;
    }
    javascript_keyword_allows_regex(&source[index..end])
}

fn javascript_keyword_allows_regex(keyword: &str) -> bool {
    matches!(
        keyword,
        "await"
            | "case"
            | "delete"
            | "in"
            | "instanceof"
            | "new"
            | "of"
            | "return"
            | "throw"
            | "typeof"
            | "void"
            | "yield"
    )
}

fn javascript_token_allows_regex(token: &str, previous_regex_allowed: bool) -> bool {
    if matches!(token, "++" | "--") {
        return previous_regex_allowed;
    }
    javascript_keyword_allows_regex(token)
        || matches!(
            token,
            "!" | "%" | "&" | "(" | "*" | "+" | "," | "-" | "/" | ":" | ";"
                | "<" | "=" | ">" | "?" | "[" | "^" | "{" | "|" | "~"
        )
}

fn is_javascript_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$')
}
static JS_RELATIVE_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)^[ \t]*(?P<keyword>import)\s+(?:[A-Za-z_$][\w$]*(?:\s*,\s*\{[^}]*\})?|\{[^}]*\}|\*\s+as\s+[A-Za-z_$][\w$]*)\s+from\s*["'](?P<source>\.{1,2}/[^"'\\\r\n]+)["']"#,
    )
    .expect("relative JavaScript import regex must compile")
});
static JS_BLOCK_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:(?:public|private|protected|static|abstract|override|readonly|async|get|set)[ \t]+)*(?P<name>#?[A-Za-z_$][\w$]*)[ \t]*(?:<[^>{}]*>)?[ \t]*\(")
        .expect("JavaScript method regex must compile")
});

pub(crate) fn javascript_private_methods(
    path: &str,
    source: &str,
    masked: &str,
) -> Vec<FunctionSource> {
    let mut candidates = BTreeMap::new();
    javascript_method_candidates(masked, &mut candidates);
    candidates.retain(|_, (start, name)| {
        name.starts_with('#') || masked[*start..].trim_start().starts_with("private ")
    });
    javascript_sources_from_candidates(path, source, masked, &candidates)
}

static JS_ARROW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+(?P<name>[A-Za-z_$][\w$]*)[ \t]*(?:\??[ \t]*:[ \t]*[^=;\n]+)?=[ \t]*(?:async[ \t]+)?(?:\(|[A-Za-z_$][\w$]*)")
        .expect("JavaScript arrow prefix regex must compile")
});
static JS_ARROW_TAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[ \t]*(?::[ \t]*[^=;\n]+)?=>\s*\{").unwrap()
});
static JS_ARROW_RETURN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A(?:\s*:\s*[A-Za-z_$][\w$.]*(?:<[^=;{}]+>)?)?\z").unwrap()
});
static JS_BLOCK_ARROW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"=>\s*\{").expect("JavaScript block arrow regex must compile"));

#[cfg(test)]
mod javascript_source_tests {
    use super::{
        javascript_braced_expression_end, javascript_functions, mask_javascript_strings_and_comments,
        mask_javascript_strings_and_comments_with_interpolations, visit_javascript_comments,
    };

    #[test]
    fn incomplete_javascript_does_not_abort_complete_function_extraction() {
        let functions = javascript_functions(
            "src/broken.js",
            "function complete() {\n  return true;\n}\n\
             class Broken {\n\
               method() {\n\
                 const arrow = () => {\n",
        );

        assert_eq!(
            functions
                .iter()
                .map(|function| {
                    (
                        function.name.as_str(),
                        function.line,
                        function.end_line,
                        function.source.as_str(),
                    )
                })
                .collect::<Vec<_>>(),
            [("complete", 1, 3, "function complete() {\n  return true;\n}",)]
        );
    }

    #[test]
    fn template_expression_masking_is_opt_in_and_preserves_nested_code() {
        let source = r#"const text = `prose ${(() => {
    const brace = "}";
    const pattern = /}/;
    return `nested ${load()}`;
})()} tail`;"#;
        let opaque = mask_javascript_strings_and_comments("const text = `prose ${load()}`;");
        assert!(!opaque.contains("load"));
        let evaluated = mask_javascript_strings_and_comments_with_interpolations(source);
        assert!(evaluated.contains("load()"));
        assert!(evaluated.contains("const brace"));
        assert!(!evaluated.contains("prose"));
        assert!(!evaluated.contains("nested"));
        assert!(!evaluated.contains("tail"));
        assert!(!evaluated.contains("/}/"));
        assert_eq!(evaluated.len(), source.len());
        assert_eq!(evaluated.lines().count(), source.lines().count());
    }

    #[test]
    fn braced_expression_end_skips_regex_and_nested_template_braces() {
        let source = "é{/}/.test(value) && `${ { value: /}/ }.value }`}tail";
        assert_eq!(
            javascript_braced_expression_end(source, "é".len(), false),
            source.find("tail"),
        );

        let directive = "é{/if}\n<p>next</p>";
        assert_eq!(
            javascript_braced_expression_end(directive, "é".len(), true),
            directive.find('\n'),
        );
    }

    #[test]
    fn visits_comment_ranges_in_evaluated_code_but_not_template_text() {
        let source = "const text = `// text ${/* inner é */ /[}]/.test(value)}`; // outer\r\n";
        let mut comments = Vec::new();
        visit_javascript_comments(source, |range| comments.push(&source[range]));
        assert_eq!(comments, ["/* inner é */", "// outer\r"]);
    }

    #[test]
    fn unterminated_javascript_comments_preserve_utf8_offsets_and_line_endings() {
        for source in [
            "/*é",
            "/*雪",
            "/*🙂",
            "const text = `x${/*é",
            "const text = `x${/*é\r\n雪",
            "/*é\r\n🙂\n",
            "//é\r\nnext()",
            "'é\r\n雪'",
        ] {
            for masked in [
                mask_javascript_strings_and_comments(source),
                mask_javascript_strings_and_comments_with_interpolations(source),
            ] {
                assert_eq!(masked.len(), source.len(), "{source:?}");
                for (offset, byte) in source.bytes().enumerate() {
                    if matches!(byte, b'\r' | b'\n') {
                        assert_eq!(masked.as_bytes()[offset], byte, "{source:?}");
                    }
                }
            }
        }
        assert_eq!(mask_javascript_strings_and_comments("/*é"), "    ");
        assert_eq!(
            mask_javascript_strings_and_comments_with_interpolations("`x${/*é"),
            "        "
        );
    }
}
