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
