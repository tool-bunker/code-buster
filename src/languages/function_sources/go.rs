fn go_functions(path: &str, source: &str) -> Vec<FunctionSource> {
    let structure = crate::go_rules::go_structure(source);
    crate::go_rules::top_level_declarations(&structure)
        .filter(|(kind, _, _)| *kind == "func")
        .filter_map(|(_, offset, line)| {
            let start = offset - "func".len();
            let header = GO_FUNCTION_DECLARATION.captures(&structure[offset..])?;
            let name = header.name("name")?.as_str();
            // A function literal can return a function type.
            if name == "func" {
                return None;
            }
            let params = offset + header.get(0)?.end() - 1;
            let body = go_body_start(&structure, params)?;
            let end = matching_delimiter(&structure, body, b'{', b'}')?;
            let text = &source[start..=end];
            Some(FunctionSource {
                path: path.to_owned(),
                name: name.to_owned(),
                line,
                end_line: line + text.bytes().filter(|&b| b == b'\n').count(),
                contract_signature: false,
                source: text.to_owned(),
            })
        })
        .collect()
}

static GO_FUNCTION_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:\([^)]*\)[ \t\r]*)?(?P<name>[\pL_][\pL\p{Nd}_]*)[ \t\r]*[\[(]")
        .expect("Go function declaration regex must compile")
});

fn go_body_start(code: &str, mut pos: usize) -> Option<usize> {
    if code.as_bytes()[pos] == b'[' {
        pos = matching_delimiter(code, pos, b'[', b']')? + 1;
        pos += code[pos..].find(|c: char| !matches!(c, ' ' | '\t' | '\r'))?;
    }
    if code.as_bytes()[pos] != b'(' {
        return None;
    }
    pos = matching_delimiter(code, pos, b'(', b')')? + 1;
    let result = pos;
    // A newline after a complete signature terminates a bodyless declaration.
    // Skip nested result types before looking for the opening body brace.
    loop {
        pos += code[pos..].find(['(', '[', '{', ';', '\n'])?;
        let close = match code.as_bytes()[pos] {
            b'(' => b')',
            b'[' => b']',
            b'{' if GO_RESULT_TYPE.is_match(&code[result..pos]) => b'}',
            b'{' => return Some(pos),
            _ => return None,
        };
        pos = matching_delimiter(code, pos, code.as_bytes()[pos], close)? + 1;
    }
}

static GO_RESULT_TYPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:interface|struct)\s*$").unwrap());
