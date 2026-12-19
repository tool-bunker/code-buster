fn indentation_functions(path: &str, source: &str, extension: &str) -> Vec<FunctionSource> {
    let declaration = match extension {
        "nim" | "nims" => &*NIM_FUNCTION,
        "mojo" => &*MOJO_FUNCTION,
        _ => &*PYTHON_FUNCTION,
    };
    let lines: Vec<&str> = source.split('\n').collect();
    let masked_source = match extension {
        "nim" | "nims" => super::nim::mask_comments_and_literals(source),
        "py" => crate::dependency_graph::python_source_with_markers(source),
        _ => mask_comments_and_strings(source),
    };
    let masked_lines = masked_source.split('\n').collect::<Vec<_>>();
    let mut result = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let Some(captures) = declaration.captures(masked_lines[index]) else {
            index += 1;
            continue;
        };
        let Some(name) = captures.name("name").map(|matched| matched.as_str()) else {
            continue;
        };
        let end = indentation_function_end(&lines, &masked_lines, index, extension);
        let source = lines[index..end].join("\n");
        result.push(FunctionSource {
            path: path.to_owned(),
            name: name.to_owned(),
            line: index + 1,
            end_line: index + source.matches('\n').count() + 1,
            contract_signature: extension == "py" && python_contract_signature(&lines, index),
            source,
        });
        index = if extension == "py" { index + 1 } else { end };
    }
    result
}

fn indentation_function_end(
    lines: &[&str],
    masked_lines: &[&str],
    start: usize,
    extension: &str,
) -> usize {
    if extension == "py" {
        return python_function_end(masked_lines, start);
    }
    let nim_tabs = extension.starts_with("nim");
    let indentation = indent(lines[start], nim_tabs);
    let mut depth = if nim_tabs { update_delimiter_depth(masked_lines[start], 0) } else { 0 };
    let mut end = start + 1;
    while end < lines.len() {
        let line = if nim_tabs { masked_lines[end] } else { lines[end] };
        if depth == 0 && !line.trim().is_empty() && indent(lines[end], nim_tabs) <= indentation {
            break;
        }
        if nim_tabs {
            depth = update_delimiter_depth(masked_lines[end], depth);
        }
        end += 1;
    }
    end
}

// Comments do not dedent a Python suite. Keep an outdented comment only
// when more of the function follows it, and track continuations in its body.
fn python_function_end(lines: &[&str], start: usize) -> usize {
    let base = indent(lines[start], false);
    let mut end = start + 1;
    let mut depth = update_delimiter_depth(lines[start], 0);
    let mut continued = lines[start].trim_end().ends_with('\\');
    let mut pending_comment = false;
    for (index, line) in lines.iter().enumerate().skip(start + 1) {
        let code = line.trim();
        if code.starts_with('#') {
            pending_comment |= indent(line, false) <= base;
        } else if !code.is_empty() {
            if depth == 0 && !continued && indent(line, false) <= base {
                break;
            }
            pending_comment = false;
            depth = update_delimiter_depth(line, depth);
            continued = code.ends_with('\\');
        }
        if !pending_comment {
            end = index + 1;
        }
    }
    end
}

fn python_contract_signature(lines: &[&str], function_line: usize) -> bool {
    let function_indent = indent(lines[function_line], false);
    for line in lines[..function_line].iter().rev() {
        if line.trim().is_empty()
            || indent(line, false) != function_indent
            || !line.trim_start().starts_with('@')
        {
            break;
        }
        let decorator = line
            .trim_start()
            .trim_start_matches('@')
            .split(['(', ' ', '\t'])
            .next()
            .unwrap_or_default()
            .rsplit('.')
            .next()
            .unwrap_or_default();
        if matches!(
            decorator,
            "abstractmethod"
                | "box"
                | "lower_builtin"
                | "lower_cast"
                | "lower_constant"
                | "lower_getattr"
                | "lower_setattr"
                | "overload"
                | "override"
                | "unbox"
        ) {
            return true;
        }
    }
    false
}

fn update_delimiter_depth(line: &str, mut depth: usize) -> usize {
    for byte in line.bytes() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth
}
static PYTHON_FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[ \t]*(?:async[ \t]+)?def[ \t]+(?P<name>[A-Za-z_]\w*)[ \t]*(?:\[[^]]+\])?[ \t]*\(",
    )
    .expect("Python function regex must compile")
});
static MOJO_FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[ \t]*def[ \t]+(?P<name>[A-Za-z_]\w*)[ \t]*(?:\[[^]]*\])?[ \t]*\([^)]*\)[^:]*:")
        .expect("Mojo function regex must compile")
});
static NIM_FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[ \t]*(?:proc|func|method|iterator)[ \t]+`?(?P<name>[A-Za-z_]\w*)`?[*]?[ \t]*(?:\[[^]]*\])?[ \t]*\(")
        .expect("Nim function regex must compile")
});

// Responsibility evidence starts after the signature. Track delimiters in
// the body as well, since continued expressions can return to column zero.
pub(crate) fn python_body_lines<'a>(
    lines: &[&'a str],
    start: usize,
) -> Option<(&'a str, std::ops::Range<usize>)> {
    let name = PYTHON_FUNCTION.captures(lines[start])?.name("name")?.as_str();
    let base = indent(lines[start], false);
    let mut depth = 0;
    let mut body = None;
    let mut end = start;
    for (index, line) in lines.iter().enumerate().skip(start) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if index > start && depth == 0 && indent(line, false) <= base {
            break;
        }
        depth = update_delimiter_depth(line, depth);
        if body.is_none() && depth == 0 {
            // An inline suite belongs to the helper too. Include its line
            // so the enclosing function cannot inherit its boundary calls.
            body = Some(if trimmed.ends_with(':') {
                index + 1
            } else if trimmed.contains(':') {
                index
            } else {
                return None;
            });
        }
        end = index + 1;
    }
    Some((name, body?..end))
}
