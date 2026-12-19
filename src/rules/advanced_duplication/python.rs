use crate::dependency_graph::mask_python_strings_and_comments;
use crate::function_sources::python_body_lines;
use crate::languages::python::python_string_end;
use std::borrow::Cow;
use std::ops::Range;

pub(super) fn comparison_source(source: &str) -> Cow<'_, str> {
    if let Some(span) = docstring(source) {
        let mut code = source.to_owned();
        code.replace_range(span, "");
        return Cow::Owned(code);
    }
    Cow::Borrowed(source)
}

fn docstring(source: &str) -> Option<Range<usize>> {
    if !source.contains(['\'', '"']) {
        return None;
    }
    let masked = mask_python_strings_and_comments(source);
    let lines = masked.split('\n').collect::<Vec<_>>();
    let (_, body) = python_body_lines(&lines, 0)?;
    let mut start = 0;
    for (index, line) in source.split_inclusive('\n').enumerate() {
        let text = line.trim_start();
        if index >= body.start && !text.is_empty() && !text.starts_with('#') {
            let literal = text.strip_prefix(['r', 'R', 'u', 'U']).unwrap_or(text);
            if !literal.starts_with(['\'', '"']) {
                return None;
            }
            let quote = start + line.len() - literal.len();
            let end = python_string_end(source.as_bytes(), quote);
            let tail = source[end..]
                .split_inclusive('\n')
                .next()
                .unwrap_or_default();
            // Keep expressions and any line shared with executable code.
            return (tail.trim().is_empty() || tail.trim_start().starts_with('#'))
                .then_some(start..end + tail.len());
        }
        start += line.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_standalone_leading_text_literal_is_documentation() {
        let header = "async def load(\n    name: str = '):',\n) -> str:\n    # Header\n\n";
        for body in [
            "f'run {refresh()}'",
            "b'bytes'",
            "text = \"\"\"a\nb\"\"\"",
            "'data'.format()",
            "'a'; run()",
            "run()\n    'later'",
        ] {
            assert_eq!(docstring(&format!("{header}    {body}\n")), None, "{body}");
        }
        let doc = "    u\"\"\"café \\\"\"\"\n    details\"\"\" # end\n";
        let code = format!("{header}{doc}    return name");
        assert_eq!(&code[docstring(&code).unwrap()], doc);
    }
}
