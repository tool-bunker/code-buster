use super::{FunctionSource, LazyLock, Regex, python};
use crate::function_sources::visit_javascript_comments;
use crate::trivial_wrappers::source_language;
use std::borrow::Cow;

pub(super) fn source(fragment: &FunctionSource) -> Option<Cow<'_, str>> {
    let source = fragment.source.as_str();
    let comments = source.contains("//") || source.contains("/*");
    let clean = match source_language(&fragment.path) {
        Some("python") => return Some(python::comparison_source(source)),
        Some("javascript" | "typescript") if comments => javascript(source),
        Some("java") if comments || source.contains("Override") => java(source)?,
        _ => return Some(Cow::Borrowed(source)),
    };
    if clean == source {
        return Some(Cow::Borrowed(source));
    }
    // Preserve existing blank lines, including masked nested callbacks.
    // Only drop lines emptied by removing comments or marker annotations.
    let lines = source
        .split('\n')
        .zip(clean.split('\n'))
        .filter_map(|(original, code)| {
            (!code.trim().is_empty() || original.trim().is_empty()).then_some(code)
        })
        .collect::<Vec<_>>();
    Some(Cow::Owned(lines.join("\n")))
}

fn javascript(source: &str) -> String {
    let mut bytes = source.as_bytes().to_vec();
    visit_javascript_comments(source, |range| {
        for byte in &mut bytes[range] {
            if !matches!(*byte, b'\r' | b'\n') {
                *byte = b' ';
            }
        }
    });
    String::from_utf8(bytes).expect("masking complete comment spans preserves UTF-8")
}

fn java(source: &str) -> Option<String> {
    let mut clean = crate::trivial_wrappers::mask_slash_comments(source);
    if source.contains("Override") {
        if EMPTY_CALLBACK.is_match(&clean) {
            return None;
        }
        let masked = crate::trivial_wrappers::mask_comments_and_strings(source);
        for marker in OVERRIDE.find_iter(&masked) {
            clean.replace_range(marker.range(), &" ".repeat(marker.len()));
        }
    }
    Some(clean)
}

static OVERRIDE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*@(?:java\.lang\.)?Override[ \t]*\r?$").expect("fixed Override marker")
});

// Match only an anonymous object whose entire body consists of empty
// override methods. Initializers and any work inside a callback stay visible.
static EMPTY_CALLBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\A[^{}();]*\bnew\s+[\w.$]+\s*\(\s*\)\s*\{\s*",
        r"(?:@(?:java\.lang\.)?Override\s+public\s+void\s+\w+\s*\([^(){};]*\)\s*\{\s*\}\s*)+",
        r"\}\s*;?\s*\z"
    ))
    .expect("fixed empty Java callback pattern")
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comment_markers_inside_literals_and_runtime_annotations_are_preserved() {
        let script = "const url = `https://host/*`; const re = /[/*]/;";
        assert_eq!(javascript(script), script);
        let text = "String text = \"\"\"\n// example\n@Override\n/* literal */\n\"\"\";";
        assert_eq!(java(text).as_deref(), Some(text));
        let annotated = "@Override\n@Transactional\n@Route(\"/path/*\")\nvoid save() {}";
        let clean = java(annotated).unwrap();
        assert_eq!(clean.trim_start(), annotated.split_once('\n').unwrap().1);
    }
}
