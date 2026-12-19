use super::{LazyLock, Regex};

static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bv?\d+\.\d+\.\d+\b").unwrap());
static GLYPH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*\.[\w-]+::?before\s*\{\s*content\s*:\s*(?:"\\[eEfF][0-9a-fA-F]{3}"|'\\[eEfF][0-9a-fA-F]{3}')\s*;?\s*\}"#).unwrap()
});

// Require a distribution notice and a complete glyph table. Even one
// unrelated style must keep a mixed stylesheet in the analysis.
pub(super) fn matches(relative: &str, bytes: &[u8]) -> bool {
    if !relative.ends_with(".css") || bytes.len() < 3_000 {
        return false;
    }
    let Ok(css) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Some((header, mut body)) = css
        .trim_start_matches('\u{feff}')
        .trim_start()
        .strip_prefix("/*")
        .and_then(|css| css.split_once("*/"))
    else {
        return false;
    };
    if header.len() > 2048 || !header.contains("https://") || !VERSION.is_match(header) {
        return false;
    }
    let header = header.to_ascii_lowercase();
    if !header.contains("copyright") || !header.contains("license") {
        return false;
    }
    let mut count = 0;
    while let Some(rule) = GLYPH.find(body) {
        body = &body[rule.end()..];
        count += 1;
    }
    count >= 128 && body.trim().is_empty()
}
