use super::{
    HIDDEN_ATTRIBUTE, MarkupTag, MarkupTagScanner, attribute, finding, is_native_markup_tag,
    is_void_html_element,
};
use crate::findings::Finding;
use crate::languages::line_at;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn analyze_media_accessibility(
    path: &str,
    source: &str,
    is_svelte: bool,
    findings: &mut Vec<Finding>,
) {
    let mut stack = Vec::<HtmlAncestor<'_>>::new();
    for tag in MarkupTagScanner::new(source) {
        if tag.closing {
            close_ancestor(&mut stack, tag.name, is_svelte);
            continue;
        }
        analyze_open_media_tag(path, source, is_svelte, &tag, &stack, findings);
        if !tag.self_closing && !is_void_html_element(tag.name) {
            stack.push(HtmlAncestor {
                name: tag.name,
                accessible_context: has_accessible_context(tag.raw, tag.name, is_svelte),
            });
        }
    }
}

fn close_ancestor<'a>(stack: &mut Vec<HtmlAncestor<'a>>, closing_name: &str, is_svelte: bool) {
    if let Some(index) = stack
        .iter()
        .rposition(|ancestor| is_native_markup_tag(ancestor.name, closing_name, is_svelte))
    {
        stack.truncate(index);
    }
}

fn analyze_open_media_tag(
    path: &str,
    source: &str,
    is_svelte: bool,
    tag: &MarkupTag<'_>,
    ancestors: &[HtmlAncestor<'_>],
    findings: &mut Vec<Finding>,
) {
    let line = line_at(source, tag.start);
    if is_native_markup_tag(tag.name, "video", is_svelte)
        && AUTOPLAY_ATTRIBUTE.is_match(tag.raw)
        && !MUTED_ATTRIBUTE.is_match(tag.raw)
    {
        findings.push(finding(
            "html-video-autoplay-unmuted",
            path,
            line,
            "autoplay video is not muted",
        ));
    }
    if (is_native_markup_tag(tag.name, "svg", is_svelte)
        || is_native_markup_tag(tag.name, "canvas", is_svelte))
        && !graphic_is_accessible(
            source,
            tag.end,
            tag.name,
            tag.raw,
            tag.self_closing,
            is_svelte,
            ancestors,
        )
    {
        findings.push(finding(
            "html-graphic-accessibility-name",
            path,
            line,
            &format!("<{}> has no accessible name or decorative role", tag.name),
        ));
    }
}

struct HtmlAncestor<'a> {
    name: &'a str,
    accessible_context: bool,
}

fn graphic_is_accessible(
    source: &str,
    end: usize,
    name: &str,
    tag: &str,
    self_closing: bool,
    is_svelte: bool,
    ancestors: &[HtmlAncestor<'_>],
) -> bool {
    is_explicitly_hidden(tag)
        || has_accessible_name(tag)
        || has_decorative_role(tag)
        || is_svelte && SVELTE_SPREAD_ATTRIBUTE.is_match(tag)
        || ancestors.iter().any(|ancestor| ancestor.accessible_context)
        || !self_closing && graphic_has_fallback(source, end, name)
}

fn has_accessible_context(tag: &str, name: &str, is_svelte: bool) -> bool {
    is_explicitly_hidden(tag)
        || has_accessible_name(tag)
        || (!attribute(tag, "title").trim().is_empty()
            && (["a", "button"]
                .iter()
                .any(|candidate| name.eq_ignore_ascii_case(candidate))
                || is_svelte && name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)))
}

fn is_explicitly_hidden(tag: &str) -> bool {
    attribute(tag, "aria-hidden").eq_ignore_ascii_case("true")
        || HIDDEN_ATTRIBUTE.is_match(tag)
        || INLINE_HIDDEN_STYLE.is_match(tag)
}

fn has_accessible_name(tag: &str) -> bool {
    !attribute(tag, "aria-label").trim().is_empty()
        || !attribute(tag, "aria-labelledby").trim().is_empty()
        || DYNAMIC_ARIA_LABEL.is_match(tag)
}

fn has_decorative_role(tag: &str) -> bool {
    ["none", "presentation"]
        .iter()
        .any(|role| attribute(tag, "role").eq_ignore_ascii_case(role))
}

fn graphic_has_fallback(source: &str, end: usize, name: &str) -> bool {
    let remainder = &source[end..];
    if name.eq_ignore_ascii_case("svg") {
        let Some(closing) = SVG_CLOSE.find(remainder) else {
            return false;
        };
        let body = &remainder[..closing.start()];
        SVG_TITLE_CONTENT.is_match(body) || SVG_DEFINITION.is_match(body)
    } else {
        let Some(closing) = CANVAS_CLOSE.find(remainder) else {
            return false;
        };
        has_visible_fallback_text(&remainder[..closing.start()])
    }
}

fn has_visible_fallback_text(source: &str) -> bool {
    let mut in_tag = false;
    for character in source.chars() {
        match character {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag && !character.is_whitespace() && !matches!(character, '{' | '}') => {
                return true;
            }
            _ => {}
        }
    }
    false
}

static AUTOPLAY_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|\s)autoplay(?:\s|=|/?>)").unwrap());
static MUTED_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|\s)muted(?:\s|=|/?>)").unwrap());
static DYNAMIC_ARIA_LABEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:^|\s)(?::|v-bind:)?aria-label(?:ledby)?\s*=\s*(?:\{[^}]+\}|["'][^"']+["'])"#,
    )
    .unwrap()
});
static SVELTE_SPREAD_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\s*\.\.\.[^}]+\}").unwrap());
static INLINE_HIDDEN_STYLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bstyle\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden)"#)
        .unwrap()
});
static SVG_CLOSE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)</svg\s*>").unwrap());
static CANVAS_CLOSE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)</canvas\s*>").unwrap());
static SVG_TITLE_CONTENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title\b[^>]*>\s*[^<\s]").unwrap());
static SVG_DEFINITION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<symbol\b").unwrap());
