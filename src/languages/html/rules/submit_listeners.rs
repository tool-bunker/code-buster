use super::{MarkupTagScanner, RAW_TEXT_ELEMENT, attribute, is_executable_inline_script_tag};
use crate::function_sources::mask_javascript_strings_and_comments;
use crate::trivial_wrappers::matching_delimiter;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

// querySelector only binds the first match, even if it is not a form.
pub(super) fn cancelled_forms(source: &str, markup: &str) -> BTreeSet<usize> {
    if !source.contains("addEventListener") || !source.contains("preventDefault") {
        return BTreeSet::new();
    }
    let mut selectors = inline_submit_selectors(source);
    let mut forms = BTreeSet::new();
    for tag in MarkupTagScanner::new(markup).filter(|tag| !tag.closing) {
        if selectors.is_empty() {
            break;
        }
        let count = selectors.len();
        selectors.remove(&format!("#{}", attribute(tag.raw, "id")));
        for class in attribute(tag.raw, "class").split_ascii_whitespace() {
            selectors.remove(&format!(".{class}"));
        }
        if selectors.len() < count && tag.name.eq_ignore_ascii_case("form") {
            forms.insert(tag.start);
        }
    }
    forms
}

fn inline_submit_selectors(source: &str) -> BTreeSet<String> {
    let mut selectors = BTreeSet::new();
    for block in RAW_TEXT_ELEMENT.captures_iter(source) {
        let (Some(whole), Some(body)) = (block.get(0), block.get(1)) else {
            continue;
        };
        let opening = &source[whole.start()..body.start()];
        if opening.starts_with("<script") && is_executable_inline_script_tag(opening) {
            collect_selectors(body.as_str(), &mut selectors);
        }
    }
    selectors
}

fn collect_selectors(script: &str, selectors: &mut BTreeSet<String>) {
    static LISTENER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r#"(?m)^[ \t]*(document)\.querySelector\(\s*['"]([.#][\w-]+)['"]\s*\)"#,
            r#"\s*\.addEventListener\(\s*['"]submit['"]\s*,\s*function\s*\(\s*([\w$]+)\s*\)\s*\{"#
        ))
        .unwrap()
    });
    let code = mask_javascript_strings_and_comments(script);
    for listener in LISTENER.captures_iter(script) {
        let (Some(full), Some(document)) = (listener.get(0), listener.get(1)) else {
            continue;
        };
        if &code[document.range()] != "document" {
            continue;
        }
        let Some(end) = matching_delimiter(&code, full.end() - 1, b'{', b'}') else {
            continue;
        };
        if cancels_before_return(&code[full.end()..end], &listener[3]) {
            selectors.insert(listener[2].to_owned());
        }
    }
}

fn cancels_before_return(body: &str, event: &str) -> bool {
    static CANCEL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:^|;)\s*([\w$]+)\s*\.\s*preventDefault\s*\(\s*\)").unwrap()
    });
    CANCEL.captures_iter(body).any(|call| {
        let Some(receiver) = call.get(1) else {
            return false;
        };
        let before = &body[..receiver.start()];
        receiver.as_str() == event
            && !may_exit_listener(before)
            && before.matches('{').count() == before.matches('}').count()
    })
}

// A return in a nested callback exits that callback, not the submit listener.
fn may_exit_listener(mut code: &str) -> bool {
    static FLOW: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:return|throw|await)\b|\bfunction\s*\([\w$,\s]*\)\s*\{").unwrap()
    });
    while let Some(token) = FLOW.find(code) {
        if !token.as_str().ends_with('{') {
            return true;
        }
        let Some(end) = matching_delimiter(code, token.end() - 1, b'{', b'}') else {
            return true;
        };
        code = &code[end + 1..];
    }
    false
}
