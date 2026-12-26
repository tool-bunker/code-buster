use super::super::syntax::{
    call_arguments, is_code_offset, is_static_string_literal, split_top_level,
};
use super::super::{finding, line_number};
use crate::findings::Finding;
use regex::Regex;
use std::sync::LazyLock;

static INTL_FORMATTER_CONSTRUCTOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bnew\s+Intl\s*\.\s*(?:DateTimeFormat|NumberFormat|Collator)\s*\(").unwrap()
});

static LOCALE_FORMAT_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.\s*toLocale(?:String|DateString|TimeString)\s*\(").unwrap());

pub(super) fn collect(path: &str, source: &str, inside_loop: &[bool], findings: &mut Vec<Finding>) {
    for (pattern, code, message) in [
        (
            &*INTL_FORMATTER_CONSTRUCTOR,
            "js-intl-formatter-in-loop",
            "constant Intl formatter is constructed inside a loop",
        ),
        (
            &*LOCALE_FORMAT_CALL,
            "js-locale-format-in-loop",
            "locale formatting repeatedly resolves the same formatter inside a loop",
        ),
    ] {
        for call in pattern.find_iter(source) {
            if !is_code_offset(source, call.start()) {
                continue;
            }
            let Some(arguments) = call_arguments(source, call.end() - 1) else {
                continue;
            };
            if !static_intl_configuration(&arguments) {
                continue;
            }
            let line = line_number(source, call.start());
            if inside_loop.get(line - 1).copied().unwrap_or(false) {
                findings.push(finding(code, path, line, line, message, "high"));
            }
        }
    }
}

fn static_intl_configuration(arguments: &[&str]) -> bool {
    match arguments {
        [] => true,
        [locale] => static_intl_locale(locale),
        [locale, options] => static_intl_locale(locale) && static_intl_options(options),
        _ => false,
    }
}

fn static_intl_locale(source: &str) -> bool {
    let source = source.trim();
    if matches!(source, "undefined" | "null") || is_static_string_literal(source) {
        return true;
    }
    if !(source.starts_with('[') && source.ends_with(']')) {
        return false;
    }
    split_top_level(&source[1..source.len() - 1]).is_some_and(|items| {
        !items.is_empty() && items.iter().all(|item| is_static_string_literal(item))
    })
}

fn static_intl_options(source: &str) -> bool {
    let source = source.trim();
    if matches!(source, "undefined" | "null") {
        return true;
    }
    if !(source.starts_with('{') && source.ends_with('}')) {
        return false;
    }
    split_top_level(&source[1..source.len() - 1]).is_some_and(|properties| {
        properties.iter().all(|property| {
            property
                .split_once(':')
                .is_some_and(|(_, value)| static_intl_option_value(value))
        })
    })
}

fn static_intl_option_value(source: &str) -> bool {
    let source = source.trim();
    is_static_string_literal(source)
        || matches!(source, "true" | "false" | "null" | "undefined")
        || source.parse::<f64>().is_ok()
}
