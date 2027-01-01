use super::super::syntax::{
    is_static_string_literal, matching_delimiter, skip_ascii_whitespace, split_top_level,
    stays_in_block, top_level_static_operators, unwrapped_static_expression,
};
use super::super::{JAVASCRIPT_IDENTIFIER, JAVASCRIPT_IDENTIFIERS};
use super::{Bindings, SANITIZE_CALL};
use crate::function_sources::javascript_string_end;
use regex::Regex;
use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::LazyLock;

pub(super) static CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([\w$]+)\s*\(").unwrap());
static CONST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*const\s+([\w$]+)\s*=").unwrap());

pub(super) struct Values<'a> {
    code: &'a str,
    bindings: Bindings,
    before_jsx: usize,
    declarations: OnceCell<BTreeMap<&'a str, Vec<usize>>>,
}

impl<'a> Values<'a> {
    pub(super) fn new(code: &'a str, bindings: Bindings, before_jsx: usize) -> Self {
        Self {
            code,
            bindings,
            before_jsx,
            declarations: OnceCell::new(),
        }
    }

    fn initializer(&self, name: &str, before: usize) -> Option<usize> {
        let declarations = self.declarations.get_or_init(|| {
            let mut offsets = BTreeMap::<_, Vec<_>>::new();
            for binding in CONST.captures_iter(self.code) {
                if let (Some(decl), Some(id)) = (binding.get(0), binding.get(1)) {
                    offsets.entry(id.as_str()).or_default().push(decl.end());
                }
            }
            offsets
        });
        let offsets = declarations.get(name)?;
        let count = offsets.partition_point(|start| *start <= before);
        offsets[..count].last().copied()
    }

    pub(super) fn is_safe(&self, source: &str, payload: Range<usize>) -> bool {
        let code = self.code;
        let bindings = &self.bindings;
        let value = &source[payload.clone()];
        if !JAVASCRIPT_IDENTIFIER.is_match(value) {
            return complete(value, &code[payload], bindings);
        }
        let Some(equal_end) = self.initializer(value, payload.start) else {
            return false;
        };
        // Whitespace in the mask may include the whole literal. Read the
        // initializer from the original text at the end of the equals sign.
        let start = skip_ascii_whitespace(source, equal_end);
        let Some(end) = initializer_end(source, code, start) else {
            return false;
        };
        if end > payload.start
            || !stable_local(
                &source[end..payload.start],
                &code[end..payload.start],
                value,
            )
        {
            return false;
        }
        // JSX prose can contain text that looks like a const declaration.
        (start < self.before_jsx && is_static_string_literal(&source[start..end]))
            || complete(&source[start..end], &code[start..end], bindings)
            || memoized(&source[start..end], &code[start..end], bindings)
    }
}

fn initializer_end(source: &str, code: &str, start: usize) -> Option<usize> {
    let quote = *source.as_bytes().get(start)?;
    if matches!(quote, b'\'' | b'"' | b'`') {
        return Some(javascript_string_end(source.as_bytes(), start, quote));
    }
    call_end(&source[start..], &code[start..]).map(|close| start + close + 1)
}

pub(super) fn ends_statement(source: &str) -> bool {
    let next = source.trim_start();
    next.starts_with(';')
        || next.is_empty()
        || (source[..source.len() - next.len()].contains('\n')
            && matches!(
                next.split(|c: char| !c.is_ascii_alphabetic()).next(),
                Some("if" | "return" | "const" | "let" | "export" | "function" | "class")
            ))
}

fn stable_local(source: &str, code: &str, name: &str) -> bool {
    ends_statement(source)
        && stays_in_block(code.chars())
        && JAVASCRIPT_IDENTIFIERS
            .find_iter(code)
            .filter(|t| t.as_str() == name)
            .all(|t| code[t.end()..].starts_with(".trim()"))
}

fn call_end(source: &str, code: &str) -> Option<usize> {
    let call = SANITIZE_CALL.find(source).or_else(|| CALL.find(source))?;
    matching_delimiter(code, call.end() - 1, b'(', b')')
}

fn complete(source: &str, code: &str, bindings: &Bindings) -> bool {
    let trusted = SANITIZE_CALL
        .captures(source)
        .is_some_and(|c| bindings.receivers.contains(&c[1]))
        || CALL
            .captures(source)
            .is_some_and(|c| bindings.helpers.contains(&c[1]));
    trusted && call_end(source, code).is_some_and(|end| end + 1 == source.len())
}

fn memoized(source: &str, code: &str, bindings: &Bindings) -> bool {
    let Some(call) = CALL.captures(source) else {
        return false;
    };
    if !bindings.memo.contains(&call[1]) {
        return false;
    }
    let Some(prefix) = call.get(0) else {
        return false;
    };
    let Some(args) = split_top_level(&source[prefix.end()..source.len() - 1]) else {
        return false;
    };
    let Some(callback) = args
        .first()
        .and_then(|s| s.strip_prefix("()"))
        .and_then(|s| s.trim_start().strip_prefix("=>"))
    else {
        return false;
    };
    let expr = unwrapped_static_expression(callback);
    let result = match top_level_static_operators(expr).as_slice() {
        [] => expr,
        [q, c]
            if expr.as_bytes()[*q] == b'?'
                && expr.as_bytes()[*c] == b':'
                && is_static_string_literal(&expr[c + 1..]) =>
        {
            expr[q + 1..*c].trim()
        }
        _ => return false,
    };
    let start = result.as_ptr() as usize - source.as_ptr() as usize;
    complete(result, &code[start..start + result.len()], bindings)
}
