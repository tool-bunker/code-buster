use std::ops::Range;
use std::sync::LazyLock;

use regex::{Match, Regex};

use crate::function_sources::mask_javascript_strings_and_comments_with_interpolations;
use crate::trivial_wrappers::matching_delimiter;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Lifecycle {
    React,
    Svelte,
}

pub(super) fn missing_cleanup(script: &str, lifecycle: Lifecycle) -> Vec<usize> {
    if !script.contains("setInterval") {
        return Vec::new();
    }
    let code = mask_javascript_strings_and_comments_with_interpolations(script);
    if code.contains('\\') {
        // Escaped identifiers can hide a lexical binding from token matching.
        return Vec::new();
    }
    let browser = BrowserTimers::new(&code, lifecycle);
    let mut findings = Vec::new();
    for (name, import, member) in lifecycle_bindings(script, &code, lifecycle) {
        for call in calls_for_binding(&code, name, import, member) {
            let Some(body) = callback_body(&code, call, lifecycle) else {
                continue;
            };
            report_body(&code[body.clone()], body.start, &browser, &mut findings);
        }
    }
    findings.sort_unstable();
    findings.dedup();
    findings
}

fn lifecycle_bindings<'a>(
    script: &'a str,
    code: &str,
    lifecycle: Lifecycle,
) -> Vec<(&'a str, Range<usize>, Option<&'static str>)> {
    let (module, hook) = match lifecycle {
        Lifecycle::React => ("react", "useEffect"),
        Lifecycle::Svelte => ("svelte", "onMount"),
    };
    let mut result = Vec::new();
    for import in IMPORT.captures_iter(script) {
        let keyword = import.name("keyword").unwrap();
        let specifier = import.name("module").unwrap().as_str();
        if code.get(keyword.range()) != Some("import")
            || &specifier[1..specifier.len() - 1] != module
        {
            continue;
        }
        let range = import.get(0).unwrap().range();
        let clause = import.name("bindings").unwrap().as_str();
        if let Some((_, named)) = clause.split_once('{') {
            result.extend(
                named
                    .trim_end_matches('}')
                    .split(',')
                    .filter_map(|binding| named_binding(binding, hook))
                    .map(|name| (name, range.clone(), None)),
            );
        }
        if lifecycle == Lifecycle::React
            && let Some(name) = namespace_binding(clause.split(',').next().unwrap_or("").trim())
        {
            result.push((name, range, Some(hook)));
        }
    }
    if lifecycle == Lifecycle::Svelte {
        result.push(("$effect", 0..0, None));
    }
    result
}

fn named_binding<'a>(binding: &'a str, hook: &str) -> Option<&'a str> {
    let mut words = binding.split_whitespace();
    if words.next()? != hook {
        return None;
    }
    match (words.next(), words.next(), words.next()) {
        (None, None, None) => binding.split_whitespace().next(),
        (Some("as"), Some(alias), None) if IDENTIFIER.is_match(alias) => Some(alias),
        _ => None,
    }
}

fn namespace_binding(head: &str) -> Option<&str> {
    if IDENTIFIER.is_match(head) {
        return Some(head);
    }
    let mut words = head.split_whitespace();
    match (words.next(), words.next(), words.next(), words.next()) {
        (Some("*"), Some("as"), Some(alias), None) if IDENTIFIER.is_match(alias) => Some(alias),
        _ => None,
    }
}

fn calls_for_binding(
    code: &str,
    name: &str,
    import: Range<usize>,
    member: Option<&str>,
) -> Vec<usize> {
    let mut calls = Vec::new();
    for start in identifier_offsets(code, name).filter(|start| !import.contains(start)) {
        let prefix = code[..start].trim_end();
        if prefix.ends_with('.') {
            continue;
        }
        let tail = code[start + name.len()..].trim_start();
        let Some(after) = binding_call_tail(prefix, tail, member) else {
            // A write, parameter, or other occurrence may rebind the name.
            return Vec::new();
        };
        if after.starts_with('(') {
            calls.push(code.len() - after.len());
        }
    }
    calls
}

fn binding_call_tail<'a>(prefix: &str, tail: &'a str, member: Option<&str>) -> Option<&'a str> {
    if let Some(member) = member {
        let property = tail.strip_prefix('.')?.trim_start();
        return if keyword(property, member) {
            member_call_tail(property, member)
        } else {
            Some("")
        };
    }
    let previous = prefix.trim_end_matches('*').trim_end();
    (tail.starts_with('(') && !previous.ends_with("function") && !prefix.ends_with('#'))
        .then_some(tail)
}

fn member_call_tail<'a>(property: &'a str, member: &str) -> Option<&'a str> {
    let tail = property.strip_prefix(member)?.trim_start();
    tail.starts_with('(').then_some(tail)
}

fn callback_body(code: &str, call: usize, lifecycle: Lifecycle) -> Option<Range<usize>> {
    let callback = CALLBACK.find(&code[call + 1..])?;
    if lifecycle == Lifecycle::React && keyword(callback.as_str().trim_start(), "async") {
        return None;
    }
    let open = call + callback.end();
    let end = matching_delimiter(code, open, b'{', b'}')?;
    code[end + 1..]
        .trim_start()
        .starts_with([',', ')'])
        .then_some(open + 1..end)
}

struct BrowserTimers {
    window: bool,
    bare_start: bool,
    bare_clear: bool,
}

impl BrowserTimers {
    fn new(code: &str, lifecycle: Lifecycle) -> Self {
        Self {
            window: stable_window(code),
            bare_start: lifecycle == Lifecycle::Svelte && stable_global_call(code, "setInterval"),
            bare_clear: stable_global_call(code, "clearInterval"),
        }
    }
}

fn stable_window(code: &str) -> bool {
    identifier_offsets(code, "window").all(|at| {
        let Some(property) = code[at + "window".len()..].trim_start().strip_prefix('.') else {
            return false;
        };
        let property = property.trim_start();
        ["setInterval", "clearInterval"].into_iter().all(|member| {
            !keyword(property, member) || member_call_tail(property, member).is_some()
        })
    })
}

fn stable_global_call(code: &str, name: &str) -> bool {
    identifier_offsets(code, name).all(|at| {
        let prefix = code[..at].trim_end();
        prefix.ends_with('.')
            || binding_call_tail(prefix, code[at + name.len()..].trim_start(), None).is_some()
    })
}

fn report_body(body: &str, offset: usize, browser: &BrowserTimers, findings: &mut Vec<usize>) {
    for (start, candidate) in direct_statements(body) {
        let statement = candidate.trim_start();
        if keyword(statement, "return") || keyword(statement, "throw") {
            break;
        }
        let Some(capture) = START_INTERVAL.captures(statement) else {
            continue;
        };
        let timer = capture.name("timer").unwrap();
        if !is_direct_timer(statement, timer, browser) {
            continue;
        }
        let start = start + candidate.len() - statement.len();
        if let Some(handle) = capture.name("handle")
            && timer_has_owner(body, start + handle.start(), handle.as_str(), browser)
        {
            continue;
        }
        findings.push(offset + start + timer.start());
    }
}

fn is_direct_timer(statement: &str, timer: Match<'_>, browser: &BrowserTimers) -> bool {
    let allowed = if timer.as_str().starts_with("window") {
        browser.window
    } else {
        browser.bare_start
    };
    let open = timer.end() - 1;
    allowed
        && matching_delimiter(statement, open, b'(', b')').is_some_and(|end| {
            let tail = &statement[end + 1..];
            tail.trim().is_empty()
                || tail[..tail.len() - tail.trim_start().len()].contains('\n')
                    && keyword(tail.trim_start(), "return")
        })
}

fn timer_has_owner(body: &str, declaration: usize, handle: &str, browser: &BrowserTimers) -> bool {
    if direct_statements(body)
        .any(|(_, statement)| returned_cleanup_clears(statement, handle, browser))
    {
        return true;
    }
    // Any other use may transfer ownership, cancel during setup, or close over
    // the handle in a helper. Don't claim a leak through an unproven path.
    identifier_offsets(body, handle).any(|offset| offset != declaration)
}

fn returned_cleanup_clears(statement: &str, handle: &str, browser: &BrowserTimers) -> bool {
    let Some(cleanup) = RETURNED_CLEANUP.find(statement.trim_start()) else {
        return false;
    };
    let expression = statement.trim_start()[cleanup.end()..].trim_start();
    if expression.starts_with('{') {
        return matching_delimiter(expression, 0, b'{', b'}').is_some_and(|end| {
            direct_statements(expression[1..end].trim_start())
                .next()
                .is_some_and(|(_, statement)| clears_handle(statement.trim(), handle, browser))
        });
    }
    clears_handle(expression.trim_end(), handle, browser)
}

fn clears_handle(expression: &str, handle: &str, browser: &BrowserTimers) -> bool {
    CLEAR_INTERVAL.captures(expression).is_some_and(|call| {
        let allowed = if call.name("window").is_some() {
            browser.window
        } else {
            browser.bare_clear
        };
        allowed
            && call
                .name("handle")
                .is_some_and(|argument| argument.as_str() == handle)
    })
}

fn direct_statements(source: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut start = 0;
    let mut depth = 0usize;
    source
        .bytes()
        .enumerate()
        .chain([(source.len(), b';')])
        .filter_map(move |(offset, byte)| {
            match byte {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b';' if depth == 0 => {
                    let statement = (start, &source[start..offset]);
                    start = offset + 1;
                    return Some(statement);
                }
                _ => {}
            }
            None
        })
}

fn identifier_offsets<'a>(code: &'a str, name: &'a str) -> impl Iterator<Item = usize> + 'a {
    code.match_indices(name).filter_map(move |(start, _)| {
        let before = code[..start].chars().next_back();
        let after = code[start + name.len()..].chars().next();
        (!before.is_some_and(identifier_char) && !after.is_some_and(identifier_char))
            .then_some(start)
    })
}

fn identifier_char(character: char) -> bool {
    character.is_alphanumeric() || matches!(character, '_' | '$') || !character.is_ascii()
}

fn keyword(text: &str, word: &str) -> bool {
    text.strip_prefix(word).is_some_and(|rest| {
        rest.chars()
            .next()
            .is_none_or(|next| !identifier_char(next))
    })
}

static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[\t ]*(?P<keyword>import)\s+(?P<bindings>(?:[A-Za-z_$][\w$]*\s*,\s*)?(?:\{[^{}]*\}|\*\s+as\s+[A-Za-z_$][\w$]*)|[A-Za-z_$][\w$]*)\s+from\s+(?P<module>"(?:react|svelte)"|'(?:react|svelte)')"#).unwrap()
});
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_$][\w$]*$").unwrap());
static CALLBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:async\s+)?(?:\(\s*\)\s*=>|function\s*\(\s*\))\s*\{").unwrap()
});
static START_INTERVAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:const\s+(?P<handle>[A-Za-z_$][\w$]*)\s*=\s*)?(?P<timer>(?:window\s*\.\s*)?setInterval\s*\()").unwrap()
});
static RETURNED_CLEANUP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^return[ \t]+(?:\(\s*\)\s*=>|function\s*\(\s*\))\s*").unwrap());
static CLEAR_INTERVAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?P<window>window\s*\.\s*)?clearInterval\s*\(\s*(?P<handle>[A-Za-z_$][\w$]*)\s*\)$",
    )
    .unwrap()
});
