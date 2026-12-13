use super::masking::CodeCharacters;
use super::{IDENTIFIER, State, csharp_variable_declaration_before};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

fn track_namespace(state: &mut State<'_>, index: usize, line: &str) {
    if line.starts_with("namespace ") && !line.ends_with(';') {
        state.namespace_depth = 1;
        if state.prefers_file_scoped_namespaces {
            state.add(
                "cs-file-scoped-namespace",
                index,
                "block-scoped namespace used in C# file",
                false,
            );
        }
    } else if state.namespace_depth > 0 {
        state.namespace_depth += state.raw(index).matches('{').count() as i32
            - state.raw(index).matches('}').count() as i32;
        if state.namespace_depth > 0 && is_using_directive(line) {
            state.add(
                "cs-using-inside-namespace",
                index,
                "using directive appears inside a namespace",
                false,
            );
        }
    }
}

pub(super) fn analyze_structure(
    state: &mut State<'_>,
    index: usize,
    line: &str,
    legacy_line: &str,
) {
    track_namespace(state, index, line);
    if catches_broad_exception(state, index, legacy_line) {
        state.add(
            "cs-catch-system-exception",
            index,
            "catch block catches System.Exception",
            false,
        );
    }
    if !legacy_line.starts_with('#')
        && !legacy_line.starts_with("using ")
        && !legacy_line.starts_with("global using ")
        && RUNTIME_TYPE.is_match(legacy_line)
    {
        state.add(
            "cs-runtime-type-alias",
            index,
            "runtime type name used instead of C# keyword",
            false,
        );
    }
    if uses_non_short_circuit_boolean(line) {
        state.add(
            "cs-non-short-circuit-bool",
            index,
            "boolean condition uses non-short-circuit operator",
            false,
        );
    }
    if line.starts_with("catch") && empty_block(&state.lines, index) {
        state.add("cs-empty-catch", index, "catch block is empty", false);
    }
    if weak_lock_target(state, index, &state.comment_free[index]) {
        state.add(
            "cs-lock-weak-identity",
            index,
            "lock target has weak identity and can be shared outside this synchronization boundary",
            false,
        );
    }
}

pub(super) fn lines_for_type_aliases(source: &str) -> BTreeSet<String> {
    source
        .lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with("using ") || line.starts_with("global using "))
        .filter_map(|line| TYPE_ALIAS.captures(line))
        .map(|capture| capture[1].to_owned())
        .collect()
}

fn catches_broad_exception(state: &State<'_>, index: usize, line: &str) -> bool {
    if !line.starts_with("catch") {
        return false;
    }
    let mut header = std::borrow::Cow::Borrowed(line);
    if !line.contains('{') {
        for continuation in &state.structural[index + 1..] {
            header.to_mut().push(' ');
            header.to_mut().push_str(continuation.trim());
            if continuation.contains(['{', '}', ';']) {
                break;
            }
        }
    }
    let header = header.split('{').next().unwrap_or_default().trim();
    let Some(capture) = BROAD_EXCEPTION_CATCH.captures(header) else {
        return false;
    };
    let Some(binding) = capture.get(1) else {
        return true;
    };
    let filter = &header[capture.get(0).expect("matched catch header").end()..];
    let Some(filter) = filter
        .trim()
        .strip_prefix("when")
        .map(str::trim)
        .filter(|filter| {
            filter.starts_with('(')
                && crate::trivial_wrappers::matching_delimiter(filter, 0, b'(', b')')
                    == Some(filter.len() - 1)
        })
        .and_then(|filter| filter.strip_prefix('('))
        .and_then(|filter| filter.strip_suffix(')'))
    else {
        return true;
    };
    !filter
        .split("||")
        .all(|branch| is_narrow_exception_filter(branch, binding.as_str(), &state.type_aliases))
}

fn is_narrow_exception_filter(branch: &str, binding: &str, aliases: &BTreeSet<String>) -> bool {
    let branch = branch.trim().trim_matches(['(', ')']).trim();
    let Some(types) = branch
        .strip_prefix(binding)
        .and_then(|tail| tail.strip_prefix(char::is_whitespace))
        .map(str::trim_start)
        .and_then(|tail| tail.strip_prefix("is"))
        .and_then(|tail| tail.strip_prefix(char::is_whitespace))
    else {
        return false;
    };
    let mut tokens = types.split_whitespace();
    loop {
        let Some(kind) = tokens.next() else {
            return false;
        };
        let kind = kind.trim_matches(['(', ')']);
        let root = kind
            .trim_start_matches("global::")
            .split('.')
            .next()
            .unwrap_or_default();
        if aliases.contains(root)
            || kind.rsplit('.').next() == Some("Exception")
            || !EXCEPTION_FILTER_TYPE.is_match(kind)
        {
            return false;
        }
        match tokens.next() {
            None => return true,
            Some("or") => {}
            Some(_) => return false,
        }
    }
}

fn weak_lock_target(state: &State<'_>, index: usize, source: &str) -> bool {
    if WEAK_LOCK_LITERAL_OR_TYPE.is_match(source) {
        return true;
    }
    WEAK_LOCK_VARIABLE
        .captures(source)
        .and_then(|capture| csharp_variable_declaration_before(state, index, &capture[1]))
        .is_some_and(|(_, variable_type)| {
            matches!(
                variable_type.trim().trim_end_matches('?'),
                "string" | "String" | "System.String"
            )
        })
}

fn is_using_directive(line: &str) -> bool {
    if !line.starts_with("using ") || !line.ends_with(';') || line.starts_with("using (") {
        return false;
    }
    let Some(equals) = line.find('=') else {
        return true;
    };
    IDENTIFIER.is_match(line["using ".len()..equals].trim())
}

fn uses_non_short_circuit_boolean(line: &str) -> bool {
    if !IF_OR_WHILE.is_match(line) || !has_top_level_non_short_circuit_operator(line) {
        return false;
    }
    !NUMERIC_BITWISE_OPERAND.is_match(line) && !bitwise_result_comparison(line)
}

#[derive(Clone, Copy)]
struct OperatorContext {
    character: char,
    previous: Option<char>,
    depth: i32,
}

struct TopLevelExpressionState {
    depth: i32,
    previous: Option<char>,
}

impl TopLevelExpressionState {
    fn after_opening_parenthesis() -> Self {
        Self {
            depth: 1,
            previous: Some('('),
        }
    }

    fn advance(&mut self, character: char) -> OperatorContext {
        match character {
            '(' => self.depth += 1,
            ')' => self.depth -= 1,
            _ => {}
        }
        let context = OperatorContext {
            character,
            previous: self.previous,
            depth: self.depth,
        };
        self.previous = Some(character);
        context
    }
}

fn is_top_level_non_short_circuit_operator(context: OperatorContext, next: Option<char>) -> bool {
    context.depth == 1
        && matches!(context.character, '&' | '|')
        && context.previous != Some(context.character)
        && next != Some(context.character)
}

pub(super) fn has_top_level_non_short_circuit_operator(line: &str) -> bool {
    let mut characters = CodeCharacters::new(line).peekable();
    if !characters.any(|character| character == '(') {
        return false;
    }

    let mut state = TopLevelExpressionState::after_opening_parenthesis();
    while let Some(character) = characters.next() {
        let context = state.advance(character);
        if is_top_level_non_short_circuit_operator(context, characters.peek().copied()) {
            return true;
        }
    }
    false
}

fn bitwise_result_comparison(line: &str) -> bool {
    let Some(single_operator) = line.find(" & ").or_else(|| line.find(" | ")) else {
        return false;
    };
    let Some(close) = line[single_operator..]
        .find(')')
        .map(|offset| single_operator + offset)
    else {
        return false;
    };
    let suffix = line[close + 1..].trim_start();
    let Some(comparison) = ["==", "!=", "<=", ">=", "<", ">"]
        .iter()
        .find(|operator| suffix.starts_with(**operator))
    else {
        return false;
    };
    let value = suffix[comparison.len()..].trim_start();
    !value.starts_with("true") && !value.starts_with("false")
}

fn empty_block(lines: &[&str], start: usize) -> bool {
    let mut index = start + 1;
    while index < lines.len() && (lines[index].trim().is_empty() || lines[index].trim() == "{") {
        index += 1;
    }
    index < lines.len() && lines[index].trim() == "}"
}

static WEAK_LOCK_LITERAL_OR_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^\s*lock\s*\(\s*(?:this\b|typeof\s*\(|(?:@|\$|@\$|\$@)?"|(?:System\.)?String\.Intern\s*\()"#,
    )
    .unwrap()
});

static WEAK_LOCK_VARIABLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*lock\s*\(\s*([A-Za-z_]\w*)\s*\)").unwrap());

static RUNTIME_TYPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bSystem\.(?:String|Int32|Boolean|Object|Void)\b").unwrap());

static TYPE_ALIAS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:global\s+)?using\s+([A-Za-z_]\w*)\s*=").unwrap());

static BROAD_EXCEPTION_CATCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^catch\s*\(\s*(?:(?:global::)?System\.)?Exception(?:\s+([A-Za-z_]\w*))?\s*\)")
        .unwrap()
});

static EXCEPTION_FILTER_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:global::)?(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*Exception$").unwrap()
});

static IF_OR_WHILE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:if|while)\s*\(").unwrap());

static NUMERIC_BITWISE_OPERAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:0[xX][0-9A-Fa-f]+|\b\d+)(?:[uUlL]+)?\s*[&|]|[&|]\s*(?:0[xX][0-9A-Fa-f]+|\d+)(?:[uUlL]+\b)?").unwrap()
});
