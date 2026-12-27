use super::{
    Class, Finding, IDENTIFIER, LazyLock, Regex, compact, expression_end, finding, line_at,
    quote_aware_matching_delimiter,
};

pub(super) fn json_cast_findings(path: &str, source: &str, classes: &[Class]) -> Vec<Finding> {
    let try_regions = fallback_try_regions(source);
    JSON_CAST
        .captures_iter(source)
        .filter_map(|captures| {
            let whole = captures.get(0)?;
            if try_regions
                .iter()
                .any(|(start, end)| *start <= whole.start() && whole.end() <= *end)
                || guarded_by_type_test(source, &captures)
                || fallback_protected_decoder(source, classes, whole.start(), &try_regions)
            {
                return None;
            }
            Some(finding(
                "dart-json-cast-without-validation",
                path,
                line_at(source, whole.start()),
                "decoded JSON value is cast without validation",
            ))
        })
        .collect()
}

fn fallback_try_regions(source: &str) -> Vec<(usize, usize)> {
    let mut regions = Vec::new();
    for matched in TRY_START.find_iter(source) {
        let open = matched.end() - 1;
        let Some(body_end) = quote_aware_matching_delimiter(source, open, b'{', b'}') else {
            continue;
        };
        let suffix = &source[body_end + 1..];
        let Some(catch_match) = CATCH_AFTER.captures(suffix) else {
            continue;
        };
        let catch_whole = catch_match.get(0).unwrap();
        let catch_open = body_end + 1 + catch_whole.end() - 1;
        let Some(catch_end) = quote_aware_matching_delimiter(source, catch_open, b'{', b'}') else {
            continue;
        };
        if RETURN_NULL.is_match(&source[catch_open + 1..catch_end]) {
            regions.push((open + 1, body_end));
        }
    }
    regions
}

fn fallback_protected_decoder(
    source: &str,
    classes: &[Class],
    offset: usize,
    try_regions: &[(usize, usize)],
) -> bool {
    let Some(method) = classes
        .iter()
        .flat_map(|class| &class.methods)
        .find(|method| method.start <= offset && offset < method.end)
    else {
        return false;
    };
    if !method.name.starts_with('_')
        || !(method.name.to_ascii_lowercase().contains("fromjson")
            || method.name.to_ascii_lowercase().contains("decode"))
    {
        return false;
    }
    let declaration_offset = IDENTIFIER
        .find_iter(&source[method.start..method.body_start])
        .find(|identifier| identifier.as_str() == method.name)
        .map(|identifier| method.start + identifier.start());
    let usages = IDENTIFIER
        .find_iter(source)
        .filter(|identifier| {
            identifier.as_str() == method.name && Some(identifier.start()) != declaration_offset
        })
        .collect::<Vec<_>>();
    !usages.is_empty()
        && usages.iter().all(|usage| {
            try_regions
                .iter()
                .any(|(start, end)| *start <= usage.start() && usage.end() <= *end)
        })
}

fn guarded_by_type_test(source: &str, captures: &regex::Captures<'_>) -> bool {
    let Some(whole) = captures.get(0) else {
        return false;
    };
    let Some(operand) = captures.name("operand").map(|value| value.as_str()) else {
        return false;
    };
    let Some(cast_type) = captures.name("type").map(|value| value.as_str().trim()) else {
        return false;
    };

    for if_region in if_regions(source) {
        if if_region.then_start <= whole.start()
            && whole.end() <= if_region.then_end
            && condition_guarantees_type(&if_region.condition, operand, cast_type, true)
        {
            return true;
        }
        if let Some((start, end)) = if_region.else_range
            && start <= whole.start()
            && whole.end() <= end
            && condition_guarantees_type(&if_region.condition, operand, cast_type, false)
        {
            return true;
        }
    }

    let start = whole.start().saturating_sub(300);
    let prefix = &source[start..whole.start()];
    let ternary = Regex::new(&format!(
        r"(?s){}\s+is\s+(!\s*)?([A-Za-z_]\w*(?:\s*<[^>]+>)?\??)\s*\?[^:]*$",
        regex::escape(operand)
    ))
    .unwrap();
    ternary.captures(prefix).is_some_and(|guard| {
        guard.get(1).is_none()
            && guard
                .get(2)
                .is_some_and(|guard_type| guard_type_allows_cast(guard_type.as_str(), cast_type))
    })
}

struct IfRegion {
    condition: String,
    then_start: usize,
    then_end: usize,
    else_range: Option<(usize, usize)>,
}

fn if_regions(source: &str) -> Vec<IfRegion> {
    let mut result = Vec::new();
    for matched in IF_START.find_iter(source) {
        let open = matched.end() - 1;
        let Some(close) = quote_aware_matching_delimiter(source, open, b'(', b')') else {
            continue;
        };
        let Some((then_start, then_end)) = statement_range(source, close + 1) else {
            continue;
        };
        let mut cursor = then_end;
        while cursor < source.len() && source.as_bytes()[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let else_range = source[cursor..]
            .starts_with("else")
            .then(|| statement_range(source, cursor + 4))
            .flatten();
        result.push(IfRegion {
            condition: source[open + 1..close].to_owned(),
            then_start,
            then_end,
            else_range,
        });
    }
    result
}

fn statement_range(source: &str, mut start: usize) -> Option<(usize, usize)> {
    while start < source.len() && source.as_bytes()[start].is_ascii_whitespace() {
        start += 1;
    }
    if source.as_bytes().get(start) == Some(&b'{') {
        let end = quote_aware_matching_delimiter(source, start, b'{', b'}')?;
        return Some((start + 1, end));
    }
    let end = expression_end(source, start);
    Some((start, end))
}

#[derive(Clone, Copy)]
enum ConditionOperator {
    And,
    Or,
}

enum ConditionTerm<'a> {
    Negated(&'a str),
    Compound {
        left: &'a str,
        operator: ConditionOperator,
        right: &'a str,
    },
    TypeTest(&'a str),
}

fn condition_guarantees_type(
    condition: &str,
    operand: &str,
    cast_type: &str,
    when_true: bool,
) -> bool {
    match parse_condition_term(condition) {
        ConditionTerm::Negated(rest) => {
            condition_guarantees_type(rest, operand, cast_type, !when_true)
        }
        ConditionTerm::Compound {
            left,
            operator,
            right,
        } => {
            compound_condition_guarantees_type(left, operator, right, operand, cast_type, when_true)
        }
        ConditionTerm::TypeTest(type_test) => {
            type_test_guarantees_type(type_test, operand, cast_type, when_true)
        }
    }
}

fn parse_condition_term(condition: &str) -> ConditionTerm<'_> {
    let condition = strip_parentheses(condition.trim());
    if let Some(rest) = condition.strip_prefix('!') {
        return ConditionTerm::Negated(rest);
    }
    if let Some((left, right)) = split_operator(condition, "&&") {
        return ConditionTerm::Compound {
            left,
            operator: ConditionOperator::And,
            right,
        };
    }
    if let Some((left, right)) = split_operator(condition, "||") {
        return ConditionTerm::Compound {
            left,
            operator: ConditionOperator::Or,
            right,
        };
    }
    ConditionTerm::TypeTest(condition)
}

fn compound_condition_guarantees_type(
    left: &str,
    operator: ConditionOperator,
    right: &str,
    operand: &str,
    cast_type: &str,
    when_true: bool,
) -> bool {
    let left = condition_guarantees_type(left, operand, cast_type, when_true);
    let right = condition_guarantees_type(right, operand, cast_type, when_true);
    match (operator, when_true) {
        (ConditionOperator::And, true) | (ConditionOperator::Or, false) => left || right,
        (ConditionOperator::And, false) | (ConditionOperator::Or, true) => left && right,
    }
}

fn type_test_guarantees_type(
    condition: &str,
    operand: &str,
    cast_type: &str,
    when_true: bool,
) -> bool {
    let Some(guard) = TYPE_TEST.captures(condition) else {
        return false;
    };
    let same_operand = compact(guard.name("operand").unwrap().as_str()) == compact(operand);
    let positive = guard.name("not").is_none();
    same_operand
        && when_true == positive
        && guard_type_allows_cast(guard.name("type").unwrap().as_str(), cast_type)
}

fn split_operator<'a>(source: &'a str, operator: &str) -> Option<(&'a str, &'a str)> {
    let bytes = source.as_bytes();
    let operator = operator.as_bytes();
    let mut depths = [0usize; 3];
    let mut index = 0usize;
    while index + operator.len() <= bytes.len() {
        match bytes[index] {
            b'(' => depths[0] += 1,
            b')' => depths[0] = depths[0].saturating_sub(1),
            b'[' => depths[1] += 1,
            b']' => depths[1] = depths[1].saturating_sub(1),
            b'{' => depths[2] += 1,
            b'}' => depths[2] = depths[2].saturating_sub(1),
            _ => {}
        }
        if depths == [0, 0, 0] && &bytes[index..index + operator.len()] == operator {
            return Some((&source[..index], &source[index + operator.len()..]));
        }
        index += 1;
    }
    None
}

fn strip_parentheses(mut value: &str) -> &str {
    loop {
        let trimmed = value.trim();
        if trimmed.starts_with('(')
            && quote_aware_matching_delimiter(trimmed, 0, b'(', b')') == Some(trimmed.len() - 1)
        {
            value = &trimmed[1..trimmed.len() - 1];
        } else {
            return trimmed;
        }
    }
}

fn guard_type_allows_cast(guard: &str, cast: &str) -> bool {
    let guard = compact(guard);
    let cast = compact(cast);
    if guard == cast {
        return true;
    }
    if guard.contains('<') {
        return false;
    }
    guard.trim_end_matches('?')
        == cast
            .split('<')
            .next()
            .unwrap_or(&cast)
            .trim_end_matches('?')
}

static JSON_CAST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<operand>\b(?:json|data|body|payload|map)\s*\[\s*[^\]\n]+\s*\])\s*!?\s+as\s+(?P<type>[A-Za-z_]\w*(?:\s*<[^>;\n]+>)?\??)").unwrap()
});
static TRY_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\btry\s*\{").unwrap());
static CATCH_AFTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^\s*(?:on\s+[^\{]+)?(?:catch\s*\([^)]*\))?\s*\{").unwrap());
static RETURN_NULL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\breturn\s+null\s*;").unwrap());
static IF_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bif\s*\(").unwrap());
static TYPE_TEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?P<operand>.+?)\s+is\s+(?P<not>!\s*)?(?P<type>[A-Za-z_]\w*(?:\s*<[^>]+>)?\??)$")
        .unwrap()
});
