use super::{BTreeMap, BTreeSet, LazyLock, Regex, map_lookup, matching_delimiter};

fn getter_conditions(source: &str) -> BTreeMap<String, String> {
    EXPRESSION_GETTER
        .captures_iter(source)
        .chain(BLOCK_GETTER.captures_iter(source))
        .map(|captures| {
            let (_, [name, condition]) = captures.extract();
            (name.to_owned(), condition.trim().to_owned())
        })
        .collect()
}

pub(super) fn getter_conditions_at(source: &str, offset: usize) -> BTreeMap<String, String> {
    CLASS_START
        .find_iter(&source[..offset])
        .filter_map(|matched| {
            let open = matched.end() - 1;
            let close = matching_delimiter(source, open, b'{', b'}')?;
            (offset < close).then_some((open, close))
        })
        .max_by_key(|(open, _)| *open)
        .map_or_else(BTreeMap::new, |(open, close)| {
            getter_conditions(&source[open + 1..close])
        })
}

#[derive(Clone, Debug)]
pub(super) enum BoolExpr {
    Known(bool),
    Atom(String),
    Not(Box<Self>),
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
}

impl BoolExpr {
    pub(super) fn atoms(&self) -> Vec<String> {
        match self {
            Self::Known(_) => Vec::new(),
            Self::Atom(atom) => vec![atom.clone()],
            Self::Not(inner) => inner.atoms(),
            Self::And(left, right) | Self::Or(left, right) => {
                let mut atoms = left.atoms();
                atoms.extend(right.atoms());
                atoms
            }
        }
    }

    pub(super) fn evaluate(&self, assignment: &BTreeMap<&str, bool>) -> bool {
        match self {
            Self::Known(value) => *value,
            Self::Atom(atom) => assignment[atom.as_str()],
            Self::Not(inner) => !inner.evaluate(assignment),
            Self::And(left, right) => left.evaluate(assignment) && right.evaluate(assignment),
            Self::Or(left, right) => left.evaluate(assignment) || right.evaluate(assignment),
        }
    }
}

fn known_condition(source: &str, target: &str) -> Option<BoolExpr> {
    let compact = source
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>();
    if compact == format!("{target}==null") || compact == format!("null=={target}") {
        return Some(BoolExpr::Known(true));
    }
    if compact == format!("{target}!=null") || compact == format!("null!={target}") {
        return Some(BoolExpr::Known(false));
    }
    if let Some((map, key)) = map_lookup(target)
        && compact == format!("{map}.containsKey({key})")
    {
        return Some(BoolExpr::Known(false));
    }
    if compact == "true" {
        return Some(BoolExpr::Known(true));
    }
    if compact == "false" {
        return Some(BoolExpr::Known(false));
    }

    None
}

pub(super) fn parse_condition(
    source: &str,
    target: &str,
    getters: &BTreeMap<String, String>,
    expanding: &mut BTreeSet<String>,
) -> BoolExpr {
    let source = strip_outer_parentheses(source.trim());
    let mut parse = |operand: &str| Box::new(parse_condition(operand, target, getters, expanding));
    if let Some(index) = top_level_operator(source, "||") {
        return BoolExpr::Or(parse(&source[..index]), parse(&source[index + 2..]));
    }
    if let Some(index) = top_level_operator(source, "&&") {
        return BoolExpr::And(parse(&source[..index]), parse(&source[index + 2..]));
    }
    if let Some(operand) = source.strip_prefix('!') {
        return BoolExpr::Not(parse(operand));
    }

    if let Some(known) = known_condition(source, target) {
        return known;
    }
    if let Some(getter) = getters.get(source)
        && expanding.insert(source.to_owned())
    {
        let expression = parse_condition(getter, target, getters, expanding);
        expanding.remove(source);
        return expression;
    }
    BoolExpr::Atom(source.to_owned())
}

fn strip_outer_parentheses(mut source: &str) -> &str {
    loop {
        if !source.starts_with('(') || !source.ends_with(')') {
            return source;
        }
        if matching_delimiter(source, 0, b'(', b')') != Some(source.len() - 1) {
            return source;
        }
        source = source[1..source.len() - 1].trim();
    }
}

fn top_level_operator(source: &str, operator: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    let operator = operator.as_bytes();
    let mut depth = 0usize;
    let mut index = 0usize;
    while index + operator.len() <= bytes.len() {
        match bytes[index] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            _ if depth == 0 && bytes[index..].starts_with(operator) => return Some(index),
            _ => {}
        }
        index += 1;
    }
    None
}

static CLASS_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bclass\s+[A-Za-z_]\w*[^{;]*\{").unwrap());
static EXPRESSION_GETTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:bool\s+)?get\s+([A-Za-z_]\w*)\s*=>\s*([^;]+);").unwrap());
static BLOCK_GETTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)\b(?:bool\s+)?get\s+([A-Za-z_]\w*)\s*\{\s*return\s+([^;]+);\s*\}").unwrap()
});
