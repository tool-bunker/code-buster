use super::matching_delimiter;
use regex::Regex;
use std::sync::LazyLock;

static IF_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bif\s*\(").unwrap());

pub(super) fn if_conditions(source: &str) -> impl Iterator<Item = (usize, &str, usize)> {
    IF_START.find_iter(source).filter_map(|matched| {
        let open = matched.end() - 1;
        let close = matching_delimiter(source, open, b'(', b')')?;
        Some((matched.start(), source[open + 1..close].trim(), close + 1))
    })
}

pub(super) struct Branch {
    pub start: usize,
    pub end: usize,
    pub exits: bool,
}

#[derive(Debug)]
pub(super) struct IfRegion {
    pub start: usize,
    pub condition: String,
    pub then_range: (usize, usize),
    pub else_range: Option<(usize, usize)>,
    pub then_exits: bool,
    pub else_exits: bool,
    pub end: usize,
    pub parent_block: Option<usize>,
}

impl IfRegion {
    pub(super) fn new(
        start: usize,
        condition: &str,
        then: Branch,
        otherwise: Option<Branch>,
        parent_block: Option<usize>,
    ) -> Self {
        Self {
            start,
            condition: condition.to_owned(),
            then_range: (then.start, then.end),
            else_range: otherwise.as_ref().map(|branch| (branch.start, branch.end)),
            then_exits: then.exits,
            else_exits: otherwise.as_ref().is_some_and(|branch| branch.exits),
            end: otherwise.map_or(then.end, |branch| branch.end),
            parent_block,
        }
    }
}
