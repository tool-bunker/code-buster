use regex::Regex;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub(super) struct Block {
    pub(super) function: bool,
    pub(super) loop_block: bool,
    sequential_loop: bool,
    async_function: bool,
}

impl Block {
    pub(super) fn from_prefix(prefix: &str) -> Self {
        let async_function = ASYNC_FUNCTION_PREFIX.is_match(prefix);
        Self {
            function: FUNCTION_PREFIX.is_match(prefix) || async_function,
            loop_block: LOOP_PREFIX.is_match(prefix) || DO_PREFIX.is_match(prefix),
            sequential_loop: SEQUENTIAL_LOOP_PREFIX.is_match(prefix),
            async_function,
        }
    }
}

#[derive(Default)]
struct LoopLineState<'a> {
    blocks: Vec<(Block, Option<&'a str>)>,
}

impl<'a> LoopLineState<'a> {
    fn nearest_loop(&self) -> Option<&(Block, Option<&'a str>)> {
        self.blocks
            .iter()
            .rev()
            .take_while(|(block, _)| !block.function)
            .find(|(block, _)| block.loop_block)
    }

    fn is_inside_async(&self) -> bool {
        self.blocks
            .iter()
            .rev()
            .find(|(block, _)| block.function)
            .is_some_and(|(block, _)| block.async_function)
    }

    fn consume_line(&mut self, line: &'a str, previous_line: Option<&'a str>) {
        for (offset, character) in line.char_indices() {
            match character {
                '}' => {
                    self.blocks.pop();
                }
                '{' => {
                    let header = block_header(&line[..offset], previous_line);
                    let block = Block::from_prefix(header);
                    let item = if block.loop_block {
                        ITERATION_BINDING
                            .captures(header)
                            .and_then(|c| c.get(1))
                            .map(|m| m.as_str())
                    } else {
                        None
                    };
                    self.blocks.push((block, item));
                }
                _ => {}
            }
        }
    }
}

pub(super) fn block_header<'a>(prefix: &'a str, previous_line: Option<&'a str>) -> &'a str {
    let prefix = prefix.trim_end();
    if prefix.is_empty() {
        previous_line.unwrap_or("").trim_end()
    } else {
        prefix
    }
}

pub(super) struct LineScopes<'a> {
    pub inside_loop: Vec<bool>,
    pub inside_async: Vec<bool>,
    pub sequential_loop: Vec<bool>,
    pub iteration_item: Vec<Option<&'a str>>,
}

// Callers pass the masked syntax lines, preserving offsets and borrowed names.
pub(super) fn scopes_by_line<'a>(lines: &[&'a str]) -> LineScopes<'a> {
    let mut state = LoopLineState::default();
    let mut result = LineScopes {
        inside_loop: Vec::with_capacity(lines.len()),
        inside_async: Vec::with_capacity(lines.len()),
        sequential_loop: Vec::with_capacity(lines.len()),
        iteration_item: Vec::with_capacity(lines.len()),
    };
    let mut previous = None;
    for &line in lines {
        let nearest = state.nearest_loop();
        result.inside_loop.push(nearest.is_some());
        result.inside_async.push(state.is_inside_async());
        result
            .sequential_loop
            .push(nearest.is_some_and(|(block, _)| block.sequential_loop));
        result
            .iteration_item
            .push(nearest.and_then(|(_, item)| *item));
        state.consume_line(line, previous);
        previous = Some(line);
    }
    result
}

static ITERATION_BINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bfor\s*(?:await\s*)?\(\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s+(?:of|in)\b[^{};]*\)\s*$").unwrap()
});

static ASYNC_FUNCTION_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\basync\b(?:\s+function\b[^{}]*|\s+[A-Za-z_$][\w$]*\s*\([^{}]*\)|[^{}]*=>)\s*$")
        .unwrap()
});

static FUNCTION_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:=>|\bfunction(?:\s*\*)?(?:\s+[\w$]+)?\s*\([^)]*\))\s*$").unwrap()
});

static LOOP_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:for\s*(?:await\s*)?|while\s*)\(").unwrap());

static SEQUENTIAL_LOOP_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:while\s*\(\s*true\s*\)|for\s*\(\s*;\s*;\s*\)|for\s+await\s*\([^{}]*\))\s*$")
        .unwrap()
});

static DO_PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bdo\s*$").unwrap());
