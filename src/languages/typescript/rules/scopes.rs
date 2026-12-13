use crate::languages::strip_quoted_literals as strip_literals;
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
struct LoopLineState {
    blocks: Vec<Block>,
}

impl LoopLineState {
    fn is_inside_loop(&self) -> bool {
        self.blocks
            .iter()
            .rev()
            .take_while(|block| !block.function)
            .any(|block| block.loop_block)
    }

    fn is_inside_sequential_loop(&self) -> bool {
        self.blocks
            .iter()
            .rev()
            .take_while(|block| !block.function)
            .find(|block| block.loop_block)
            .is_some_and(|block| block.sequential_loop)
    }

    fn is_inside_async(&self) -> bool {
        self.blocks
            .iter()
            .rev()
            .find(|block| block.function)
            .is_some_and(|block| block.async_function)
    }

    fn consume_line(&mut self, line: &str, previous_line: Option<&str>) {
        let code = strip_literals(line);
        for (offset, character) in code.char_indices() {
            match character {
                '}' => {
                    self.blocks.pop();
                }
                '{' => self
                    .blocks
                    .push(block_for_opening_brace(&code, offset, previous_line)),
                _ => {}
            }
        }
    }
}

pub(super) fn block_for_opening_brace(
    code: &str,
    offset: usize,
    previous_line: Option<&str>,
) -> Block {
    let prefix = code[..offset].trim_end();
    if !prefix.is_empty() {
        return Block::from_prefix(prefix);
    }
    let previous = previous_line.map(strip_literals);
    Block::from_prefix(previous.as_deref().map(str::trim_end).unwrap_or(prefix))
}

pub(super) fn scopes_by_line(lines: &[&str]) -> (Vec<bool>, Vec<bool>, Vec<bool>) {
    let mut state = LoopLineState::default();
    let mut loops = Vec::with_capacity(lines.len());
    let mut async_scopes = Vec::with_capacity(lines.len());
    let mut sequential_loops = Vec::with_capacity(lines.len());
    for (line_index, line) in lines.iter().enumerate() {
        loops.push(state.is_inside_loop());
        async_scopes.push(state.is_inside_async());
        sequential_loops.push(state.is_inside_sequential_loop());
        let previous_line = line_index
            .checked_sub(1)
            .and_then(|index| lines.get(index))
            .copied();
        state.consume_line(line, previous_line);
    }
    (loops, async_scopes, sequential_loops)
}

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
