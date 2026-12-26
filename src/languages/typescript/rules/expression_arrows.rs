//! Track expression-bodied arrows across lines for loop and performance checks.
use super::syntax::{has_unmasked_literal, trailing_identifier};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

struct ArrowExpression {
    depth: usize,
    braces: usize,
    start: usize,
}

#[derive(Default)]
struct ArrowScopes {
    arrows: Vec<ArrowExpression>,
    questions: Vec<(usize, usize)>,
    depth: usize,
    braces: usize,
}

impl ArrowScopes {
    fn begin_arrow(&mut self, source: &str, syntax: &str, operator_end: usize) {
        let start = syntax.len() - syntax[operator_end..].trim_start().len();
        if syntax
            .as_bytes()
            .get(start)
            .is_some_and(|byte| *byte != b'{')
            && !has_unmasked_literal(&source[operator_end..start])
        {
            self.arrows.push(ArrowExpression {
                depth: self.depth,
                braces: self.braces,
                start,
            });
        }
    }

    fn contains_offset(&self, offset: usize) -> bool {
        self.arrows
            .last()
            .is_some_and(|arrow| offset >= arrow.start && arrow.braces == self.braces)
    }

    fn end_line(&mut self, source: &str, syntax: &str, offset: usize) {
        let depth = self.depth;
        let question = self.questions.last().copied();
        let can_end = |arrow: &ArrowExpression| {
            arrow.depth == depth
                && offset >= arrow.start
                // An arrow's own conditional can continue on a line starting with `:`.
                && question.is_none_or(|(level, question)| level != depth || question < arrow.start)
        };
        if self.arrows.last().is_some_and(can_end)
            && !arrow_expression_continues(source, syntax, offset)
        {
            while self.arrows.last().is_some_and(can_end) {
                self.arrows.pop();
            }
        }
    }

    fn end_expression(&mut self, byte: u8) {
        while self
            .arrows
            .last()
            .is_some_and(|arrow| arrow.depth >= self.depth)
        {
            self.arrows.pop();
        }
        while self
            .questions
            .last()
            .is_some_and(|&(level, _)| level >= self.depth)
        {
            self.questions.pop();
        }
        if matches!(byte, b')' | b']' | b'}') {
            self.depth = self.depth.saturating_sub(1);
            self.braces = self.braces.saturating_sub(usize::from(byte == b'}'));
        }
    }

    fn end_consequent(&mut self, syntax: &str, colon: usize) -> Option<usize> {
        let &(level, question) = self.questions.last()?;
        if level != self.depth {
            return None;
        }
        if let Some(arrow) = annotated_arrow_operator(syntax, colon) {
            return Some(arrow);
        }
        self.questions.pop();
        // A question before the arrow body places the arrow in its consequent.
        while self
            .arrows
            .last()
            .is_some_and(|arrow| arrow.depth == self.depth && arrow.start > question)
        {
            self.arrows.pop();
        }
        None
    }

    fn advance(&mut self, source: &str, syntax: &str, offset: usize, byte: u8) -> Option<usize> {
        match byte {
            b'=' if syntax.as_bytes().get(offset + 1) == Some(&b'>') => {
                self.begin_arrow(source, syntax, offset + 2);
            }
            b'(' | b'[' | b'{' => {
                self.depth += 1;
                self.braces += usize::from(byte == b'{');
            }
            b')' | b']' | b'}' | b',' | b';' => self.end_expression(byte),
            b'?' if is_conditional_question(syntax, offset) => {
                self.questions.push((self.depth, offset));
            }
            b':' => return self.end_consequent(syntax, offset),
            _ => {}
        }
        None
    }
}

pub(super) fn matching_lines(
    source: &str,
    syntax: &str,
    matches: impl Fn(usize, bool) -> bool,
) -> BTreeSet<usize> {
    let mut lines = BTreeSet::new();
    if !syntax.contains("=>") {
        return lines;
    }
    let bytes = syntax.as_bytes();
    let mut scopes = ArrowScopes::default();
    let mut line = 0;
    let mut line_start = true;
    let mut cursor = 0;
    while let Some(&byte) = bytes.get(cursor) {
        let offset = cursor;
        cursor += 1;
        if byte == b'\n' {
            scopes.end_line(source, syntax, offset);
            line += 1;
            line_start = true;
            continue;
        }
        if byte.is_ascii_whitespace() {
            continue;
        }
        if scopes.contains_offset(offset) && matches(offset, line_start) {
            lines.insert(line);
        }
        line_start = false;
        if let Some(arrow) = scopes.advance(source, syntax, offset, byte) {
            // Return types are opaque to the scope machine but still occupy source lines.
            line += bytes[cursor..arrow]
                .iter()
                .filter(|&&byte| byte == b'\n')
                .count();
            cursor = arrow;
        }
    }
    lines
}

fn is_conditional_question(syntax: &str, offset: usize) -> bool {
    let tail = &syntax[offset + 1..];
    !syntax[..offset].ends_with('?')
        && !tail.starts_with('?')
        // `?.` followed by a decimal digit starts a conditional such as `ok?.5 : 0`.
        && (!tail.starts_with('.') || tail.as_bytes().get(1).is_some_and(u8::is_ascii_digit))
        && !tail.trim_start().starts_with([':', ')', ']', ','])
}

static ARROW_RETURN_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)\A\s*(?:[A-Za-z_$][\w$.]*|\{[^{}]*\})
        (?:\s*<(?:[\w$\s<>,.\[\]|&]|\{[^{}]*\})+>)?(?:\s*\[\s*\])*\s*=>",
    )
    .expect("expression arrow return type regex")
});

fn annotated_arrow_operator(syntax: &str, colon: usize) -> Option<usize> {
    let head = syntax[..colon].trim_end().strip_suffix(')')?;
    let return_type = ARROW_RETURN_TYPE.find(&syntax[colon + 1..])?;
    let mut depth = 1;
    let open = head.bytes().enumerate().rev().find_map(|(offset, byte)| {
        match byte {
            b')' => depth += 1,
            b'(' => depth -= 1,
            _ => {}
        }
        (depth == 0).then_some(offset)
    })?;
    let prefix = head[..open].trim_end();
    let prefix = if trailing_identifier(prefix) == "async" {
        prefix[..prefix.len() - "async".len()].trim_end()
    } else {
        prefix
    };
    // Do not mistake a consequent ending in an ordinary call for arrow parameters.
    (prefix.is_empty() || prefix.ends_with(['?', ':', '>', '=', '(', '[', ',']))
        .then_some(colon + 1 + return_type.end() - "=>".len())
}

fn arrow_expression_continues(source: &str, syntax: &str, newline: usize) -> bool {
    let prefix = syntax[..newline].trim_end();
    // A masked literal is an operand, not whitespace after an unfinished operator.
    if has_unmasked_literal(&source[prefix.len()..newline]) {
        return false;
    }
    if prefix.ends_with("++") || prefix.ends_with("--") || prefix.ends_with('!') {
        return false;
    }
    prefix.as_bytes().last().is_some_and(|&byte| {
        matches!(
            byte,
            b'=' | b'+'
                | b'-'
                | b'*'
                | b'/'
                | b'%'
                | b'&'
                | b'|'
                | b'^'
                | b'!'
                | b'~'
                | b'?'
                | b':'
                | b'.'
        )
    }) || trailing_identifier(prefix) == "await"
        || syntax[newline + 1..]
            .trim_start()
            .starts_with(['(', '[', '.'])
}
