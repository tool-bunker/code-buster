use super::finding;
use super::selectors::{has_universal_selector_token, is_css_whitespace, selector_list};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
enum CssCommentMaskState {
    Code,
    Quoted(u8),
    Comment,
}

struct CssCommentMasker {
    bytes: Vec<u8>,
    state: CssCommentMaskState,
    index: usize,
}

impl CssCommentMasker {
    fn new(source: &str) -> Self {
        Self {
            bytes: source.as_bytes().to_vec(),
            state: CssCommentMaskState::Code,
            index: 0,
        }
    }

    fn mask(mut self) -> String {
        while self.index < self.bytes.len() {
            match self.state {
                CssCommentMaskState::Code => self.consume_code_byte(),
                CssCommentMaskState::Quoted(delimiter) => {
                    self.consume_quoted_byte(delimiter);
                }
                CssCommentMaskState::Comment => self.consume_comment_byte(),
            }
        }

        // The input and ASCII-only replacements preserve UTF-8. If that
        // invariant is ever broken, avoid analyzing corrupted selectors.
        String::from_utf8(self.bytes).unwrap_or_else(|_| String::new())
    }

    fn consume_code_byte(&mut self) {
        match (
            self.bytes[self.index],
            self.bytes.get(self.index + 1).copied(),
        ) {
            (delimiter @ (b'"' | b'\''), _) => {
                self.state = CssCommentMaskState::Quoted(delimiter);
                self.index += 1;
            }
            (b'/', Some(b'*')) => {
                self.mask_comment_delimiter();
                self.state = CssCommentMaskState::Comment;
            }
            _ => self.index += 1,
        }
    }

    fn consume_quoted_byte(&mut self, delimiter: u8) {
        match (
            self.bytes[self.index],
            self.bytes.get(self.index + 1).copied(),
        ) {
            (b'\\', Some(_)) => self.index += 2,
            (byte, _) if byte == delimiter => {
                self.state = CssCommentMaskState::Code;
                self.index += 1;
            }
            _ => self.index += 1,
        }
    }

    fn consume_comment_byte(&mut self) {
        match (
            self.bytes[self.index],
            self.bytes.get(self.index + 1).copied(),
        ) {
            (b'*', Some(b'/')) => {
                self.mask_comment_delimiter();
                self.state = CssCommentMaskState::Code;
            }
            (b'\n', _) => self.index += 1,
            _ => {
                self.bytes[self.index] = b' ';
                self.index += 1;
            }
        }
    }

    fn mask_comment_delimiter(&mut self) {
        self.bytes[self.index..self.index + 2].fill(b' ');
        self.index += 2;
    }
}

pub(super) fn mask_css_comments(source: &str) -> String {
    CssCommentMasker::new(source).mask()
}
#[derive(Clone, Copy)]
struct CssDeclaration {
    property_start: usize,
    property_end: usize,
    value_start: usize,
    value_end: usize,
    line: usize,
}

struct CssRuleBlock {
    top_level: bool,
    header_start: usize,
    header_end: usize,
    body_end: usize,
    declarations: Vec<CssDeclaration>,
    in_keyframes: bool,
}

#[derive(Clone, Copy)]
enum CssStructureState {
    Code,
    Quoted(u8),
}

struct CssStructureScanner<'a> {
    include_variables: bool,
    source: &'a str,
    bytes: &'a [u8],
    index: usize,
    parentheses: usize,
    line: usize,
    statement_start: usize,
    statement_line: usize,
    state: CssStructureState,
    stack: Vec<CssRuleBlock>,
    blocks: Vec<CssRuleBlock>,
}

impl<'a> CssStructureScanner<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            include_variables: false,
            source,
            bytes: source.as_bytes(),
            index: 0,
            parentheses: 0,
            line: 1,
            statement_start: 0,
            statement_line: 1,
            state: CssStructureState::Code,
            stack: Vec::new(),
            blocks: Vec::new(),
        }
    }

    fn scan(mut self) -> Vec<CssRuleBlock> {
        while let Some(&byte) = self.bytes.get(self.index) {
            match self.state {
                CssStructureState::Code => self.consume_code(byte),
                CssStructureState::Quoted(delimiter) => self.consume_quoted(byte, delimiter),
            }
            if byte == b'\n' {
                self.line += 1;
            }
            self.index += 1;
        }
        self.blocks
    }

    fn consume_code(&mut self, byte: u8) {
        match byte {
            delimiter @ (b'"' | b'\'') => {
                self.state = CssStructureState::Quoted(delimiter);
            }
            b'(' => self.parentheses += 1,
            b')' => self.parentheses = self.parentheses.saturating_sub(1),
            b'{' if self.parentheses == 0 => self.open_block(),
            b';' if self.parentheses == 0 => self.finish_declaration(),
            b'}' if self.parentheses == 0 => self.close_block(),
            _ => {}
        }
    }

    fn consume_quoted(&mut self, byte: u8, delimiter: u8) {
        if byte == b'\\' {
            self.index += usize::from(self.index + 1 < self.bytes.len());
        } else if byte == delimiter {
            self.state = CssStructureState::Code;
        }
    }

    fn open_block(&mut self) {
        let (header_start, header_end) =
            trim_css_range(self.bytes, self.statement_start, self.index);
        let header = &self.source[header_start..header_end];
        let in_keyframes = self.stack.last().is_some_and(|block| block.in_keyframes)
            || is_keyframes_header(header);
        self.stack.push(CssRuleBlock {
            top_level: self.stack.is_empty(),
            header_start,
            header_end,
            body_end: self.index,
            declarations: Vec::new(),
            in_keyframes,
        });
        self.advance_statement();
    }

    fn finish_declaration(&mut self) {
        self.record_declaration(self.index);
        self.advance_statement();
    }

    fn close_block(&mut self) {
        self.record_declaration(self.index);
        if let Some(mut block) = self.stack.pop() {
            block.body_end = self.index;
            self.blocks.push(block);
        }
        self.advance_statement();
    }

    fn record_declaration(&mut self, end: usize) {
        let Some(block) = self.stack.last_mut() else {
            return;
        };
        let Some((property_start, property_end, value_start, value_end)) = parse_css_declaration(
            self.bytes,
            self.statement_start,
            end,
            self.include_variables,
        ) else {
            return;
        };
        let line = self.statement_line
            + self.source[self.statement_start..property_start]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count();
        block.declarations.push(CssDeclaration {
            property_start,
            property_end,
            value_start,
            value_end,
            line,
        });
    }

    fn advance_statement(&mut self) {
        self.statement_start = self.index + 1;
        self.statement_line = self.line;
    }
}

fn trim_css_range(bytes: &[u8], mut start: usize, mut end: usize) -> (usize, usize) {
    while start < end && is_css_whitespace(bytes[start]) {
        start += 1;
    }
    while end > start && is_css_whitespace(bytes[end - 1]) {
        end -= 1;
    }
    (start, end)
}

fn parse_css_declaration(
    bytes: &[u8],
    start: usize,
    end: usize,
    include_variables: bool,
) -> Option<(usize, usize, usize, usize)> {
    let (start, end) = trim_css_range(bytes, start, end);
    let colon = bytes[start..end]
        .iter()
        .position(|byte| *byte == b':')
        .map(|offset| start + offset)?;
    let (property_start, property_end) = trim_css_range(bytes, start, colon);
    let (value_start, value_end) = trim_css_range(bytes, colon + 1, end);
    let property = std::str::from_utf8(&bytes[property_start..property_end]).ok()?;
    if include_variables
        && property.starts_with("--")
        && property
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Some((property_start, property_end, value_start, value_end));
    }
    if property.is_empty()
        || property.starts_with("--")
        || !property
            .bytes()
            .all(|byte| byte.is_ascii_alphabetic() || byte == b'-')
    {
        return None;
    }
    Some((property_start, property_end, value_start, value_end))
}

// Keep declarations attached to their selector, including nested rules.
// The regular CSS checks deliberately ignore custom property definitions.
pub(crate) fn visit_token_blocks(
    source: &str,
    mut visit: impl FnMut(bool, &[(&str, &str, usize)]),
) {
    let source = mask_css_comments(source);
    let mut scanner = CssStructureScanner::new(&source);
    scanner.include_variables = true;
    let mut declarations = Vec::new();
    for block in scanner.scan() {
        let selector = &source[block.header_start..block.header_end];
        if block.in_keyframes || selector.starts_with('@') || selector.is_empty() {
            continue;
        }
        let global = block.top_level
            && selector
                .split(',')
                .any(|s| matches!(s.trim(), ":root" | "html"));
        declarations.clear();
        for d in block.declarations {
            declarations.push((
                &source[d.property_start..d.property_end],
                &source[d.value_start..d.value_end],
                d.line,
            ));
        }
        visit(global, &declarations);
    }
}

fn is_keyframes_header(header: &str) -> bool {
    let header = header.trim();
    header
        .get(.."@keyframes".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("@keyframes"))
        || header
            .get(.."@-webkit-keyframes".len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("@-webkit-keyframes"))
}

pub(super) fn analyze_structured_css(
    path: &str,
    source: &str,
    line_offset: usize,
    findings: &mut Vec<Finding>,
) {
    let blocks = CssStructureScanner::new(source).scan();
    let focus_indicators = focus_indicator_targets(source, &blocks);
    let standalone_sheet = path
        .rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("css"));
    for block in &blocks {
        if standalone_sheet {
            analyze_universal_selector(path, source, block, findings);
        }
        analyze_transition_declarations(path, source, block, line_offset, findings);
        analyze_focus_indicator(
            path,
            source,
            block,
            line_offset,
            &focus_indicators,
            findings,
        );
    }
}

fn analyze_transition_declarations(
    path: &str,
    source: &str,
    block: &CssRuleBlock,
    line_offset: usize,
    findings: &mut Vec<Finding>,
) {
    for declaration in &block.declarations {
        let property = &source[declaration.property_start..declaration.property_end];
        let value = &source[declaration.value_start..declaration.value_end];
        if is_transition_property(property) {
            if TRANSITION_ALL_VALUE.is_match(value) {
                findings.push(finding(
                    "css-transition-all",
                    path,
                    declaration.line + line_offset,
                    "transition applies to every property",
                ));
            }
            if let Some(layout_property) = LAYOUT_TRANSITION_PROPERTY
                .captures(value)
                .and_then(|capture| capture.get(1))
            {
                findings.push(finding(
                    "css-layout-property-animation",
                    path,
                    declaration.line + line_offset,
                    &format!(
                        "transition animates layout property: {}",
                        layout_property.as_str()
                    ),
                ));
            }
        } else if block.in_keyframes && is_layout_property(property) {
            findings.push(finding(
                "css-layout-property-animation",
                path,
                declaration.line + line_offset,
                &format!("keyframes animate layout property: {property}"),
            ));
        }
    }
}

fn is_transition_property(property: &str) -> bool {
    property.eq_ignore_ascii_case("transition")
        || property.eq_ignore_ascii_case("transition-property")
        || property.eq_ignore_ascii_case("-webkit-transition")
        || property.eq_ignore_ascii_case("-webkit-transition-property")
}

fn is_layout_property(property: &str) -> bool {
    [
        "width",
        "height",
        "top",
        "right",
        "bottom",
        "left",
        "inset",
        "inset-block",
        "inset-block-start",
        "inset-block-end",
        "inset-inline",
        "inset-inline-start",
        "inset-inline-end",
        "flex-basis",
        "grid-template-columns",
        "grid-template-rows",
    ]
    .iter()
    .any(|candidate| property.eq_ignore_ascii_case(candidate))
}

fn focus_indicator_targets(source: &str, blocks: &[CssRuleBlock]) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    for block in blocks {
        if block.in_keyframes
            || !block.declarations.iter().any(|declaration| {
                let property = &source[declaration.property_start..declaration.property_end];
                let value = &source[declaration.value_start..declaration.value_end];
                supplies_focus_indicator(property, value)
            })
        {
            continue;
        }
        let selector = &source[block.header_start..block.header_end];
        targets.extend(focus_targets(selector));
    }
    targets
}

fn analyze_focus_indicator(
    path: &str,
    source: &str,
    block: &CssRuleBlock,
    line_offset: usize,
    focus_indicators: &BTreeSet<String>,
    findings: &mut Vec<Finding>,
) {
    if block.in_keyframes {
        return;
    }
    let selector = &source[block.header_start..block.header_end];
    let targets = focus_targets(selector);
    if targets.is_empty() {
        return;
    }
    let suppressed = block.declarations.iter().find(|declaration| {
        let property = &source[declaration.property_start..declaration.property_end];
        let value = &source[declaration.value_start..declaration.value_end];
        suppresses_outline(property, value)
    });
    if let Some(suppressed) = suppressed
        && !targets
            .iter()
            .all(|target| focus_indicators.contains(target))
    {
        findings.push(finding(
            "css-focus-indicator-suppressed",
            path,
            suppressed.line + line_offset,
            "focus indicator is removed without a visible replacement",
        ));
    }
}

fn focus_targets(selector: &str) -> BTreeSet<String> {
    selector_list(selector)
        .into_iter()
        .filter(|part| {
            FOCUS_PSEUDO.is_match(part)
                && !MOUSE_ONLY_FOCUS_SELECTOR.is_match(part)
                && !NON_INTERACTIVE_ANCHOR_FOCUS.is_match(part)
        })
        .map(normalize_focus_target)
        .collect()
}

fn normalize_focus_target(selector: &str) -> String {
    FOCUS_PSEUDO
        .replace_all(selector, "$after")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn suppresses_outline(property: &str, value: &str) -> bool {
    (property.eq_ignore_ascii_case("outline") || property.eq_ignore_ascii_case("outline-style"))
        && OUTLINE_NONE_VALUE.is_match(value)
        || property.eq_ignore_ascii_case("outline-width") && ZERO_CSS_VALUE.is_match(value)
}

fn supplies_focus_indicator(property: &str, value: &str) -> bool {
    if (property.eq_ignore_ascii_case("outline") || property.eq_ignore_ascii_case("outline-style"))
        && !OUTLINE_NONE_VALUE.is_match(value)
        || property.eq_ignore_ascii_case("box-shadow") && !NONE_CSS_VALUE.is_match(value)
    {
        return true;
    }
    (property.eq_ignore_ascii_case("background")
        || property.eq_ignore_ascii_case("background-color")
        || property.eq_ignore_ascii_case("border")
        || property
            .get(.."border-".len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("border-")))
        && !INVISIBLE_FOCUS_VALUE.is_match(value)
}

fn analyze_universal_selector(
    path: &str,
    source: &str,
    block: &CssRuleBlock,
    findings: &mut Vec<Finding>,
) {
    let selector = &source[block.header_start..block.header_end];
    if selector.starts_with('@') || !has_universal_selector_token(selector) {
        return;
    }
    if selector == "*" && is_box_sizing_reset(&source[block.header_end..block.body_end]) {
        return;
    }
    let line = source.as_bytes()[..block.header_start]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1;
    findings.push(finding(
        "css-universal-selector",
        path,
        line,
        "universal selector used",
    ));
}

fn is_box_sizing_reset(block: &str) -> bool {
    let Some(body) = block.trim_start().strip_prefix('{') else {
        return false;
    };
    let mut declarations = body
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty());
    declarations
        .next()
        .is_some_and(|part| BOX_SIZING_RESET.is_match(part))
        && declarations.all(|part| BOX_SIZING_RESET.is_match(part))
}

static BOX_SIZING_RESET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:-webkit-|-moz-)?box-sizing\s*:\s*border-box$").unwrap());
static TRANSITION_ALL_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[\s,])all(?:$|[\s,])").unwrap());
static LAYOUT_TRANSITION_PROPERTY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[^a-z0-9_-])(width|height|top|right|bottom|left|inset(?:-(?:block|inline)(?:-(?:start|end))?)?|flex-basis|grid-template-(?:columns|rows))(?:$|[^a-z0-9_-])",
    )
    .unwrap()
});
static FOCUS_PSEUDO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i):focus(?:-visible)?(?P<after>[^a-z0-9_-]|$)").unwrap());
static MOUSE_ONLY_FOCUS_SELECTOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i):focus\s*:\s*not\(\s*:focus-visible\s*\)").unwrap());
static NON_INTERACTIVE_ANCHOR_FOCUS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s>+~,])a\s*:not\(\s*\[\s*href\s*\]\s*\).*:focus").unwrap()
});
static OUTLINE_NONE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:none|0(?:[a-z%]+)?(?:\s+[^!]+)?)(?:\s*!important)?\s*$").unwrap()
});
static ZERO_CSS_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*0(?:[a-z%]+)?(?:\s*!important)?\s*$").unwrap());
static NONE_CSS_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*(?:none|initial|unset)(?:\s*!important)?\s*$").unwrap());
static INVISIBLE_FOCUS_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^\s*(?:none|transparent|initial|inherit|unset|revert|0(?:[a-z%]+)?)(?:\s*!important)?\s*$",
    )
    .unwrap()
});
