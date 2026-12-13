use super::{SourceLine, TypeScriptStylePolicy};
use crate::findings::Finding;
use crate::languages::strip_quoted_literals as strip_literals;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn analyze_style(
    line: &SourceLine<'_>,
    policy: TypeScriptStylePolicy,
    findings: &mut Vec<Finding>,
) {
    if line.typescript && !policy.suppress_explicit_any && uses_explicit_any(line.syntax_line) {
        line.add(findings, "ts-any", "explicit any type used");
    }
    if line.typescript
        && !policy.suppress_non_null_assertion
        && uses_non_null_assertion(line.syntax_line)
    {
        line.add(findings, "ts-non-null-assertion", "non-null assertion used");
    }
    if leaves_console_logging(line) {
        line.add(findings, "ts-console", "console logging left in code");
    }
    if line.line == "debugger;" {
        line.add(findings, "ts-debugger", "debugger statement left in code");
    }
}

fn uses_explicit_any(line: &str) -> bool {
    EXPLICIT_ANY.is_match(line)
}

fn uses_non_null_assertion(line: &str) -> bool {
    line.contains('!') && NON_NULL_ASSERTION.is_match(line) && !line.starts_with("if ")
}

fn leaves_console_logging(line: &SourceLine<'_>) -> bool {
    !line.tooling
        && !line.command_line
        && !line.console_suppressed
        && CONSOLE_CALL.is_match(line.runtime_line)
}

pub(super) fn deno_lint_suppressions(
    comments: &[&str],
    syntax: &[&str],
) -> Vec<TypeScriptStylePolicy> {
    let mut suppressed = vec![TypeScriptStylePolicy::default(); syntax.len()];
    for (index, comment) in comments.iter().enumerate() {
        let Some((file, policy)) = parse_deno_lint_directive(comment) else {
            continue;
        };
        let Some(range) = deno_directive_range(syntax, index, file) else {
            continue;
        };
        for line in &mut suppressed[range] {
            line.suppress_explicit_any |= policy.suppress_explicit_any;
            line.suppress_non_null_assertion |= policy.suppress_non_null_assertion;
            line.suppress_console |= policy.suppress_console;
        }
    }
    suppressed
}

fn parse_deno_lint_directive(comment: &str) -> Option<(bool, TypeScriptStylePolicy)> {
    let directive = comment.trim().strip_prefix("//")?.trim();
    let capture = DENO_LINT_DIRECTIVE.captures(directive)?;
    let rules = capture[2].split_whitespace();
    let all = rules.clone().next().is_none();
    let has_rule = |name| rules.clone().any(|rule| rule == name);
    let policy = TypeScriptStylePolicy {
        suppress_explicit_any: all || has_rule("no-explicit-any"),
        suppress_non_null_assertion: all || has_rule("no-non-null-assertion"),
        suppress_console: all || has_rule("no-console"),
    };
    Some((capture.get(1).is_some(), policy))
}

fn deno_directive_range(
    syntax: &[&str],
    index: usize,
    file: bool,
) -> Option<std::ops::Range<usize>> {
    if file {
        return syntax[..index]
            .iter()
            .all(|line| line.trim().is_empty())
            .then_some(0..syntax.len());
    }
    if !syntax[index].trim().is_empty() {
        return None;
    }
    let start = (index + 1..syntax.len()).find(|next| !syntax[*next].trim().is_empty())?;
    Some(start..deno_directive_node_end(syntax, start))
}

fn deno_directive_node_end(syntax: &[&str], start: usize) -> usize {
    let mut depth = 0_i32;
    for (index, line) in syntax.iter().enumerate().skip(start) {
        for character in line.chars() {
            match character {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                _ => {}
            }
        }
        let trimmed = line.trim_end();
        if depth <= 0 && !trimmed.ends_with(['=', ',', ':', '|', '&']) {
            return index + 1;
        }
    }
    syntax.len()
}

pub(super) fn eslint_no_console_suppressions(source: &str, lines: &[&str]) -> Vec<bool> {
    let mut suppressed = vec![ESLINT_NO_CONSOLE_OFF.is_match(source); lines.len()];
    if suppressed.first().copied().unwrap_or(false) {
        return suppressed;
    }
    let mut disabled = false;
    for (index, line) in lines.iter().enumerate() {
        apply_eslint_console_directive(line, index, &mut suppressed, &mut disabled);
    }
    suppressed
}

fn apply_eslint_console_directive(
    line: &str,
    index: usize,
    suppressed: &mut [bool],
    disabled: &mut bool,
) {
    let no_console = line.contains("no-console");
    if no_console && line.contains("eslint-enable") {
        *disabled = false;
        return;
    }
    suppressed[index] |= *disabled;
    if !no_console {
        return;
    }
    if line.contains("eslint-disable-next-line") {
        if let Some(next) = suppressed.get_mut(index + 1) {
            *next = true;
        }
    } else if line.contains("eslint-disable-line") {
        suppressed[index] = true;
    } else if line.contains("eslint-disable") {
        *disabled = true;
        suppressed[index] = true;
    }
}

struct EnumContext {
    open_blocks: Vec<bool>,
}

impl EnumContext {
    fn new() -> Self {
        Self {
            open_blocks: Vec::new(),
        }
    }

    fn consume_line(&mut self, code: &str, previous_line: Option<&str>, limit: usize) {
        for (offset, character) in code[..limit].char_indices() {
            match character {
                '}' => {
                    self.open_blocks.pop();
                }
                '{' => self
                    .open_blocks
                    .push(opening_block_is_enum(code, offset, previous_line)),
                _ => {}
            }
        }
    }

    fn is_inside_enum(&self) -> bool {
        self.open_blocks.iter().any(|is_enum| *is_enum)
    }
}

fn opening_block_is_enum(code: &str, offset: usize, previous_line: Option<&str>) -> bool {
    let prefix = code[..offset].trim_end();
    if !prefix.is_empty() {
        return ENUM_PREFIX.is_match(prefix);
    }
    previous_line.is_some_and(|line| ENUM_PREFIX.is_match(strip_literals(line).trim_end()))
}

pub(super) fn is_enum_member(lines: &[&str], index: usize, assignment_offset: usize) -> bool {
    let mut context = EnumContext::new();
    for (line_index, line) in lines.iter().enumerate().take(index + 1) {
        let code = strip_literals(line);
        let limit = if line_index == index {
            assignment_offset.min(code.len())
        } else {
            code.len()
        };
        context.consume_line(
            &code,
            line_index
                .checked_sub(1)
                .and_then(|previous| lines.get(previous).copied()),
            limit,
        );
    }
    context.is_inside_enum()
}

static NON_NULL_ASSERTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_$)\]}]!\s*(?:\.|\)|;|,|\])").unwrap());

static EXPLICIT_ANY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?::\s*|<\s*|\bas\s+)any\b").unwrap());

static CONSOLE_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^\w$.])(?:(?:globalThis|window)\s*\.\s*)?console\s*\.\s*(?:log|debug)\s*\(")
        .unwrap()
});

static DENO_LINT_DIRECTIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^deno-lint-ignore(-file)?(?:[ \t]+|$)(.*)$").unwrap());

static ESLINT_NO_CONSOLE_OFF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\beslint\s+no-console\s*:\s*(?:"off"|'off'|off|0)"#)
        .expect("ESLint no-console policy regex must compile")
});

static ENUM_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|\s)(?:const\s+)?enum\s+[\w$]+\s*$").unwrap());
