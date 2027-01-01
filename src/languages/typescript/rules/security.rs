use super::style::is_enum_member;
use super::syntax::{
    Grouping, QuotedText, is_static_function_constructor, is_static_string_literal,
    is_static_template_from_bindings, top_level_static_operators, unwrapped_static_expression,
};
use super::{NEW_FUNCTION, SourceLine};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn analyze_execution_sinks(line: &SourceLine<'_>, findings: &mut Vec<Finding>) {
    if uses_direct_eval(line) || uses_dynamic_function_constructor(line) {
        line.add(findings, "ts-eval", "dynamic JavaScript execution used");
    }
    if uses_string_timer(line) {
        line.add(
            findings,
            "ts-string-timer-code-execution",
            "timer executes source text as code",
        );
    }
    if uses_unsafe_inner_html(line) {
        line.add(findings, "ts-inner-html", "raw HTML injection sink used");
    }
    analyze_node_security(line, findings);
}

fn analyze_node_security(line: &SourceLine<'_>, findings: &mut Vec<Finding>) {
    if JS_INSECURE_TLS_OPTION.is_match(line.syntax_line)
        || JS_INSECURE_TLS_ENV.is_match(line.uncommented_line)
    {
        line.add(
            findings,
            "js-insecure-tls",
            "TLS certificate verification is explicitly disabled",
        );
    }
    if JS_WEAK_CRYPTO.is_match(line.uncommented_line)
        && !JS_NON_SECURITY_HASH_CONTEXT.is_match(line.uncommented_line)
    {
        line.add(
            findings,
            "js-weak-crypto",
            "weak hash algorithm (MD5/SHA-1) used via crypto.createHash",
        );
    }
    if JS_FS_REQUEST_TRAVERSAL.is_match(line.uncommented_line) {
        line.add(
            findings,
            "js-path-traversal",
            "HTTP request data flows directly into a filesystem path argument",
        );
    }
}

fn uses_direct_eval(line: &SourceLine<'_>) -> bool {
    line.runtime_line.contains("eval")
        && (DIRECT_EVAL_CALL.is_match(line.runtime_line)
            || GLOBAL_EVAL_CALL.is_match(line.runtime_line))
        && !EVAL_FUNCTION_DECLARATION.is_match(line.runtime_line)
        && !EVAL_METHOD_DECLARATION.is_match(line.runtime_line)
}

fn uses_dynamic_function_constructor(line: &SourceLine<'_>) -> bool {
    line.runtime_line.contains("Function")
        && NEW_FUNCTION.is_match(line.runtime_line)
        && !is_static_function_constructor(line.uncommented_lines, line.index)
}

fn uses_string_timer(line: &SourceLine<'_>) -> bool {
    (line.sink_line.contains("setTimeout") || line.sink_line.contains("setInterval"))
        && has_string_timer_execution(line.uncommented_lines, line.sink_line, line.index)
}

fn uses_unsafe_inner_html(line: &SourceLine<'_>) -> bool {
    line.sink_line.contains("innerHTML")
        && has_unsafe_dom_inner_html_sink(line.uncommented_lines, line.sink_lines, line.index)
}

// Only accept one unambiguous binding. After masking prose and comments,
// every use between the declaration and the formatter must be a bare write.
pub(super) fn format_selector(lines: &[&str]) -> bool {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\btoken\b").unwrap());
    static DECLARATION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*let\s+token\s*:\s*\w*Format\w*Token\s*;?\s*$").unwrap());
    static WRITE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*token\s*=\s*;?\s*$").unwrap());
    static READ: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\bformat(?:[A-Z]\w*)?\s*\(\s*token\s*[,)]").unwrap());
    let mut uses = lines.iter().filter(|line| TOKEN.is_match(line));
    if !uses.next().is_some_and(|line| DECLARATION.is_match(line)) {
        return false;
    }
    let Some(read) = uses.next_back() else {
        return false;
    };
    READ.is_match(read)
        && TOKEN.find_iter(read).count() == 1
        && uses.all(|line| WRITE.is_match(line))
}

pub(super) fn analyze_hardcoded_secret(
    line: &SourceLine<'_>,
    format_selector: bool,
    findings: &mut Vec<Finding>,
) {
    let lower = line.raw.to_ascii_lowercase();
    let Some((identifier, literal, assignment_offset)) = secret_assignment(line, &lower) else {
        return;
    };
    if format_selector && identifier == "token" && literal.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return;
    }
    if SECRET_IDENTIFIER.is_match(&identifier)
        && !literal.trim().is_empty()
        && !is_explicit_empty_sentinel(&identifier, &literal)
        && !is_placeholder_secret(&identifier, &literal)
        && !sample_password(line, &identifier, &literal)
        && !is_enum_member(line.code_lines, line.index, assignment_offset)
    {
        line.add(findings, "ts-hardcoded-secret", "possible hardcoded secret");
    }
}

fn sample_password(line: &SourceLine<'_>, identifier: &str, literal: &str) -> bool {
    static SAMPLE_BUILDER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new("(?i)(dummy|sample|example|mock)(payload|request|data|fields)").unwrap()
    });
    if !identifier.to_ascii_lowercase().ends_with("password")
        || literal.len() < 6
        || !("0123456789".contains(literal) || "9876543210".contains(literal))
    {
        return false;
    }
    let offset = line
        .syntax_source
        .split_inclusive('\n')
        .take(line.index)
        .map(str::len)
        .sum::<usize>();
    crate::function_sources::javascript_function_regions(line.syntax_source)
        .into_iter()
        .filter(|f| f.body.contains(&offset))
        .min_by_key(|f| f.body.len())
        .is_some_and(|f| SAMPLE_BUILDER.is_match(&f.name))
}

fn secret_assignment(line: &SourceLine<'_>, lower: &str) -> Option<(String, String, usize)> {
    if !might_contain_secret_identifier(lower)
        || !line.code_line.contains('=')
        || !(line.uncommented_line.contains('"')
            || line.uncommented_line.contains('\'')
            || line.uncommented_line.contains('`'))
        || lower.contains("process.env")
        || lower.contains("import.meta.env")
    {
        return None;
    }
    let candidate = hardcoded_secret_assignment(line.uncommented_line, line.code_line)?;
    // Nested template text can look like a literal assignment. Confirm the
    // same binding in the mask that preserves interpolation expressions.
    let executable = MASKED_ASSIGNMENT.captures(line.sink_lines[line.index])?;
    (executable.get(1)?.as_str() == candidate.0).then_some(candidate)
}

fn might_contain_secret_identifier(line: &str) -> bool {
    [
        "token", "secret", "password", "passwd", "api_key", "apikey", "nonce", "salt",
    ]
    .iter()
    .any(|candidate| line.contains(candidate))
}

fn hardcoded_secret_assignment(uncommented: &str, code: &str) -> Option<(String, String, usize)> {
    if let Some(capture) = LITERAL_ASSIGNMENT.captures(code) {
        let whole = capture.get(0)?;
        let identifier = capture.get(1)?.as_str();
        let literal = capture.get(2)?.as_str();
        if assignment_has_valid_end(&code[whole.end()..]) {
            return Some((identifier.to_owned(), literal.to_owned(), whole.start() + 1));
        }
    }
    let capture = TEMPLATE_ASSIGNMENT.captures(uncommented)?;
    let whole = capture.get(0)?;
    let identifier = capture.get(1)?.as_str();
    let literal = capture.get(2)?.as_str();
    if !assignment_has_valid_end(&uncommented[whole.end()..]) || has_template_interpolation(literal)
    {
        return None;
    }
    let masked = MASKED_ASSIGNMENT.captures(code)?;
    let masked_identifier = masked.get(1)?.as_str();
    (masked_identifier == identifier)
        .then(|| (identifier.to_owned(), literal.to_owned(), whole.start() + 1))
}

fn assignment_has_valid_end(suffix: &str) -> bool {
    suffix.trim_start().is_empty() || suffix.trim_start().starts_with([';', ','])
}

fn has_template_interpolation(literal: &str) -> bool {
    let mut escaped = false;
    let characters = literal.chars().collect::<Vec<_>>();
    for index in 0..characters.len().saturating_sub(1) {
        if escaped {
            escaped = false;
        } else if characters[index] == '\\' {
            escaped = true;
        } else if characters[index] == '$' && characters[index + 1] == '{' {
            return true;
        }
    }
    false
}

fn is_placeholder_secret(identifier: &str, literal: &str) -> bool {
    let normalized = literal
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "test" | "example" | "placeholder" | "changeme"
    ) || PLACEHOLDER_SECRET.is_match(&normalized)
        || (identifier.to_ascii_lowercase().starts_with("test") && normalized == "test")
}

fn is_explicit_empty_sentinel(identifier: &str, literal: &str) -> bool {
    identifier.to_ascii_lowercase().starts_with("empty")
        && matches!(
            literal.trim().to_ascii_lowercase().as_str(),
            "empty" | "_empty" | "empty_" | "_empty_"
        )
}

fn has_string_timer_execution(lines: &[&str], code_line: &str, index: usize) -> bool {
    let Some(matched) = TIMER_CALL.find(code_line) else {
        return false;
    };
    let Some(raw_match) = TIMER_CALL.find(lines[index]) else {
        return false;
    };
    if matched.start() > 0 && code_line.as_bytes()[matched.start() - 1] == b'.' {
        return false;
    }
    if raw_match.start() > 0 && lines[index].as_bytes()[raw_match.start() - 1] == b'.' {
        return false;
    }
    let source = lines[index..lines.len().min(index + 20)].join("\n");
    source[raw_match.end()..]
        .trim_start()
        .starts_with(['"', '\'', '`'])
}

fn has_unsafe_dom_inner_html_sink(raw_lines: &[&str], code_lines: &[&str], index: usize) -> bool {
    let code = code_lines[index];
    if INNER_HTML_UPDATE.is_match(code) {
        return true;
    }
    let mut static_bindings = None;
    INNER_HTML_ASSIGNMENT.find_iter(code).any(|assignment| {
        if matches!(code.as_bytes().get(assignment.end()), Some(b'=' | b'>')) {
            return false;
        }
        let value = inner_html_right_hand_side(raw_lines, index, assignment.end());
        !is_static_inner_html_expression(&value, StaticHtmlContext::Dom)
            && !is_static_template_from_bindings(
                &value,
                static_bindings
                    .get_or_insert_with(|| static_inner_html_bindings_before(raw_lines, index)),
            )
    })
}

fn static_inner_html_bindings_before(lines: &[&str], index: usize) -> BTreeSet<String> {
    lines[..index]
        .iter()
        .filter_map(|line| {
            STATIC_ASSET_IMPORT_BINDING
                .captures(line)
                .and_then(|capture| capture.get(1))
                .or_else(|| {
                    STATIC_CONST_STRING_BINDING
                        .captures(line)
                        .and_then(|capture| capture.get(1))
                })
                .map(|binding| binding.as_str().to_owned())
        })
        .collect()
}

#[derive(Default)]
struct InnerHtmlExpression {
    result: String,
    quote: QuotedText,
    grouping: Grouping,
    ternaries: i32,
}

impl InnerHtmlExpression {
    fn consume_line(&mut self, line: &str, start: usize) -> bool {
        for character in line[start..].chars() {
            if self.consume_character(character) {
                return true;
            }
        }
        false
    }

    fn consume_character(&mut self, character: char) -> bool {
        if !self.quote.consume(character) {
            match character {
                ';' if self.grouping.at_top_level() => return true,
                '?' if self.grouping.at_top_level() => self.ternaries += 1,
                ':' if self.ternaries > 0 && self.grouping.at_top_level() => self.ternaries -= 1,
                _ => self.grouping.track_grouping(character),
            }
        }
        self.result.push(character);
        false
    }

    fn finish_at_line_end(&mut self) -> bool {
        if self.quote.delimiter.is_some() || !self.grouping.at_top_level() || self.ternaries != 0 {
            return false;
        }
        let collected = self.result.trim_end();
        if collected.is_empty() || STATIC_EXPRESSION_CONTINUATION.is_match(collected) {
            return false;
        }
        self.result.truncate(collected.len());
        true
    }
}

fn inner_html_right_hand_side(
    lines: &[&str],
    assignment_line: usize,
    assignment_end: usize,
) -> String {
    let mut expression = InnerHtmlExpression::default();
    for (line_index, line) in lines.iter().enumerate().skip(assignment_line) {
        let start = if line_index == assignment_line {
            assignment_end
        } else {
            0
        };
        if expression.consume_line(line, start) {
            return expression.result;
        }
        if expression.finish_at_line_end() {
            return expression.result;
        }
        expression.result.push('\n');
    }
    expression.result
}

#[derive(Clone, Copy)]
pub(super) enum StaticHtmlContext {
    Dom,
    Jsx,
}

pub(super) fn is_static_inner_html_expression(source: &str, context: StaticHtmlContext) -> bool {
    let expression = unwrapped_static_expression(source);
    if is_directly_static_inner_html_expression(expression) {
        return true;
    }
    if matches!(context, StaticHtmlContext::Dom) && is_static_trusted_html_expression(expression) {
        return true;
    }
    let operators = top_level_static_operators(expression);
    static_ternary_expression(expression, &operators, context)
        .unwrap_or_else(|| is_static_concatenation(expression, &operators, context))
}

fn is_directly_static_inner_html_expression(expression: &str) -> bool {
    !expression.is_empty()
        && (is_static_string_literal(expression)
            || STATIC_PRIMITIVE.is_match(expression)
            || STATIC_STRING_TERNARY.is_match(expression))
}

fn is_static_trusted_html_expression(expression: &str) -> bool {
    TRUSTED_HTML
        .captures(expression)
        .is_some_and(|capture| is_static_inner_html_expression(&capture[1], StaticHtmlContext::Dom))
}

fn static_ternary_expression(
    expression: &str,
    operators: &[usize],
    context: StaticHtmlContext,
) -> Option<bool> {
    let question_index = operators
        .iter()
        .position(|offset| expression.as_bytes()[*offset] == b'?')?;
    let question = operators[question_index];
    let Some(colon) = matching_ternary_colon(expression, &operators[question_index + 1..]) else {
        return Some(false);
    };
    Some(
        !expression[..question].trim().is_empty()
            && is_static_inner_html_expression(&expression[question + 1..colon], context)
            && is_static_inner_html_expression(&expression[colon + 1..], context),
    )
}

fn matching_ternary_colon(expression: &str, operators: &[usize]) -> Option<usize> {
    let mut nested = 0;
    for offset in operators.iter().copied() {
        match expression.as_bytes()[offset] {
            b'?' => nested += 1,
            b':' if nested > 0 => nested -= 1,
            b':' => return Some(offset),
            _ => {}
        }
    }
    None
}

fn is_static_concatenation(
    expression: &str,
    operators: &[usize],
    context: StaticHtmlContext,
) -> bool {
    let mut start = 0;
    let mut found_plus = false;
    for plus in operators
        .iter()
        .copied()
        .filter(|offset| expression.as_bytes()[*offset] == b'+')
    {
        found_plus = true;
        if !is_static_inner_html_expression(&expression[start..plus], context) {
            return false;
        }
        start = plus + 1;
    }
    found_plus && is_static_inner_html_expression(&expression[start..], context)
}

static DIRECT_EVAL_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[^\w$?.])eval\s*\(").unwrap());

static GLOBAL_EVAL_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:globalThis|window)\s*\.\s*eval\s*\(").unwrap());

static EVAL_FUNCTION_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bfunction\s*\*?\s+eval\s*\(").unwrap());

static EVAL_METHOD_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:public|private|protected|static|abstract|async|override)\s+)*eval\s*\([^)]*\)\s*(?:(?::[^\{]+)?\{|:[^;]+;)").unwrap()
});

static TIMER_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(?:window|globalThis)\s*\.\s*)?(?:setTimeout|setInterval)\s*\(").unwrap()
});

static INNER_HTML_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\binnerHTML\s*(?:\?\?|&&|\|\||\*\*|>>>|<<|>>|[+\-*/%&|^])?=").unwrap()
});

static INNER_HTML_UPDATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\+\+|--)\s*[\w$.\[\]]*\.innerHTML\b|\binnerHTML\s*(?:\+\+|--)").unwrap()
});

static STATIC_EXPRESSION_CONTINUATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\+|&&|\|\||\?\?|[?:])\s*$").unwrap());

static STATIC_PRIMITIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:true|false|null|-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)$").unwrap()
});

static STATIC_STRING_TERNARY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^[A-Za-z_$][\w$.\[\]]*\s*\?\s*(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\$]|\$(?:[^\{]|$))*`)\s*:\s*(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\$]|\$(?:[^\{]|$))*`)$"#).unwrap()
});

static STATIC_ASSET_IMPORT_BINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^\s*import\s+([A-Za-z_$][\w$]*)\s+from\s+["'][^"']+\.(?:avif|gif|ico|jpe?g|png|svg|webp)(?:\?[^"']*)?["']"#,
    )
    .expect("static asset import binding regex must compile")
});

static STATIC_CONST_STRING_BINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^\s*const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\$]|\$(?:[^\{]|$))*`)\s*;?\s*$"#,
    )
    .expect("static const string binding regex must compile")
});

static TRUSTED_HTML: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:create_trusted_html|createTrustedHTML|[A-Za-z_$][\w$.\[\]]*\.createHTML)\s*\(([\s\S]*)\)$").unwrap()
});

static JS_INSECURE_TLS_OPTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\brejectUnauthorized\s*:\s*false\b").unwrap());

static JS_INSECURE_TLS_ENV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*(?:['"`]0['"`]|0\b)"#).unwrap()
});

static JS_WEAK_CRYPTO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:crypto\s*\.\s*)?createHash\s*\(\s*['"`](?:md5|sha1|sha-1)['"`]\s*\)"#)
        .unwrap()
});

static JS_NON_SECURITY_HASH_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:etag|checksum|cache_?key|cacheKey|content_?hash|contentHash|fingerprint)\b",
    )
    .unwrap()
});

static JS_FS_REQUEST_TRAVERSAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bfs(?:\s*\.\s*promises)?\s*\.\s*(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync)\s*\([^;\r\n]*\breq(?:uest)?\s*\.\s*(?:query|params|body)\b").unwrap()
});

static LITERAL_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[;{])\s*(?:(?:const|let|var)\s+)?(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*)\s*=\s*[\"']([^\"']*)[\"']"#).unwrap()
});

static TEMPLATE_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[;{])\s*(?:(?:const|let|var)\s+)?(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*)\s*=\s*`((?:\\.|[^`])*)`").unwrap()
});

static MASKED_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[;{])\s*(?:(?:const|let|var)\s+)?(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*)\s*=\s*(?:[;,]|$)").unwrap()
});

static SECRET_IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|_)(?:token|secret|password|passwd|api_?key|apiKey|nonce|salt)$|(?:Token|Secret|Password|Passwd|ApiKey|Nonce|Salt)$").unwrap()
});

static PLACEHOLDER_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:(?:fake|mock|dummy|test)[a-z0-9]*(?:key|token|secret|password|passwd)|(?:asdf){2,})$",
    )
    .unwrap()
});
