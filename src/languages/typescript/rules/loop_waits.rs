use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::languages::functions::javascript_function_regions;

mod batch_joins;
mod partial_progress;
mod stabilization;
mod terminal_paths;
mod wait_helpers;
mod worker_pools;

static AWAITED_PROMISE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*await\s+new\s+Promise(?:\s*<[^<>\n]+>)?\s*\(")
        .expect("awaited timer promise regex")
});
static RESOLVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:\(\s*([A-Za-z_$][\w$]*)\s*\)|([A-Za-z_$][\w$]*))\s*=>\s*")
        .expect("timer promise resolver regex")
});
static SCHEDULER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(setTimeout|setImmediate)\s*\(").expect("timer scheduler regex")
});
static ITEM_ARGUMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A([A-Za-z_$][\w$]*)(?:\s*\.\s*[A-Za-z_$][\w$]*)*\z")
        .expect("sequential loop item argument regex")
});

pub(super) fn sequential_await_lines(source: &str, syntax: &str) -> BTreeSet<usize> {
    if !syntax.contains("await") {
        return BTreeSet::new();
    }
    let mut lines = direct_promise_wait_lines(syntax);
    lines.extend(expression_arrow_lines(
        source,
        syntax,
        |offset, line_start| line_start && syntax.as_bytes()[offset..].starts_with(b"await "),
    ));
    if syntax.contains("Promise")
        || syntax.contains("Array")
        || syntax.contains("return")
        || syntax.contains("break")
        || syntax.contains("throw")
        || syntax.contains("do") && syntax.contains("!==")
    {
        let functions = javascript_function_regions(syntax);
        lines.extend(wait_helpers::awaited_lines(source, syntax, &functions));
        lines.extend(worker_pools::awaited_lines(syntax, &functions));
        lines.extend(batch_joins::awaited_lines(source, syntax));
        lines.extend(terminal_paths::awaited_lines(syntax, &functions));
        lines.extend(partial_progress::awaited_lines(source, syntax, &functions));
        lines.extend(stabilization::awaited_lines(syntax, &functions));
    }
    lines
}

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

pub(super) fn expression_arrow_lines(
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

fn direct_promise_wait_lines(syntax: &str) -> BTreeSet<usize> {
    let mut candidates = AWAITED_PROMISE.find_iter(syntax).peekable();
    if candidates.peek().is_none() || !unshadowed_global(syntax, "Promise") {
        return BTreeSet::new();
    }
    let timeout = unshadowed_global(syntax, "setTimeout");
    let immediate = unshadowed_global(syntax, "setImmediate");
    let mut lines = BTreeSet::new();
    let mut previous = 0;
    let mut line = 0;
    for candidate in candidates {
        line += syntax[previous..candidate.start()]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        previous = candidate.start();
        let open = candidate.end() - 1;
        let Some(close) = super::matching_delimiter(syntax, open, b'(', b')') else {
            continue;
        };
        let tail = syntax[close + 1..].trim_start();
        if !tail.is_empty() && !tail.starts_with([';', '}']) {
            continue;
        }
        let timer = promise_scheduler(&syntax[open + 1..close]);
        if matches!(timer, Some("setTimeout")) && timeout
            || matches!(timer, Some("setImmediate")) && immediate
        {
            lines.insert(line);
        }
    }
    lines
}

fn promise_scheduler(executor: &str) -> Option<&str> {
    let executor = executor.trim().strip_suffix(',').unwrap_or(executor).trim();
    let resolver = RESOLVER.captures(executor)?;
    let name = resolver.get(1).or_else(|| resolver.get(2))?.as_str();
    let mut body = executor[resolver.get(0)?.end()..].trim();
    if body.starts_with('{') {
        let end = super::matching_delimiter(body, 0, b'{', b'}')?;
        if end != body.len() - 1 {
            return None;
        }
        body = body[1..end].trim();
        body = body.strip_prefix("return ").unwrap_or(body).trim();
        body = body.strip_suffix(';').unwrap_or(body).trim();
    }
    let scheduler = SCHEDULER.captures(body)?;
    let open = scheduler.get(0)?.end() - 1;
    let close = super::matching_delimiter(body, open, b'(', b')')?;
    if close != body.len() - 1 {
        return None;
    }
    let arguments = &body[open + 1..close];
    let callback = arguments
        .split_once(',')
        .map_or(arguments, |(first, _)| first);
    if callback.trim() != name {
        return None;
    }
    scheduler.get(1).map(|timer| timer.as_str())
}

fn unshadowed_global(syntax: &str, name: &str) -> bool {
    super::JAVASCRIPT_IDENTIFIERS
        .find_iter(syntax)
        .filter(|token| token.as_str() == name)
        .all(|token| {
            let before = syntax[..token.start()].trim_end();
            let after = syntax[token.end()..].trim_start();
            if let Some(owner) = before.strip_suffix('.') {
                let owner = trailing_identifier(owner.trim_end());
                return !matches!(owner, "globalThis" | "window") || after.starts_with('(');
            }
            let previous = before.split_whitespace().next_back();
            let type_query = trailing_identifier(before) == "typeof";
            type_query
                || !matches!(
                    previous,
                    Some(
                        "const"
                            | "let"
                            | "var"
                            | "function"
                            | "function*"
                            | "*"
                            | "class"
                            | "import"
                    )
                ) && (after.starts_with('(')
                    || name == "Error" && trailing_identifier(before) == "instanceof"
                    || matches!(name, "Promise" | "Array" | "Math")
                        && after.starts_with(['<', '.']))
        })
}

fn trailing_identifier(source: &str) -> &str {
    source
        .rsplit(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
        .next()
        .unwrap_or_default()
}

fn item_argument_root(argument: &str) -> Option<&str> {
    ITEM_ARGUMENT
        .captures(argument.trim())?
        .get(1)
        .map(|root| root.as_str())
}

// These proofs allow comments, but not expressions hidden by the whole-literal mask.
fn has_unmasked_literal(source: &str) -> bool {
    let markers = ['\'', '"', '`', '/'];
    source.contains(markers) && super::without_comments(source).contains(markers)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::source_analysis_context::SourceAnalysisContext;

    pub(super) fn loop_findings(source: &str) -> Vec<super::super::Finding> {
        let sources = BTreeMap::from([("src/worker.ts".to_owned(), source.to_owned())]);
        super::super::analyze(&SourceAnalysisContext::unchanged(&sources))
            .into_iter()
            .filter(|finding| finding.code == "ts-await-in-loop")
            .collect()
    }

    #[test]
    fn keeps_expression_callbacks_out_of_the_enclosing_loop() {
        for callback in [
            "async () =>\nAsyncResult.isSuccess(\nawait runCommand(item),\n)",
            "async value =>\nawait runCommand(value)",
            "async (value: Item): Promise<boolean> =>\n(\nawait runCommand(value)\n)",
            "async () =>\nready ?\nawait runCommand(item) : false",
            "async () => /* await fake(); */\nAsyncResult.isSuccess(\nawait runCommand(item)\n)",
        ] {
            let source = format!(
                "async function run() {{\nfor (const item of items) {{\nvoid retry(\n{callback},\noptions,\n);\nawait persist(item);\nawait notify(item);\n}}\n}}"
            );
            for source in [&source, &source.replace('\n', "\r\n")] {
                let findings = loop_findings(source);
                let persist = source
                    .lines()
                    .position(|line| line == "await persist(item);")
                    .unwrap()
                    + 1;
                assert_eq!(findings.len(), 1, "{source}");
                assert_eq!(findings[0].line, persist, "{source}");
                assert_eq!(
                    findings[0].related_files,
                    [format!("src/worker.ts:{}", persist + 1)]
                );
                assert_eq!(findings[0].confidence, "medium");
                assert_eq!(findings[0].path, "src/worker.ts");
            }
        }
    }

    #[test]
    fn distinguishes_enclosing_and_callback_conditionals() {
        for action in [
            "ready ? async () => prepare(item) :\nawait persist(item)",
            "ready ? available ? async () =>\nawait prepare(item)\n: async () =>\nawait recover(item)\n:\nawait persist(item)",
            "ready ? async () => available ? async () =>\nawait prepare(item)\n:\nawait recover(item)\n:\nawait persist(item)",
            "ready ? async (value?: Item): Promise<Result<Item, number>> => available ?\nawait prepare(value)\n:\nawait recover(value)\n:\nawait persist(item)",
            "ready ? async (value?: Item):\nPromise<\nResult<Item, number>\n> => available ?\nawait prepare(value)\n:\nawait recover(value)\n:\nawait persist(item)",
            "ready ? async (value: { path: string }) =>\nawait prepare({ path: value.path }) :\nawait persist(item)",
            "ready ? async () => item?.options?.mode ?? (\nawait prepare(item)\n) :\nawait persist(item)",
            "ready ? async () => decimal?.5 :\nawait prepare(item)\n:\nawait persist(item)",
        ] {
            let source = format!(
                "async function run() {{\nfor (const item of items) {{\nconst action = {action};\nawait notify(item);\n}}\n}}"
            );
            let findings = loop_findings(&source);
            let persist = source
                .lines()
                .position(|line| line == "await persist(item);")
                .unwrap()
                + 1;
            assert_eq!(findings.len(), 1, "{source}");
            assert_eq!(findings[0].line, persist, "{source}");
            assert_eq!(
                findings[0].related_files,
                [format!("src/worker.ts:{}", persist + 1)],
                "{source}"
            );
            assert_eq!(findings[0].confidence, "medium");
            assert_eq!(findings[0].path, "src/worker.ts");
        }
    }

    #[test]
    fn retains_awaited_callback_calls_and_nested_finite_loops() {
        for call in [
            "await retry(async () =>\nawait runCommand(item)\n);",
            "await (async () =>\nawait runCommand(item)\n)();",
        ] {
            let source = format!(
                "async function run() {{\nfor (const item of items) {{\n{call}\nawait persist(item);\n}}\n}}"
            );
            let findings = loop_findings(&source);
            assert_eq!(findings.len(), 1, "{source}");
            assert_eq!(findings[0].line, 3, "{source}");
            assert_eq!(findings[0].related_files, ["src/worker.ts:6"], "{source}");
        }
        let source = "async function run() {\nfor (const item of items) {\nregister(async () =>\ninvoke(async () => {\nfor (const child of item.children) {\nawait persist(child);\n}\n})\n);\nawait notify(item);\n}\n}";
        let findings = loop_findings(source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 6);
        assert_eq!(findings[0].related_files, ["src/worker.ts:10"]);
    }

    #[test]
    fn ends_expression_callbacks_before_following_loop_work() {
        for callback in [
            "const callback = async () =>\nawait prepare(item)",
            "const callback = async () =>\nready",
            "const callback = async () =>\nitem++",
            "const callback = async () =>\nitem--",
            "const callback = async () =>\nitem!",
            "const callback = async () =>\n'literal'",
            "const callback = async () =>\nawait 'literal'",
            "const callback = async () =>\nitem + 'literal'",
            "type Callback = () => Promise<void>",
            "const sample = 'async () => await fake()';",
            "// async () => await fake()",
        ] {
            let source = format!(
                "async function run() {{\nfor (const item of items) {{\n{callback}\nawait persist(item);\nawait notify(item);\n}}\n}}"
            );
            let findings = loop_findings(&source);
            let persist = source
                .lines()
                .position(|line| line == "await persist(item);")
                .unwrap()
                + 1;
            assert_eq!(findings.len(), 1, "{source}");
            assert_eq!(findings[0].line, persist, "{source}");
            assert_eq!(
                findings[0].related_files,
                [format!("src/worker.ts:{}", persist + 1)]
            );
        }
    }

    #[test]
    fn accepts_multiline_timer_waits_and_cooperative_yields() {
        for wait in [
            "await new Promise(resolve => setImmediate(resolve));",
            "await new Promise(resolve =>\n setTimeout(resolve, options.delay * 1000),\n);",
            "await new Promise<void>((done) => { setTimeout(done, delays[attempt]); });",
            "await new Promise((done) => { return setImmediate(done); });",
            "await new Promise(\n resolve =>\n setTimeout(resolve, delay),\n);",
            "await new Promise(done => setTimeout(done, 100 * (attempt + 1)));",
            "await new Promise(done => setTimeout(done, Math.max(1000, interval * 1000)));",
            "socket.setTimeout(1000, onReady);\nawait new Promise(done => setTimeout(done, 500));",
            "let timer: ReturnType<typeof setTimeout>;\nawait new Promise(done => setTimeout(done, delay));",
            "const color = '\\x1b[0m';\nawait new Promise(done => setTimeout(done, 500));",
        ] {
            let source = format!(
                "async function run(): Promise<void> {{\nfor (const attempt of attempts) {{\n{wait}\n}}\n}}"
            );
            assert!(loop_findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn retains_real_work_and_unproven_executors() {
        for work in [
            "await send(item);",
            "await send('setTimeout(');",
            "await send(() => setTimeout(done, delay));",
            "await send(`setTimeout(${startJob()})`);",
            "await new Promise(done => startJob(done));",
            "await new Promise(done => setTimeout(otherCallback, delay));",
            "await new Promise(done => { startJob(); setTimeout(done, delay); });",
            "await new Promise(done => setImmediate(done)).then(startJob);",
            "await new Promise(done => timers.setTimeout(done, delay));",
            "await new Promise(done => setTimeout(done, delay)).catch(handleFailure);",
        ] {
            let source =
                format!("async function run() {{\nfor (const item of items) {{\n{work}\n}}\n}}");
            let findings = loop_findings(&source);
            assert_eq!(findings.len(), 1, "{source}");
            assert_eq!(findings[0].line, 3, "{source}");
            assert_eq!(findings[0].path, "src/worker.ts");
            assert_eq!(findings[0].confidence, "medium");
            assert!(findings[0].related_files.is_empty(), "{source}");
        }
    }

    #[test]
    fn does_not_certify_replaced_or_shadowed_runtime_names() {
        for source in [
            "async function run(setTimeout) {\nfor (const item of items) {\nawait new Promise(done => setTimeout(done, delay));\n}\n}",
            "function setImmediate(callback) { startJob(callback); }\nasync function run() {\nfor (const item of items) {\nawait new Promise(done => setImmediate(done));\n}\n}",
            "function* setImmediate(callback) { yield startJob(callback); }\nasync function run() {\nfor (const item of items) {\nawait new Promise(done => setImmediate(done));\n}\n}",
            "const Promise = CustomPromise;\nasync function run() {\nfor (const item of items) {\nawait new Promise(done => setTimeout(done, delay));\n}\n}",
            "globalThis.setTimeout = startJob;\nasync function run() {\nfor (const item of items) {\nawait new Promise(done => setTimeout(done, delay));\n}\n}",
        ] {
            assert_eq!(loop_findings(source).len(), 1, "{source}");
        }
    }

    #[test]
    fn preserves_grouped_work_locations_around_timer_waits() {
        let source = "async function run() {\nfor (const item of items) {\n// await new Promise(done => setTimeout(done, delay));\nconst sample = 'await new Promise(done => setImmediate(done));';\nawait first(item);\nawait new Promise(resolve =>\nsetTimeout(resolve, delay),\n);\nawait second(item);\n}\n}";
        let findings = loop_findings(source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 5);
        assert_eq!(findings[0].related_files, ["src/worker.ts:9"]);
    }

    #[test]
    fn accepts_equivalent_infinite_service_loops() {
        for header in [
            "while (true)",
            "for (;;)",
            "for ( ; ; )",
            "for (/* polling */; /* backpressure */;)",
            "for (;;)\n",
        ] {
            let source = format!(
                "async function run() {{\n{header} {{\nawait receive();\nawait dispatch();\n}}\n}}"
            );
            assert!(loop_findings(&source).is_empty(), "{source}");
            assert!(
                loop_findings(&source.replace('\n', "\r\n")).is_empty(),
                "{source}"
            );
        }
    }

    #[test]
    fn retains_finite_for_and_while_loop_work() {
        for header in [
            "for (const item of items)",
            "for (let index = 0; index < items.length; index++)",
            "for (; ready;)",
            "for (; index < items.length; index++)",
            "while (ready)",
            "while (true && ready)",
        ] {
            let source = format!(
                "async function run() {{\n{header} {{\nawait persist(item);\nawait notify(item);\n}}\n}}"
            );
            let found = loop_findings(&source);
            assert_eq!(found.len(), 1, "{source}");
            assert_eq!(found[0].line, 3, "{source}");
            assert_eq!(found[0].related_files, ["src/worker.ts:4"], "{source}");
            assert_eq!(found[0].confidence, "medium");
            assert_eq!(found[0].path, "src/worker.ts");
        }
    }

    #[test]
    fn keeps_nested_finite_loops_independent_of_service_loops() {
        for header in ["while (true)", "for (;;)"] {
            let source = format!(
                "async function run() {{\n{header} {{\nawait receive();\nfor (const item of items) {{\nawait persist(item);\nawait notify(item);\n}}\nawait checkpoint();\n}}\n}}"
            );
            let found = loop_findings(&source);
            assert_eq!(found.len(), 1, "{source}");
            assert_eq!(found[0].line, 5, "{source}");
            assert_eq!(found[0].related_files, ["src/worker.ts:6"], "{source}");
        }
        let source = "async function run() {\nfor (const item of items) {\nawait persist(item);\nfor (;;) {\nawait receive();\n}\nawait notify(item);\n}\n}";
        let found = loop_findings(source);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 3);
        assert_eq!(found[0].related_files, ["src/worker.ts:7"]);
    }

    #[test]
    fn ignores_infinite_loop_text_in_comments_and_strings() {
        let source = "async function run() {\n// for (;;) {\nconst example = 'for (;;) { await receive(); }';\nfor (const item of items) {\nawait persist(item);\n}\n}";
        let found = loop_findings(source);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 5);
        assert!(found[0].related_files.is_empty());
    }
}
