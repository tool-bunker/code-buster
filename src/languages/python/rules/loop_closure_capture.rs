use super::return_closed_resource::{
    Scope, ScopeIndex, Statement, dynamic_execution, for_target_and_iterable, inline_statement,
    is_identifier, logical_statement_end, may_bind_name, returned_identifier, strip_parentheses,
};
use super::syntax::{
    code_before_comment, delimited_parts, identifier_token_occurs, is_early_exit_statement,
    is_raise_statement, mask_strings, python_call_arguments, suffix_after_matching_delimiter,
};
use super::{BTreeSet, Cow, Finding, PYTHON_IDENTIFIER, Range, finding};
use crate::findings::CodeFlowStep;

const RULE: &str = "py-loop-closure-capture";

pub(super) fn is_candidate(
    sanitized: &[String],
    declaration_count: usize,
    disabled: &BTreeSet<&'static str>,
) -> bool {
    !disabled.contains(RULE)
        && sanitized
            .iter()
            .any(|line| line.trim_start().starts_with("for "))
        && sanitized.iter().any(|line| line.contains("append"))
        && sanitized
            .iter()
            .any(|line| line.trim_start().starts_with("return"))
        && (declaration_count > 1 || sanitized.iter().any(|line| line.contains("lambda")))
}

pub(super) fn report(
    path: &str,
    raw: &[&str],
    continuations: &[bool],
    index: &ScopeIndex<'_>,
    findings: &mut Vec<Finding>,
) {
    for (start, header) in index.statements.iter().enumerate() {
        if !index.scopes[header.scope].function {
            continue;
        }
        let Some(binding) = loop_binding(header.code.trim(), raw, continuations, header.line)
            .filter(|binding| !index.escaped_bindings.contains(*binding))
        else {
            continue;
        };
        let end = start
            + 1
            + index.statements[start + 1..]
                .iter()
                .take_while(|statement| statement.indent > header.indent)
                .count();
        let Some(escape) = escaped_list(index, header, start..end, binding) else {
            continue;
        };
        if let Some(captures) = escaped_captures(index, &escape, start..end, binding)
            && let Some(result) = capture_finding(path, header.line, binding, &escape, captures)
        {
            findings.push(result);
        }
    }
}

struct EscapedList<'a> {
    container: &'a str,
    lifetime: Range<usize>,
    return_line: usize,
}

fn escaped_list<'a>(
    index: &'a ScopeIndex<'_>,
    header: &Statement<'_>,
    loop_range: Range<usize>,
    binding: &str,
) -> Option<EscapedList<'a>> {
    let statements = &index.statements;
    let (offset, container) = direct_list_escape(&statements[loop_range.end..], header)?;
    let return_index = loop_range.end + offset;
    if container == binding || index.escaped_bindings.contains(container) {
        return None;
    }
    let initializer = statements[..loop_range.start]
        .iter()
        .rposition(|statement| {
            statement.scope == header.scope && may_bind_name(&statement.code, container)
        })?;
    let initialized = &statements[initializer];
    if initialized.indent != header.indent
        || !fresh_list(&initialized.code, container)
        || statements[..initializer].iter().any(|statement| {
            scope_descends_from(&index.scopes, statement.scope, header.scope)
                && identifier_token_occurs(&statement.code, container)
        })
    {
        return None;
    }
    Some(EscapedList {
        container,
        lifetime: initializer + 1..return_index,
        return_line: statements[return_index].line + 1,
    })
}

fn direct_list_escape<'a>(
    statements: &'a [Statement<'_>],
    header: &Statement<'_>,
) -> Option<(usize, &'a str)> {
    // A direct return after the loop is an observable deferred-use boundary.
    // Conditional returns and further compound suites are intentionally unresolved.
    let (offset, candidate) = statements
        .iter()
        .take_while(|statement| {
            statement.scope == header.scope && statement.indent == header.indent
        })
        .enumerate()
        .find(|(_, statement)| {
            statement.code.starts_with("return") || statement.code.ends_with(':')
        })?;
    Some((offset, returned_identifier(&candidate.code)?))
}

fn capture_finding(
    path: &str,
    loop_line: usize,
    binding: &str,
    escape: &EscapedList<'_>,
    captures: Vec<usize>,
) -> Option<Finding> {
    let &first_capture = captures.first()?;
    let container = escape.container;
    let mut result = finding(
        RULE,
        path,
        first_capture,
        &format!("deferred callbacks capture the shared for-loop binding `{binding}`"),
    );
    result.code_flow.push(CodeFlowStep {
        path: path.to_owned(),
        line: loop_line + 1,
        message: format!("for-loop iterations update the same `{binding}` binding"),
    });
    for line in captures {
        result.code_flow.push(CodeFlowStep {
            path: path.to_owned(),
            line,
            message: format!("callback stored in `{container}` reads `{binding}` when called"),
        });
    }
    result.code_flow.push(CodeFlowStep {
        path: path.to_owned(),
        line: escape.return_line,
        message: format!("`{container}` escapes after the loop for deferred use"),
    });
    Some(result)
}

fn loop_binding<'a>(
    code: &'a str,
    raw: &[&str],
    continuations: &[bool],
    line: usize,
) -> Option<&'a str> {
    let header = code.strip_prefix("for ")?.strip_suffix(':')?;
    let (target, iterable) = for_target_and_iterable(header)?;
    let target = target.trim();
    if !is_identifier(target) {
        return None;
    }
    // Comprehensions, destructuring and known zero/singleton literal iterables
    // do not establish this rule's changing, ordinary for-loop binding.
    if list_elements(iterable).is_some_and(has_at_most_one_element) {
        // The binding view removes string literals altogether. Recover only this
        // logical header with the literal mask so values still occupy their slots.
        let literal_header = literal_loop_header(raw, continuations, line);
        let (_, iterable) = for_target_and_iterable(&literal_header)?;
        let iterable = iterable.trim().strip_suffix(':')?;
        if has_at_most_one_element(list_elements(iterable)?) {
            return None;
        }
    }
    Some(target)
}

fn list_elements(iterable: &str) -> Option<&str> {
    strip_parentheses(iterable.trim())
        .strip_prefix('[')?
        .strip_suffix(']')
}

fn has_at_most_one_element(elements: &str) -> bool {
    !elements.contains(" for ") && python_call_arguments(elements).nth(1).is_none()
}

fn literal_loop_header<'a>(raw: &[&'a str], continuations: &[bool], start: usize) -> Cow<'a, str> {
    let end = logical_statement_end(start, continuations, |line| {
        code_before_comment(raw[line]).trim_end().ends_with('\\')
    });
    if end == start + 1 {
        return mask_strings(code_before_comment(raw[start]));
    }
    let mut header = String::new();
    for line in &raw[start..end] {
        header.push_str(code_before_comment(line).trim().trim_end_matches('\\'));
        header.push(' ');
    }
    match mask_strings(&header) {
        Cow::Borrowed(_) => Cow::Owned(header),
        Cow::Owned(masked) => Cow::Owned(masked),
    }
}

fn fresh_list(code: &str, container: &str) -> bool {
    code.split_once('=').is_some_and(|(target, value)| {
        target.trim() == container && strip_parentheses(value.trim()) == "[]"
    })
}

fn scope_descends_from(scopes: &[Scope], mut scope: usize, owner: usize) -> bool {
    loop {
        if scope == owner {
            return true;
        }
        let Some(parent) = scopes[scope].parent else {
            return false;
        };
        scope = parent;
    }
}

fn escaped_captures(
    index: &ScopeIndex<'_>,
    escape: &EscapedList<'_>,
    loop_range: Range<usize>,
    binding: &str,
) -> Option<Vec<usize>> {
    let statements = &index.statements;
    let owner = statements[loop_range.start].scope;
    let container = escape.container;
    let mut captures = Vec::new();
    for position in escape.lifetime.clone() {
        let statement = &statements[position];
        let code = statement.code.trim();
        let inside_loop = statement.scope == owner && loop_range.contains(&position);
        let can_rebind_loop_binding =
            position != loop_range.start && statement.binding_scope == owner;
        if invalidates_capture_lifetime(code, binding, can_rebind_loop_binding, inside_loop) {
            return None;
        }
        if !identifier_token_occurs(code, container) {
            continue;
        }
        // Other list uses may consume, clear, alias, replace, or expose it.
        // Even a recognized append outside this loop cannot prove ownership.
        if !inside_loop {
            return None;
        }
        let argument = appended_callback(code, container)?;
        if identifier_token_occurs(argument, container) {
            return None;
        }
        if lambda_captures(argument, binding) {
            captures.push(statement.line + 1);
        } else if let Some(line) =
            named_capture(index, loop_range.start, position, argument, binding)
        {
            captures.push(line);
        }
    }
    captures.sort_unstable();
    captures.dedup();
    Some(captures)
}

fn invalidates_capture_lifetime(
    code: &str,
    binding: &str,
    can_rebind_loop_binding: bool,
    inside_loop: bool,
) -> bool {
    has_unresolved_side_effects(code)
        || (can_rebind_loop_binding && may_bind_name(code, binding))
        || (inside_loop && exits_iteration(code))
}

fn has_unresolved_side_effects(code: &str) -> bool {
    code.contains(';')
        || code.contains(":=")
        || dynamic_execution(code)
        || (identifier_token_occurs(code, "eval") && code.contains('('))
}

fn exits_iteration(code: &str) -> bool {
    let executable = inline_statement(code).unwrap_or(code);
    is_early_exit_statement(executable)
        || is_raise_statement(executable)
        || executable.starts_with("return(")
        || executable.starts_with("raise(")
}

fn appended_callback<'a>(code: &'a str, container: &str) -> Option<&'a str> {
    let tail = code
        .strip_prefix(container)?
        .trim_start()
        .strip_prefix('.')?;
    let call = tail.trim_start().strip_prefix("append")?.trim_start();
    if !call.starts_with('(') {
        return None;
    }
    let (arguments, suffix) = delimited_parts(call, 0)?;
    if !suffix.trim().is_empty() {
        return None;
    }
    let mut arguments = python_call_arguments(arguments);
    let argument = strip_parentheses(arguments.next()?.trim());
    arguments.next().is_none().then_some(argument)
}

fn lambda_captures(expression: &str, binding: &str) -> bool {
    let Some(lambda) = expression.strip_prefix("lambda") else {
        return false;
    };
    if !lambda.starts_with(':') && !lambda.starts_with(char::is_whitespace) {
        return false;
    }
    let Some((parameters, body)) = lambda_parts(lambda) else {
        return false;
    };
    !parameter_shadows(parameters, binding)
        && !body.contains("lambda")
        && !body.contains(" for ")
        && !body.contains(":=")
        && reads_binding(body, binding)
}

fn lambda_parts(lambda: &str) -> Option<(&str, &str)> {
    let mut offset = 0;
    while offset < lambda.len() {
        match lambda.as_bytes()[offset] {
            b'(' | b'[' | b'{' => {
                offset = lambda.len() - suffix_after_matching_delimiter(lambda, offset)?.len();
            }
            b':' => return Some((&lambda[..offset], &lambda[offset + 1..])),
            _ => offset += 1,
        }
    }
    None
}

fn parameter_shadows(parameters: &str, binding: &str) -> bool {
    python_call_arguments(parameters).any(|parameter| {
        parameter
            .trim()
            .trim_start_matches('*')
            .split([':', '='])
            .next()
            .is_some_and(|name| name.trim() == binding)
    })
}

fn reads_binding(code: &str, binding: &str) -> bool {
    PYTHON_IDENTIFIER.find_iter(code).any(|token| {
        if token.as_str() != binding || code[..token.start()].trim_end().ends_with('.') {
            return false;
        }
        let tail = code[token.end()..].trim_start();
        !tail.starts_with('=') || tail.starts_with("==")
    })
}

fn named_capture(
    index: &ScopeIndex<'_>,
    loop_start: usize,
    append: usize,
    name: &str,
    binding: &str,
) -> Option<usize> {
    if !is_identifier(name) {
        return None;
    }
    let statements = &index.statements;
    let owner = statements[append].scope;
    // The most recent write must be this iteration's nested declaration.
    let declaration = loop_start
        + 1
        + statements[loop_start + 1..append]
            .iter()
            .rposition(|statement| {
                statement.binding_scope == owner && may_bind_name(&statement.code, name)
            })?;
    let header = &statements[declaration];
    if header.scope == owner
        || !index.scopes[header.scope].function
        || statements[declaration - 1].code.starts_with('@')
    {
        return None;
    }
    let parameters = callback_parameters(&header.code, name)?;
    if parameter_shadows(parameters, binding) {
        return None;
    }
    callback_reads_binding(header, &statements[declaration + 1..append], binding)
        .then_some(header.line + 1)
}

fn callback_parameters<'a>(code: &'a str, name: &str) -> Option<&'a str> {
    let definition = code.strip_prefix("def ")?.strip_prefix(name)?.trim_start();
    if !definition.starts_with('(') {
        return None;
    }
    let (parameters, suffix) = delimited_parts(definition, 0)?;
    let annotation = suffix.trim().strip_suffix(':')?;
    (annotation.is_empty() || annotation.starts_with("->")).then_some(parameters)
}

fn callback_reads_binding(header: &Statement<'_>, body: &[Statement<'_>], binding: &str) -> bool {
    let mut reads = false;
    for statement in body
        .iter()
        .take_while(|statement| statement.indent > header.indent)
    {
        // Nested scopes, local rebinding, comprehensions and namespace access
        // cannot establish a free read of this enclosing binding.
        let code = statement.code.as_ref();
        if statement.scope != header.scope
            || may_bind_name(code, binding)
            || code.contains("lambda")
            || code.contains(" for ")
        {
            return false;
        }
        reads = reads || reads_binding(code, binding);
    }
    reads
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::RULE;
    use crate::findings::{Finding, Severity};
    use crate::languages::python::rules::analyze_with_functions;
    use crate::source_analysis_context::SourceAnalysisContext;

    fn findings(source: &str) -> Vec<Finding> {
        let sources = BTreeMap::from([("callbacks.py".to_owned(), source.to_owned())]);
        analyze_with_functions(&SourceAnalysisContext::unchanged(&sources), &[], Some(RULE))
    }

    fn factory(body: &str) -> String {
        format!(
            "def make(items):\n    callbacks = []\n    for item in items:\n{body}    return callbacks\n"
        )
    }

    #[test]
    fn groups_shared_binding_with_precise_creation_and_escape_evidence() {
        let source = factory(
            "        callbacks.append(lambda: item)\n        def callback():\n            return item\n        callbacks.append(callback)\n        callbacks.append(lambda: str(item))\n",
        );
        let results = findings(&source);
        assert_eq!(results.len(), 1);
        let result = &results[0];
        assert_eq!(result.code, RULE);
        assert_eq!(result.path, "callbacks.py");
        assert_eq!(result.line, 4);
        assert_eq!(result.end_line, 4);
        assert_eq!(result.severity, Severity::Warn);
        assert_eq!(result.confidence, "medium");
        assert_eq!(
            result.message,
            "deferred callbacks capture the shared for-loop binding `item`"
        );
        assert!(result.related_files.is_empty());
        assert_eq!(
            result
                .code_flow
                .iter()
                .map(|step| step.line)
                .collect::<Vec<_>>(),
            [3, 4, 5, 8, 9],
        );
        assert!(
            result
                .code_flow
                .iter()
                .all(|step| step.path == "callbacks.py")
        );
    }

    #[test]
    fn handles_multiline_loops_appends_and_named_function_declarations() {
        let source = r#"def make(
    items,
):
    callbacks = (
        []
    )
    for item in (
        items
    ):
        callbacks.append(
            (
                lambda: (
                    transform(item)
                )
            ),
        )
        def callback(
            other=None,
        ):
            if ready:
                return transform(
                    item
                )
            return item
        callbacks.append(
            callback,
        )
    return (
        callbacks
    )
"#;
        let results = findings(source);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].line, 10);
        assert_eq!(
            results[0]
                .code_flow
                .iter()
                .map(|step| step.line)
                .collect::<Vec<_>>(),
            [7, 10, 17, 28],
        );
    }

    #[test]
    fn excludes_value_capture_shadowed_parameters_and_immediate_calls() {
        for body in [
            "        callbacks.append(lambda item=item: item)\n",
            "        callbacks.append(lambda item: item)\n",
            "        callbacks.append(lambda other=item: other)\n",
            "        callbacks.append(lambda options={1: item}: options)\n",
            "        def callback(other=item):\n            return other\n        callbacks.append(callback)\n",
            "        callbacks.append((lambda: item)())\n",
            "        callbacks.append(functools.partial(transform, item))\n",
            "        def callback(item=item):\n            return item\n        callbacks.append(callback)\n",
            "        def callback(item: object = item):\n            return item\n        callbacks.append(callback)\n",
            "        def callback():\n            if ready: return transform(item=1)\n        callbacks.append(callback)\n",
            "        def callback(item):\n            return item\n        callbacks.append(callback)\n",
            "        def callback():\n            return item\n        callbacks.append(callback())\n",
            "        def callback():\n            item = current()\n            return item\n        callbacks.append(callback)\n",
            "        callbacks.append(lambda: object.item)\n",
            "        callbacks.append(lambda: transform(item=1))\n",
            "        callbacks.append(lambda: [item for item in values])\n",
        ] {
            let source = factory(body);
            assert!(findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn keeps_real_free_reads_inside_nested_calls_and_keyword_values() {
        for body in [
            "        callbacks.append(lambda: transform(item=item))\n",
            "        callbacks.append(lambda other=item: item)\n",
            "        def callback(other=item) -> object:\n            return item\n        callbacks.append(callback)\n",
            "        def callback(other: object = item) -> object:\n            if ready: return transform(item=item)\n        callbacks.append(callback)\n",
        ] {
            let source = factory(body);
            assert_eq!(findings(&source).len(), 1, "{source}");
        }
    }

    #[test]
    fn requires_fresh_local_container_and_deferred_escape() {
        for source in [
            "def make(items, callbacks):\n    for item in items:\n        callbacks.append(lambda: item)\n    return callbacks\n",
            "callbacks = []\ndef make(items):\n    for item in items:\n        callbacks.append(lambda: item)\n    return callbacks\n",
            "def make(items):\n    callbacks = existing\n    for item in items:\n        callbacks.append(lambda: item)\n    return callbacks\n",
            "def make(items):\n    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n    consume(callbacks)\n",
            "def make(items):\n    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n    return callbacks[0]()\n",
            "def make(items):\n    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n    if ready:\n        return callbacks\n",
            "def make(items):\n    callbacks = []\n    for item in items:\n        callback = lambda: item\n        callback()\n    return callbacks\n",
            "def make(items):\n    return [lambda: item for item in items]\n",
        ] {
            assert!(findings(source).is_empty(), "{source}");
        }
    }

    #[test]
    fn rejects_lists_consumed_cleared_aliased_or_rebound_within_iteration() {
        for operation in [
            "        consume(callbacks)\n",
            "        callbacks.clear()\n",
            "        callbacks = []\n",
            "        callbacks[:] = []\n",
            "        del callbacks[:]\n",
            "        callbacks.pop()()\n",
            "        callbacks.append(callbacks.pop()())\n",
            "        callbacks.append(consume(callbacks))\n",
            "        for callback in callbacks:\n            callback()\n",
            "        saved = callbacks\n",
            "        exec ('callbacks.clear()')\n",
            "        eval ('callbacks.clear()')\n",
        ] {
            let source = factory(&format!(
                "        callbacks.append(lambda: item)\n{operation}"
            ));
            assert!(findings(&source).is_empty(), "{source}");
        }
        for operation in [
            "    callbacks.clear()\n",
            "    callbacks = []\n",
            "    consume(callbacks)\n",
            "    alias = callbacks\n",
            "    item = stable\n",
        ] {
            let source = format!(
                "def make(items):\n    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n{operation}    return callbacks\n"
            );
            assert!(findings(&source).is_empty(), "{source}");
        }
        for preparation in [
            "    def reset():\n        callbacks.clear()\n",
            "    reset = lambda: callbacks.clear()\n",
        ] {
            let source = format!(
                "def make(items):\n{preparation}    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n        reset()\n    return callbacks\n"
            );
            assert!(findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn abstains_when_shared_binding_or_iteration_flow_is_ambiguous() {
        for operation in [
            "        item = stable\n",
            "        item: object = stable\n",
            "        del item\n",
            "        if ready: item = stable\n",
            "        for item in others:\n            pass\n",
            "        break\n",
            "        if ready:\n            continue\n",
            "        if ready:\n            return callbacks\n",
            "        if (item := stable):\n            pass\n",
            "        def replace():\n            nonlocal item\n            item = stable\n        replace()\n",
        ] {
            let source = factory(&format!(
                "        callbacks.append(lambda: item)\n{operation}"
            ));
            assert!(findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn excludes_inline_loop_exits_without_borrowing_nested_callback_exits() {
        for operation in [
            "        if True: break\n",
            "        if ready: continue\n",
            "        if ready: return None\n",
            "        if ready: return(callbacks)\n",
            "        if ready: raise Error()\n",
            "        if ready: raise(Error())\n",
            "        if check({'key': item}): break\n",
            "        if lambda: True: break\n",
            "        if ready:\n            pass\n        else: break\n",
        ] {
            let source = factory(&format!(
                "        callbacks.append(lambda: item)\n{operation}"
            ));
            assert!(findings(&source).is_empty(), "{source}");
        }
        for operation in [
            "        note = 'if True: break'\n",
            "        note = {'exit': 'break'}\n",
            "        # if True: break\n",
            "        if check({'key': item}): consume(item)\n",
            "        def nested():\n            if ready: return None\n            raise Error()\n",
            "        deferred = lambda: 'if True: break'\n",
        ] {
            let source = factory(&format!(
                "        callbacks.append(lambda: item)\n{operation}"
            ));
            let results = findings(&source);
            assert_eq!(results.len(), 1, "{source}");
            assert_eq!(results[0].code, RULE);
            assert_eq!(results[0].path, "callbacks.py");
            assert_eq!(results[0].line, 4);
            assert_eq!(results[0].confidence, "medium");
        }
    }

    #[test]
    fn does_not_borrow_escape_or_binding_evidence_across_function_boundaries() {
        for source in [
            "def make(items):\n    callbacks = []\n    for item in items:\n        def inner():\n            callbacks.append(lambda: item)\n        inner()\n    return callbacks\n",
            "def make(items):\n    callbacks = []\n    for item in items:\n        def callback():\n            def nested(item):\n                return item\n            return nested(1)\n        callbacks.append(callback)\n    return callbacks\n",
            "def make(items):\n    callbacks = []\n    for item in items:\n        def callback():\n            return item\n        callback = safe\n        callbacks.append(callback)\n    return callbacks\n",
            "def make(items):\n    callbacks = []\n    for item in items:\n        def callback():\n            return item\n        def callback(other=item):\n            return other\n        callbacks.append(callback)\n    return callbacks\n",
            "def make(items):\n    callbacks = []\n    for item in items:\n        @decorate\n        def callback():\n            return item\n        callbacks.append(callback)\n    return callbacks\n",
            "def make(items):\n    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n    def escaped():\n        return callbacks\n    return escaped\n",
        ] {
            assert!(findings(source).is_empty(), "{source}");
        }
        let source = "def outer(items):\n    def make(values):\n        callbacks = []\n        for item in values:\n            callbacks.append(lambda: item)\n        return callbacks\n    return make(items)\n";
        let results = findings(source);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].line, 5);
    }

    #[test]
    fn ignores_comments_strings_and_attribute_lookalikes() {
        let source = r#"example = '''def make(items):
    callbacks = []
    for item in items:
        callbacks.append(lambda: item)
    return callbacks
'''
def make(items):
    callbacks = []
    for item in items:
        # callbacks.append(lambda: item)
        text = "callbacks.append(lambda: item)"
        callbacks.append(lambda: "item")
        callbacks.append(lambda: object.item)
        callbacks.append(lambda item=item: item) # lambda: item
    return callbacks
"#;
        assert!(findings(source).is_empty());
        let source = factory(
            "        text = 'lambda: item # not source'\n        callbacks.append(lambda: item) # actual capture\n",
        );
        assert_eq!(findings(&source)[0].line, 5);
    }

    #[test]
    fn keeps_separate_loop_bindings_and_excludes_singleton_list_literals() {
        let source = "def make(items):\n    callbacks = []\n    for first in items:\n        callbacks.append(lambda: first)\n    for second in items:\n        callbacks.append(lambda: second)\n    return callbacks\n";
        // Further loops before the direct escape are outside the ownership proof.
        assert!(findings(source).is_empty());
        for iterable in ["[]", "[only]"] {
            let source = format!(
                "def make():\n    callbacks = []\n    for item in {iterable}:\n        callbacks.append(lambda: item)\n    return callbacks\n"
            );
            assert!(findings(&source).is_empty(), "{source}");
        }
        let source = "def make():\n    callbacks = []\n    for item in [first, second]:\n        callbacks.append(lambda: item)\n    return callbacks\n";
        assert_eq!(findings(source).len(), 1);
    }

    #[test]
    fn preserves_literal_cardinality_for_deferred_loop_captures() {
        for iterable in [
            r#"["a", "b"]"#,
            r#"["", ""]"#,
            r#"["a,b", "c#d",]"#,
            r#"[transform("a,b"), {"key": ("c", "d")}]"#,
            "[\n        'first', # ignored, comma\n        transform('second', nested('third')),\n    ]",
            "['first', \\\n        'second']",
        ] {
            let source = format!(
                "def make():\n    callbacks = []\n    for item in {iterable}:\n        callbacks.append(lambda: item)\n    return callbacks\n"
            );
            let results = findings(&source);
            assert_eq!(results.len(), 1, "{source}");
            let result = &results[0];
            assert_eq!(result.code, RULE);
            assert_eq!(result.path, "callbacks.py");
            assert_eq!(result.line, source.lines().count() - 1);
            assert_eq!(result.confidence, "medium");
            assert!(result.related_files.is_empty());
            assert_eq!(result.code_flow[0].line, 3);
            assert_eq!(
                result.code_flow.last().unwrap().line,
                source.lines().count()
            );
        }
        for iterable in [
            "[]",
            r#"["a"]"#,
            r#"["a",]"#,
            r#"["a,b#c",]"#,
            r#"[transform("a", "b")]"#,
            r#"[("a", "b"),]"#,
            "[\n        'only', # not another, element\n    ]",
        ] {
            let source = format!(
                "def make():\n    callbacks = []\n    for item in {iterable}:\n        callbacks.append(lambda: item)\n    return callbacks\n"
            );
            assert!(findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn selected_rule_and_linter_policy_leave_other_rules_unchanged() {
        let source = format!(
            "{}\ndef load(path):\n    with open(path) as file:\n        return file\n",
            factory("        callbacks.append(lambda: item)\n")
        );
        let sources = BTreeMap::from([("callbacks.py".to_owned(), source)]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let all = analyze_with_functions(&context, &[], None);
        assert_eq!(
            all.iter()
                .filter(|finding| {
                    matches!(finding.code.as_str(), RULE | "py-return-closed-resource")
                })
                .map(|finding| finding.code.as_str())
                .collect::<Vec<_>>(),
            ["py-return-closed-resource", RULE],
        );
        for rule in [RULE, "py-return-closed-resource"] {
            let selected = analyze_with_functions(&context, &[], Some(rule));
            assert_eq!(selected.len(), 1);
            assert_eq!(
                selected,
                all.iter()
                    .filter(|finding| finding.code == rule)
                    .cloned()
                    .collect::<Vec<_>>(),
            );
        }
        for config in [
            "[tool.ruff.lint]\nignore = ['B023']\n",
            "[tool.pylint.messages_control]\ndisable = ['cell-var-from-loop']\n",
        ] {
            let auxiliary = BTreeMap::from([("pyproject.toml".to_owned(), config.to_owned())]);
            let base = BTreeMap::new();
            let changed = BTreeSet::new();
            let context =
                SourceAnalysisContext::with_auxiliary(&sources, &base, &changed, false, &auxiliary);
            assert!(analyze_with_functions(&context, &[], Some(RULE)).is_empty());
            assert_eq!(
                analyze_with_functions(&context, &[], Some("py-return-closed-resource")).len(),
                1,
            );
        }
    }
}
