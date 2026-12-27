use super::super::PYTHON_IDENTIFIER;
use super::super::statement_scopes::{
    ScopeIndex, Statement, is_identifier, may_bind_name, strip_parentheses,
};
use super::super::syntax::{
    delimited_parts, python_call_arguments, suffix_after_matching_delimiter,
};

pub(super) fn appended_callback<'a>(code: &'a str, container: &str) -> Option<&'a str> {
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

pub(super) fn lambda_captures(expression: &str, binding: &str) -> bool {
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

pub(super) fn named_capture(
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
