mod endpoints;
mod fields;

use endpoints::{endpoint_tasks, request_delegate_tasks};
use fields::request_field_origins;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use super::{CommentScanner, State, contains_identifier};
use crate::trivial_wrappers::{matching_delimiter, split_top_level};

const HTTP_CONTEXT: &str = "Microsoft.AspNetCore.Http.HttpContext";
const HTTP_ACCESSOR: &str = "Microsoft.AspNetCore.Http.IHttpContextAccessor";
const EF: &str = "Microsoft.EntityFrameworkCore.DbContext";
const CONTROLLER_PROPERTIES: [&str; 3] = ["HttpContext", "Request", "Response"];

struct Import<'a> {
    alias: Option<&'a str>,
    target: Cow<'a, str>,
    start: usize,
    end: usize,
}

struct Class<'a> {
    name: &'a str,
    bases: &'a str,
    open: usize,
    close: usize,
}

struct Method<'a> {
    name: &'a str,
    header: &'a str,
    parameters: &'a str,
    open: usize,
    close: usize,
}

struct RequestBody<'a> {
    parameter_source: &'a str,
    parameters: BTreeMap<&'a str, &'a str>,
    open: usize,
    close: usize,
}

impl<'a> RequestBody<'a> {
    fn new(parameter_source: &'a str, open: usize, close: usize) -> Self {
        Self {
            parameter_source,
            parameters: parameters(parameter_source),
            open,
            close,
        }
    }
}

struct ControllerFields<'a> {
    fields: &'a BTreeMap<&'a str, &'a str>,
    request_scoped: &'a BTreeSet<&'a str>,
}

struct Source<'a> {
    code: &'a str,
    imports: Vec<Import<'a>>,
    classes: Vec<Class<'a>>,
    declared_types: BTreeSet<&'a str>,
}

impl<'a> Source<'a> {
    fn new(code: &'a str) -> Self {
        let classes = CLASS
            .captures_iter(code)
            .filter_map(|capture| {
                let whole = capture.get(0)?;
                let open = whole.end() - 1;
                Some(Class {
                    name: capture.get(1)?.as_str(),
                    bases: capture.get(2).map_or("", |value| value.as_str()),
                    open,
                    close: matching_delimiter(code, open, b'{', b'}')?,
                })
            })
            .collect();
        let imports = USING
            .captures_iter(code)
            .map(|capture| {
                let offset = capture.get(0).unwrap().start();
                let (start, end) = enclosing_block(code, offset).unwrap_or((0, code.len()));
                Import {
                    alias: capture.get(1).map(|value| value.as_str()),
                    target: compact(capture.get(2).unwrap().as_str()),
                    start,
                    end,
                }
            })
            .collect();
        Self {
            code,
            imports,
            classes,
            declared_types: TYPE_NAME
                .captures_iter(code)
                .map(|capture| capture.get(1).unwrap().as_str())
                .collect(),
        }
    }

    fn canonical(&self, spelling: &str, canonical: &str, at: usize) -> bool {
        let spelling = compact(spelling);
        let spelling = spelling.trim_end_matches('?');
        if spelling.strip_prefix("global::") == Some(canonical) {
            return true;
        }
        let first = spelling.split('.').next().unwrap_or(spelling);
        if self.declared_types.contains(first) {
            return false;
        }
        let visible = self
            .imports
            .iter()
            .filter(|import| import.start <= at && at <= import.end);
        let mut aliases = visible.clone().filter(|import| import.alias == Some(first));
        if let Some(alias) = aliases.next() {
            return aliases.next().is_none()
                && canonical.strip_prefix(alias.target.trim_start_matches("global::"))
                    == Some(&spelling[first.len()..]);
        }
        spelling == canonical
            || visible
                .filter(|import| import.alias.is_none())
                .any(|import| {
                    canonical
                        .strip_prefix(import.target.trim_start_matches("global::"))
                        .and_then(|tail| tail.strip_prefix('.'))
                        == Some(spelling)
                })
    }

    fn containing_class(&self, at: usize) -> Option<&Class<'a>> {
        self.classes
            .iter()
            .filter(|class| class.open <= at && at < class.close)
            .min_by_key(|class| class.close - class.open)
    }

    fn request_type(&self, spelling: &str, at: usize) -> bool {
        [
            HTTP_CONTEXT,
            "Microsoft.AspNetCore.Http.HttpRequest",
            "Microsoft.AspNetCore.Http.HttpResponse",
        ]
        .iter()
        .any(|name| self.canonical(spelling, name, at))
    }

    fn database_type(&self, spelling: &str, at: usize) -> bool {
        if self.canonical(spelling, EF, at) {
            return true;
        }
        let name = spelling.trim().trim_end_matches('?');
        if self
            .imports
            .iter()
            .any(|import| import.alias == Some(name) && import.start <= at && at <= import.end)
        {
            return false;
        }
        let mut matches = self.classes.iter().filter(|class| class.name == name);
        let Some(class) = matches.next() else {
            return false;
        };
        let caller_scope = self
            .containing_class(at)
            .and_then(|owner| enclosing_block(self.code, owner.open))
            .map(|(open, _)| open);
        let declaration_scope = enclosing_block(self.code, class.open).map(|(open, _)| open);
        matches.next().is_none()
            && declaration_scope == caller_scope
            && split_top_level(class.bases)
                .iter()
                .any(|base| self.canonical(base, EF, class.open))
    }

    fn controller(&self, class: &Class<'_>) -> bool {
        split_top_level(class.bases).iter().any(|base| {
            self.canonical(base, "Microsoft.AspNetCore.Mvc.ControllerBase", class.open)
                || self.canonical(base, "Microsoft.AspNetCore.Mvc.Controller", class.open)
        })
    }

    fn methods(&self, class: &Class<'a>) -> Vec<Method<'a>> {
        let mut result = Vec::new();
        let mut cursor = class.open + 1;
        let mut start = cursor;
        while cursor < class.close {
            match self.code.as_bytes()[cursor] {
                b';' => start = cursor + 1,
                b'{' => {
                    let Some(end) = matching_delimiter(self.code, cursor, b'{', b'}') else {
                        break;
                    };
                    cursor = end;
                    start = end + 1;
                }
                b'(' => {
                    let Some(end) = matching_delimiter(self.code, cursor, b'(', b')') else {
                        break;
                    };
                    let header = self.code[start..cursor].trim();
                    let name = NAME_AT_END.find(header).map(|value| value.as_str());
                    let body = constructor_body(self.code, end + 1);
                    if !header.contains('=') && self.code.as_bytes().get(body) == Some(&b'{') {
                        if let (Some(name), Some(close)) =
                            (name, matching_delimiter(self.code, body, b'{', b'}'))
                        {
                            result.push(Method {
                                name,
                                header,
                                parameters: &self.code[cursor + 1..end],
                                open: body,
                                close,
                            });
                            cursor = close;
                            start = close + 1;
                        }
                    } else {
                        cursor = end;
                    }
                }
                _ => {}
            }
            cursor += 1;
        }
        result
    }

    fn fields(&self, class: &Class<'a>) -> BTreeMap<&'a str, &'a str> {
        DECLARATION
            .captures_iter(&self.code[class.open + 1..class.close])
            .filter(|capture| {
                let at = class.open + 1 + capture.get(0).unwrap().start();
                enclosing_block(self.code, at).is_some_and(|(open, _)| open == class.open)
                    && !inside_parentheses(&self.code[class.open + 1..at])
            })
            .filter_map(|capture| Some((capture.get(2)?.as_str(), capture.get(1)?.as_str())))
            .collect()
    }
}

pub(super) fn analyze(state: &mut State<'_>, source: &str) {
    if !source.contains("Microsoft.AspNetCore") {
        return;
    }
    let code = CommentScanner::code_mask(source);
    let source = Source::new(&code);
    let mut reported = BTreeSet::new();
    for class in &source.classes {
        let fields = source.fields(class);
        let methods = source.methods(class);
        let controller = source.controller(class);
        let request_scoped =
            request_field_origins(state, &source, class, &fields, &methods, controller);
        if controller {
            let controller = ControllerFields {
                fields: &fields,
                request_scoped: &request_scoped,
            };
            for method in methods.iter().filter(|method| {
                method.name != class.name
                    && !contains_identifier(method.header, "static")
                    && !contains_identifier(method.header, "private")
            }) {
                background_tasks(
                    state,
                    &mut reported,
                    &source,
                    &RequestBody::new(method.parameters, method.open, method.close),
                    Some(&controller),
                );
            }
        }
    }
    request_delegate_tasks(state, &source, &mut reported);
    endpoint_tasks(state, &source, &mut reported);
}
fn background_tasks(
    state: &mut State<'_>,
    reported: &mut BTreeSet<usize>,
    source: &Source<'_>,
    request: &RequestBody<'_>,
    controller: Option<&ControllerFields<'_>>,
) {
    let body_start = request.open + 1;
    let body = &source.code[body_start..request.close];
    for capture in TASK_RUN.captures_iter(body) {
        let Some((at, lambda_body)) = discarded_task_run(source, request, controller, &capture)
        else {
            continue;
        };
        let (mut bindings, mut fields) = request_bindings(source, request, controller, at);
        let runtime_body = runtime_reads(lambda_body);
        bindings
            .retain(|name| root_read(&runtime_body, name, false) && !declares(lambda_body, name));
        fields.retain(|name| root_read(&runtime_body, name, true));
        let mut captured = bindings.union(&fields);
        let Some(first) = captured.next().filter(|_| reported.insert(at)) else {
            continue;
        };
        const PREFIX: &str = "Discarded Task.Run captures request-scoped ";
        const SUFFIX: &str = " after the request may complete.";
        let mut message = String::with_capacity(PREFIX.len() + first.len() + SUFFIX.len());
        message.push_str(PREFIX);
        message.push_str(first);
        for name in captured {
            message.push_str(", ");
            message.push_str(name);
        }
        message.push_str(SUFFIX);
        state.add(
            "aspnet-background-request-capture",
            line_at(source.code, at),
            &message,
            false,
        );
    }
}

fn discarded_task_run<'a>(
    source: &Source<'a>,
    request: &RequestBody<'_>,
    controller: Option<&ControllerFields<'_>>,
    capture: &regex::Captures<'_>,
) -> Option<(usize, &'a str)> {
    let body_start = request.open + 1;
    let call = capture.get(0)?;
    let at = body_start + call.start();
    let before = &source.code[body_start..at];
    let task_type = &capture[1];
    let shadowed = |name| {
        request.parameters.contains_key(name)
            || controller.is_some_and(|controller| controller.fields.contains_key(name))
            || declares(before, name)
    };
    if !source.canonical(task_type, "System.Threading.Tasks.Task", at) || shadowed(task_type) {
        return None;
    }
    let prefix_start = before.rfind([';', '{', '}']).map_or(0, |offset| offset + 1);
    match before[prefix_start..].trim() {
        "" => {}
        prefix if prefix.strip_prefix('_').map(str::trim_start) == Some("=") && !shadowed("_") => {}
        _ => return None,
    }
    let body = discarded_task_body(source.code, body_start + call.end() - 1, request.close)?;
    Some((at, body))
}

// Match only a terminated stand-alone call with a zero-argument lambda.
fn discarded_task_body(code: &str, call_open: usize, request_close: usize) -> Option<&str> {
    let call_close = matching_delimiter(code, call_open, b'(', b')')?;
    if call_close >= request_close
        || code.as_bytes().get(skip_space(code, call_close + 1)) != Some(&b';')
    {
        return None;
    }
    let arguments = &code[call_open + 1..call_close];
    let lambda_start = skip_space(arguments, NO_ARGUMENT_LAMBDA.find(arguments)?.end());
    if arguments.as_bytes().get(lambda_start) == Some(&b'{') {
        let end = matching_delimiter(arguments, lambda_start, b'{', b'}')?;
        Some(&arguments[lambda_start + 1..end])
    } else {
        Some(
            split_top_level(&arguments[lambda_start..])
                .first()
                .copied()
                .unwrap_or(""),
        )
    }
}

fn request_bindings<'a>(
    source: &'a Source<'_>,
    request: &RequestBody<'a>,
    controller: Option<&ControllerFields<'a>>,
    at: usize,
) -> (BTreeSet<&'a str>, BTreeSet<&'a str>) {
    let before = &source.code[request.open + 1..at];
    let unshadowed = |name: &str| !request.parameters.contains_key(name) && !declares(before, name);
    let mut field_bindings = BTreeSet::new();
    let mut accessors = BTreeSet::new();
    if let Some(controller) = controller {
        field_bindings.extend(controller.request_scoped.iter().copied());
        field_bindings.extend(
            CONTROLLER_PROPERTIES
                .into_iter()
                .filter(|name| !controller.fields.contains_key(name)),
        );
        accessors.extend(controller.fields.iter().filter_map(|(&name, &ty)| {
            (source.canonical(ty, HTTP_ACCESSOR, request.open) && unshadowed(name)).then_some(name)
        }));
    }
    // A parameter or local can hide a bare name without hiding this.name.
    let mut bindings: BTreeSet<_> = field_bindings
        .iter()
        .copied()
        .filter(|&name| unshadowed(name))
        .collect();
    for (&name, ty) in &request.parameters {
        if source.canonical(ty, HTTP_ACCESSOR, request.open) {
            accessors.insert(name);
        }
        if source.request_type(ty, request.open)
            || source.database_type(ty, request.open)
                && from_services(source, request.parameter_source, name, request.open)
        {
            bindings.insert(name);
        }
    }
    request_aliases(
        source,
        request.open,
        at,
        &mut bindings,
        &field_bindings,
        &accessors,
    );
    bindings.retain(|name| !reassigned(before, name));
    field_bindings.retain(|name| !reassigned(before, name));
    (bindings, field_bindings)
}

fn request_aliases<'a>(
    source: &'a Source<'_>,
    open: usize,
    at: usize,
    bindings: &mut BTreeSet<&'a str>,
    fields: &BTreeSet<&str>,
    accessors: &BTreeSet<&str>,
) {
    for capture in LOCAL_ALIAS.captures_iter(&source.code[open + 1..at]) {
        let declaration = open + 1 + capture.get(0).unwrap().start();
        if !enclosing_block(source.code, declaration)
            .is_some_and(|(open, close)| open <= at && at < close)
        {
            continue;
        }
        let name = capture.get(2).unwrap().as_str();
        let root = &capture[4];
        let member = capture.get(5).map(|value| value.as_str());
        let origin = if member == Some("HttpContext") {
            accessors.contains(root)
        } else if capture.get(3).is_some() {
            fields.contains(root)
        } else {
            bindings.contains(root)
        };
        if origin
            && (capture[1].trim() == "var"
                || source.request_type(&capture[1], declaration)
                || source.database_type(&capture[1], declaration))
        {
            bindings.insert(name);
        } else {
            bindings.remove(name);
        }
    }
}
fn from_services(source: &Source<'_>, raw: &str, name: &str, at: usize) -> bool {
    split_top_level(raw).iter().any(|parameter| {
        parameters(parameter).contains_key(name)
            && ATTRIBUTE.captures_iter(parameter).any(|capture| {
                source.canonical(&capture[1], "Microsoft.AspNetCore.Mvc.FromServices", at)
                    || source.canonical(
                        &capture[1],
                        "Microsoft.AspNetCore.Mvc.FromServicesAttribute",
                        at,
                    )
            })
    })
}

fn parameters(raw: &str) -> BTreeMap<&str, &str> {
    split_top_level(raw)
        .into_iter()
        .filter_map(|parameter| {
            let mut rest = parameter.trim();
            while rest.starts_with('[') {
                let end = matching_delimiter(rest, 0, b'[', b']')?;
                rest = rest[end + 1..].trim_start();
            }
            let capture = PARAMETER.captures(rest)?;
            Some((capture.get(2)?.as_str(), capture.get(1)?.as_str()))
        })
        .collect()
}

fn root_read(code: &str, name: &str, explicit_this: bool) -> bool {
    code.match_indices(name).any(|(at, _)| {
        let before = &code[..at];
        let after = &code[at + name.len()..];
        if code.as_bytes()[..at]
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            || after
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            return false;
        }
        if after.trim_start().starts_with('=') && !after.trim_start().starts_with("==") {
            return false;
        }
        if explicit_this {
            before.trim_end().strip_suffix('.').is_some_and(|before| {
                let before = before.trim_end();
                before.strip_suffix("this").is_some_and(|prefix| {
                    !prefix
                        .as_bytes()
                        .last()
                        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                })
            })
        } else {
            unqualified(before)
        }
    })
}

fn unqualified(prefix: &str) -> bool {
    let prefix = prefix.trim_end();
    !prefix.ends_with('.') && !prefix.ends_with("::")
}

fn runtime_reads(code: &str) -> Cow<'_, str> {
    let operands = LANGUAGE_OPERAND.find_iter(code).filter_map(|operand| {
        let prefix = code[..operand.start()].trim_end();
        if prefix.ends_with(['.', ':', '@']) {
            return None;
        }
        let close = matching_delimiter(code, operand.end() - 1, b'(', b')')?;
        Some(operand.start()..close + 1)
    });
    let declarations = DECLARATION.captures_iter(code).filter_map(|declaration| {
        let name = declaration.get(2).unwrap();
        // Pattern tests and switch expressions read the input rather than naming a type.
        let reads_input =
            matches!(name.as_str(), "is" | "switch") && !code[..name.start()].ends_with('@');
        (!reads_input).then(|| declaration.get(1).unwrap().range())
    });
    let generics = GENERIC_OPEN
        .find_iter(code)
        .filter_map(|generic| generic_argument_range(code, generic.end() - 1));
    let mut ranges = operands.chain(declarations).chain(generics).peekable();
    if ranges.peek().is_none() {
        return Cow::Borrowed(code);
    }
    let mut masked = code.as_bytes().to_vec();
    for range in ranges {
        for byte in &mut masked[range] {
            if !matches!(*byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
    }
    // Complete token and delimiter ranges leave all other UTF-8 bytes intact.
    Cow::Owned(String::from_utf8(masked).expect("C# runtime mask preserves UTF-8"))
}

fn generic_argument_range(code: &str, open: usize) -> Option<std::ops::Range<usize>> {
    let close = matching_delimiter(code, open, b'<', b'>')?;
    let tail = code[close + 1..].trim_start().as_bytes();
    let arguments = &code[open + 1..close];
    (matches!(
        tail.first(),
        Some(b'(' | b'.' | b'A'..=b'Z' | b'a'..=b'z' | b'_')
    ) && arguments.chars().all(|character| {
        character.is_alphanumeric() || character.is_whitespace() || "_.:,<>?[]@".contains(character)
    }))
    .then_some(open..close + 1)
}

static LANGUAGE_OPERAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:nameof|typeof|sizeof|default)\s*\(")
        .expect("C# language operand regex must compile")
});
static GENERIC_OPEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z_]\w*\s*<").expect("C# generic opening regex must compile")
});

fn declares(code: &str, name: &str) -> bool {
    DECLARATION.captures_iter(code).any(|capture| {
        &capture[2] == name
            && !matches!(&capture[1], "return" | "throw" | "await" | "new" | "yield")
    }) || LAMBDA_PARAMETER.captures_iter(code).any(|capture| {
        capture
            .get(1)
            .or_else(|| capture.get(2))
            .is_some_and(|parameter| contains_identifier(parameter.as_str(), name))
    })
}

fn reassigned(code: &str, name: &str) -> bool {
    REASSIGNMENT
        .captures_iter(code)
        .any(|capture| &capture[1] == name)
}

fn inside_parentheses(code: &str) -> bool {
    let mut depth = 0usize;
    for byte in code.bytes() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth != 0
}

fn compact(value: &str) -> Cow<'_, str> {
    if value.chars().any(char::is_whitespace) {
        Cow::Owned(
            value
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect(),
        )
    } else {
        Cow::Borrowed(value)
    }
}

fn enclosing_block(code: &str, at: usize) -> Option<(usize, usize)> {
    let mut stack = Vec::new();
    for (offset, byte) in code.bytes().enumerate().take(at) {
        match byte {
            b'{' => stack.push(offset),
            b'}' => {
                stack.pop();
            }
            _ => {}
        }
    }
    let open = stack.pop()?;
    Some((open, matching_delimiter(code, open, b'{', b'}')?))
}

fn skip_space(code: &str, at: usize) -> usize {
    at + code[at..].len() - code[at..].trim_start().len()
}

fn line_at(code: &str, at: usize) -> usize {
    code[..at].bytes().filter(|byte| *byte == b'\n').count()
}

static CLASS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bclass\s+@?([A-Za-z_]\w*)\s*(?::\s*([^{};]+))?\s*\{").unwrap());
static TYPE_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:class|struct|interface|enum|record(?:\s+class|\s+struct)?)\s+@?([A-Za-z_]\w*)",
    )
    .unwrap()
});
static USING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"\b(?:global\s+)?using\s+(?:@?([A-Za-z_]\w*)\s*=\s*)?((?:global::)?[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*;"
).unwrap()
});
static NAME_AT_END: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z_]\w*$").unwrap());
static DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"\b((?:global::)?[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*\??)\s+@?([A-Za-z_]\w*)\s*(?:[;=,{)]|=>)"
).unwrap()
});
static PARAMETER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^(?:this\s+|ref\s+|in\s+|out\s+)?((?:global::)?[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*\??)\s+@?([A-Za-z_]\w*)\s*(?:=[^;]+)?$"
).unwrap()
});
static TASK_RUN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b((?:global::)?[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*\.\s*Run\s*\(").unwrap()
});
static NO_ARGUMENT_LAMBDA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:async\s+)?\(\s*\)\s*=>").unwrap());
static LOCAL_ALIAS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"\b((?:global::)?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\??)\s+([A-Za-z_]\w*)\s*=\s*(?:(this\s*\.)\s*)?([A-Za-z_]\w*)(?:\s*\.\s*(Request|Response|HttpContext))?\s*!?\s*;"
).unwrap()
});
static LAMBDA_PARAMETER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\(([^(){};]*)\)|\b([A-Za-z_]\w*))\s*=>").unwrap());
static ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[\s*((?:global::)?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)").unwrap());
static REASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[;{}])\s*(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*=[^=]").unwrap());

fn constructor_body(code: &str, at: usize) -> usize {
    let mut cursor = skip_space(code, at);
    if code.as_bytes().get(cursor) != Some(&b':') {
        return cursor;
    }
    while cursor < code.len() {
        match code.as_bytes()[cursor] {
            b'(' => {
                let Some(close) = matching_delimiter(code, cursor, b'(', b')') else {
                    return cursor;
                };
                cursor = close;
            }
            b'{' | b';' => return cursor,
            _ => {}
        }
        cursor += 1;
    }
    cursor
}

#[cfg(test)]
mod tests;
