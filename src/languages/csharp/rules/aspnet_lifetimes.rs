use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use super::{CommentScanner, State, contains_identifier};
use crate::trivial_wrappers::{matching_delimiter, split_top_level};

const HTTP_CONTEXT: &str = "Microsoft.AspNetCore.Http.HttpContext";
const HTTP_ACCESSOR: &str = "Microsoft.AspNetCore.Http.IHttpContextAccessor";
const EF: &str = "Microsoft.EntityFrameworkCore.DbContext";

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
        let owner = self
            .classes
            .iter()
            .filter(|owner| owner.open <= at && at < owner.close)
            .min_by_key(|owner| owner.close - owner.open);
        let caller_scope = owner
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
        cached_contexts(state, &source, class, &fields, &methods);
        if source.controller(class) {
            let injected = injected_fields(&source, class, &fields, &methods);
            for method in methods.iter().filter(|method| {
                method.name != class.name
                    && !contains_identifier(method.header, "static")
                    && !contains_identifier(method.header, "private")
            }) {
                background_tasks(
                    state,
                    &mut reported,
                    &source,
                    method,
                    &fields,
                    &injected,
                    true,
                );
            }
        }
    }
    request_delegate_tasks(state, &source, &mut reported);
    endpoint_tasks(state, &source, &mut reported);
}

fn cached_contexts(
    state: &mut State<'_>,
    source: &Source<'_>,
    class: &Class<'_>,
    fields: &BTreeMap<&str, &str>,
    methods: &[Method<'_>],
) {
    for constructor in methods.iter().filter(|method| method.name == class.name) {
        let parameters = parameters(constructor.parameters);
        for capture in
            FIELD_ASSIGNMENT.captures_iter(&source.code[constructor.open + 1..constructor.close])
        {
            let field = &capture[2];
            let accessor = &capture[3];
            if !fields
                .get(field)
                .is_some_and(|ty| source.canonical(ty, HTTP_CONTEXT, class.open))
                || !parameters
                    .get(accessor)
                    .is_some_and(|ty| source.canonical(ty, HTTP_ACCESSOR, constructor.open))
            {
                continue;
            }
            let at = constructor.open + 1 + capture.get(0).unwrap().start();
            let before = &source.code[constructor.open + 1..at];
            let through_assignment = &source.code
                [constructor.open + 1..constructor.open + 1 + capture.get(0).unwrap().end()];
            if before.trim_end().ends_with('.')
                || before.trim_end().ends_with("::")
                || capture.get(1).is_none()
                    && (parameters.contains_key(field) || declares(through_assignment, field))
                || declares(before, accessor)
            {
                continue;
            }
            state.add("aspnet-cached-http-context", line_at(source.code, at),
                &format!("Constructor caches {accessor}.HttpContext in field {field}; retain IHttpContextAccessor and read HttpContext only during the request."), false);
        }
    }
}

fn injected_fields<'a>(
    source: &Source<'_>,
    class: &Class<'_>,
    fields: &BTreeMap<&'a str, &str>,
    methods: &[Method<'_>],
) -> BTreeSet<&'a str> {
    let mut injected = BTreeSet::new();
    for method in methods {
        let parameters = parameters(method.parameters);
        let body = &source.code[method.open + 1..method.close];
        for capture in SIMPLE_ASSIGNMENT.captures_iter(body) {
            let (Some(assignment), Some((&field, ty))) =
                (capture.get(0), fields.get_key_value(&capture[2]))
            else {
                continue;
            };
            let root = &capture[3];
            let before = &body[..assignment.start()];
            let through_assignment = &body[..assignment.end()];
            let request = source.request_type(ty, class.open)
                && (parameters
                    .get(root)
                    .is_some_and(|ty| source.request_type(ty, method.open))
                    || matches!(root, "HttpContext" | "Request" | "Response")
                        && !parameters.contains_key(root)
                        && !fields.contains_key(root));
            let database = method.name == class.name
                && source.database_type(ty, class.open)
                && parameters
                    .get(root)
                    .is_some_and(|ty| source.database_type(ty, method.open));
            if (request || database)
                && !before.trim_end().ends_with('.')
                && !before.trim_end().ends_with("::")
                && !declares(before, root)
                && (capture.get(1).is_some()
                    || !parameters.contains_key(field) && !declares(through_assignment, field))
            {
                injected.insert(field);
            }
        }
        for capture in FIELD_ASSIGNMENT.captures_iter(body) {
            let (Some(assignment), Some((&field, ty))) =
                (capture.get(0), fields.get_key_value(&capture[2]))
            else {
                continue;
            };
            let through_assignment = &body[..assignment.end()];
            let before = &body[..assignment.start()];
            if source.canonical(ty, HTTP_CONTEXT, class.open)
                && parameters
                    .get(&capture[3])
                    .is_some_and(|ty| source.canonical(ty, HTTP_ACCESSOR, method.open))
                && !before.trim_end().ends_with('.')
                && !before.trim_end().ends_with("::")
                && !declares(before, &capture[3])
                && (capture.get(1).is_some()
                    || !parameters.contains_key(field) && !declares(through_assignment, field))
            {
                injected.insert(field);
            }
        }
    }
    injected
}

fn background_tasks(
    state: &mut State<'_>,
    reported: &mut BTreeSet<usize>,
    source: &Source<'_>,
    method: &Method<'_>,
    fields: &BTreeMap<&str, &str>,
    injected: &BTreeSet<&str>,
    controller: bool,
) {
    let body = &source.code[method.open + 1..method.close];
    let parameters = parameters(method.parameters);
    for capture in TASK_RUN.captures_iter(body) {
        let at = method.open + 1 + capture.get(0).unwrap().start();
        let task_type = capture.get(1).unwrap().as_str();
        if !source.canonical(task_type, "System.Threading.Tasks.Task", at)
            || parameters.contains_key(task_type)
            || fields.contains_key(task_type)
            || declares(&source.code[method.open + 1..at], task_type)
        {
            continue;
        }
        let call_open = method.open + 1 + capture.get(0).unwrap().end() - 1;
        let Some(call_close) = matching_delimiter(source.code, call_open, b'(', b')') else {
            continue;
        };
        if call_close >= method.close
            || source
                .code
                .as_bytes()
                .get(skip_space(source.code, call_close + 1))
                != Some(&b';')
        {
            continue;
        }
        let prefix_start = source.code[method.open + 1..at]
            .rfind([';', '{', '}'])
            .map_or(method.open + 1, |offset| method.open + 2 + offset);
        let prefix = source.code[prefix_start..at].trim();
        if !prefix.is_empty() && prefix != "_ =" && compact(prefix) != "_=" {
            continue;
        }
        if !prefix.is_empty()
            && (parameters.contains_key("_")
                || fields.contains_key("_")
                || declares(&source.code[method.open + 1..at], "_"))
        {
            continue;
        }
        let arguments = &source.code[call_open + 1..call_close];
        let Some(lambda) = NO_ARGUMENT_LAMBDA.find(arguments) else {
            continue;
        };
        let lambda_start = skip_space(arguments, lambda.end());
        let lambda_body = if arguments.as_bytes().get(lambda_start) == Some(&b'{') {
            let Some(end) = matching_delimiter(arguments, lambda_start, b'{', b'}') else {
                continue;
            };
            &arguments[lambda_start + 1..end]
        } else {
            split_top_level(&arguments[lambda_start..])
                .first()
                .copied()
                .unwrap_or("")
        };
        let (bindings, field_bindings) = request_bindings(
            source,
            method,
            fields,
            &parameters,
            injected,
            at,
            controller,
        );
        let runtime_body = runtime_reads(lambda_body);
        let captures = bindings
            .iter()
            .copied()
            .filter(|name| !declares(lambda_body, name) && root_read(&runtime_body, name, false))
            .chain(
                field_bindings
                    .iter()
                    .copied()
                    .filter(|name| root_read(&runtime_body, name, true)),
            )
            .collect::<BTreeSet<_>>();
        if !captures.is_empty() && reported.insert(at) {
            state.add(
                "aspnet-background-request-capture",
                line_at(source.code, at),
                &format!(
                    "Discarded Task.Run captures request-scoped {} after the request may complete.",
                    captures.into_iter().collect::<Vec<_>>().join(", ")
                ),
                false,
            );
        }
    }
}

fn request_bindings<'a>(
    source: &'a Source<'_>,
    method: &Method<'_>,
    fields: &BTreeMap<&'a str, &str>,
    parameters: &BTreeMap<&'a str, &str>,
    injected: &BTreeSet<&str>,
    at: usize,
    controller: bool,
) -> (BTreeSet<&'a str>, BTreeSet<&'a str>) {
    let before = &source.code[method.open + 1..at];
    let mut bindings = BTreeSet::new();
    let mut field_bindings = BTreeSet::new();
    let mut accessors = BTreeSet::new();
    for (&name, ty) in fields {
        if source.canonical(ty, HTTP_ACCESSOR, method.open)
            && !parameters.contains_key(name)
            && !declares(before, name)
        {
            accessors.insert(name);
        }
        if injected.contains(name) {
            field_bindings.insert(name);
            if !parameters.contains_key(name) && !declares(before, name) {
                bindings.insert(name);
            }
        }
    }
    for (&name, ty) in parameters {
        if source.canonical(ty, HTTP_ACCESSOR, method.open) {
            accessors.insert(name);
        }
        if source.request_type(ty, method.open)
            || source.database_type(ty, method.open)
                && from_services(source, method.parameters, name, method.open)
        {
            bindings.insert(name);
        }
    }
    if controller {
        for name in ["HttpContext", "Request", "Response"] {
            if !fields.contains_key(name) {
                field_bindings.insert(name);
                if !parameters.contains_key(name) && !declares(before, name) {
                    bindings.insert(name);
                }
            }
        }
    }
    request_aliases(
        source,
        method,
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
    method: &Method<'_>,
    at: usize,
    bindings: &mut BTreeSet<&'a str>,
    fields: &BTreeSet<&str>,
    accessors: &BTreeSet<&str>,
) {
    for capture in LOCAL_ALIAS.captures_iter(&source.code[method.open + 1..at]) {
        let declaration = method.open + 1 + capture.get(0).unwrap().start();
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

fn request_delegate_tasks(
    state: &mut State<'_>,
    source: &Source<'_>,
    reported: &mut BTreeSet<usize>,
) {
    for capture in REQUEST_DELEGATE.captures_iter(source.code) {
        let at = capture.get(0).unwrap().start();
        if !source.canonical(&capture[1], "Microsoft.AspNetCore.Http.RequestDelegate", at) {
            continue;
        }
        let open = capture.get(0).unwrap().end() - 1;
        let Some(close) = matching_delimiter(source.code, open, b'{', b'}') else {
            continue;
        };
        let name = capture.get(2).unwrap().as_str();
        let parameter = format!("global::{HTTP_CONTEXT} {name}");
        background_tasks(
            state,
            reported,
            source,
            &Method {
                name: "",
                header: "",
                parameters: &parameter,
                open,
                close,
            },
            &BTreeMap::new(),
            &BTreeSet::new(),
            false,
        );
    }
}

fn endpoint_tasks(state: &mut State<'_>, source: &Source<'_>, reported: &mut BTreeSet<usize>) {
    let mut mapped = BTreeSet::new();
    for capture in ENDPOINT.captures_iter(source.code) {
        let at = capture.get(0).unwrap().start();
        let receiver = &capture[1];
        let before = source.code[..at].trim_end();
        if before.ends_with('.')
            || before.ends_with("::")
            || !endpoint_receiver(source, receiver, at)
        {
            continue;
        }
        let call_open = capture.get(0).unwrap().end() - 1;
        let Some(call_close) = matching_delimiter(source.code, call_open, b'(', b')') else {
            continue;
        };
        let arguments = split_top_level(&source.code[call_open + 1..call_close]);
        let Some(handler) = arguments.last() else {
            continue;
        };
        if let Some(lambda) = ENDPOINT_LAMBDA.captures(handler) {
            let parameter_source = lambda.get(1).unwrap().as_str();
            if !parameters(parameter_source)
                .values()
                .any(|ty| source.request_type(ty, at))
            {
                continue;
            }
            let Some(relative_open) = handler.find('{') else {
                continue;
            };
            let open = handler.as_ptr() as usize - source.code.as_ptr() as usize + relative_open;
            let Some(close) = matching_delimiter(source.code, open, b'{', b'}') else {
                continue;
            };
            background_tasks(
                state,
                reported,
                source,
                &Method {
                    name: "",
                    header: "",
                    parameters: parameter_source,
                    open,
                    close,
                },
                &BTreeMap::new(),
                &BTreeSet::new(),
                false,
            );
            continue;
        }
        if NAME_AT_END
            .find(handler.trim())
            .is_none_or(|name| name.as_str() != handler.trim())
        {
            continue;
        }
        let owner = source
            .classes
            .iter()
            .filter(|class| class.open < at && at < class.close)
            .min_by_key(|class| class.close - class.open);
        let Some(class) = owner.filter(|class| !source.controller(class)) else {
            continue;
        };
        let methods = source.methods(class);
        let mut candidates = methods
            .iter()
            .filter(|method| method.name == handler.trim());
        let Some(method) = candidates.next() else {
            continue;
        };
        if candidates.next().is_none() && mapped.insert(method.open) {
            background_tasks(
                state,
                reported,
                source,
                method,
                &BTreeMap::new(),
                &BTreeSet::new(),
                false,
            );
        }
    }
}

fn endpoint_receiver(source: &Source<'_>, name: &str, at: usize) -> bool {
    let canonical_receiver = |ty: &str| {
        [
            "Microsoft.AspNetCore.Builder.WebApplication",
            "Microsoft.AspNetCore.Routing.IEndpointRouteBuilder",
        ]
        .iter()
        .any(|canonical| source.canonical(ty, canonical, at))
    };
    for class in source
        .classes
        .iter()
        .filter(|class| class.open < at && at < class.close)
    {
        for method in source
            .methods(class)
            .iter()
            .filter(|method| method.open < at && at < method.close)
        {
            if let Some(ty) = parameters(method.parameters).get(name) {
                return canonical_receiver(ty)
                    && !declares(&source.code[method.open + 1..at], name)
                    && !reassigned(&source.code[method.open + 1..at], name);
            }
        }
    }
    let before = &source.code[..at];
    let declaration = DECLARATION
        .captures_iter(before)
        .filter(|capture| {
            let offset = capture.get(0).unwrap().start();
            &capture[2] == name
                && enclosing_block(source.code, offset).is_none_or(|(_, close)| at < close)
                && !inside_parentheses(&source.code[..offset])
        })
        .last();
    let Some(declaration) = declaration else {
        return false;
    };
    let Some(declaration_match) = declaration.get(0) else {
        return false;
    };
    if reassigned(&source.code[declaration_match.end()..at], name) {
        return false;
    }
    if canonical_receiver(&declaration[1]) {
        return true;
    }
    if &declaration[1] != "var" {
        return false;
    }
    let Some(app) = BUILT_APP
        .captures_iter(before)
        .filter(|capture| &capture[1] == name)
        .last()
    else {
        return false;
    };
    BUILDER.captures_iter(before).any(|capture| {
        let offset = capture.get(0).unwrap().start();
        capture[1] == app[2]
            && enclosing_block(source.code, offset).is_none_or(|(_, close)| at < close)
            && !reassigned(&source.code[capture.get(0).unwrap().end()..at], &capture[1])
            && source.canonical(
                &capture[2],
                "Microsoft.AspNetCore.Builder.WebApplication",
                at,
            )
    })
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
        let before = code[..at].trim_end();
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
            before.strip_suffix('.').is_some_and(|before| {
                let before = before.trim_end();
                before.strip_suffix("this").is_some_and(|prefix| {
                    !prefix
                        .as_bytes()
                        .last()
                        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                })
            })
        } else {
            !before.ends_with('.') && !before.ends_with("::")
        }
    })
}

fn runtime_reads(code: &str) -> Cow<'_, str> {
    let mut masked = None::<Vec<u8>>;
    let mut mask = |range: std::ops::Range<usize>| {
        let bytes = masked.get_or_insert_with(|| code.as_bytes().to_vec());
        for byte in &mut bytes[range] {
            if !matches!(*byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
    };
    for operand in LANGUAGE_OPERAND.find_iter(code) {
        if code[..operand.start()]
            .trim_end()
            .ends_with(['.', ':', '@'])
        {
            continue;
        }
        let open = operand.end() - 1;
        if let Some(close) = matching_delimiter(code, open, b'(', b')') {
            mask(operand.start()..close + 1);
        }
    }
    for declaration in DECLARATION.captures_iter(code) {
        if declaration.get(2).is_some_and(|name| {
            matches!(name.as_str(), "is" | "switch") && !code[..name.start()].ends_with('@')
        }) {
            continue;
        }
        if let Some(ty) = declaration.get(1) {
            mask(ty.range());
        }
    }
    for generic in GENERIC_OPEN.find_iter(code) {
        let open = generic.end() - 1;
        let Some(close) = matching_delimiter(code, open, b'<', b'>') else {
            continue;
        };
        let arguments = &code[open + 1..close];
        let tail = code[close + 1..].trim_start();
        if arguments.chars().all(|character| {
            character.is_alphanumeric()
                || character.is_whitespace()
                || matches!(
                    character,
                    '_' | '.' | ':' | ',' | '<' | '>' | '?' | '[' | ']' | '@'
                )
        }) && tail.chars().next().is_some_and(|character| {
            character == '('
                || character == '.'
                || character.is_ascii_alphabetic()
                || character == '_'
        }) {
            mask(open..close + 1);
        }
    }
    match masked {
        // Only complete token/delimiter ranges are replaced with ASCII spaces;
        // bytes outside those UTF-8 boundaries, including newlines, are preserved.
        Some(bytes) => {
            Cow::Owned(String::from_utf8(bytes).expect("C# runtime mask preserves UTF-8"))
        }
        None => Cow::Borrowed(code),
    }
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
static FIELD_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(this\s*\.)\s*)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\.\s*HttpContext\s*!?\s*;",
    )
    .unwrap()
});
static SIMPLE_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(this\s*\.)\s*)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;").unwrap()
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
static REQUEST_DELEGATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"\b((?:global::)?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s+[A-Za-z_]\w*\s*=\s*(?:async\s+)?\(?\s*([A-Za-z_]\w*)\s*\)?\s*=>\s*\{"
).unwrap()
});
static ENDPOINT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*Map(?:Get|Post|Put|Delete|Patch|Methods|Fallback)\s*\(")
        .unwrap()
});
static ENDPOINT_LAMBDA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:async\s+)?\(([^()]*)\)\s*=>\s*\{").unwrap());
static BUILT_APP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bvar\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\.\s*Build\s*\(\s*\)\s*;").unwrap()
});
static BUILDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"\bvar\s+([A-Za-z_]\w*)\s*=\s*((?:global::)?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*CreateBuilder\s*\("
).unwrap()
});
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
mod tests {
    use crate::config::Config;
    use crate::findings::Finding;
    use crate::languages::csharp::rules::analyze;
    use std::collections::BTreeMap;

    fn findings(source: &str, rule: &str) -> Vec<Finding> {
        let sources = BTreeMap::from([("Controllers/Work.cs".to_owned(), source.to_owned())]);
        analyze(
            &sources,
            &Config::defaults(std::env::temp_dir().join("cb-aspnet-lifetimes")),
        )
        .into_iter()
        .filter(|finding| finding.code == rule)
        .collect()
    }

    #[test]
    fn local_database_types_do_not_cross_namespace_or_alias_boundaries() {
        for type_binding in ["using Store = Other.PlainStore;", "using Other;"] {
            let source = format!(
                "using Microsoft.AspNetCore.Mvc; using Microsoft.EntityFrameworkCore; using System.Threading.Tasks; namespace Storage {{ class Store : DbContext {{}} }} namespace Other {{ class PlainStore {{}} }} namespace Web {{ {type_binding} class Work : ControllerBase {{ public void Start([FromServices] Store database) {{ Task.Run(() => Use(database)); }} }} }}"
            );
            assert!(
                findings(&source, "aspnet-background-request-capture").is_empty(),
                "{type_binding}"
            );
        }
        let source = "using Microsoft.AspNetCore.Mvc; using Microsoft.EntityFrameworkCore; using System.Threading.Tasks; namespace Web { class Store : DbContext {} class Work : ControllerBase { public void Start([FromServices] Store database) { Task.Run(() => Use(database)); } } }";
        assert_eq!(
            findings(source, "aspnet-background-request-capture").len(),
            1
        );
    }

    #[test]
    fn excludes_compile_time_operands_and_type_declarations_from_request_reads() {
        for body in [
            "Use(nameof(HttpContext.Request));",
            "Use(typeof(HttpContext));",
            "Use(default(HttpContext));",
            "HttpContext local = null; Use(local);",
            "HttpContext local = null; Use(local is {});",
            "HttpContext @is = null; Use(@is is {});",
            "HttpContext @switch = null; Use(@switch is {});",
            "System.Action<HttpContext> callback = _ => {}; Use(callback);",
            "Use<System.Collections.Generic.Dictionary<string, HttpContext>>();",
        ] {
            let source = format!(
                "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work : ControllerBase {{ public void Start() {{ _ = Task.Run(() => {{ {body} }}); }} }}"
            );
            assert!(
                findings(&source, "aspnet-background-request-capture").is_empty(),
                "{body}"
            );
        }
        for body in [
            "Use(nameof(HttpContext)); Use(HttpContext.Request.Path);",
            "helper.nameof(HttpContext);",
        ] {
            let source = format!(
                "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class Work : ControllerBase {{ public void Start() {{ _ = Task.Run(() => {{ {body} }}); }} }}"
            );
            assert_eq!(
                findings(&source, "aspnet-background-request-capture").len(),
                1,
                "{body}"
            );
        }
    }

    #[test]
    fn retains_runtime_request_reads_in_property_patterns() {
        for expression in [
            "context is {}",
            "context is { Request: {} }",
            "context is not {}",
            "context switch { {} => true, _ => false }",
            "captured is { Request: { Path: var path } }",
        ] {
            let source = format!(
                "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work : ControllerBase {{ public void Start(HttpContext context) {{ var captured = context; Task.Run(() => Use({expression})); }} }}"
            );
            let actual = findings(&source, "aspnet-background-request-capture");
            assert_eq!(actual.len(), 1, "{expression}");
            assert_eq!(actual[0].path, "Controllers/Work.cs");
            assert_eq!(actual[0].line, 1);
            assert_eq!(actual[0].confidence, "medium");
            let root = if expression.starts_with("captured") {
                "captured"
            } else {
                "context"
            };
            assert!(actual[0].message.contains(root));
        }
    }

    #[test]
    fn groups_canonical_controller_request_and_injected_database_captures() {
        let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using System.Threading.Tasks;
class Store : DbContext {}
class Work : ControllerBase {
    private readonly Store _db;
    public Work(Store db) { _db = db; }
    public void Start([FromServices] Store actionDb, HttpResponse response) {
        var context = HttpContext;
        _ = Task.Run(
            async () => {
                Log(context.Request.Path);
                Log(Request.Path);
                await response.WriteAsync("queued");
                await _db.SaveChangesAsync();
                await actionDb.SaveChangesAsync();
            });
        Task.Run(() => Log(this.HttpContext.TraceIdentifier));
    }
}"#;
        let actual = findings(source, "aspnet-background-request-capture");
        assert_eq!(actual.len(), 2);
        assert_eq!(actual[0].path, "Controllers/Work.cs");
        assert_eq!(actual[0].line, 11);
        assert_eq!(actual[0].end_line, 11);
        assert_eq!(actual[0].confidence, "medium");
        assert!(
            actual[0]
                .message
                .contains("Request, _db, actionDb, context, response")
        );
        assert_eq!(actual[1].line, 19);
    }

    #[test]
    fn recognizes_canonical_aliases_and_qualified_request_delegate_ownership() {
        let source = r#"using Mvc = Microsoft.AspNetCore.Mvc;
using Context = global::Microsoft.AspNetCore.Http.HttpContext;
using WorkTask = System.Threading.Tasks.Task;
class Work : Mvc.Controller {
    public void Start(Context context) {
        WorkTask.Run(() => Log(context.Request.Path));
    }
}
global::Microsoft.AspNetCore.Http.RequestDelegate handler = context => {
    global::System.Threading.Tasks.Task.Run(() => Log(context.TraceIdentifier));
};
"#;
        assert_eq!(
            findings(source, "aspnet-background-request-capture")
                .iter()
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![6, 10]
        );
    }

    #[test]
    fn recognizes_explicit_minimal_api_handler_ownership() {
        let source = r#"using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/", (HttpContext context) => {
    _ = Task.Run(() => Log(context.Request.Path));
});
void Unregistered(HttpContext context) {
    Task.Run(() => Log(context.Request.Path));
}
"#;
        let actual = findings(source, "aspnet-background-request-capture");
        assert_eq!(actual.len(), 1);
        assert_eq!(actual[0].line, 7);
    }

    #[test]
    fn excludes_awaited_returned_stored_joined_copied_and_separately_scoped_work() {
        let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using System.Threading.Tasks;
class Work : ControllerBase {
    private readonly DbContext _db;
    public Work(DbContext db) { _db = db; }
    public async Task Start(HttpContext context, IServiceScopeFactory factory) {
        var path = Request.Path.ToString();
        Task.Run(() => Log(path));
        await Task.Run(() => Log(context.Request.Path));
        var pending = Task.Run(() => Log(context.Request.Path));
        await pending;
        Task.Run(() => Log(context.Request.Path)).Wait();
        Task.Run(() => Log(context.Request.Path)).GetAwaiter().GetResult();
        Task.Run(async () => {
            using var scope = factory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<DbContext>();
            await db.SaveChangesAsync();
        });
        Task.Run(async () => {
            using var db = await dbFactory.CreateDbContextAsync();
            await db.SaveChangesAsync();
        });
        return Task.Run(() => Log(context.Request.Path));
    }
}"#;
        assert!(findings(source, "aspnet-background-request-capture").is_empty());
    }

    #[test]
    fn requires_canonical_types_and_framework_ownership() {
        for source in [
            "using System.Threading.Tasks; class HttpContext {} class Controller {} class Work : Controller { public void Start(HttpContext context) { Task.Run(() => Use(context)); } }",
            "using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work { public void Start(HttpContext context) { Task.Run(() => Use(context)); } }",
            "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class Work : ControllerBase { public void Start(Unknown context) { Task.Run(() => Use(context)); } }",
            "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class ControllerBase {} class Work : ControllerBase { public void Start(HttpContext context) { Task.Run(() => Use(context)); } }",
            "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class HttpContext {} class Work : ControllerBase { public void Start(HttpContext context) { Task.Run(() => Use(context)); } }",
            "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class Task {} class Work : ControllerBase { public void Start() { Task.Run(() => Use(Request)); } }",
        ] {
            assert!(
                findings(source, "aspnet-background-request-capture").is_empty(),
                "{source}"
            );
        }
    }

    #[test]
    fn respects_nested_classes_local_shadows_and_other_object_members() {
        let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work : ControllerBase {
    public void Start(Unknown Request, HttpContext context) {
        Task.Run(() => Use(Request));
        Task.Run(() => Use(other.context));
        Task.Run(() => { var context = new object(); Use(context); });
        var saved = context;
        saved = new DefaultHttpContext();
        Task.Run(() => Use(saved));
    }
    class Nested {
        public void Start(HttpContext context) {
            Task.Run(() => Use(context));
        }
    }
}
"#;
        assert!(findings(source, "aspnet-background-request-capture").is_empty());
    }

    #[test]
    fn ignores_comments_multiline_verbatim_and_raw_literals() {
        let source = r####"using Microsoft.AspNetCore.Mvc;
using System.Threading.Tasks;
class Work : ControllerBase {
    public void Start() {
        // Task.Run(() => Use(Request));
        /* Task.Run(() => Use(HttpContext)); */
        var regular = "Task.Run(() => Use(Request));";
        var verbatim = @"first ""line""
Task.Run(() => Use(Request));
last";
        var raw = """"
""" Task.Run(() => Use(Request));
/* not a comment */ class Nested : ControllerBase {}
"""";
        Task.Run(() => Use(Request.Path));
    }
}"####;
        let actual = findings(source, "aspnet-background-request-capture");
        assert_eq!(actual.len(), 1);
        assert_eq!(actual[0].line, 15);
    }

    #[test]
    fn reports_only_constructor_field_context_caching() {
        let source = r#"using Microsoft.AspNetCore.Http;
class Cached {
    private readonly HttpContext _context;
    private readonly IHttpContextAccessor _accessor;
    public Cached(
        IHttpContextAccessor accessor
    ) {
        this._context =
            accessor
                .HttpContext!;
        _accessor = accessor;
        var current = accessor.HttpContext;
    }
}
class Safe {
    private HttpContext _context;
    public Safe(IHttpContextAccessor accessor) {
        var _context = accessor.HttpContext;
        Use(_context);
    }
    void Read(IHttpContextAccessor accessor) { _context = accessor.HttpContext; }
}
"#;
        let actual = findings(source, "aspnet-cached-http-context");
        assert_eq!(actual.len(), 1);
        assert_eq!(actual[0].line, 8);
        assert_eq!(actual[0].path, "Controllers/Work.cs");
        assert!(actual[0].message.contains("field _context"));
    }

    #[test]
    fn caches_only_own_context_field_assignments() {
        let source = r#"using Microsoft.AspNetCore.Http;
class Cached {
    private HttpContext Context;
    public Cached(IHttpContextAccessor accessor, Cached other) {
        other.Context = accessor.HttpContext;
        other
            .Context = accessor.HttpContext;
        this.other.Context = accessor.HttpContext;
        Context = accessor.HttpContext;
        this.Context = accessor.HttpContext;
    }
}"#;
        let actual = findings(source, "aspnet-cached-http-context");
        assert_eq!(
            actual
                .iter()
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![9, 10]
        );
        for finding in actual {
            assert_eq!(finding.path, "Controllers/Work.cs");
            assert_eq!(finding.confidence, "medium");
            assert!(finding.message.contains("field Context"));
        }
    }

    #[test]
    fn foreign_assignments_do_not_establish_request_field_origin() {
        for assignment in [
            "other.Context = accessor.HttpContext;",
            "other . Context = accessor.HttpContext;",
            "this.other.Context = accessor.HttpContext;",
            "other.Context = context;",
        ] {
            let source = format!(
                "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work : ControllerBase {{ HttpContext Context; Work(IHttpContextAccessor accessor, HttpContext context, Work other) {{ {assignment} }} public void Start() {{ Task.Run(() => Use(Context)); }} }}"
            );
            assert!(
                findings(&source, "aspnet-background-request-capture").is_empty(),
                "{assignment}"
            );
        }
        for assignment in [
            "Context = accessor.HttpContext;",
            "this.Context = accessor.HttpContext;",
            "Context = context;",
            "this.Context = context;",
        ] {
            let source = format!(
                "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work : ControllerBase {{ HttpContext Context; Work(IHttpContextAccessor accessor, HttpContext context) {{ {assignment} }} public void Start() {{ Task.Run(() => Use(Context)); }} }}"
            );
            let actual = findings(&source, "aspnet-background-request-capture");
            assert_eq!(actual.len(), 1, "{assignment}");
            assert_eq!(actual[0].path, "Controllers/Work.cs");
            assert_eq!(actual[0].line, 1);
            assert!(actual[0].message.contains("Context"));
        }
    }

    #[test]
    fn endpoint_registration_does_not_borrow_member_tail_bindings() {
        for receiver in ["app", "other.app", "other .\n app", "this.app"] {
            for handler in [
                "(HttpContext context) => { Task.Run(() => Use(context)); }",
                "Handle",
            ] {
                let source = format!(
                    r#"using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work {{
    void Register(IEndpointRouteBuilder app, Other other) {{
        {receiver}.MapGet("/", {handler});
    }}
    void Handle(HttpContext context) {{
        Task.Run(() => Use(context));
    }}
}}"#
                );
                let actual = findings(&source, "aspnet-background-request-capture");
                if receiver == "app" {
                    assert_eq!(actual.len(), 1, "{handler}");
                    assert_eq!(actual[0].path, "Controllers/Work.cs");
                    assert_eq!(actual[0].line, if handler == "Handle" { 9 } else { 6 });
                    assert_eq!(actual[0].confidence, "medium");
                    assert!(actual[0].message.contains("context"));
                } else {
                    assert!(actual.is_empty(), "{receiver}: {handler}");
                }
            }
        }
    }

    #[test]
    fn retains_canonical_local_endpoint_receiver_evidence() {
        let source = r#"using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work {
    void Register() {
        IEndpointRouteBuilder app = GetEndpoints();
        app.MapGet("/", (HttpContext context) => {
            Task.Run(() => Use(context));
        });
    }
}"#;
        let actual = findings(source, "aspnet-background-request-capture");
        assert_eq!(actual.len(), 1);
        assert_eq!(actual[0].path, "Controllers/Work.cs");
        assert_eq!(actual[0].line, 8);
        assert_eq!(actual[0].confidence, "medium");
        assert!(actual[0].message.contains("context"));
    }

    #[test]
    fn rejects_unknown_accessor_context_and_nested_field_ownership() {
        for source in [
            "class HttpContext {} class IHttpContextAccessor {} class Cached { HttpContext _context; Cached(IHttpContextAccessor accessor) { _context = accessor.HttpContext; } }",
            "using Microsoft.AspNetCore.Http; class HttpContext {} class Cached { HttpContext _context; Cached(IHttpContextAccessor accessor) { _context = accessor.HttpContext; } }",
            "using Microsoft.AspNetCore.Http; class Cached { Unknown _context; Cached(IHttpContextAccessor accessor) { _context = accessor.HttpContext; } }",
            "using Microsoft.AspNetCore.Http; class Cached { HttpContext _context; Cached(Unknown accessor) { _context = accessor.HttpContext; } }",
            "using Microsoft.AspNetCore.Http; class Outer { HttpContext _context; class Nested { Nested(IHttpContextAccessor accessor) { _context = accessor.HttpContext; } } }",
            "using Microsoft.AspNetCore.Http; class Cached { HttpContext _context; Cached(IHttpContextAccessor accessor) { var text = @\"_context = accessor.HttpContext;\"; /* _context = accessor.HttpContext; */ } }",
        ] {
            assert!(
                findings(source, "aspnet-cached-http-context").is_empty(),
                "{source}"
            );
        }
    }

    #[test]
    fn resolves_accessor_aliases_and_does_not_borrow_namespace_scoped_imports() {
        let source = r#"using H = Microsoft.AspNetCore.Http;
namespace First {
    using Accessor = H.IHttpContextAccessor;
    class Cached {
        private H.HttpContext _context;
        Cached(global::Microsoft.AspNetCore.Http.IHttpContextAccessor accessor) {
            _context = accessor.HttpContext;
        }
    }
}
namespace Second {
    class Unknown {
        private H.HttpContext _context;
        Unknown(Accessor accessor) { _context = accessor.HttpContext; }
    }
}
"#;
        let actual = findings(source, "aspnet-cached-http-context");
        assert_eq!(actual.len(), 1);
        assert_eq!(actual[0].line, 7);
    }

    #[test]
    fn aliases_accessor_context_before_but_not_during_background_work() {
        let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work : ControllerBase {
    private readonly IHttpContextAccessor _accessor;
    public Work(IHttpContextAccessor accessor) { _accessor = accessor; }
    public void Start() {
        var context = _accessor.HttpContext;
        Task.Run(() => Use(context));
        Task.Run(() => Use(_accessor.HttpContext));
    }
}
"#;
        let actual = findings(source, "aspnet-background-request-capture");
        assert_eq!(actual.len(), 1);
        assert_eq!(actual[0].line, 9);
    }

    #[test]
    fn requires_request_origin_for_fields_and_keeps_explicit_this_binding() {
        let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work : ControllerBase {
    private HttpContext independent = new DefaultHttpContext();
    private readonly HttpRequest _request;
    public Work(HttpRequest request) : base() { _request = request; }
    public void Start(Unknown Request) {
        Task.Run(() => Use(independent));
        Task.Run(() => Use(_request));
        Task.Run(() => Use(this.Request));
        Task.Run(() => Use(Request));
    }
}
"#;
        let actual = findings(source, "aspnet-background-request-capture");
        assert_eq!(
            actual
                .iter()
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![10, 11]
        );
    }

    #[test]
    fn rejects_escaped_binding_shadows_and_non_discard_underscore_assignments() {
        for source in [
            "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class Work : ControllerBase { public void Start(Unknown @Request) { Task.Run(() => Use(@Request)); } }",
            "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class @ControllerBase {} class Work : ControllerBase { public void Start() { Task.Run(() => Use(Request)); } }",
            "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class Work : ControllerBase { public void Start() { Task _; _ = Task.Run(() => Use(Request)); _.Wait(); } }",
            "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work : ControllerBase { Unknown @Request; public void Start() { Task.Run(() => Use(@Request)); } }",
        ] {
            assert!(
                findings(source, "aspnet-background-request-capture").is_empty(),
                "{source}"
            );
        }
    }
}
