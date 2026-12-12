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

fn request_field_origins<'a>(
    state: &mut State<'_>,
    source: &Source<'a>,
    class: &Class<'a>,
    fields: &BTreeMap<&'a str, &'a str>,
    methods: &[Method<'a>],
    controller: bool,
) -> BTreeSet<&'a str> {
    let mut request_scoped = BTreeSet::new();
    for (method, constructor) in methods
        .iter()
        .map(|method| (method, method.name == class.name))
        .filter(|&(_, constructor)| constructor || controller)
    {
        let mut parameter_types = None;
        let body_start = method.open + 1;
        let body = &source.code[body_start..method.close];
        let scope = FieldWriteScope {
            class: class.open,
            method: method.open,
            controller,
            constructor,
        };
        let writes = FIELD_ASSIGNMENT
            .captures_iter(body)
            .filter_map(|capture| FieldWrite::own_field(capture, body, fields));
        for write in writes {
            let parameters = parameter_types.get_or_insert_with(|| parameters(method.parameters));
            if !write.has_request_origin(source, scope, fields, parameters)
                || !write.resolves_here(body, parameters)
            {
                continue;
            }
            if constructor && write.via_accessor {
                state.add(
                    "aspnet-cached-http-context",
                    line_at(source.code, body_start + write.span.start()),
                    &format!("Constructor caches {}.HttpContext in field {}; retain IHttpContextAccessor and read HttpContext only during the request.", write.root, write.field),
                    false,
                );
            }
            if controller {
                request_scoped.insert(write.field);
            }
        }
    }
    request_scoped
}

#[derive(Clone, Copy)]
struct FieldWriteScope {
    class: usize,
    method: usize,
    controller: bool,
    constructor: bool,
}

struct FieldWrite<'a> {
    span: regex::Match<'a>,
    field: &'a str,
    field_type: &'a str,
    root: &'a str,
    explicit_this: bool,
    via_accessor: bool,
}

impl<'a> FieldWrite<'a> {
    fn own_field(
        capture: regex::Captures<'a>,
        body: &str,
        fields: &BTreeMap<&'a str, &'a str>,
    ) -> Option<Self> {
        let span = capture.get(0)?;
        let (&field, &field_type) = fields.get_key_value(capture.get(2)?.as_str())?;
        if !unqualified(&body[..span.start()]) {
            return None;
        }
        Some(Self {
            span,
            field,
            field_type,
            root: capture.get(3)?.as_str(),
            explicit_this: capture.get(1).is_some(),
            via_accessor: capture.get(4).is_some(),
        })
    }

    fn has_request_origin(
        &self,
        source: &Source<'_>,
        scope: FieldWriteScope,
        fields: &BTreeMap<&str, &str>,
        parameters: &BTreeMap<&str, &str>,
    ) -> bool {
        let parameter = parameters.get(self.root).copied();
        if self.via_accessor {
            return source.canonical(self.field_type, HTTP_CONTEXT, scope.class)
                && parameter.is_some_and(|ty| source.canonical(ty, HTTP_ACCESSOR, scope.method));
        }
        scope.controller
            && (source.request_type(self.field_type, scope.class)
                && match parameter {
                    Some(ty) => source.request_type(ty, scope.method),
                    None => {
                        CONTROLLER_PROPERTIES.contains(&self.root)
                            && !fields.contains_key(self.root)
                    }
                }
                || scope.constructor
                    && source.database_type(self.field_type, scope.class)
                    && parameter.is_some_and(|ty| source.database_type(ty, scope.method)))
    }

    fn resolves_here(&self, body: &str, parameters: &BTreeMap<&str, &str>) -> bool {
        if declares(&body[..self.span.start()], self.root) {
            return false;
        }
        // A bare target must still resolve to this class's field.
        self.explicit_this
            || !(parameters.contains_key(self.field)
                || declares(&body[..self.span.end()], self.field))
    }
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
        let request = RequestBody {
            parameter_source: "",
            parameters: BTreeMap::from([(name, "global::Microsoft.AspNetCore.Http.HttpContext")]),
            open,
            close,
        };
        background_tasks(state, reported, source, &request, None);
    }
}

fn endpoint_tasks(state: &mut State<'_>, source: &Source<'_>, reported: &mut BTreeSet<usize>) {
    let mut mapped = BTreeSet::new();
    for capture in ENDPOINT.captures_iter(source.code) {
        let at = capture.get(0).unwrap().start();
        let receiver = &capture[1];
        if !unqualified(&source.code[..at]) || !endpoint_receiver(source, receiver, at) {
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
        let request = if let Some(lambda) = ENDPOINT_LAMBDA.captures(handler) {
            endpoint_lambda(source, at, handler, &lambda)
        } else {
            endpoint_method(source, at, handler.trim(), &mut mapped)
        };
        if let Some(request) = request {
            background_tasks(state, reported, source, &request, None);
        }
    }
}

fn endpoint_lambda<'a>(
    source: &Source<'a>,
    at: usize,
    handler: &'a str,
    lambda: &regex::Captures<'a>,
) -> Option<RequestBody<'a>> {
    let parameter_source = lambda.get(1)?.as_str();
    let parameters = parameters(parameter_source);
    if !parameters.values().any(|ty| source.request_type(ty, at)) {
        return None;
    }
    let open = handler.as_ptr() as usize - source.code.as_ptr() as usize + handler.find('{')?;
    let close = matching_delimiter(source.code, open, b'{', b'}')?;
    Some(RequestBody {
        parameter_source,
        parameters,
        open,
        close,
    })
}

fn endpoint_method<'a>(
    source: &Source<'a>,
    at: usize,
    name: &str,
    mapped: &mut BTreeSet<usize>,
) -> Option<RequestBody<'a>> {
    if NAME_AT_END
        .find(name)
        .is_none_or(|matched| matched.as_str() != name)
    {
        return None;
    }
    let class = source
        .containing_class(at)
        .filter(|class| !source.controller(class))?;
    let methods = source.methods(class);
    let mut candidates = methods.iter().filter(|method| method.name == name);
    let method = candidates.next()?;
    if candidates.next().is_some() || !mapped.insert(method.open) {
        return None;
    }
    Some(RequestBody::new(
        method.parameters,
        method.open,
        method.close,
    ))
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
    let mut method_parameters = BTreeMap::new();
    if let Some(method) = source.containing_class(at).and_then(|class| {
        source
            .methods(class)
            .into_iter()
            .find(|method| method.open < at && at < method.close)
    }) {
        method_parameters = parameters(method.parameters);
        if let Some(ty) = method_parameters.get(name) {
            // A parameter is authoritative even when its type or shadowing prevents
            // proving framework ownership.
            let body = &source.code[method.open + 1..at];
            return canonical_receiver(ty) && !declares(body, name) && !reassigned(body, name);
        }
    }

    let Some((declaration, ty)) = visible_declaration(source.code, name, at) else {
        return false;
    };
    if reassigned(&source.code[declaration.end()..at], name) {
        return false;
    }
    canonical_receiver(ty)
        || ty == "var"
            && inferred_endpoint_receiver(source, declaration.start(), at, &method_parameters)
}

fn visible_declaration<'a>(
    code: &'a str,
    name: &str,
    at: usize,
) -> Option<(regex::Match<'a>, &'a str)> {
    DECLARATION
        .captures_iter(&code[..at])
        .filter_map(|capture| {
            let declaration = capture.get(0)?;
            let offset = declaration.start();
            let ty = capture.get(1)?.as_str();
            (capture.get(2)?.as_str() == name
                && enclosing_block(code, offset).is_none_or(|(_, close)| at < close)
                && !inside_parentheses(&code[..offset]))
            .then_some((declaration, ty))
        })
        .last()
}

fn inferred_endpoint_receiver(
    source: &Source<'_>,
    declaration: usize,
    at: usize,
    parameters: &BTreeMap<&str, &str>,
) -> bool {
    // The Build initializer must belong to this declaration, not just a
    // same-named variable in another block.
    let Some(app) = BUILT_APP.captures(&source.code[declaration..at]) else {
        return false;
    };
    let builder = &app[1];
    if parameters.contains_key(builder) {
        return false;
    }
    let Some((builder_declaration, _)) = visible_declaration(source.code, builder, declaration)
    else {
        return false;
    };
    let start = builder_declaration.start();
    let Some(build) = BUILDER.captures(&source.code[start..declaration]) else {
        return false;
    };
    build.get(0).is_some_and(|matched| {
        !reassigned(&source.code[start + matched.end()..at], builder)
            && source.canonical(
                &build[1],
                "Microsoft.AspNetCore.Builder.WebApplication",
                start,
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
static FIELD_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(this\s*\.)\s*)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)(\s*\.\s*HttpContext\s*!?)?\s*;",
    )
    .unwrap()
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
    Regex::new(r"^var\s+[A-Za-z_]\w*\s*=\s*([A-Za-z_]\w*)\s*\.\s*Build\s*\(\s*\)\s*;").unwrap()
});
static BUILDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^var\s+[A-Za-z_]\w*\s*=\s*((?:global::)?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*CreateBuilder\s*\("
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
class Microsoft {}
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
    fn shares_field_origin_evidence_across_lifetime_rules() {
        let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work : ControllerBase {
    private HttpContext Context;
    private HttpRequest Saved;
    Work(IHttpContextAccessor accessor, HttpContext Context, HttpRequest request) {
        Context = accessor.HttpContext;
        this.Context = accessor.HttpContext!;
        Saved = request;
    }
    public void Start() {
        Task.Run(() => Use(Context, Saved));
    }
}"#;
        let cached = findings(source, "aspnet-cached-http-context");
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].line, 9);
        assert_eq!(
            cached[0].message,
            "Constructor caches accessor.HttpContext in field Context; retain IHttpContextAccessor and read HttpContext only during the request."
        );
        let captured = findings(source, "aspnet-background-request-capture");
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].line, 13);
        assert_eq!(
            captured[0].message,
            "Discarded Task.Run captures request-scoped Context, Saved after the request may complete."
        );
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
    fn infers_endpoint_receiver_only_from_the_visible_initializer() {
        let source = r#"using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work {
    void Register() {
        var builder = WebApplication.CreateBuilder();
        {
            var app = builder.Build();
            app.MapGet("/proven", (HttpContext context) => {
                Task.Run(() => Use(context));
            });
        }
        {
            var app = new OtherRouter();
            app.MapGet("/unproven", (HttpContext context) => {
                Task.Run(() => Use(context));
            });
        }
    }
}"#;
        let actual = findings(source, "aspnet-background-request-capture");
        assert_eq!(actual.len(), 1);
        assert_eq!(actual[0].path, "Controllers/Work.cs");
        assert_eq!(actual[0].line, 10);
        assert_eq!(actual[0].confidence, "medium");
        assert!(actual[0].message.contains("context"));
    }

    #[test]
    fn endpoint_builder_parameter_does_not_borrow_top_level_initializer() {
        let source = r#"using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
var builder = WebApplication.CreateBuilder();
class Work {
    void Register(OtherBuilder builder) {
        var app = builder.Build();
        app.MapGet("/unproven", (HttpContext context) => {
            Task.Run(() => Use(context));
        });
    }
}"#;
        assert!(findings(source, "aspnet-background-request-capture").is_empty());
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
