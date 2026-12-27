use super::{
    BTreeMap, BTreeSet, DECLARATION, LazyLock, NAME_AT_END, Regex, RequestBody, Source, State,
    background_tasks, declares, enclosing_block, inside_parentheses, matching_delimiter,
    parameters, reassigned, split_top_level, unqualified,
};

pub(super) fn request_delegate_tasks(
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

pub(super) fn endpoint_tasks(
    state: &mut State<'_>,
    source: &Source<'_>,
    reported: &mut BTreeSet<usize>,
) {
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
