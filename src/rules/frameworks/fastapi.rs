use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;

pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let project = Project::new(context.sources());
    if project.routes.is_empty() && project.sources.is_empty() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    route_contract_findings(&project, &mut findings);
    authentication_findings(&project, &mut findings);
    transport_findings(&project, &mut findings);
    database_findings(&project, &mut findings);
    architecture_findings(&project, &mut findings);
    changed_route_findings(context, &project, &mut findings);
    findings
}

struct PySource<'a> {
    path: &'a str,
    code: &'a str,
    lexical: String,
    functions: Vec<Function<'a>>,
}

impl PySource<'_> {
    fn is_code(&self, offset: usize) -> bool {
        self.lexical
            .as_bytes()
            .get(offset)
            .is_some_and(|byte| !byte.is_ascii_whitespace())
    }

    fn line_at(&self, offset: usize) -> usize {
        self.code.as_bytes()[..offset]
            .iter()
            .filter(|byte| **byte == b'\n')
            .count()
            + 1
    }

    fn around(&self, offset: usize) -> &str {
        let start = floor_char_boundary(self.code, offset.saturating_sub(180));
        let end = ceil_char_boundary(self.code, (offset + 180).min(self.code.len()));
        &self.code[start..end]
    }
}

// Preserve byte offsets for code anchors while retaining the original source
// separately for route paths and security-relevant string literals.
fn python_code_mask(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut masked = bytes.to_vec();
    let mut index = 0;
    while index < bytes.len() {
        let start = index;
        match bytes[index] {
            b'#' => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'\'' | b'"' => index = python_string_end(bytes, index),
            _ => {
                index += 1;
                continue;
            }
        }
        for line in masked[start..index].split_mut(|byte| *byte == b'\n') {
            line.fill(b' ');
        }
    }
    String::from_utf8(masked).expect("lexical masking preserves UTF-8")
}

fn python_string_end(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let width = if bytes[start..].starts_with(&[quote; 3]) {
        3
    } else {
        1
    };
    let mut index = start + width;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index = (index + 2).min(bytes.len()),
            _ if bytes[index..].starts_with(&[quote; 3][..width]) => return index + width,
            b'\n' if width == 1 => return index,
            _ => index += 1,
        }
    }
    index
}

struct Function<'a> {
    name: &'a str,
    signature: &'a str,
    body: &'a str,
    line: usize,
    offset: usize,
}

struct Route<'a> {
    path: &'a str,
    line: usize,
    method: &'a str,
    url: &'a str,
    decorator: &'a str,
    signature: &'a str,
    body: &'a str,
}

struct RouteModule<'route, 'source> {
    routes: Vec<&'route Route<'source>>,
    domains: Vec<&'source str>,
}

struct AuthenticationCandidate<'a> {
    path: &'a str,
    line: usize,
    kind: AuthenticationCandidateKind<'a>,
}

enum AuthenticationCandidateKind<'a> {
    MissingDependency {
        method: &'a str,
        url: &'a str,
        decorator: &'a str,
        signature: &'a str,
    },
    RoleCheckAfterAccess {
        method: &'a str,
        url: &'a str,
        access: usize,
        role: usize,
    },
    PlaintextPassword {
        context: &'a str,
    },
    InsecureJwtDecode {
        call: &'a str,
        lexical_call: &'a str,
        safe_kwargs: bool,
    },
}

struct DatabaseCandidate<'a> {
    path: &'a str,
    line: usize,
    kind: DatabaseCandidateKind<'a>,
}

enum DatabaseCandidateKind<'a> {
    TransactionFailure {
        function_name: &'a str,
        body: &'a str,
    },
    UnboundedQuery {
        expression: &'a str,
    },
}

struct ArchitectureViolation<'a> {
    code: &'static str,
    path: &'a str,
    line: usize,
    message: String,
    confidence: &'static str,
}

struct RouteContractQualification {
    missing_response_model: bool,
    body_with_no_content_status: bool,
    body_with_get: bool,
    unvalidated_dict_body: bool,
    blocking_async_route: bool,
    broad_http_exception: bool,
    sensitive_error_detail: bool,
    request_data_logging: bool,
    missing_error_response_docs: bool,
}

struct Project<'a> {
    sources: Vec<PySource<'a>>,
    routes: Vec<Route<'a>>,
    joined: String,
}

impl<'a> Project<'a> {
    fn new(sources: &'a BTreeMap<String, String>) -> Self {
        let sources = sources
            .iter()
            .filter(|(path, _)| path.ends_with(".py"))
            .map(|(path, code)| {
                let lines = code.split('\n').collect::<Vec<_>>();
                let functions = extract_functions(code, &lines);
                PySource {
                    path,
                    code,
                    lexical: python_code_mask(code),
                    functions,
                }
            })
            .collect::<Vec<_>>();
        let joined = sources
            .iter()
            .map(|source| source.code)
            .collect::<Vec<_>>()
            .join("\n");
        let routes = sources.iter().flat_map(extract_routes).collect();
        Self {
            sources,
            routes,
            joined,
        }
    }
}

fn route_contract_findings(project: &Project<'_>, findings: &mut Vec<Finding>) {
    for route in &project.routes {
        let qualification = qualify_route_contract(route);
        add_route_contract_findings(route, &qualification, findings);
    }
}

fn qualify_route_contract(route: &Route<'_>) -> RouteContractQualification {
    RouteContractQualification {
        missing_response_model: is_missing_response_model(route),
        body_with_no_content_status: has_body_with_no_content_status(route),
        body_with_get: has_body_with_get(route),
        unvalidated_dict_body: has_unvalidated_dict_body(route),
        blocking_async_route: is_blocking_async_route(route),
        broad_http_exception: has_broad_http_exception(route),
        sensitive_error_detail: has_sensitive_error_detail(route),
        request_data_logging: has_request_data_logging(route),
        missing_error_response_docs: is_missing_error_response_docs(route),
    }
}

fn is_missing_response_model(route: &Route<'_>) -> bool {
    !route.decorator.contains("response_model=")
        && !RETURN_ANNOTATION.is_match(route.signature)
        && OBJECT_RETURN.is_match(route.body)
}

fn has_body_with_no_content_status(route: &Route<'_>) -> bool {
    STATUS_204.is_match(route.decorator) && returns_non_none(route.body)
}

fn has_body_with_get(route: &Route<'_>) -> bool {
    route.method == "get" && BODY_ARGUMENT.is_match(route.signature)
}

fn has_unvalidated_dict_body(route: &Route<'_>) -> bool {
    DICT_BODY.is_match(route.signature)
}

fn is_blocking_async_route(route: &Route<'_>) -> bool {
    route.signature.trim_start().starts_with("async def ") && BLOCKING_CALL.is_match(route.body)
}

fn has_broad_http_exception(route: &Route<'_>) -> bool {
    BROAD_EXCEPTION.is_match(route.body) && route.body.contains("HTTPException(")
}

fn has_sensitive_error_detail(route: &Route<'_>) -> bool {
    SENSITIVE_DETAIL.is_match(route.body) || sensitive_f_string(route.body)
}

fn has_request_data_logging(route: &Route<'_>) -> bool {
    REQUEST_LOGGING.is_match(route.body)
}

fn is_missing_error_response_docs(route: &Route<'_>) -> bool {
    route.body.contains("HTTPException(") && !route.decorator.contains("responses=")
}

fn add_route_contract_findings(
    route: &Route<'_>,
    qualification: &RouteContractQualification,
    findings: &mut Vec<Finding>,
) {
    let label = route_label(route);
    if qualification.missing_response_model {
        add(
            findings,
            "fastapi-route-missing-response-model",
            route.path,
            route.line,
            format!("{label} returns an object without a response model"),
            "high",
        );
    }
    if qualification.body_with_no_content_status {
        add(
            findings,
            "fastapi-route-status-code-mismatch",
            route.path,
            route.line,
            format!("{label} declares 204 but returns a body"),
            "high",
        );
    }
    if qualification.body_with_get {
        add(
            findings,
            "fastapi-route-body-with-get",
            route.path,
            route.line,
            format!("GET {} declares a request body", route.url),
            "high",
        );
    }
    if qualification.unvalidated_dict_body {
        add(
            findings,
            "fastapi-unvalidated-dict-body",
            route.path,
            route.line,
            format!("{label} accepts an unvalidated dictionary body"),
            "high",
        );
    }
    if qualification.blocking_async_route {
        add(
            findings,
            "fastapi-sync-blocking-route",
            route.path,
            route.line,
            format!("{label} performs blocking work in an async route"),
            "high",
        );
    }
    if qualification.broad_http_exception {
        add(
            findings,
            "fastapi-broad-http-exception",
            route.path,
            route.line,
            format!("{label} translates a broad exception into HTTPException"),
            "high",
        );
    }
    if qualification.sensitive_error_detail {
        add(
            findings,
            "fastapi-sensitive-error-detail",
            route.path,
            route.line,
            format!("{label} returns raw exception detail"),
            "high",
        );
    }
    if qualification.request_data_logging {
        add(
            findings,
            "fastapi-request-data-logging",
            route.path,
            route.line,
            format!("{label} logs raw request or credential data"),
            "high",
        );
    }
    if qualification.missing_error_response_docs {
        add(
            findings,
            "fastapi-missing-error-response-docs",
            route.path,
            route.line,
            format!("{label} raises HTTPException without documented responses"),
            "high",
        );
    }
}

fn authentication_findings(project: &Project<'_>, findings: &mut Vec<Finding>) {
    collect_authentication_candidates(project, |candidate| {
        if violates_authentication_policy(&candidate) {
            emit_authentication_finding(candidate, findings);
        }
    });
}

fn collect_authentication_candidates<'a>(
    project: &'a Project<'_>,
    mut collect: impl FnMut(AuthenticationCandidate<'a>),
) {
    if AUTH_ESTABLISHED.is_match(&project.joined) {
        collect_missing_authentication_candidates(&project.routes, &mut collect);
    }
    collect_role_check_candidates(&project.routes, &mut collect);
    for source in &project.sources {
        collect_password_candidates(source, &mut collect);
        collect_jwt_candidates(source, &mut collect);
    }
}

fn collect_missing_authentication_candidates<'a>(
    routes: &'a [Route<'_>],
    collect: &mut impl FnMut(AuthenticationCandidate<'a>),
) {
    for route in routes
        .iter()
        .filter(|route| matches!(route.method, "post" | "put" | "patch" | "delete"))
    {
        collect(AuthenticationCandidate {
            path: route.path,
            line: route.line,
            kind: AuthenticationCandidateKind::MissingDependency {
                method: route.method,
                url: route.url,
                decorator: route.decorator,
                signature: route.signature,
            },
        });
    }
}

fn collect_role_check_candidates<'a>(
    routes: &'a [Route<'_>],
    collect: &mut impl FnMut(AuthenticationCandidate<'a>),
) {
    for route in routes {
        let access = DATABASE_ACCESS
            .find(route.body)
            .map(|matched| matched.start());
        let role = ROLE_CHECK.find(route.body).map(|matched| matched.start());
        if let Some((access, role)) = access.zip(role) {
            collect(AuthenticationCandidate {
                path: route.path,
                line: route.line,
                kind: AuthenticationCandidateKind::RoleCheckAfterAccess {
                    method: route.method,
                    url: route.url,
                    access,
                    role,
                },
            });
        }
    }
}

fn collect_password_candidates<'a>(
    source: &'a PySource<'_>,
    collect: &mut impl FnMut(AuthenticationCandidate<'a>),
) {
    for matched in PASSWORD_ASSIGNMENT.find_iter(source.code) {
        collect(AuthenticationCandidate {
            path: source.path,
            line: source.line_at(matched.start()),
            kind: AuthenticationCandidateKind::PlaintextPassword {
                context: source.around(matched.start()),
            },
        });
    }
}

fn collect_jwt_candidates<'a>(
    source: &'a PySource<'_>,
    collect: &mut impl FnMut(AuthenticationCandidate<'a>),
) {
    for matched in JWT_DECODE.find_iter(source.code) {
        if !source.is_code(matched.start()) {
            continue;
        }
        let Some(call) = python_call_expression(source.code, matched.start()) else {
            continue;
        };
        collect(AuthenticationCandidate {
            path: source.path,
            line: source.line_at(matched.start()),
            kind: AuthenticationCandidateKind::InsecureJwtDecode {
                call,
                lexical_call: &source.lexical[matched.start()..matched.start() + call.len()],
                safe_kwargs: jwt_has_local_kwargs(source, matched.start(), call),
            },
        });
    }
}

#[derive(Default)]
struct PythonCallState {
    quote: Option<char>,
    escaped: bool,
    comment: bool,
}

impl PythonCallState {
    fn skips_structure(&mut self, character: char) -> bool {
        if self.comment {
            self.comment = character != '\n';
            return true;
        }
        if self.quote.is_some() {
            self.advance_quote(character);
            return true;
        }
        match character {
            '#' => self.comment = true,
            '\'' | '"' => self.quote = Some(character),
            _ => return false,
        }
        true
    }

    fn advance_quote(&mut self, character: char) {
        if self.escaped {
            self.escaped = false;
        } else if character == '\\' {
            self.escaped = true;
        } else if self.quote == Some(character) {
            self.quote = None;
        }
    }
}

fn python_call_expression(source: &str, start: usize) -> Option<&str> {
    let open = source[start..].find('(')? + start;
    let mut depth = 0_usize;
    let mut state = PythonCallState::default();
    for (relative, character) in source[open..].char_indices() {
        if state.skips_structure(character) {
            continue;
        }
        match character {
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&source[start..open + relative + character.len_utf8()]);
                }
            }
            _ => {}
        }
    }
    None
}

fn call_arguments(call: &str) -> &str {
    call.find('(')
        .and_then(|open| call.get(open + 1..call.len().saturating_sub(1)))
        .unwrap_or("")
}

fn python_arguments(mut source: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if source.trim().is_empty() {
            return None;
        }
        let mut state = PythonCallState::default();
        let mut depth = 0_usize;
        for (index, character) in source.char_indices() {
            if state.skips_structure(character) {
                continue;
            }
            match character {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    let argument = source[..index].trim();
                    source = &source[index + 1..];
                    return Some(argument);
                }
                _ => {}
            }
        }
        let argument = source.trim();
        source = "";
        Some(argument)
    })
}

// Only fresh local mappings qualify. Every subsequent reference invalidates the
// proof except a simple issuer assignment, which cannot change signature policy.
fn jwt_has_local_kwargs(source: &PySource<'_>, offset: usize, call: &str) -> bool {
    let Some(name) = jwt_local_kwargs_name(call) else {
        return false;
    };
    let prefix = &source.code[..offset];
    let Some((indent, assignment_start, initializer_start)) = LOCAL_JWT_KWARGS
        .captures_iter(prefix)
        .filter_map(|capture| {
            (capture.get(2)?.as_str() == name).then_some((
                capture.get(1)?.len(),
                capture.get(0)?.start(),
                capture.get(3)?.start(),
            ))
        })
        .last()
    else {
        return false;
    };
    if indent == 0
        || IDENTIFIER_TOKEN
            .find_iter(&source.lexical[..assignment_start])
            .any(|token| token.as_str() == name)
    {
        return false;
    }
    let call_line = prefix.rsplit_once('\n').map_or(prefix, |(_, line)| line);
    if leading_indent(call_line) != indent {
        return false;
    }
    let Some(expression) = python_mapping_expression(prefix, initializer_start) else {
        return false;
    };
    if !jwt_kwargs_mapping_is_safe(expression)
        || (expression.starts_with("dict")
            && DICT_SHADOW.is_match(&source.lexical[..initializer_start]))
    {
        return false;
    }
    let end = initializer_start + expression.len();
    jwt_kwargs_remain_unmodified(source, end, offset, name, indent)
}

fn jwt_local_kwargs_name(call: &str) -> Option<&str> {
    let mut name = None;
    for argument in python_arguments(call_arguments(call)) {
        if let Some(expansion) = argument.strip_prefix("**")
            && name.replace(expansion.trim()).is_some()
        {
            return None;
        }
        if let Some((key, value)) = argument.split_once('=')
            && !jwt_auxiliary_parameter_is_safe(key.trim(), value.trim())
        {
            return None;
        }
    }
    let name = name.filter(|name| PYTHON_IDENTIFIER.is_match(name))?;
    // Keep checking the raw call: extra references, even outside the keyword
    // expansion, prevent proving that the mapping has not been used elsewhere.
    let mut references = IDENTIFIER_TOKEN
        .find_iter(call)
        .filter(|token| token.as_str() == name);
    references.next()?;
    references.next().is_none().then_some(name)
}

fn jwt_auxiliary_parameter_is_safe(name: &str, value: &str) -> bool {
    match name {
        "audience" | "issuer" | "leeway" => true,
        "options" => jwt_literal_options_are_safe(value),
        _ => false,
    }
}

fn jwt_kwargs_remain_unmodified(
    source: &PySource<'_>,
    start: usize,
    end: usize,
    name: &str,
    indent: usize,
) -> bool {
    let remainder = &source.lexical[start..end];
    // Do not accept another statement or an expression after the initializer.
    if remainder
        .lines()
        .next()
        .is_some_and(|line| !line.trim().is_empty())
    {
        return false;
    }
    for (line, raw) in remainder
        .lines()
        .zip(source.code[start..end].lines())
        .skip(1)
    {
        if line.trim().is_empty() {
            continue;
        }
        if leading_indent(line) < indent {
            return false;
        }
        if !IDENTIFIER_TOKEN
            .find_iter(line)
            .any(|token| token.as_str() == name)
        {
            continue;
        }
        let Some(update) = LOCAL_JWT_ISSUER.captures_iter(raw).next() else {
            return false;
        };
        if update.get(1).is_none_or(|value| value.as_str() != name)
            || update.get(2).is_none_or(|value| value.as_str() == name)
        {
            return false;
        }
    }
    true
}

fn python_mapping_expression(source: &str, start: usize) -> Option<&str> {
    if source[start..].starts_with("dict") {
        return python_call_expression(source, start);
    }
    let mut state = PythonCallState::default();
    let mut depth = 0_usize;
    for (index, character) in source[start..].char_indices() {
        if state.skips_structure(character) {
            continue;
        }
        match character {
            '{' => depth += 1,
            '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&source[start..start + index + 1]);
                }
            }
            _ => {}
        }
    }
    None
}

fn jwt_kwargs_mapping_is_safe(expression: &str) -> bool {
    let constructor = expression.starts_with("dict");
    let fields = if constructor {
        call_arguments(expression)
    } else {
        &expression[1..expression.len() - 1]
    };
    let mut algorithms = false;
    for field in python_arguments(fields) {
        let Some((name, value)) = jwt_mapping_field(field, constructor) else {
            return false;
        };
        match name {
            "algorithms" => {
                if algorithms || !LITERAL_JWT_ALGORITHMS.is_match(value) {
                    return false;
                }
                algorithms = true;
            }
            name if jwt_auxiliary_parameter_is_safe(name, value) => {}
            _ => return false,
        }
    }
    algorithms
}

fn jwt_mapping_field(field: &str, constructor: bool) -> Option<(&str, &str)> {
    let (name, value) = field.split_once(if constructor { '=' } else { ':' })?;
    if !constructor && !OPTION_FIELD_KEY.is_match(name.trim()) {
        return None;
    }
    Some((name.trim().trim_matches(['\'', '"']), value.trim()))
}

fn jwt_literal_options_are_safe(value: &str) -> bool {
    let Some(fields) = value
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
    else {
        return false;
    };
    python_arguments(fields).all(|field| {
        let Some((key, value)) = field.split_once(':') else {
            return false;
        };
        let key = key.trim();
        OPTION_FIELD_KEY.is_match(key)
            && (key.trim_matches(['\'', '"']) != "verify_signature" || value.trim() == "True")
    })
}

fn violates_authentication_policy(candidate: &AuthenticationCandidate<'_>) -> bool {
    match &candidate.kind {
        AuthenticationCandidateKind::MissingDependency {
            decorator,
            signature,
            ..
        } => !AUTH_DEPENDENCY.is_match(&format!("{decorator}{signature}")),
        AuthenticationCandidateKind::RoleCheckAfterAccess { access, role, .. } => role > access,
        AuthenticationCandidateKind::PlaintextPassword { context } => {
            !PASSWORD_HASH.is_match(context)
        }
        AuthenticationCandidateKind::InsecureJwtDecode {
            call,
            lexical_call,
            safe_kwargs,
        } => {
            !(python_arguments(call_arguments(lexical_call)).any(|argument| {
                argument
                    .split_once('=')
                    .is_some_and(|(name, _)| name.trim() == "algorithms")
            }) || *safe_kwargs)
                || DISABLED_SIGNATURE.is_match(call)
        }
    }
}

fn emit_authentication_finding(
    candidate: AuthenticationCandidate<'_>,
    findings: &mut Vec<Finding>,
) {
    let (code, message, confidence) = match candidate.kind {
        AuthenticationCandidateKind::MissingDependency { method, url, .. } => (
            "fastapi-missing-auth-dependency",
            format!(
                "{} {} has no authentication dependency",
                method.to_ascii_uppercase(),
                url
            ),
            "medium",
        ),
        AuthenticationCandidateKind::RoleCheckAfterAccess { method, url, .. } => (
            "fastapi-role-check-after-resource-access",
            format!(
                "{} {} checks authorization after database access",
                method.to_ascii_uppercase(),
                url
            ),
            "high",
        ),
        AuthenticationCandidateKind::PlaintextPassword { .. } => (
            "fastapi-plaintext-password",
            "request password is assigned without visible hashing".to_owned(),
            "high",
        ),
        AuthenticationCandidateKind::InsecureJwtDecode { .. } => (
            "fastapi-insecure-jwt-decode",
            "JWT decode has no explicit verified algorithms allowlist".to_owned(),
            "high",
        ),
    };
    add(
        findings,
        code,
        candidate.path,
        candidate.line,
        message,
        confidence,
    );
}

fn transport_findings(project: &Project<'_>, findings: &mut Vec<Finding>) {
    for source in &project.sources {
        for matched in PERMISSIVE_CORS.find_iter(source.code) {
            if !source.is_code(matched.start()) {
                continue;
            }
            add(
                findings,
                "fastapi-permissive-cors",
                source.path,
                source.line_at(matched.start()),
                "CORS allows every origin".to_owned(),
                "high",
            );
        }
    }
    if project.routes.len() >= 5 && !RATE_LIMIT.is_match(&project.joined) {
        let first = &project.routes[0];
        add(
            findings,
            "fastapi-missing-rate-limit",
            first.path,
            first.line,
            format!(
                "{} routes have no visible rate-limiting boundary",
                project.routes.len()
            ),
            "medium",
        );
    }
    if project.routes.len() >= 3 && !SECURITY_HEADERS.is_match(&project.joined) {
        let first = &project.routes[0];
        add(
            findings,
            "fastapi-missing-security-headers",
            first.path,
            first.line,
            "FastAPI application has no visible security-header middleware".to_owned(),
            "medium",
        );
    }
}

fn database_findings(project: &Project<'_>, findings: &mut Vec<Finding>) {
    collect_database_candidates(project, |candidate| {
        if violates_database_policy(&candidate) {
            emit_database_finding(candidate, findings);
        }
    });
}

fn collect_database_candidates<'a>(
    project: &Project<'a>,
    mut collect: impl FnMut(DatabaseCandidate<'a>),
) {
    for source in &project.sources {
        collect_function_database_candidates(source, &mut collect);
        collect_unbounded_query_candidates(source, &mut collect);
    }
}

fn collect_function_database_candidates<'a>(
    source: &PySource<'a>,
    collect: &mut impl FnMut(DatabaseCandidate<'a>),
) {
    for function in &source.functions {
        if function.body.contains(".commit(") && EXCEPT.is_match(function.body) {
            collect(DatabaseCandidate {
                path: source.path,
                line: function.line,
                kind: DatabaseCandidateKind::TransactionFailure {
                    function_name: function.name,
                    body: function.body,
                },
            });
        }
    }
}

fn collect_unbounded_query_candidates<'a>(
    source: &PySource<'a>,
    collect: &mut impl FnMut(DatabaseCandidate<'a>),
) {
    for matched in UNBOUNDED_QUERY.find_iter(source.code) {
        collect(DatabaseCandidate {
            path: source.path,
            line: source.line_at(matched.start()),
            kind: DatabaseCandidateKind::UnboundedQuery {
                expression: matched.as_str(),
            },
        });
    }
}

fn violates_database_policy(candidate: &DatabaseCandidate<'_>) -> bool {
    match &candidate.kind {
        DatabaseCandidateKind::TransactionFailure { body, .. } => !body.contains(".rollback("),
        DatabaseCandidateKind::UnboundedQuery { expression } => !QUERY_BOUND.is_match(expression),
    }
}

fn emit_database_finding(candidate: DatabaseCandidate<'_>, findings: &mut Vec<Finding>) {
    let (code, message) = match candidate.kind {
        DatabaseCandidateKind::TransactionFailure { function_name, .. } => (
            "fastapi-transaction-without-rollback",
            format!("{function_name} handles a commit failure without rollback"),
        ),
        DatabaseCandidateKind::UnboundedQuery { .. } => (
            "fastapi-unbounded-query",
            "query materializes an unrestricted result set".to_owned(),
        ),
    };
    add(
        findings,
        code,
        candidate.path,
        candidate.line,
        message,
        "high",
    );
}

fn architecture_findings(project: &Project<'_>, findings: &mut Vec<Finding>) {
    let modules = classify_route_modules(&project.routes);
    collect_architecture_violations(project, &modules, |violation| {
        add(
            findings,
            violation.code,
            violation.path,
            violation.line,
            violation.message,
            violation.confidence,
        );
    });
}

fn classify_route_modules<'route, 'source>(
    routes: &'route [Route<'source>],
) -> BTreeMap<&'source str, RouteModule<'route, 'source>> {
    let mut modules = BTreeMap::new();
    for route in routes {
        let module = modules.entry(route.path).or_insert_with(|| RouteModule {
            routes: Vec::new(),
            domains: Vec::new(),
        });
        module.routes.push(route);
        let Some(domain) = top_level_route_domain(route.url) else {
            continue;
        };
        if !module.domains.contains(&domain) {
            module.domains.push(domain);
        }
    }
    modules
}

fn top_level_route_domain(url: &str) -> Option<&str> {
    url.split('/')
        .find(|part| !part.is_empty() && !part.starts_with('{'))
}

fn collect_architecture_violations<'source>(
    project: &Project<'source>,
    modules: &BTreeMap<&'source str, RouteModule<'_, 'source>>,
    mut collect: impl FnMut(ArchitectureViolation<'source>),
) {
    collect_background_task_violations(&project.routes, &mut collect);
    collect_global_cache_violations(&project.sources, &mut collect);
    collect_route_module_violations(modules, &mut collect);
    collect_settings_bypass_violations(project, &mut collect);
}

fn collect_background_task_violations<'source>(
    routes: &[Route<'source>],
    collect: &mut impl FnMut(ArchitectureViolation<'source>),
) {
    for route in routes {
        for captures in BACKGROUND_TASK.captures_iter(route.body) {
            let Some(task) = captures.get(1).map(|capture| capture.as_str()) else {
                continue;
            };
            if !HEAVY_TASK.is_match(task) {
                continue;
            }
            collect(ArchitectureViolation {
                code: "fastapi-background-task-heavy-work",
                path: route.path,
                line: route.line,
                message: format!("BackgroundTasks schedules likely heavy work `{task}`"),
                confidence: "medium",
            });
        }
    }
}

fn collect_global_cache_violations<'source>(
    sources: &[PySource<'source>],
    collect: &mut impl FnMut(ArchitectureViolation<'source>),
) {
    for source in sources {
        for captures in GLOBAL_CACHE.captures_iter(source.code) {
            let (Some(matched), Some(name)) = (captures.get(0), captures.get(1)) else {
                continue;
            };
            collect(ArchitectureViolation {
                code: "fastapi-global-mutable-cache",
                path: source.path,
                line: source.line_at(matched.start()),
                message: format!(
                    "module-level mutable cache `{}` is process-local",
                    name.as_str()
                ),
                confidence: "high",
            });
        }
    }
}

fn collect_route_module_violations<'source>(
    modules: &BTreeMap<&'source str, RouteModule<'_, 'source>>,
    collect: &mut impl FnMut(ArchitectureViolation<'source>),
) {
    for module in modules.values() {
        if module.domains.len() < 3 || module.routes.len() < 6 {
            continue;
        }
        let Some(route) = module.routes.first() else {
            continue;
        };
        collect(ArchitectureViolation {
            code: "fastapi-route-domain-sprawl",
            path: route.path,
            line: route.line,
            message: format!(
                "route module owns {} unrelated top-level domains: {}",
                module.domains.len(),
                module.domains.join(", ")
            ),
            confidence: "medium",
        });
    }
}

fn collect_settings_bypass_violations<'source>(
    project: &Project<'source>,
    collect: &mut impl FnMut(ArchitectureViolation<'source>),
) {
    if !SETTINGS_ESTABLISHED.is_match(&project.joined) {
        return;
    }
    for route in &project.routes {
        if !ENVIRONMENT_READ.is_match(route.body) {
            continue;
        }
        collect(ArchitectureViolation {
            code: "fastapi-settings-bypass",
            path: route.path,
            line: route.line,
            message: format!(
                "{} reads environment variables directly",
                route_label(route)
            ),
            confidence: "high",
        });
    }
}

fn changed_route_findings(
    context: &SourceAnalysisContext<'_>,
    project: &Project<'_>,
    findings: &mut Vec<Finding>,
) {
    if !context.has_changed_base() || context.changed_paths().is_empty() {
        return;
    }
    let changed_tests = context
        .changed_paths()
        .iter()
        .filter(|path| {
            TEST_DIRECTORY.is_match(path) && API_TEST_PATH.is_match(&path.to_ascii_lowercase())
        })
        .collect::<Vec<_>>();
    for route in project
        .routes
        .iter()
        .filter(|route| context.changed_paths().contains(route.path))
    {
        let concepts = route
            .url
            .split('/')
            .filter(|part| part.len() >= 3 && !part.starts_with('{'))
            .collect::<Vec<_>>();
        if !changed_tests.iter().any(|test| {
            let lower = test.to_ascii_lowercase();
            concepts.iter().any(|concept| lower.contains(concept))
        }) {
            add(
                findings,
                "fastapi-route-without-integration-test",
                route.path,
                route.line,
                format!(
                    "changed {} {} has no related changed API test",
                    route.method.to_ascii_uppercase(),
                    route.url
                ),
                "medium",
            );
        }
    }
}

fn extract_functions<'a>(code: &'a str, lines: &[&'a str]) -> Vec<Function<'a>> {
    let mut result = Vec::new();
    let mut line_offsets = Vec::with_capacity(lines.len());
    let mut offset = 0;
    for line in lines {
        line_offsets.push(offset);
        offset += line.len() + 1;
    }
    for captures in FUNCTION_DECLARATION.captures_iter(code) {
        let (Some(matched), Some(name)) = (captures.get(0), captures.get(2)) else {
            continue;
        };
        let start_line = line_at(code, matched.start());
        let indent = leading_indent(lines[start_line - 1]);
        let mut end_line = lines.len();
        for (line_index, raw) in lines.iter().enumerate().skip(start_line) {
            if raw.trim().is_empty() {
                continue;
            }
            let next_indent = leading_indent(raw);
            if next_indent <= indent && !raw.trim_start().starts_with('@') {
                end_line = line_index;
                break;
            }
        }
        let body_end = if end_line == lines.len() {
            code.len()
        } else {
            line_offsets[end_line].saturating_sub(1)
        };
        result.push(Function {
            name: name.as_str(),
            signature: matched.as_str(),
            body: &code[matched.start()..body_end],
            line: start_line,
            offset: matched.start(),
        });
    }
    result
}

fn extract_routes<'a>(source: &PySource<'a>) -> Vec<Route<'a>> {
    let mut routes = Vec::new();
    for captures in ROUTE_DECORATOR.captures_iter(source.code) {
        let (Some(matched), Some(method), Some(opening_quote), Some(url), Some(closing_quote)) = (
            captures.get(0),
            captures.get(1),
            captures.get(2),
            captures.get(3),
            captures.get(4),
        ) else {
            continue;
        };
        if opening_quote.as_str() != closing_quote.as_str() {
            continue;
        }
        let Some(function) = source.functions.iter().find(|function| {
            function.offset >= matched.end() && function.offset - matched.end() < 500
        }) else {
            continue;
        };
        routes.push(Route {
            path: source.path,
            line: source.line_at(matched.start()),
            method: method.as_str(),
            url: url.as_str(),
            decorator: matched.as_str(),
            signature: function.signature,
            body: function.body,
        });
    }
    routes
}

fn returns_non_none(body: &str) -> bool {
    body.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed
            .strip_prefix("return")
            .is_some_and(|rest| !rest.is_empty() && !rest.trim_start().starts_with("None"))
    })
}

fn sensitive_f_string(body: &str) -> bool {
    body.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("detail=f\"")
            || lower.contains("detail = f\"")
            || lower.contains("detail=f'")
            || lower.contains("detail = f'")
    }) && SENSITIVE_EXCEPTION_FIELD.is_match(body)
}

fn route_label(route: &Route<'_>) -> String {
    format!("{} {}", route.method.to_ascii_uppercase(), route.url)
}

fn leading_indent(line: &str) -> usize {
    line.chars()
        .take_while(|character| matches!(character, ' ' | '\t'))
        .count()
}

fn line_at(source: &str, offset: usize) -> usize {
    source.as_bytes()[..offset]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1
}

fn floor_char_boundary(source: &str, mut offset: usize) -> usize {
    while !source.is_char_boundary(offset) {
        offset -= 1;
    }
    offset
}

fn ceil_char_boundary(source: &str, mut offset: usize) -> usize {
    while !source.is_char_boundary(offset) {
        offset += 1;
    }
    offset
}

fn add(
    findings: &mut Vec<Finding>,
    code: &str,
    path: &str,
    line: usize,
    message: String,
    confidence: &str,
) {
    let metadata = rule_catalog::metadata(code).expect("FastAPI rule metadata must exist");
    findings.push(Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: 0,
        message,
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    });
}

struct FallibleRegex(LazyLock<Option<Regex>>);

impl FallibleRegex {
    fn is_match(&self, haystack: &str) -> bool {
        let Some(regex) = LazyLock::force(&self.0).as_ref() else {
            return false;
        };
        regex.is_match(haystack)
    }

    fn find<'h>(&self, haystack: &'h str) -> Option<regex::Match<'h>> {
        LazyLock::force(&self.0)
            .as_ref()
            .and_then(|regex| regex.find(haystack))
    }

    fn find_iter<'a>(&'a self, haystack: &'a str) -> impl Iterator<Item = regex::Match<'a>> + 'a {
        LazyLock::force(&self.0)
            .as_ref()
            .into_iter()
            .flat_map(|regex| regex.find_iter(haystack))
    }

    fn captures_iter<'a>(
        &'a self,
        haystack: &'a str,
    ) -> impl Iterator<Item = regex::Captures<'a>> + 'a {
        LazyLock::force(&self.0)
            .as_ref()
            .into_iter()
            .flat_map(|regex| regex.captures_iter(haystack))
    }
}

macro_rules! regexes {
    ($($name:ident = $pattern:literal;)+) => {$(
        static $name: FallibleRegex =
            FallibleRegex(LazyLock::new(|| Regex::new($pattern).ok()));
    )+};
}

regexes! {
    RETURN_ANNOTATION = r"->\s*(?:[A-Z][\w.\[\], ]+|list\[|dict(?:\[|\s*:))";
    OBJECT_RETURN = r"\breturn\s+(?:\{|dict\s*\(|JSONResponse\s*\()";
    STATUS_204 = r"status_code\s*=\s*(?:204|status\.HTTP_204_NO_CONTENT)";
    BODY_ARGUMENT = r"\bBody\s*\(";
    DICT_BODY = r"\b\w+\s*:\s*(?:dict|Dict)(?:\[[^]]+\])?\s*(?:=\s*Body\s*\([^)]*\))?";
    BLOCKING_CALL = r"\b(?:requests\.(?:get|post|put|delete)|time\.sleep|subprocess\.(?:run|call)|open)\s*\(";
    BROAD_EXCEPTION = r"except\s+(?:Exception|BaseException)(?:\s+as\s+\w+)?\s*:";
    SENSITIVE_DETAIL = r"detail\s*=\s*(?:str|repr)\s*\(";
    SENSITIVE_EXCEPTION_FIELD = r"\{\s*(?:exc|error|e)\s*\}";
    REQUEST_LOGGING = r"\b(?:log|logger)\.(?:debug|info|warning|error)\s*\([^\n]*(?:request\.(?:body|json|headers|query_params)|password|token)";
    AUTH_ESTABLISHED = r"\b(?:OAuth2PasswordBearer|get_current_(?:user|principal)|HTTPBearer|SecurityScopes)\b";
    AUTH_DEPENDENCY = r"\b(?:Depends|Security)\s*\(";
    DATABASE_ACCESS = r"\b(?:session|db)\.(?:execute|query|get)\s*\(";
    ROLE_CHECK = r"\b(?:has_role|require_role|current_user\.(?:role|roles|is_admin))\b";
    PASSWORD_ASSIGNMENT = r"(?i)\bpassword\s*=\s*(?:payload|request|user_in|data)\.password\b";
    PASSWORD_HASH = r"(?i)\b(?:hash|bcrypt|argon|password_hasher)\b";
    JWT_DECODE = r"\b(?:jwt|jose\.jwt)\.decode\s*\(";
    DISABLED_SIGNATURE = r#"(?i)(?:verify_signature\s*=\s*false|["']verify_signature["']\s*:\s*false)"#;
    PYTHON_IDENTIFIER = r"^[A-Za-z_]\w*$";
    IDENTIFIER_TOKEN = r"\b[A-Za-z_]\w*\b";
    LOCAL_JWT_KWARGS = r"(?m)^([ \t]*)([A-Za-z_]\w*)\s*(?::[^=\n]+)?=\s*(dict\s*\(|\{)";
    LOCAL_JWT_ISSUER = r#"^\s*([A-Za-z_]\w*)\s*\[\s*["']issuer["']\s*\]\s*=\s*([A-Za-z_]\w*)\s*$"#;
    DICT_SHADOW = r"(?m)(?:^\s*dict\s*(?:(?::[^=\n]+)?=|,|[+\-*/|&^%]=)|\bdict\s*(?::=|\s+in\b)|\b(?:def|class|import|as|for|lambda)\s+dict\b|[,(]\s*dict\s*(?:[:,)=]))";
    OPTION_FIELD_KEY = r#"^["'][A-Za-z_]\w*["']$"#;
    LITERAL_JWT_ALGORITHMS = r#"^\[\s*["'](?:HS|RS|ES|PS)(?:256|384|512)["'](?:\s*,\s*["'](?:HS|RS|ES|PS)(?:256|384|512)["'])*\s*,?\s*\]$"#;
    PERMISSIVE_CORS = r#"allow_origins\s*=\s*\[\s*["']\*["']"#;
    RATE_LIMIT = r"(?i)\b(?:Limiter|RateLimiter|slowapi|rate_limit|throttle)\b";
    SECURITY_HEADERS = r"\b(?:SecurityHeadersMiddleware|TrustedHostMiddleware|X-Content-Type-Options|Content-Security-Policy|Strict-Transport-Security)\b";
    EXCEPT = r"\bexcept\b";
    UNBOUNDED_QUERY = r"\.(?:query\([^\n]+\)|execute\(\s*select\([^\n]+\))[^\n]*(?:\.all\s*\(\)|\.scalars\s*\(\)\.all\s*\(\))";
    QUERY_BOUND = r"\.(?:limit|offset)\s*\(";
    BACKGROUND_TASK = r"background_tasks\.add_task\s*\(\s*([A-Za-z_]\w*)";
    HEAVY_TASK = r"(?i)(?:generate|render|resize|convert|train|export|process_(?:video|image|report)|rebuild)";
    GLOBAL_CACHE = r"(?im)^(\w*(?:cache|store)\w*)\s*(?::[^=]+)?=\s*(?:\{\}|dict\s*\(\)|\[\])";
    SETTINGS_ESTABLISHED = r"\b(?:BaseSettings|SettingsConfigDict|class\s+Settings)\b";
    ENVIRONMENT_READ = r"\b(?:os\.getenv|os\.environ\[)";
    TEST_DIRECTORY = r"(^|/)(?:test|tests)(/|$)";
    API_TEST_PATH = r"(?:api|integration|route|endpoint|client)";
    FUNCTION_DECLARATION = r"(?m)^(async\s+)?def\s+([A-Za-z_]\w*)\s*\([^\n]*\)(?:\s*->\s*[^:]+)?\s*:";
    ROUTE_DECORATOR = r#"(?m)^\s*@(?:\w+\.)?(get|post|put|patch|delete)\s*\(\s*(["'])([^"']+)(["'])([^\n]*)\)\s*$"#;
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::analyze;
    use crate::source_analysis_context::SourceAnalysisContext;

    fn findings(source: &str) -> Vec<crate::findings::Finding> {
        let sources = BTreeMap::from([("app/api.py".to_owned(), source.to_owned())]);
        analyze(&SourceAnalysisContext::unchanged(&sources))
    }

    fn codes(source: &str) -> BTreeSet<String> {
        findings(source)
            .into_iter()
            .map(|finding| finding.code)
            .collect()
    }

    #[test]
    fn cors_uses_code_anchors_without_erasing_literal_origins_or_route_paths() {
        let source = r#"# Never use allow_origins=["*"] on a network listener. """
"""Documentation (π): allow_origins=['*']
"""
example = r"allow_origins=['*']"
app.add_middleware(CORSMiddleware, allow_origins=["https://trusted.test"])
@app.get("/actual")
def actual(): return {}
app.add_middleware(CORSMiddleware,
    allow_origins=[
        "*",
    ])
app.add_middleware(CORSMiddleware, allow_origins=['*'])
"#;
        let findings = findings(source);
        let cors = findings
            .iter()
            .filter(|finding| finding.code == "fastapi-permissive-cors")
            .collect::<Vec<_>>();
        assert_eq!(cors.len(), 2);
        assert_eq!(
            cors.iter().map(|finding| finding.line).collect::<Vec<_>>(),
            [9, 12]
        );
        for finding in cors {
            assert_eq!(finding.path, "app/api.py");
            assert_eq!(finding.confidence, "high");
            assert_eq!(finding.message, "CORS allows every origin");
        }
        let routes = findings
            .iter()
            .filter(|finding| finding.code == "fastapi-route-missing-response-model")
            .collect::<Vec<_>>();
        assert_eq!(routes.len(), 1);
        assert_eq!(
            routes[0].message,
            "GET /actual returns an object without a response model"
        );
    }

    #[test]
    fn accepts_fresh_local_jwt_algorithm_kwargs_with_optional_issuer() {
        for source in [
            r#"def verify(token, key, audience, issuer):
    try:
        decode_kwargs: dict[str, Any] = dict(
            algorithms=["RS256", "RS384", "RS512", "ES256", "ES384"],
            audience=audience, options={"require": ["exp", "aud"]})
        if issuer:
            decode_kwargs["issuer"] = issuer
        return jwt.decode(token, key, **decode_kwargs)
    except Exception:
        return None
"#,
            r#"def verify(token, key):
    kwargs = {
        "algorithms": ["RS256"],
        "options": {"verify_signature": True, "require": ["exp", "aud"]},
    }
    return jwt.decode(token, key, **kwargs)
"#,
            "def verify(token, key):\n    return jwt.decode(\n        token, key, algorithms=[\"RS256\"],\n        options={\"require\": [\"exp\"]})\n",
        ] {
            assert!(
                !codes(source).contains("fastapi-insecure-jwt-decode"),
                "{source}"
            );
        }
    }

    #[test]
    fn jwt_keyword_comments_do_not_hide_policy_or_establish_fake_policy() {
        let source = r#"import jwt
safe = jwt.decode(token, key,
    # pinned policy
    algorithms=["RS256"])
spaced = jwt.decode(token, key,
    algorithms  # pinned keyword
    = ["RS256"])
missing = jwt.decode(token, key,
    # algorithms=["RS256"]
    audience="issuer/#algorithms=RS256")
disabled = jwt.decode(token, key,
    # pinned policy
    algorithms=["RS256"], options={"verify_signature": False})
"#;
        let jwt = findings(source)
            .into_iter()
            .filter(|finding| finding.code == "fastapi-insecure-jwt-decode")
            .map(|finding| (finding.path, finding.line, finding.confidence))
            .collect::<Vec<_>>();
        assert_eq!(
            jwt,
            vec![
                ("app/api.py".to_owned(), 8, "high".to_owned()),
                ("app/api.py".to_owned(), 11, "high".to_owned()),
            ]
        );
    }

    #[test]
    fn retains_unproven_mutated_shadowed_and_signature_disabled_jwt_kwargs() {
        for (setup, between, arguments) in [
            (
                "kwargs = dict(algorithms=['RS256'])",
                "",
                "token, key, **unknown",
            ),
            (
                "kwargs = dict(audience=audience)",
                "",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=allowed)",
                "",
                "token, key, **kwargs",
            ),
            (
                "kwargs = {algorithms: ['RS256']}",
                "",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'], **supplied)",
                "",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'], options={**supplied})",
                "",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['none'])",
                "",
                "token, key, **kwargs",
            ),
            ("kwargs = dict(algorithms=[])", "", "token, key, **kwargs"),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "    kwargs = supplied\n",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "    kwargs['algorithms'] = ['none']\n",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "    kwargs.update(supplied)\n",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "    alias = kwargs\n",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "    del kwargs['algorithms']\n",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "    mutate(kwargs)\n",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "",
                "mutate(kwargs), key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "",
                "token, key, **kwargs, **supplied",
            ),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "",
                "token, key, options=supplied, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'], options=supplied)",
                "",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'], options={'verify_signature': False})",
                "",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'], options={'verify_' 'signature': False})",
                "",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "    kwargs['options'] = {'verify_signature': False}\n",
                "token, key, **kwargs",
            ),
            (
                "kwargs = dict(algorithms=['RS256'])",
                "    def inner(kwargs):\n        return jwt.decode(token, key, **kwargs)\n",
                "token, key, **kwargs",
            ),
        ] {
            let source = format!(
                "def verify(token, key):\n    {setup}\n{between}    return jwt.decode({arguments})\n"
            );
            let findings = findings(&source);
            assert!(
                findings.iter().any(|finding| {
                    finding.code == "fastapi-insecure-jwt-decode"
                        && finding.path == "app/api.py"
                        && finding.confidence == "high"
                }),
                "{source}"
            );
        }
        for source in [
            "def verify(dict, token, key):\n    kwargs = dict(algorithms=['RS256'])\n    return jwt.decode(token, key, **kwargs)\n",
            "def verify(token, key):\n    dict = supplied\n    kwargs = dict(algorithms=['RS256'])\n    return jwt.decode(token, key, **kwargs)\n",
            "def verify(token, key):\n    if (dict := supplied):\n        pass\n    kwargs = dict(algorithms=['RS256'])\n    return jwt.decode(token, key, **kwargs)\n",
            "def verify(token, key):\n    if enabled:\n        kwargs = dict(algorithms=['RS256'])\n    else:\n        return jwt.decode(token, key, **kwargs)\n",
            "def verify(token, key):\n    def mutate():\n        kwargs.clear()\n    kwargs = dict(algorithms=['RS256'])\n    return jwt.decode(mutate(), key, **kwargs)\n",
            "def verify(token, key):\n    try:\n        return jwt.decode(token, key, algorithms=['RS256'])\n    except jwt.InvalidAudienceError:\n        claims = jwt.decode(token, options={'verify_signature': False})\n        logger.warning(claims)\n        raise InvalidCodeError()\n",
        ] {
            assert!(
                codes(source).contains("fastapi-insecure-jwt-decode"),
                "{source}"
            );
        }
    }

    #[test]
    fn jwt_examples_and_algorithm_strings_do_not_establish_executable_policy() {
        let source = r#"# jwt.decode(token) """
"""jwt.decode(token, options={"verify_signature": False})"""
example = "jwt.decode(token)"
claims = jwt.decode(token, key, note="algorithms=['RS256']")
"#;
        let findings = findings(source)
            .into_iter()
            .filter(|finding| finding.code == "fastapi-insecure-jwt-decode")
            .collect::<Vec<_>>();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 4);
    }

    #[test]
    fn accepts_bare_dictionary_response_annotations_but_not_untyped_object_routes() {
        for annotation in ["dict", "dict[str, Any]", "list[dict]", "UserOut"] {
            let source = format!(
                "@app.get('/typed')\ndef typed() -> {annotation}:\n    return {{'ok': True}}\n"
            );
            assert!(
                !codes(&source).contains("fastapi-route-missing-response-model"),
                "{annotation}"
            );
        }
        let findings = findings("@app.get('/untyped')\ndef untyped():\n    return {'ok': True}\n");
        let finding = findings
            .iter()
            .find(|finding| finding.code == "fastapi-route-missing-response-model")
            .expect("untyped object response remains reportable");
        assert_eq!(finding.line, 1);
    }

    #[test]
    fn reports_route_contract_and_authentication_hazards() {
        let findings = codes(
            r#"from fastapi import Body, FastAPI, HTTPException
from fastapi.security import OAuth2PasswordBearer
import requests
import jwt
app = FastAPI()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
@app.get("/search")
async def search(payload: dict = Body(...)):
    requests.get("https://example.test")
    try:
        return {"ok": True}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
@app.delete("/users/{id}", status_code=204)
def remove_user(id: int):
    user = db.query(User).get(id)
    if not current_user.is_admin:
        deny()
    password = payload.password
    return jwt.decode(payload.token, SECRET)
"#,
        );
        for code in [
            "fastapi-route-missing-response-model",
            "fastapi-route-status-code-mismatch",
            "fastapi-route-body-with-get",
            "fastapi-unvalidated-dict-body",
            "fastapi-sync-blocking-route",
            "fastapi-broad-http-exception",
            "fastapi-sensitive-error-detail",
            "fastapi-missing-auth-dependency",
            "fastapi-role-check-after-resource-access",
            "fastapi-plaintext-password",
            "fastapi-insecure-jwt-decode",
            "fastapi-missing-error-response-docs",
        ] {
            assert!(findings.contains(code), "missing {code}: {findings:?}");
        }
    }

    #[test]
    fn reports_transport_database_and_architecture_hazards() {
        let findings = codes(
            r#"from fastapi import BackgroundTasks, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic_settings import BaseSettings
import os
app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"])
user_cache = {}
@app.get("/users")
def users(request):
    logger.info(request.headers)
    return []
@app.post("/users")
def create_user(background_tasks: BackgroundTasks):
    background_tasks.add_task(process_video, "input.mp4")
    return os.getenv("REGION")
@app.get("/orders")
def orders(): return []
@app.post("/orders")
def create_order(): return None
@app.get("/reports")
def reports(): return []
@app.post("/reports")
def create_report(): return None
class Settings(BaseSettings):
    region: str
def get_db():
    session = SessionLocal()
    yield session
def save(items):
    try:
        session.commit()
    except DatabaseError:
        raise
    for item in items:
        session.query(Item).get(item.id)
    return session.query(Item).all()
"#,
        );
        for code in [
            "fastapi-permissive-cors",
            "fastapi-missing-rate-limit",
            "fastapi-missing-security-headers",
            "fastapi-request-data-logging",
            "fastapi-transaction-without-rollback",
            "fastapi-unbounded-query",
            "fastapi-background-task-heavy-work",
            "fastapi-global-mutable-cache",
            "fastapi-route-domain-sprawl",
            "fastapi-settings-bypass",
        ] {
            assert!(findings.contains(code), "missing {code}: {findings:?}");
        }
    }

    #[test]
    fn accepts_explicit_safe_route_contracts() {
        let findings = codes(
            r#"from fastapi import APIRouter, Depends
router = APIRouter()
@router.get("/users/{id}", response_model=UserOut, responses={404: {"model": Error}})
async def read_user(id: int, principal: User = Depends(get_current_user)) -> UserOut:
    if not principal.can_read(id):
        raise HTTPException(status_code=404, detail="not found")
    return await repository.get_user(id)
"#,
        );
        for code in [
            "fastapi-route-missing-response-model",
            "fastapi-route-body-with-get",
            "fastapi-unvalidated-dict-body",
            "fastapi-sync-blocking-route",
            "fastapi-missing-auth-dependency",
            "fastapi-sensitive-error-detail",
            "fastapi-missing-error-response-docs",
        ] {
            assert!(!findings.contains(code), "unexpected {code}: {findings:?}");
        }
    }

    #[test]
    fn reports_changed_route_without_related_api_test() {
        let sources = BTreeMap::from([(
            "app/users.py".to_owned(),
            "@router.get(\"/users/{id}\")\ndef read_user(id: int):\n    return User(id=id)\n"
                .to_owned(),
        )]);
        let base = BTreeMap::new();
        let changed = BTreeSet::from(["app/users.py".to_owned()]);
        let context = SourceAnalysisContext::new(&sources, &base, &changed, true);
        let findings = analyze(&context);
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.code == "fastapi-route-without-integration-test")
                .count(),
            1
        );
    }
}
