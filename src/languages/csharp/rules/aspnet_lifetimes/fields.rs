use super::{
    BTreeMap, BTreeSet, CONTROLLER_PROPERTIES, Class, HTTP_ACCESSOR, HTTP_CONTEXT, LazyLock,
    Method, Regex, Source, State, declares, line_at, parameters, unqualified,
};

pub(super) fn request_field_origins<'a>(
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
        let parameter_types = std::cell::LazyCell::new(|| parameters(method.parameters));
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
            .filter_map(|capture| FieldWrite::own_field(capture, body, fields))
            .filter(|write| {
                write.has_request_origin(source, scope, fields, &parameter_types)
                    && write.resolves_here(body, &parameter_types)
            });
        for write in writes {
            if constructor && write.via_accessor {
                write.report_cached_context(state, source.code, body_start);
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

    fn report_cached_context(&self, state: &mut State<'_>, code: &str, body_start: usize) {
        state.add(
            "aspnet-cached-http-context",
            line_at(code, body_start + self.span.start()),
            &format!("Constructor caches {}.HttpContext in field {}; retain IHttpContextAccessor and read HttpContext only during the request.", self.root, self.field),
            false,
        );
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

static FIELD_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(this\s*\.)\s*)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)(\s*\.\s*HttpContext\s*!?)?\s*;",
    )
    .unwrap()
});
