use super::{BTreeMap, ContractSignature, FunctionSource, LazyLock, OnceCell, Regex};

pub(super) fn collect(
    fragment: &FunctionSource,
    signatures: &mut BTreeMap<String, ContractSignature>,
) {
    let source = &fragment.source;
    let mask = OnceCell::new();
    for captures in HTTP_CONTRACT.captures_iter(source) {
        let (Some(complete), Some(method), Some(endpoint)) =
            (captures.get(0), captures.get(1), captures.get(2))
        else {
            continue;
        };
        let method = method.as_str().to_ascii_uppercase();
        let Some(endpoint) = route(
            fragment,
            &mask,
            complete.start(),
            &method,
            endpoint.as_str(),
        ) else {
            continue;
        };
        let id = format!("http:{method}:{endpoint}");
        signatures.insert(
            id.clone(),
            ContractSignature {
                id,
                label: format!("HTTP {method} {endpoint}"),
                confidence: "high",
                offset: complete.start(),
            },
        );
    }
}

fn normalize_endpoint(endpoint: &str) -> String {
    let without_query = endpoint.split('?').next().unwrap_or_default();
    let interpolated = ENDPOINT_INTERPOLATION.replace_all(without_query, "{value}");
    interpolated
        .split('/')
        .map(|segment| {
            if !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit()) {
                "{number}"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

static HTTP_CONTRACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(get|post|put|patch|delete)\s*\(\s*(?:Uri\.parse\(\s*)?["']([^"']+)["']"#)
        .expect("HTTP contract regex must compile")
});
static ENDPOINT_INTERPOLATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{?[A-Za-z_]\w*\}?").expect("endpoint interpolation regex must compile")
});

fn route(
    fragment: &FunctionSource,
    mask: &OnceCell<String>,
    start: usize,
    method: &str,
    endpoint: &str,
) -> Option<String> {
    if !endpoint.starts_with('/') {
        return None;
    }
    let source = &fragment.source;
    let prefix = match fragment.path.rsplit('.').next().unwrap_or_default() {
        "py" | "pyw" => {
            let code = mask
                .get_or_init(|| crate::dependency_graph::mask_python_strings_and_comments(source));
            if code.as_bytes()[start] == b' '
                || (method == "GET" && !python_request(&code[..start]))
            {
                return None;
            }
            ""
        }
        "go" => {
            let code = mask.get_or_init(|| crate::go_rules::go_structure(source));
            if code.as_bytes()[start] == b' ' {
                return None;
            }
            go_group(&source[..start], &code[..start]).unwrap_or_default()
        }
        _ => "",
    };
    Some(normalize_endpoint(&format!(
        "{}{endpoint}",
        prefix.trim_end_matches('/')
    )))
}

// Python mapping.get also accepts slash-prefixed keys. Require client or
// routing evidence for member calls, including a directly awaited request.
fn python_request(before: &str) -> bool {
    let Some(receiver) = before.trim_end().strip_suffix('.') else {
        return true;
    };
    PYTHON_HTTP_RECEIVER.is_match(receiver.trim_end())
}

static PYTHON_HTTP_RECEIVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\bawait\s+[\w.]+|\b(?:requests|httpx|app|router|api|http|session|client)|\w+(?:client|session|router|_api|_http))$")
        .expect("fixed Python request receiver pattern")
});

fn go_group<'a>(source: &'a str, code: &str) -> Option<&'a str> {
    let receiver = code.trim_end().strip_suffix('.')?.trim_end();
    let name = receiver
        .rsplit(|c: char| !c.is_alphanumeric() && c != '_')
        .next()?;
    GO_GROUP
        .captures_iter(source)
        .filter(|binding| {
            binding.get(1).is_some_and(|target| {
                target.as_str() == name && code.as_bytes()[target.start()] != b' '
            })
        })
        .last()?
        .get(2)
        .map(|prefix| prefix.as_str())
}

static GO_GROUP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*(\w+)\s*:?=\s*\w+\.Group\(\s*"(/[^"\r\n]*)"\s*\)"#)
        .expect("fixed Go route group pattern")
});
