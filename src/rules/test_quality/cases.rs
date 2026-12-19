use super::{TestFile, direct, matching_delimiter};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

struct Case<'a> {
    name: &'a str,
    start: usize,
    body_start: usize,
    body: &'a str,
    disabled: Option<usize>,
}

impl TestFile<'_> {
    pub(super) fn cases(&mut self, language: &str, code: &str, base: Option<(&str, &str)>) {
        let cases = collect(language, self.source, code);
        for case in &cases {
            self.review_body(language, case);
        }
        let old = base
            .map(|(source, mask)| unique(collect(language, source, mask)))
            .unwrap_or_default();
        for (name, case) in unique(cases) {
            let Some(current) = case else { continue };
            self.review_case(
                language,
                &current,
                old.get(name).and_then(Option::as_ref),
                code,
            );
        }
    }

    fn review_body(&mut self, language: &str, case: &Case<'_>) {
        if language == "rust" {
            self.rust_assertions(case.body, case.body_start);
        }
        if self.hits.is_empty() {
            return;
        }
        let equality = checks_equality(case.name);
        let counts = matches!(language, "javascript" | "typescript") && counts_assertions(case);
        if !equality && !counts {
            return;
        }
        let end = case.body_start + case.body.len();
        let remove: Vec<_> = self
            .hits
            .range(case.body_start..end)
            .filter_map(|(&pos, &id)| {
                ((equality && id == "test-self-comparison")
                    || (counts && id == "test-constant-assertion"))
                    .then_some(pos)
            })
            .collect();
        for pos in remove {
            self.hits.remove(&pos);
        }
    }

    fn review_case(
        &mut self,
        language: &str,
        current: &Case<'_>,
        previous: Option<&Case<'_>>,
        code: &str,
    ) {
        let body = current.body.trim();
        if current.disabled.is_none()
            && !framework_verifies(language, current, code)
            && (body.is_empty() || language == "python" && matches!(body, "pass" | "..."))
        {
            self.hits.insert(current.start, "test-without-verification");
        }
        let Some(previous) = previous else {
            return;
        };
        if previous.disabled.is_some() {
            return;
        }
        if let Some(start) = current.disabled {
            self.hits.insert(start, "test-newly-disabled");
        } else if weakened(language, previous.body.trim(), body) {
            let start = current.body_start + current.body.len() - current.body.trim_start().len();
            self.hits.insert(start, "test-assertion-weakened");
        }
    }
}

// Repeated names in nested suites or modules cannot be paired safely.
fn unique(cases: Vec<Case<'_>>) -> BTreeMap<&str, Option<Case<'_>>> {
    let mut result = BTreeMap::new();
    for case in cases {
        result
            .entry(case.name)
            .and_modify(|entry| *entry = None)
            .or_insert(Some(case));
    }
    result
}

fn collect<'a>(language: &str, source: &'a str, code: &'a str) -> Vec<Case<'a>> {
    if language == "python" {
        return python_cases(code);
    }
    static JS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
        r#"\b(?<test>x?(?:test|it))(?<skip>\.skip)?\s*\(\s*(?:'(?<name>[^'\\\r\n]+)'|"(?<alt>[^"\\\r\n]+)")\s*,\s*"#,
        r"(?:async\s*)?(?:\(\s*\)\s*=>|function\s*\(\s*\))\s*\{"
    )).unwrap()
    });
    static RUST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?<attrs>(?:#\s*\[\s*(?:ignore(?:\s*=\s*)?|(?:tokio::|async_std::)?test)\s*\]\s*)+)",
            r"(?:async\s+)?fn\s+(?<name>\w+)\s*\(\s*\)\s*\{"
        ))
        .unwrap()
    });
    static JAVA: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
        r"(?<attrs>(?:@(?:Test|Disabled|Ignore)\b(?:\s*\(\s*\))?\s*)+)",
        r"(?:(?:public|protected|private|final)\s+)*void\s+(?<name>\w+)\s*\(\s*\)\s*(?:throws\s+[\w.]+\s*)?\{"
    )).unwrap()
    });
    static GO: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"\bfunc\s+(?<name>Test[A-Z_0-9]\w*)\s*\(\s*(?<param>\w+)\s+\*testing\.T\s*\)\s*\{",
        )
        .unwrap()
    });
    let (pattern, text) = match language {
        "rust" => (&*RUST, code),
        "go" => (&*GO, code),
        "java" => (&*JAVA, code),
        _ => (&*JS, source),
    };
    pattern
        .captures_iter(text)
        .filter_map(|hit| braced_case(&hit, code))
        .collect()
}

fn braced_case<'a>(hit: &regex::Captures<'a>, code: &'a str) -> Option<Case<'a>> {
    let header = hit.get(0)?;
    let title = hit.name("name").or_else(|| hit.name("alt"))?;
    let start = header.start();
    let open = header.end() - 1;
    if let Some(test) = hit.name("test")
        && (!code[start..].starts_with(test.as_str())
            || !direct(code, start)
            || code.as_bytes()[open] != b'{')
    {
        return None;
    }
    let end = matching_delimiter(code, open, b'{', b'}')?;
    let body = &code[open + 1..end];
    let disabled = if let Some(attrs) = hit.name("attrs") {
        let attrs = attrs.as_str();
        if !attrs.contains("@Test") && !attrs.contains("test") {
            return None;
        }
        attrs
            .find("ignore")
            .or_else(|| attrs.find("@Disabled"))
            .or_else(|| attrs.find("@Ignore"))
            .map(|offset| start + offset)
    } else if let Some(param) = hit.name("param") {
        go_skip(body, param.as_str(), end)
    } else {
        (hit.name("skip").is_some() || header.as_str().starts_with('x')).then_some(start)
    };
    Some(Case {
        name: title.as_str(),
        start,
        body_start: open + 1,
        body,
        disabled,
    })
}

fn go_skip(body: &str, receiver: &str, end: usize) -> Option<usize> {
    let first = body.trim_start();
    let call = first.strip_prefix(receiver)?;
    [".Skip(", ".Skipf(", ".SkipNow("]
        .iter()
        .any(|method| call.starts_with(method))
        .then_some(end - first.len())
}

fn python_cases(code: &str) -> Vec<Case<'_>> {
    static HEADER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?m)^(?:([ \t]*)@(?:pytest\.mark\.skip|unittest\.skip)\b(?:\([^\n]*\))?[ \t]*\r?\n)?",
            r"([ \t]*)(?:async[ \t]+)?def[ \t]+(test\w*)\([^\n]*\)[ \t]*(?:->[ \t]*None[ \t]*)?:"
        ))
        .unwrap()
    });
    let mut cases = Vec::new();
    let mut lines = code.split_inclusive('\n');
    let mut offset = 0;
    let mut scopes: Vec<(usize, &str)> = Vec::new();
    for hit in HEADER.captures_iter(code) {
        let (Some(header), Some(name)) = (hit.get(0), hit.get(3)) else {
            continue;
        };
        while offset < header.start() {
            let Some(line) = lines.next() else {
                break;
            };
            offset += line.len();
            track_python_scope(&mut scopes, line);
        }
        scopes.retain(|(depth, _)| *depth < hit[2].len());
        if !python_test_owner(&scopes) {
            continue;
        }
        let mut end = header.end();
        for (index, line) in code[header.end()..].split_inclusive('\n').enumerate() {
            if index > 0
                && !line.trim().is_empty()
                && line.len() - line.trim_start().len() <= hit[2].len()
            {
                break;
            }
            end += line.len();
        }
        cases.push(Case {
            name: name.as_str(),
            start: header.start(),
            body_start: header.end(),
            body: &code[header.end()..end],
            disabled: hit.get(1).map(|_| header.start()),
        });
    }
    cases
}

fn weakened(language: &str, before: &str, after: &str) -> bool {
    static EXACT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^expect\(\s*(\w+)\s*\)\.(?:toBe|toEqual|toStrictEqual)\(\s*(?:true|false|\d+)\s*\)\s*;?$").unwrap()
    });
    static DEFINED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^expect\(\s*(\w+)\s*\)\.toBeDefined\(\s*\)\s*;?$").unwrap());
    static PY_EXACT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^assert\s+(\w+)\s*==\s*(?:True|False|\d+)$").unwrap());
    static PY_PRESENT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^assert\s+(\w+)\s+is\s+not\s+None$").unwrap());
    static JAVA_EXACT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^assertEquals\(\s*(?:true|false|\d+)\s*,\s*(\w+)\s*\);$").unwrap()
    });
    static JAVA_PRESENT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^assertNotNull\(\s*(\w+)\s*\);$").unwrap());
    let (exact, present) = match language {
        "python" => (&PY_EXACT, &PY_PRESENT),
        "java" => (&JAVA_EXACT, &JAVA_PRESENT),
        "javascript" | "typescript" => (&EXACT, &DEFINED),
        _ => return false,
    };
    matches!((exact.captures(before),present.captures(after)),(Some(old),Some(new)) if old[1]==new[1])
}

// Equality contracts deliberately compare a value to itself to verify reflexivity.
fn checks_equality(name: &str) -> bool {
    name.split(|c: char| !c.is_alphanumeric()).any(|part| {
        matches!(
            part,
            "eq" | "equality" | "reflexive" | "reflexivity" | "comparisons"
        )
    }) || name.contains("equal_to_self")
}

fn counts_assertions(case: &Case<'_>) -> bool {
    static COUNT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\bexpect\.(?:hasAssertions|assertions)\s*\(").unwrap());
    case.name.contains("assertions") && COUNT.is_match(case.body)
}

fn framework_verifies(language: &str, case: &Case<'_>, code: &str) -> bool {
    match language {
        "java" if matches!(case.name, "contextLoads" | "testContextLoads") => {
            spring_startup(&code[..case.start])
        }
        "python" => {
            let previous = code[..case.start]
                .trim_end()
                .lines()
                .next_back()
                .unwrap_or_default()
                .trim();
            previous.starts_with("@scenario(") && code.contains("from pytest_bdd import")
        }
        _ => false,
    }
}

// Functions defined inside other functions are helpers, even in a test module.
fn python_test_owner(scopes: &[(usize, &str)]) -> bool {
    if scopes.iter().any(|(_, s)| !s.starts_with("class ")) {
        return false;
    }
    scopes.last().is_none_or(|(_, s)| {
        s.starts_with("class Test")
            || s.contains("TestCase")
            || s.contains("Tests")
            || s.contains("Test(")
    })
}

fn track_python_scope<'a>(scopes: &mut Vec<(usize, &'a str)>, line: &'a str) {
    let text = line.trim_start();
    if text.is_empty() {
        return;
    }
    let indent = line.len() - text.len();
    scopes.retain(|(depth, _)| *depth < indent);
    if text.starts_with("class ") || text.starts_with("def ") || text.starts_with("async def ") {
        scopes.push((indent, text));
    }
}

fn spring_startup(prefix: &str) -> bool {
    static CLASS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bclass\s+\w+").unwrap());
    let Some(class) = CLASS.find_iter(prefix).last() else {
        return false;
    };
    let annotations = prefix[..class.start()]
        .rsplit([';', '{', '}'])
        .next()
        .unwrap_or_default();
    annotations.contains("@SpringBootTest")
}
