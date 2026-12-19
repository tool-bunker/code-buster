use super::{BTreeSet, LazyLock, Regex};

static ENUM_BODY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\benum\s+@?\w+\s*(?::\s*[\w.:]+\s*)?\{([^{}]*)\}").unwrap());
static ATTRIBUTE_BASE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*:\s*(?:global::)?(?:System\.)?Attribute\b").unwrap());

pub(super) fn attribute_name<'a>(
    path: &str,
    declaration: regex::Match<'a>,
    code: &str,
) -> Option<&'a str> {
    let name = declaration.as_str().strip_suffix("Attribute")?;
    (path.ends_with(".cs") && ATTRIBUTE_BASE.is_match(&code[declaration.end()..])).then_some(name)
}

static ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)(?:^[ \t]*|[,{]\s*)\[\s*([A-Za-z_]\w*)\s*[(\]]").unwrap());

// Offsets refer to the existing C# mask, which preserves interpolation
// expressions and blanks comments and strings.
#[derive(Default)]
pub(super) struct References {
    members: BTreeSet<usize>,
    attributes: BTreeSet<usize>,
}

impl References {
    pub(super) fn collect(path: &str, code: &str) -> Self {
        let mut result = Self::default();
        if !path.ends_with(".cs") {
            return result;
        }
        for captures in ENUM_BODY.captures_iter(code) {
            let body = captures.get(1).unwrap();
            result.record_members(body.as_str(), body.start());
        }
        if code.contains('[') {
            result.attributes.extend(
                ATTRIBUTE
                    .captures_iter(code)
                    .filter_map(|c| c.get(1).map(|name| name.start())),
            );
        }
        result
    }

    // Only the declaration name is local. Attribute arguments and
    // initializer expressions can still refer to other source files.
    fn record_members(&mut self, body: &str, start: usize) {
        let mut depth = 0usize;
        let mut expect_name = true;
        for (offset, byte) in body
            .bytes()
            .enumerate()
            .filter(|(_, b)| !b.is_ascii_whitespace())
        {
            match (depth, byte) {
                (_, b'[' | b'(') => depth += 1,
                (_, b']' | b')') => depth = depth.saturating_sub(1),
                (0, b',') => expect_name = true,
                (0, b'@') => (),
                (0, _) if expect_name => {
                    self.members.insert(start + offset);
                    expect_name = false;
                }
                _ => (),
            }
        }
    }

    pub(super) fn is_member(&self, offset: usize) -> bool {
        self.members.contains(&offset)
    }

    pub(super) fn is_attribute(&self, offset: usize) -> bool {
        self.attributes.contains(&offset)
    }
}
