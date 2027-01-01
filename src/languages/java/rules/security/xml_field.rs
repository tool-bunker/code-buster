use super::{
    JAVA_XML_FACTORY_CALL, LazyLock, Regex, matching_delimiter, xml_factory_policy,
    xml_settings_before_use,
};

/// A final reference alone does not freeze the parser configuration. Require
/// straight-line construction and only reader creation through the field later.
pub(super) fn hardened(
    source: &str,
    code: &str,
    start: usize,
    binding: &str,
    factory: &str,
) -> Option<bool> {
    let policy = xml_factory_policy(factory)?;
    let class_open = code[..start].rfind('{')?;
    let header = CLASS.captures(&code[..class_open])?;
    let class = header.get(1)?.as_str();
    let class_end = matching_delimiter(code, class_open, '{', '}')?;
    let rest = code.get(start..class_end)?;
    let (signature, _) = rest.split_once('{')?;
    let constructor = CONSTRUCTOR.captures(signature)?;
    if constructor.get(1)?.as_str() != class
        || mentions(signature, binding)
        || code[class_open + 1..start].matches('=').count() != 1
    {
        return None;
    }
    let open = start + signature.len();
    let close = matching_delimiter(code, open, '{', '}')?;
    let body = &code[open + 1..close];
    let later = code.get(close + 1..class_end)?;
    if mentions(later, class)
        || !only_creators(later, binding, policy.creators)
        || !simple_setup(body, binding, policy.setter)
    {
        return None;
    }
    Some(xml_settings_before_use(
        &source[open + 1..=close],
        &code[open + 1..=close],
        binding,
        factory,
    ))
}

fn mentions(code: &str, name: &str) -> bool {
    WORD.find_iter(code).any(|word| word.as_str() == name)
}

fn only_creators(code: &str, binding: &str, creators: &[&str]) -> bool {
    WORD.find_iter(code)
        .filter(|word| word.as_str() == binding)
        .all(|word| {
            JAVA_XML_FACTORY_CALL
                .captures(&code[word.end()..])
                .and_then(|call| call.get(1))
                .is_some_and(|method| creators.contains(&method.as_str()))
        })
}

fn simple_setup(body: &str, binding: &str, setter: &str) -> bool {
    body.split(';').map(str::trim).all(|statement| {
        statement.is_empty()
            || FIELD_COPY.is_match(statement)
            || statement
                .strip_prefix(binding)
                .and_then(|rest| JAVA_XML_FACTORY_CALL.captures(rest))
                .and_then(|call| call.get(1))
                .is_some_and(|method| method.as_str() == setter)
    })
}

static CLASS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bclass\s+([\w$]+)[^;{}()]*$").unwrap());
static CONSTRUCTOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(?:[^;{}()=]+;\s*)*(?:(?:public|private|protected)\s+)?([\w$]+)\s*\([^;{}()]*\)\s*$",
    )
    .unwrap()
});
static FIELD_COPY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^this\.[\w$]+\s*=\s*[\w$]+$").unwrap());
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\w$]+").unwrap());
