use super::{LazyLock, Regex, matching_delimiter, rust_delimiter};

pub(super) struct RustQuoteWrapper {
    pattern: Vec<RustQuotePattern>,
    payload: String,
    pub(super) quote_path: String,
    pub(super) quote_name: String,
}

impl RustQuoteWrapper {
    pub(super) fn payload_span(
        &self,
        source: &str,
        opening: usize,
        closing: usize,
    ) -> Option<(usize, usize)> {
        let arguments = rust_macro_tokens(source, opening + 1, closing, 0)?;
        let mut found = None;
        rust_match_quote_arguments(&self.pattern, &arguments, &self.payload, &mut found)?;
        found
    }
}

struct RustMacroToken {
    text: String,
    children: Vec<RustMacroToken>,
    start: usize,
    end: usize,
}

enum RustQuotePattern {
    Literal(String),
    Group(String, Vec<Self>),
    Capture { name: String, identifier_only: bool },
    IdentifierList { separator: String, required: bool },
}

fn rust_macro_tokens(
    source: &str,
    mut offset: usize,
    end: usize,
    depth: usize,
) -> Option<Vec<RustMacroToken>> {
    if depth > 32 {
        return None;
    }
    let mut tokens = Vec::new();
    while offset < end {
        if source.as_bytes()[offset].is_ascii_whitespace() {
            offset += 1;
            continue;
        }
        let token = rust_macro_token(source, offset, end, depth)?;
        offset = token.end + 1;
        tokens.push(token);
    }
    Some(tokens)
}

fn rust_macro_token(
    source: &str,
    start: usize,
    end: usize,
    depth: usize,
) -> Option<RustMacroToken> {
    let bytes = source.as_bytes();
    if let Some((open, close)) = rust_delimiter(bytes[start]) {
        let closing = matching_delimiter(source, start, open, close)?;
        if closing >= end {
            return None;
        }
        return Some(RustMacroToken {
            text: source[start..start + 1].to_owned(),
            children: rust_macro_tokens(source, start + 1, closing, depth + 1)?,
            start,
            end: closing,
        });
    }
    if !bytes[start].is_ascii() {
        return None;
    }
    let length = if rust_macro_word_byte(bytes[start]) {
        bytes[start..end]
            .iter()
            .take_while(|&&byte| rust_macro_word_byte(byte))
            .count()
    } else {
        1
    };
    Some(RustMacroToken {
        text: source[start..start + length].to_owned(),
        children: Vec::new(),
        start,
        end: start + length - 1,
    })
}

fn rust_macro_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

pub(super) fn rust_forwarding_quote(source: &str, offset: usize) -> Option<RustQuoteWrapper> {
    let opening = offset + source[offset..].find(|character: char| !character.is_whitespace())?;
    let (open, close) = rust_delimiter(*source.as_bytes().get(opening)?)?;
    let closing = matching_delimiter(source, opening, open, close)?;
    let tokens = rust_macro_tokens(source, opening + 1, closing, 0)?;
    // One matcher only: multiple alternatives can select a runtime transcriber.
    if !(tokens.len() == 4 || tokens.len() == 5 && tokens[4].text == ";")
        || tokens[1].text != "="
        || tokens[2].text != ">"
        || rust_delimiter(tokens[0].text.as_bytes()[0]).is_none()
        || rust_delimiter(tokens[3].text.as_bytes()[0]).is_none()
    {
        return None;
    }
    let body_start = tokens[3].start + 1;
    let body_end = tokens[3].end;
    let body = &source[body_start..body_end];
    let mut forwards = RUST_QUOTE_FORWARD.captures_iter(body);
    let forward = forwards.next()?;
    if forwards.next().is_some() {
        return None;
    }
    let payload = forward["payload"].to_owned();
    let uses = RUST_QUOTE_VARIABLE
        .captures_iter(body)
        .filter(|captures| captures["name"] == payload)
        .count();
    if uses != 1 {
        return None;
    }
    let quoted = forward.get(0)?;
    // Inspect disjoint setup slices directly: capture offsets are UTF-8
    // boundaries, so neither byte reconstruction nor a masking allocation is needed.
    if RUST_QUOTE_SETUP_BRANCH.is_match(&body[..quoted.start()])
        || RUST_QUOTE_SETUP_BRANCH.is_match(&body[quoted.end()..])
    {
        return None;
    }
    Some(RustQuoteWrapper {
        pattern: rust_quote_pattern(tokens.into_iter().next()?.children, &payload)?,
        payload,
        quote_path: forward["path"].to_owned(),
        quote_name: forward["name"].to_owned(),
    })
}

fn rust_quote_pattern(tokens: Vec<RustMacroToken>, payload: &str) -> Option<Vec<RustQuotePattern>> {
    let mut tokens = tokens.into_iter();
    let mut pattern = Vec::new();
    while let Some(token) = tokens.next() {
        let item = match token.text.as_str() {
            "$" => rust_quote_metavariable(&mut tokens, payload)?,
            _ if rust_delimiter(token.text.as_bytes()[0]).is_some() => {
                RustQuotePattern::Group(token.text, rust_quote_pattern(token.children, payload)?)
            }
            _ => RustQuotePattern::Literal(token.text),
        };
        pattern.push(item);
    }
    Some(pattern)
}

fn rust_quote_metavariable(
    tokens: &mut std::vec::IntoIter<RustMacroToken>,
    payload: &str,
) -> Option<RustQuotePattern> {
    let name = tokens.next()?;
    if name.text == "(" {
        return rust_quote_identifier_list(name.children, tokens, payload);
    }
    let colon = tokens.next()?;
    let fragment = tokens.next()?;
    let identifier_only = match (colon.text.as_str(), fragment.text.as_str()) {
        (":", "ident") if name.text != payload => true,
        (":", "tt") => false,
        _ => return None,
    };
    Some(RustQuotePattern::Capture {
        name: name.text,
        identifier_only,
    })
}

fn rust_quote_identifier_list(
    repeated: Vec<RustMacroToken>,
    tokens: &mut std::vec::IntoIter<RustMacroToken>,
    payload: &str,
) -> Option<RustQuotePattern> {
    let [dollar, name, colon, fragment] = repeated.as_slice() else {
        return None;
    };
    if (
        dollar.text.as_str(),
        colon.text.as_str(),
        fragment.text.as_str(),
    ) != ("$", ":", "ident")
        || name.text == payload
    {
        return None;
    }
    let separator = tokens.next()?.text;
    let required = match tokens.next()?.text.as_str() {
        "*" => false,
        "+" => true,
        _ => return None,
    };
    // This bounded grammar supports a terminal identifier-list repetition,
    // not backtracking or arbitrary macro_rules expansion.
    if !tokens.as_slice().is_empty() {
        return None;
    }
    Some(RustQuotePattern::IdentifierList {
        separator,
        required,
    })
}

fn rust_match_quote_arguments(
    pattern: &[RustQuotePattern],
    arguments: &[RustMacroToken],
    payload: &str,
    found: &mut Option<(usize, usize)>,
) -> Option<()> {
    let mut arguments = arguments.iter();
    for item in pattern {
        if let RustQuotePattern::IdentifierList {
            separator,
            required,
        } = item
        {
            return rust_match_quote_identifiers(arguments.as_slice(), separator, *required);
        }
        item.match_argument(arguments.next()?, payload, found)?;
    }
    arguments.next().is_none().then_some(())
}

impl RustQuotePattern {
    fn match_argument(
        &self,
        argument: &RustMacroToken,
        payload: &str,
        found: &mut Option<(usize, usize)>,
    ) -> Option<()> {
        match self {
            Self::Literal(text) => (text == &argument.text).then_some(()),
            Self::Group(delimiter, pattern) => {
                if delimiter != &argument.text {
                    return None;
                }
                rust_match_quote_arguments(pattern, &argument.children, payload, found)
            }
            Self::Capture {
                name,
                identifier_only,
            } => {
                if *identifier_only && !rust_macro_identifier(argument) {
                    return None;
                }
                if name == payload && found.replace((argument.start, argument.end)).is_some() {
                    return None;
                }
                Some(())
            }
            Self::IdentifierList { .. } => None,
        }
    }
}

fn rust_match_quote_identifiers(
    arguments: &[RustMacroToken],
    separator: &str,
    required: bool,
) -> Option<()> {
    if arguments.is_empty() {
        return (!required).then_some(());
    }
    if arguments.len().is_multiple_of(2) {
        return None;
    }
    arguments
        .iter()
        .enumerate()
        .all(|(index, argument)| {
            if index.is_multiple_of(2) {
                rust_macro_identifier(argument)
            } else {
                argument.text == separator
            }
        })
        .then_some(())
}

fn rust_macro_identifier(token: &RustMacroToken) -> bool {
    token.children.is_empty()
        && token.text.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphabetic() || byte == b'_' || index > 0 && byte.is_ascii_digit()
        })
}

static RUST_QUOTE_FORWARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<path>(?:::)?(?:[A-Za-z_]\w*::)*)(?P<name>[A-Za-z_]\w*)\s*!\s*\$\s*(?P<payload>[A-Za-z_]\w*)")
        .expect("Rust quote forwarding regex must compile")
});
static RUST_QUOTE_VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\s*(?P<name>[A-Za-z_]\w*)").expect("Rust quote variable regex must compile")
});
static RUST_QUOTE_SETUP_BRANCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:if|for|while|loop|match|macro_rules|use|fn)\b|&&|\|\||!")
        .expect("Rust quote setup branch regex must compile")
});
