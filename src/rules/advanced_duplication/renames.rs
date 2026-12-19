use super::*;
use crate::constant_arguments::required_parameter_names;
use std::fmt::Write;

static BINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:let(?:\s+mut)?|const|var|final)\s+([a-zA-Z_]\w*)\s*(?:=|:)").unwrap()
});
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*\b").unwrap());

pub(super) struct RenamedSource {
    text: String,
    bindings: Vec<(String, usize)>,
}

impl RenamedSource {
    pub(super) fn matches(&self, other: &Self) -> bool {
        self.text == other.text
            && self
                .bindings
                .iter()
                .zip(&other.bindings)
                .any(|((left, uses), (right, _))| left != right && *uses >= 2)
    }
}

pub(super) fn normalize(function: &FunctionSource) -> Option<RenamedSource> {
    let comparison = comparison::source(function)?;
    let source = comparison.as_ref();
    if source.contains(['\0', '`']) || function.contract_signature {
        return None;
    }
    let masked = crate::duplication::duplication_mask(&function.path, source)?;
    let mut bindings = required_parameter_names(function)?;
    bindings.extend(
        BINDING
            .captures_iter(&masked)
            .map(|capture| capture[1].to_owned()),
    );
    let mut names = BTreeMap::new();
    for (index, name) in bindings.iter().enumerate() {
        if name == &function.name || names.insert(name.as_str(), index).is_some() {
            return None;
        }
    }
    let mut uses = vec![0; bindings.len()];
    let mut text = String::new();
    let mut start = 0;
    for word in WORD.find_iter(&masked) {
        let Some(&slot) = names.get(word.as_str()) else {
            continue;
        };
        if masked[..word.start()].trim_end().ends_with('.') {
            continue;
        }
        text.push_str(&source[start..word.start()]);
        write!(text, "\0{slot}\0").unwrap();
        start = word.end();
        uses[slot] += 1;
    }
    text.push_str(&source[start..]);
    Some(RenamedSource {
        text,
        bindings: bindings.into_iter().zip(uses).collect(),
    })
}
