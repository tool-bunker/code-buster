use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|[;{}])\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*=\s*",
    )
    .unwrap()
});

static EMBEDDED_JSON_PARSE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^JSON\.parse\(\s*document\.(?:querySelector|getElementById)\([^)]*\)\.(?:innerText|textContent)\s*\)").unwrap()
});

static JSON_ROUND_TRIP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^JSON\.parse\s*\(\s*JSON\.stringify\s*\(").unwrap());

static JSON_PARSE_VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^JSON\.parse\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\)").unwrap()
});

#[derive(Default)]
pub(super) struct Inputs<'a> {
    processed: usize,
    stringified: BTreeSet<&'a str>,
}

impl<'a> Inputs<'a> {
    // Calls arrive in source order. Only completed lines affect a lookup,
    // even when a round trip and an untrusted parse share a line.
    pub(super) fn recognizes(&mut self, suffix: &str, previous: &[&'a str]) -> bool {
        let call = suffix.split('\n').next().unwrap_or_default();
        if JSON_ROUND_TRIP.is_match(call) || EMBEDDED_JSON_PARSE.is_match(call) {
            return true;
        }
        let Some(variable) = JSON_PARSE_VARIABLE.captures(call) else {
            return false;
        };
        for line in &previous[self.processed..] {
            self.record(line.trim());
        }
        self.processed = previous.len();
        self.stringified.contains(&variable[1])
    }

    fn record(&mut self, line: &'a str) {
        if line.contains("function ") || line.contains("=>") {
            self.stringified.clear();
        }
        if !line.contains('=') || (self.stringified.is_empty() && !line.contains("JSON.stringify("))
        {
            return;
        }
        for assignment in ASSIGNMENT.captures_iter(line) {
            let (Some(prefix), Some(variable)) = (assignment.get(0), assignment.get(1)) else {
                continue;
            };
            let name = variable.as_str();
            let start = prefix.end();
            if line[start..].trim_start().starts_with("JSON.stringify(") {
                self.stringified.insert(name);
            } else {
                self.stringified.remove(name);
            }
        }
    }
}

#[test]
fn unknown_inputs_are_untrusted() {
    let mut inputs = Inputs::default();
    assert!(!inputs.recognizes("JSON.parse()", &[]));
    assert!(!inputs.recognizes("JSON.parse(payload)", &[]));
}
