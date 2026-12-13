use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn dart_forwarding_constructor_lines(
    lines: &[&str],
    source_path: &str,
) -> BTreeSet<usize> {
    if !source_path.to_ascii_lowercase().ends_with(".dart") {
        return BTreeSet::new();
    }
    let classes = dart_class_names(lines);
    let mut excluded = BTreeSet::new();
    let mut index = 0;
    while index < lines.len() {
        if !is_dart_constructor_candidate(lines[index], &classes) {
            index += 1;
            continue;
        }
        let start = index;
        let (declaration, end) = dart_constructor_declaration(lines, start);
        if is_dart_forwarding_constructor(&declaration) {
            excluded.extend(start + 1..=end + 1);
        }
        index = end + 1;
    }
    excluded
}

fn dart_class_names(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| DART_CLASS.captures(line))
        .map(|captures| captures[1].to_owned())
        .collect()
}

fn is_dart_constructor_candidate(line: &str, classes: &[String]) -> bool {
    let trimmed = line.trim_start();
    let constructor = ["const ", "factory ", "external "]
        .into_iter()
        .find_map(|modifier| trimmed.strip_prefix(modifier))
        .unwrap_or(trimmed);
    classes
        .iter()
        .any(|class_name| dart_constructor_start(constructor, class_name))
}

#[derive(Default)]
struct ParenthesisBalance {
    depth: isize,
    saw_open: bool,
}

impl ParenthesisBalance {
    fn observe(&mut self, line: &str) {
        for character in line.chars() {
            match character {
                '(' => {
                    self.depth += 1;
                    self.saw_open = true;
                }
                ')' => self.depth -= 1,
                _ => {}
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.saw_open && self.depth == 0
    }
}

fn dart_constructor_declaration(lines: &[&str], start: usize) -> (String, usize) {
    let mut declaration = String::new();
    let mut balance = ParenthesisBalance::default();
    for (offset, line) in lines[start..].iter().enumerate() {
        declaration.push_str(line.trim());
        declaration.push(' ');
        balance.observe(line);
        if balance.is_closed() || offset > 30 {
            return (declaration, start + offset);
        }
    }
    (declaration, lines.len())
}

fn is_dart_forwarding_constructor(declaration: &str) -> bool {
    let Some(open) = declaration.find('(') else {
        return false;
    };
    let Some(close) = declaration.rfind(')').filter(|close| *close > open) else {
        return false;
    };
    let parameters = &declaration[open + 1..close];
    let trailing = declaration[close + 1..].trim();
    !parameters.trim().is_empty()
        && trailing.starts_with(';')
        && split_parameters(parameters).iter().all(|parameter| {
            let parameter = parameter.trim();
            parameter.contains("this.") || parameter.contains("super.")
        })
}

fn dart_constructor_start(source: &str, class_name: &str) -> bool {
    let Some(remainder) = source.strip_prefix(class_name) else {
        return false;
    };
    if remainder.starts_with('(') {
        return true;
    }
    let Some(named) = remainder.strip_prefix('.') else {
        return false;
    };
    let name_end = named
        .find(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '_' | '$'))
        })
        .unwrap_or(named.len());
    name_end > 0 && named[name_end..].trim_start().starts_with('(')
}

fn split_parameters(parameters: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut depth = 0isize;
    for character in parameters.chars() {
        match character {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth -= 1,
            ',' if depth == 0 => {
                result.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(character);
    }
    result.push(current);
    result
}

static DART_CLASS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bclass\s+([A-Za-z_$][\w$]*)").expect("Dart class regex must compile")
});
