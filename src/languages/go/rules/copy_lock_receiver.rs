use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::{GoStructureState, finding, go_structure};
use crate::findings::Finding;
use crate::trivial_wrappers::matching_delimiter;

pub(super) fn analyze(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let files = sources
        .iter()
        .filter_map(|(path, source)| GoFile::read(path, source))
        .collect::<Vec<_>>();
    let mut packages = BTreeMap::<(&str, &str), Vec<&GoFile<'_>>>::new();
    for file in &files {
        packages
            .entry((file.directory(), &file.package))
            .or_default()
            .push(file);
    }
    let mut findings = Vec::new();
    for files in packages.values() {
        analyze_package(files, &mut findings);
    }
    findings.sort_by(|left, right| left.path.cmp(&right.path).then(left.line.cmp(&right.line)));
    findings
}

fn analyze_package(files: &[&GoFile<'_>], findings: &mut Vec<Finding>) {
    let mut bindings = BTreeMap::<&str, usize>::new();
    let mut types = BTreeMap::<&str, Vec<(&GoFile<'_>, &TypeDeclaration)>>::new();
    for file in files {
        for (name, count) in &file.bindings {
            *bindings.entry(name).or_default() += count;
        }
        for declaration in &file.types {
            types
                .entry(&declaration.name)
                .or_default()
                .push((file, declaration));
        }
    }
    let lock_types = types
        .iter()
        .filter_map(|(name, declarations)| {
            if bindings.get(name).copied() != Some(1) || declarations.len() != 1 {
                return None;
            }
            let (file, declaration) = declarations[0];
            let body = declaration.body.as_ref()?;
            let contains_lock = specifications(&file.structure[body.clone()])
                .filter_map(|field| LOCK_FIELD.captures(field))
                .any(|field| {
                    let alias = &field["alias"];
                    file.imports.get(alias) == Some(&true) && !bindings.contains_key(alias)
                });
            contains_lock.then_some(*name)
        })
        .collect::<BTreeSet<_>>();
    for file in files {
        for method in &file.methods {
            if !lock_types.contains(method.receiver.as_str())
                || file.imports.contains_key(&method.receiver)
            {
                continue;
            }
            findings.push(finding(
                "go-copy-lock-receiver",
                file.path,
                method.line,
                format!(
                    "value receiver `{}` in method `{}` copies a sync.Mutex or sync.RWMutex; use a pointer receiver `*{}`",
                    method.receiver, method.name, method.receiver
                ),
                Vec::new(),
            ));
        }
    }
}

struct GoFile<'a> {
    path: &'a str,
    package: String,
    structure: String,
    imports: BTreeMap<String, bool>,
    bindings: BTreeMap<String, usize>,
    types: Vec<TypeDeclaration>,
    methods: Vec<Method>,
}

struct TypeDeclaration {
    name: String,
    body: Option<Range<usize>>,
}

struct Method {
    receiver: String,
    name: String,
    line: usize,
}

impl<'a> GoFile<'a> {
    fn read(path: &'a str, source: &str) -> Option<Self> {
        let mut file = Self {
            path,
            package: String::new(),
            structure: go_structure(source),
            imports: BTreeMap::new(),
            bindings: BTreeMap::new(),
            types: Vec::new(),
            methods: Vec::new(),
        };
        // The shared function extractor only recognizes single-line receivers.
        // Top-level masked declarations also cover multiline receivers without
        // treating function literals or local types as package declarations.
        let declarations = top_level_declarations(&file.structure);
        let mut package_count = 0;
        for (kind, end, line) in declarations {
            match kind {
                "package" => {
                    package_count += 1;
                    file.package = NAME
                        .find(&file.structure[end..])?
                        .as_str()
                        .trim()
                        .to_owned();
                }
                "import" => file.read_import(source, end),
                "type" | "var" | "const" => file.read_bindings(kind, end),
                "func" => {
                    let suffix = &file.structure[end..];
                    if let Some(method) = METHOD.captures(suffix) {
                        file.methods.push(Method {
                            receiver: method["receiver"].to_owned(),
                            name: method["name"].to_owned(),
                            line,
                        });
                    } else if let Some(name) = NAME.find(suffix) {
                        *file
                            .bindings
                            .entry(name.as_str().trim().to_owned())
                            .or_default() += 1;
                    }
                }
                _ => {}
            }
        }
        (package_count == 1).then_some(file)
    }

    fn directory(&self) -> &str {
        self.path
            .rsplit_once(['/', '\\'])
            .map_or("", |(directory, _)| directory)
    }

    fn read_import(&mut self, source: &str, end: usize) {
        let suffix = &self.structure[end..];
        let start = end + suffix.len() - suffix.trim_start().len();
        let grouped = self.structure.as_bytes().get(start) == Some(&b'(');
        let range = if grouped {
            let Some(close) = matching_delimiter(&self.structure, start, b'(', b')') else {
                return;
            };
            start + 1..close
        } else {
            // Read only the first lexical import literal. Newlines and
            // semicolons inside comments cannot terminate the import.
            end..source.len()
        };
        for (alias, canonical) in
            import_bindings(&source[range.clone()], &self.structure[range], !grouped)
        {
            self.imports
                .entry(alias)
                .and_modify(|previous| *previous = false)
                .or_insert(canonical);
        }
    }

    fn read_bindings(&mut self, kind: &str, end: usize) {
        let suffix = &self.structure[end..];
        let start = end + suffix.len() - suffix.trim_start().len();
        let range = if self.structure.as_bytes().get(start) == Some(&b'(') {
            let Some(close) = matching_delimiter(&self.structure, start, b'(', b')') else {
                return;
            };
            start + 1..close
        } else {
            start..self.structure.len()
        };
        let specs = specifications(&self.structure[range.clone()]);
        for spec in specs.take(if start == range.start { 1 } else { usize::MAX }) {
            let Some(names) = BINDING_NAMES.find(spec) else {
                continue;
            };
            for name in names.as_str().split(',').map(str::trim) {
                *self.bindings.entry(name.to_owned()).or_default() += 1;
            }
            if kind != "type" {
                continue;
            }
            let name = names.as_str().trim().to_owned();
            let body = STRUCT.captures(spec).and_then(|captures| {
                let open = captures.name("open")?.start();
                let close = matching_delimiter(spec, open, b'{', b'}')?;
                let offset = spec.as_ptr() as usize - self.structure.as_ptr() as usize;
                Some(offset + open + 1..offset + close)
            });
            self.types.push(TypeDeclaration { name, body });
        }
    }
}

fn top_level_declarations(structure: &str) -> Vec<(&'static str, usize, usize)> {
    let mut result = Vec::new();
    let mut scanned = 0;
    let mut depth = 0isize;
    let mut line = 1;
    for declaration in DECLARATION.find_iter(structure) {
        for byte in &structure.as_bytes()[scanned..declaration.start()] {
            match byte {
                b'{' | b'(' | b'[' => depth += 1,
                b'}' | b')' | b']' => depth -= 1,
                b'\n' => line += 1,
                _ => {}
            }
        }
        if depth == 0 {
            let kind = match declaration.as_str() {
                "package" => "package",
                "import" => "import",
                "type" => "type",
                "var" => "var",
                "const" => "const",
                "func" => "func",
                _ => unreachable!("declaration regex only matches Go declaration keywords"),
            };
            result.push((kind, declaration.end(), line));
        }
        scanned = declaration.end();
    }
    result
}

// Split Go field/declaration specifications without splitting nested types or
// continuation lines. Comments and tags have already been masked by go_structure.
fn specifications(structure: &str) -> impl Iterator<Item = &str> {
    let mut bytes = structure.bytes().enumerate();
    let mut start = 0;
    let mut depth = 0isize;
    let mut previous = b' ';
    std::iter::from_fn(move || {
        for (index, byte) in bytes.by_ref() {
            match byte {
                b'{' | b'(' | b'[' => depth += 1,
                b'}' | b')' | b']' => depth -= 1,
                _ => {}
            }
            let separator = byte == b';' || byte == b'\n' && !matches!(previous, b'.' | b',');
            if !byte.is_ascii_whitespace() {
                previous = byte;
            }
            if depth == 0 && separator {
                let specification = &structure[start..index];
                start = index + 1;
                if !specification.trim().is_empty() {
                    return Some(specification);
                }
            }
        }
        let tail = &structure[start..];
        start = structure.len();
        (!tail.trim().is_empty()).then_some(tail)
    })
}

fn import_bindings(source: &str, structure: &str, single: bool) -> Vec<(String, bool)> {
    let mut bindings = Vec::new();
    let mut state = GoStructureState::Code;
    let mut scratch = Vec::with_capacity(2);
    let mut index = 0;
    let mut spec_start = 0;
    let mut literal_start = None;
    while index < source.len() {
        if matches!(state, GoStructureState::Code)
            && matches!(source.as_bytes()[index], b'"' | b'`')
        {
            literal_start = Some(index);
        }
        state = state.mask_next(source.as_bytes(), &mut index, &mut scratch);
        scratch.clear();
        if !matches!(state, GoStructureState::Code) {
            continue;
        }
        let Some(start) = literal_start.take() else {
            continue;
        };
        let path = &source[start + 1..index - 1];
        let alias = structure[spec_start..start]
            .trim()
            .trim_start_matches(';')
            .trim();
        let alias = if alias.is_empty() {
            path.rsplit('/').next().unwrap_or_default()
        } else {
            alias
        };
        if IDENTIFIER.is_match(alias) && alias != "_" {
            bindings.push((alias.to_owned(), path == "sync"));
        }
        spec_start = index;
        if single {
            break;
        }
    }
    bindings
}

static DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:package|import|type|var|const|func)\b").unwrap());
static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*[A-Za-z_][A-Za-z_0-9]*\b").unwrap());
static IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z_0-9]*$").unwrap());
static BINDING_NAMES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*[A-Za-z_][A-Za-z_0-9]*(?:\s*,\s*[A-Za-z_][A-Za-z_0-9]*)*\b").unwrap()
});
static STRUCT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*[A-Za-z_][A-Za-z_0-9]*\s+struct\s*(?P<open>\{)").unwrap());
static LOCK_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:[A-Za-z_][A-Za-z_0-9]*(?:\s*,\s*[A-Za-z_][A-Za-z_0-9]*)*\s+)?(?P<alias>[A-Za-z_][A-Za-z_0-9]*)\s*\.\s*(?:Mutex|RWMutex)\s*$").unwrap()
});
static METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\(\s*(?:[A-Za-z_][A-Za-z_0-9]*\s+)?(?P<receiver>[A-Za-z_][A-Za-z_0-9]*)\s*,?\s*\)\s*(?P<name>[A-Za-z_][A-Za-z_0-9]*)\s*\(").unwrap()
});

#[cfg(test)]
mod tests;
