use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::declarations::{delimiter_depth, import_specs, top_level_declarations};
use super::{finding, go_structure};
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
    for file in files {
        for (name, count) in &file.bindings {
            *bindings.entry(name).or_default() += count;
        }
    }
    let lock_types = files
        .iter()
        .flat_map(|file| {
            file.types
                .iter()
                .map(move |declaration| (*file, declaration))
        })
        .filter_map(|(file, declaration)| {
            // Each type name also contributes to the package binding count.
            let name = declaration.name.as_str();
            if bindings.get(name).copied() != Some(1) {
                return None;
            }
            let body = declaration.body.as_ref()?;
            let contains_lock = specifications(&file.structure[body.clone()])
                .filter_map(|field| LOCK_FIELD.captures(field))
                .any(|field| {
                    let alias = &field["alias"];
                    file.imports.get(alias) == Some(&true) && !bindings.contains_key(alias)
                });
            contains_lock.then_some(name)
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
                "import" => Self::read_import(&file.structure, &mut file.imports, source, end),
                "type" | "var" | "const" => Self::read_bindings(
                    &file.structure,
                    &mut file.bindings,
                    &mut file.types,
                    kind,
                    end,
                ),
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

    fn read_import(
        structure: &str,
        imports: &mut BTreeMap<String, bool>,
        source: &str,
        end: usize,
    ) {
        for spec in import_specs(source, structure, end) {
            let alias = if spec.alias.is_empty() {
                spec.path.rsplit('/').next().unwrap_or_default()
            } else {
                spec.alias
            };
            if IDENTIFIER.is_match(alias) && alias != "_" {
                imports
                    .entry(alias.to_owned())
                    .and_modify(|previous| *previous = false)
                    .or_insert(spec.path == "sync");
            }
        }
    }

    fn read_bindings(
        structure: &str,
        bindings: &mut BTreeMap<String, usize>,
        types: &mut Vec<TypeDeclaration>,
        kind: &str,
        end: usize,
    ) {
        let suffix = &structure[end..];
        let start = end + suffix.len() - suffix.trim_start().len();
        let range = if structure.as_bytes().get(start) == Some(&b'(') {
            let Some(close) = matching_delimiter(structure, start, b'(', b')') else {
                return;
            };
            start + 1..close
        } else {
            start..structure.len()
        };
        let specs = specifications(&structure[range.clone()]);
        for spec in specs.take(if start == range.start { 1 } else { usize::MAX }) {
            let Some(names) = BINDING_NAMES.find(spec) else {
                continue;
            };
            for name in names.as_str().split(',').map(str::trim) {
                *bindings.entry(name.to_owned()).or_default() += 1;
            }
            if kind != "type" {
                continue;
            }
            let name = names.as_str().trim().to_owned();
            let body = STRUCT.captures(spec).and_then(|captures| {
                let open = captures.name("open")?.start();
                let close = matching_delimiter(spec, open, b'{', b'}')?;
                let offset = spec.as_ptr() as usize - structure.as_ptr() as usize;
                Some(offset + open + 1..offset + close)
            });
            types.push(TypeDeclaration { name, body });
        }
    }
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
            depth += delimiter_depth(byte);
            let separator = byte == b';' || byte == b'\n' && !matches!(previous, b'.' | b',');
            if !byte.is_ascii_whitespace() {
                previous = byte;
            }
            if depth == 0 && separator {
                let specification = &structure[start..index];
                start = index + 1;
                return Some(specification);
            }
        }
        let tail = &structure[start..];
        start = structure.len();
        (!tail.is_empty()).then_some(tail)
    })
    .filter(|specification| !specification.trim().is_empty())
}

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
