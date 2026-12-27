use super::{
    BTreeMap, IDENTIFIER, LazyLock, Regex, RustFile, Scope, enclosing_block, in_ranges,
    matching_delimiter,
};
use std::borrow::Cow;

pub(super) struct FileTypes {
    roots: BTreeMap<String, TypeRoot>,
    macros: Vec<Scope>,
    modules: Vec<Scope>,
}

#[derive(Default)]
struct TypeRoot {
    imports: Vec<ScopedImport>,
    shadows: Vec<Scope>,
}

struct ScopedImport {
    kind: ImportKind,
    scope: Scope,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImportKind {
    Std,
    Fs,
    File,
    Writeln,
    OtherStd,
    Other,
}

impl ImportKind {
    fn classify(path: &str) -> Self {
        match path.trim_start_matches("::") {
            "std" => Self::Std,
            "std::fs" => Self::Fs,
            "std::fs::File" => Self::File,
            "std::writeln" => Self::Writeln,
            path if path.starts_with("std::") => Self::OtherStd,
            _ => Self::Other,
        }
    }

    fn file_suffix(self) -> Option<&'static str> {
        match self {
            Self::Std => Some("fs::File"),
            Self::Fs => Some("File"),
            Self::File => Some(""),
            Self::Writeln | Self::OtherStd | Self::Other => None,
        }
    }
}

impl FileTypes {
    fn visible(&self, (start, end): (usize, usize), offset: usize) -> bool {
        start <= offset
            && offset < end
            && !self
                .modules
                .iter()
                .any(|&(open, close)| start < open && open < offset && offset < close)
    }

    fn visible_imports<'a>(
        &'a self,
        root: &'a TypeRoot,
        offset: usize,
    ) -> impl Iterator<Item = ImportKind> + 'a {
        root.imports
            .iter()
            .filter(move |import| self.visible(import.scope, offset))
            .map(|import| import.kind)
    }

    fn contains_at(&self, path: &str, offset: usize) -> bool {
        let relative = path.strip_prefix("::").unwrap_or(path);
        let (root, suffix) = relative.split_once("::").unwrap_or((relative, ""));
        let Some(evidence) = self.roots.get(root) else {
            return false;
        };
        if evidence
            .shadows
            .iter()
            .any(|&scope| self.visible(scope, offset))
            || (relative != path && relative != "std::fs::File")
        {
            return false;
        }
        let mut imports = self.visible_imports(evidence, offset);
        let kind = imports.next().unwrap_or(if root == "std" {
            ImportKind::Std
        } else {
            ImportKind::Other
        });
        imports.next().is_none()
            && (kind.file_suffix() == Some(suffix)
                || (path == "::std::fs::File" && kind != ImportKind::Other))
    }

    pub(super) fn standard_writeln_at(&self, offset: usize) -> bool {
        !in_ranges(&self.macros, offset)
            && self
                .visible_imports(&self.roots["writeln"], offset)
                .all(|kind| kind == ImportKind::Writeln)
    }
}

pub(super) fn standard_type(mut value: &str, types: &FileTypes, offset: usize) -> bool {
    value = value.trim();
    if let Some(rest) = value.strip_prefix('&') {
        value = rest.trim_start();
        if value.starts_with('\'') {
            value = value
                .split_once(char::is_whitespace)
                .map_or("", |(_, rest)| rest)
                .trim_start();
        }
        value = value.strip_prefix("mut ").unwrap_or(value).trim_start();
    }
    types.contains_at(&compact_path(value), offset)
}

pub(super) fn file_constructor(file: &RustFile<'_>, start: usize, types: &FileTypes) -> bool {
    let Some(capture) = CONSTRUCTOR.captures(&file.masked[start..]) else {
        return false;
    };
    let path = compact_path(capture.get(1).unwrap().as_str());
    if !types.contains_at(&path, start) {
        return false;
    }
    let open = start + capture.get(0).unwrap().end() - 1;
    let Some(close) = file.matching(open, b'(', b')') else {
        return false;
    };
    // File::create returns Result<File>, not File. Only known extraction forms
    // establish a direct file; wrappers and unresolved adapters do not.
    EXTRACTED_RESULT.is_match(&file.masked[close + 1..])
}

fn compact_path(value: &str) -> Cow<'_, str> {
    if value.chars().any(char::is_whitespace) {
        Cow::Owned(value.chars().filter(|c| !c.is_whitespace()).collect())
    } else {
        Cow::Borrowed(value)
    }
}

pub(super) fn standard_file_paths(masked: &str, blocks: &[Scope]) -> FileTypes {
    let mut roots = type_roots(masked, blocks);
    index_type_shadows(masked, blocks, &mut roots);
    let modules = MODULE
        .find_iter(masked)
        .filter_map(|module| {
            let open = module.end() - 1;
            Some((open, matching_delimiter(masked, open, b'{', b'}')?))
        })
        .collect();
    let macros = SHADOWED_WRITELN
        .find_iter(masked)
        .map(|definition| {
            let (_, end) = enclosing_block(blocks, definition.start()).unwrap_or((0, masked.len()));
            (definition.start(), end)
        })
        .collect();
    FileTypes {
        roots,
        macros,
        modules,
    }
}

fn type_roots(masked: &str, blocks: &[Scope]) -> BTreeMap<String, TypeRoot> {
    // Discover the few aliases whose competing bindings can affect this rule.
    // The second pass stores only those imports, not every unrelated use leaf.
    let mut roots = BTreeMap::from([
        ("std".to_owned(), TypeRoot::default()),
        ("writeln".to_owned(), TypeRoot::default()),
    ]);
    for capture in IMPORT.captures_iter(masked) {
        flatten_import(&capture[1], |path, alias| {
            if ImportKind::classify(path).file_suffix().is_some() && !roots.contains_key(alias) {
                roots.insert(alias.to_owned(), TypeRoot::default());
            }
        });
    }
    for capture in IMPORT.captures_iter(masked) {
        let start = capture.get(0).unwrap().start();
        let mut scope = None;
        flatten_import(&capture[1], |path, alias| {
            if let Some(root) = roots.get_mut(alias) {
                let scope = *scope.get_or_insert_with(|| {
                    enclosing_block(blocks, start).unwrap_or((0, masked.len()))
                });
                root.imports.push(ScopedImport {
                    kind: ImportKind::classify(path),
                    scope,
                });
            }
        });
    }
    roots
}

fn index_type_shadows(masked: &str, blocks: &[Scope], roots: &mut BTreeMap<String, TypeRoot>) {
    for capture in TYPE_DECLARATION.captures_iter(masked) {
        let name = capture.get(1).unwrap();
        if let Some(root) = roots.get_mut(name.as_str()) {
            root.shadows
                .push(enclosing_block(blocks, name.start()).unwrap_or((0, masked.len())));
        }
    }
    for generics in GENERICS.find_iter(masked) {
        let open = generics.end() - 1;
        let Some(close) = matching_delimiter(masked, open, b'<', b'>') else {
            continue;
        };
        let Some(suffix) = masked[close + 1..].find(['{', ';']) else {
            continue;
        };
        let Some(end) = matching_delimiter(masked, close + 1 + suffix, b'{', b'}') else {
            continue;
        };
        for parameter in crate::trivial_wrappers::split_top_level(&masked[open + 1..close]) {
            let name = parameter.split(':').next().unwrap_or("").trim();
            if let Some(root) = roots.get_mut(name) {
                root.shadows.push((generics.start(), end));
            }
        }
    }
}

fn balanced_use_groups(tree: &str) -> bool {
    let mut depth = 0usize;
    for byte in tree.bytes() {
        match byte {
            b'{' => depth += 1,
            b'}' if depth == 0 => return false,
            b'}' => depth -= 1,
            _ => {}
        }
    }
    depth == 0
}

// Walk each use tree forward with a reusable path and saved prefix lengths.
// Nesting adds heap-backed offsets, not recursive frames or suffix rescans.
fn flatten_import(tree: &str, mut emit: impl FnMut(&str, &str)) {
    // Do not publish partial import evidence from an unbalanced tree.
    if !balanced_use_groups(tree) {
        return;
    }
    let mut path = String::new();
    let mut prefixes = Vec::new();
    let mut start = 0;
    for (offset, delimiter) in tree
        .match_indices(['{', '}', ','])
        .chain([(tree.len(), ",")])
    {
        let part = &tree[start..offset];
        start = offset + 1;
        let restore = match delimiter {
            "{" => {
                prefixes.push(path.len());
                path.extend(part.chars().filter(|c| !c.is_whitespace()));
                continue;
            }
            "}" => {
                let Some(prefix) = prefixes.pop() else {
                    return;
                };
                prefix
            }
            _ => path.len(),
        };
        emit_import_leaf(part, &mut path, &mut emit);
        path.truncate(restore);
    }
}

fn emit_import_leaf(part: &str, path: &mut String, emit: &mut impl FnMut(&str, &str)) {
    let part = part.trim_start();
    if part.is_empty() {
        return;
    }
    let mut pieces = part.split_whitespace();
    path.extend(pieces.by_ref().take_while(|&piece| piece != "as"));
    let imported = path.strip_suffix("::self").unwrap_or(path);
    let alias = pieces.next().or_else(|| imported.rsplit("::").next());
    // Wildcards are deliberately not binding evidence.
    if let Some(alias) = alias.filter(|alias| IDENTIFIER.is_match(alias)) {
        emit(imported, alias);
    }
}

static IMPORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\buse\s+([^;]+);").unwrap());
static TYPE_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:struct|enum|type|trait|mod|union)\s+([A-Za-z_]\w*)").unwrap()
});
static CONSTRUCTOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*((?:::)?[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*)\s*::\s*(?:create|create_new|open)\s*\(").unwrap()
});
static EXTRACTED_RESULT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:\?\s*;|\.\s*(?:unwrap\s*\(\s*\)|expect\s*\([^()]*\))\s*;)").unwrap()
});
static SHADOWED_WRITELN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmacro_rules\s*!\s*writeln\b").unwrap());
static MODULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmod\s+[A-Za-z_]\w*\s*\{").unwrap());
static GENERICS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:fn\s+[A-Za-z_]\w*|impl)\s*<").unwrap());
