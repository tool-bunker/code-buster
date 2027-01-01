use super::dirname;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn python_graph(
    sources: Option<&super::LanguageSources<'_>>,
    sites: &mut super::ImportSites<'_>,
) -> super::Edges {
    let Some(sources) = sources else {
        return BTreeMap::new();
    };
    let roots = SourceRoots::index(sources, &sites.excluded);
    sources
        .iter()
        .map(|(path, source)| {
            let runtime = python_runtime_import_source(source);
            let mut dependencies = BTreeSet::new();
            for statement in python_imports(&runtime) {
                for name in statement.names() {
                    if let Some((target, offset)) =
                        resolve_python_import(path, statement.from, name, sources, &roots)
                        && target != *path
                    {
                        dependencies.insert(sites.record(path, &target, offset));
                    }
                }
            }
            (sites.paths.intern(path), dependencies)
        })
        .collect()
}

struct PythonImport<'a> {
    from: Option<regex::Match<'a>>,
    bindings: regex::Match<'a>,
}

impl<'a> PythonImport<'a> {
    fn names(&self) -> impl Iterator<Item = (&'a str, usize)> {
        let mut offset = self.bindings.start();
        self.bindings
            .as_str()
            .split(',')
            .filter_map(move |binding| {
                let start = offset + binding.len() - binding.trim_start().len();
                offset += binding.len() + 1;
                let name = PYTHON_BINDING.captures(binding.trim())?.get(1)?.as_str();
                (self.from.is_some() || name != "*").then_some((name, start))
            })
    }
}

pub(crate) fn python_module_imports(
    masked: &str,
) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    PYTHON_IMPORT
        .find_iter(masked)
        .filter(|item| !item.as_str().starts_with([' ', '\t']))
        .map(|item| item.range())
}

fn python_imports(source: &str) -> impl Iterator<Item = PythonImport<'_>> {
    PYTHON_IMPORT.captures_iter(source).filter_map(|capture| {
        let from = capture.name("from");
        let bindings = capture
            .name("group")
            .filter(|_| from.is_some())
            .or_else(|| capture.name("single"))?;
        Some(PythonImport { from, bindings })
    })
}

// A from-import has one display label even when it resolves to several files.
pub(crate) fn python_import_labels(source: &str) -> Vec<String> {
    let runtime = python_runtime_import_source(source);
    let mut labels = Vec::new();
    for statement in python_imports(&runtime) {
        if let Some(module) = statement.from {
            if statement.names().next().is_some() {
                labels.push(module.as_str().to_owned());
            }
        } else {
            labels.extend(statement.names().map(|(name, _)| name.to_owned()));
        }
    }
    labels
}

pub(crate) fn python_module_resolver<'a>(
    sources: &'a super::LanguageSources<'_>,
) -> impl Fn(&str, &str) -> Option<String> + 'a {
    let roots = SourceRoots::index(sources, &BTreeSet::new());
    move |path, module| {
        let root = roots.resolve(path, module.split('.').next()?)?;
        resolve_python(path, root, module, sources)
    }
}

fn resolve_python_import(
    path: &str,
    from: Option<regex::Match<'_>>,
    (name, offset): (&str, usize),
    known: &super::LanguageSources<'_>,
    roots: &SourceRoots<'_>,
) -> Option<(String, usize)> {
    // Bind the top-level name once. Looking up the member independently
    // could join a package in one project to a submodule in another.
    let top = from.map_or(name, |m| m.as_str()).split('.').next()?;
    let root = roots.resolve(path, top)?;
    let Some(from) = from else {
        return resolve_python(path, root, name, known).map(|target| (target, offset));
    };
    let module = from.as_str();
    if module.bytes().all(|byte| byte == b'.') {
        return resolve_python(path, root, &format!("{module}{name}"), known)
            .map(|target| (target, offset));
    }
    if name != "*"
        && let Some(target) = resolve_python(path, root, &format!("{module}.{name}"), known)
    {
        return Some((target, offset));
    }
    resolve_python(path, root, module, known).map(|target| (target, from.start()))
}

fn python_runtime_import_source(source: &str) -> String {
    let masked = mask_python_strings_and_comments(source);
    let mut result = String::with_capacity(masked.len());
    let mut excluded_indent = None;
    for raw in masked.split_inclusive('\n') {
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        if excluded_indent.is_some_and(|value| !trimmed.is_empty() && indent <= value) {
            excluded_indent = None;
        }
        let excluded_start =
            PYTHON_BLOCK.is_match(trimmed) || PYTHON_TYPE_CHECKING.is_match(trimmed);
        if excluded_start && excluded_indent.is_none() {
            excluded_indent = Some(indent);
            result.extend(std::iter::repeat_n(' ', line.len()));
        } else if excluded_indent.is_some_and(|value| indent > value) {
            result.extend(std::iter::repeat_n(' ', line.len()));
        } else {
            if let Some(continued) = line.strip_suffix('\r').unwrap_or(line).strip_suffix('\\') {
                result.push_str(continued);
                // Preserve byte offsets across continued LF and CRLF lines.
                result.extend(std::iter::repeat_n(' ', raw.len() - continued.len()));
                continue;
            }
            result.push_str(line);
        }
        if raw.ends_with('\n') {
            result.push('\n');
        }
    }
    result
}

// A root is the prefix before a module name, including the final slash.
// A nested src tree needs a package initializer to advertise a package
// outside its own project. Never choose between duplicate workspace names.
#[derive(Default)]
struct SourceRoots<'a> {
    packages: BTreeMap<&'a str, BTreeSet<&'a str>>,
}

fn src_prefix(path: &str) -> Option<&str> {
    if let Some((parent, _)) = path.rsplit_once("/src/") {
        Some(&path[..parent.len() + "/src/".len()])
    } else {
        path.starts_with("src/").then_some("src/")
    }
}

impl<'a> SourceRoots<'a> {
    fn index(sources: &'a super::LanguageSources<'_>, excluded: &BTreeSet<&str>) -> Self {
        let mut roots = Self::default();
        for path in sources.keys() {
            roots.record("", path);
            // Excluded fixtures must not introduce a new workspace package.
            // Keep their paths available as targets under a selected package.
            if let Some(prefix) = src_prefix(path)
                && !excluded.contains(path.as_str())
            {
                roots.record(prefix, &path[prefix.len()..]);
            }
        }
        roots
    }

    fn record(&mut self, prefix: &'a str, relative: &'a str) {
        let package = match prefix {
            "src/" => relative
                .split_once('/')
                .map(|(name, _)| name)
                .or_else(|| relative.strip_suffix(".py")),
            "" => relative
                .strip_suffix("/__init__.py")
                .or_else(|| relative.strip_suffix(".py")),
            _ => relative.strip_suffix("/__init__.py"),
        };
        if let Some(name) = package.filter(|name| !name.contains('/')) {
            self.packages.entry(name).or_default().insert(prefix);
        }
    }

    fn resolve(&self, path: &str, name: &str) -> Option<&str> {
        let Some(roots) = self.packages.get(name) else {
            // Preserve explicit repository paths and relative imports.
            return Some("");
        };
        if roots.contains("") {
            return Some("");
        }
        if let Some(local) = src_prefix(path).and_then(|prefix| roots.get(prefix)) {
            return Some(local);
        }
        if roots.len() == 1 {
            roots.first().copied()
        } else {
            None
        }
    }
}

fn resolve_python(
    path: &str,
    root: &str,
    module: &str,
    known: &super::LanguageSources<'_>,
) -> Option<String> {
    let relative = if module.starts_with('.') {
        let dots = module.bytes().take_while(|byte| *byte == b'.').count();
        let mut base = dirname(path)
            .split('/')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>();
        let keep = base.len().checked_sub(dots - 1)?;
        base.truncate(keep);
        let suffix = module[dots..].replace('.', "/");
        if !suffix.is_empty() {
            base.push(&suffix);
        }
        base.join("/")
    } else {
        format!("{root}{}", module.replace('.', "/"))
    };
    [format!("{relative}.py"), format!("{relative}/__init__.py")]
        .into_iter()
        .find(|candidate| known.contains_key(candidate))
}

#[derive(Clone, Copy)]
enum PythonMaskState {
    Code,
    Comment,
    Quoted { delimiter: u8, escaped: bool },
    TripleQuoted { delimiter: u8 },
}

struct PythonSourceMasker<'a> {
    bytes: &'a [u8],
    masked: Vec<u8>,
    state: PythonMaskState,
    index: usize,
    preserve_markers: bool,
}

impl<'a> PythonSourceMasker<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            masked: source.as_bytes().to_vec(),
            state: PythonMaskState::Code,
            index: 0,
            preserve_markers: false,
        }
    }

    fn mask(mut self) -> String {
        while self.index < self.bytes.len() {
            match self.state {
                PythonMaskState::Code => self.advance_code(),
                PythonMaskState::Comment => self.advance_comment(),
                PythonMaskState::Quoted { delimiter, escaped } => {
                    self.advance_quoted(delimiter, escaped);
                }
                PythonMaskState::TripleQuoted { delimiter } => {
                    self.advance_triple_quoted(delimiter);
                }
            }
        }
        String::from_utf8(self.masked).unwrap_or_else(|_| String::new())
    }

    fn advance_code(&mut self) {
        match self.bytes[self.index] {
            b'#' => {
                if !self.preserve_markers {
                    self.masked[self.index] = b' ';
                }
                self.state = PythonMaskState::Comment;
                self.index += 1;
            }
            delimiter @ (b'\'' | b'"') => self.begin_quoted(delimiter),
            _ => self.index += 1,
        }
    }

    fn begin_quoted(&mut self, delimiter: u8) {
        let triple_quoted = self.bytes[self.index..].starts_with(&[delimiter; 3]);
        let width = if triple_quoted { 3 } else { 1 };
        let start = self.index + usize::from(self.preserve_markers);
        self.masked[start..self.index + width].fill(b' ');
        self.state = if triple_quoted {
            PythonMaskState::TripleQuoted { delimiter }
        } else {
            PythonMaskState::Quoted {
                delimiter,
                escaped: false,
            }
        };
        self.index += width;
    }

    fn advance_comment(&mut self) {
        if self.bytes[self.index] == b'\n' {
            self.state = PythonMaskState::Code;
        } else {
            self.masked[self.index] = b' ';
        }
        self.index += 1;
    }

    fn advance_quoted(&mut self, delimiter: u8, escaped: bool) {
        let current = self.bytes[self.index];
        self.mask_current_unless_line_break();
        if !escaped && current == delimiter {
            self.state = PythonMaskState::Code;
        } else {
            self.state = PythonMaskState::Quoted {
                delimiter,
                escaped: current == b'\\' && !escaped,
            };
        }
        self.index += 1;
    }

    fn advance_triple_quoted(&mut self, delimiter: u8) {
        if self.bytes[self.index] == b'\\' {
            self.mask_current_unless_line_break();
            self.index += 1;
            if self.index < self.bytes.len() {
                self.mask_current_unless_line_break();
                self.index += 1;
            }
            return;
        }
        if self.bytes[self.index..].starts_with(&[delimiter; 3]) {
            self.masked[self.index..self.index + 3].fill(b' ');
            self.state = PythonMaskState::Code;
            self.index += 3;
            return;
        }
        self.mask_current_unless_line_break();
        self.index += 1;
    }

    fn mask_current_unless_line_break(&mut self) {
        if !matches!(self.bytes[self.index], b'\n' | b'\r') {
            self.masked[self.index] = b' ';
        }
    }
}

pub(crate) fn mask_python_strings_and_comments(source: &str) -> String {
    PythonSourceMasker::new(source).mask()
}

// Retain the opening quote and comment marker so standalone statements
// keep their indentation while string continuations stay masked.
pub(crate) fn python_source_with_markers(source: &str) -> String {
    let mut masker = PythonSourceMasker::new(source);
    masker.preserve_markers = true;
    masker.mask()
}

static PYTHON_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    // Invariant: the import grammar consists entirely of fixed regex literals.
    Regex::new(concat!(
        r"(?m)^[ \t]*(?:from[ \t]+(?<from>[.\w]+)[ \t]+)?import[ \t]+",
        r"(?:\((?<group>[^();]*)\)|(?<single>[^();\r\n]+))"
    ))
    .expect("fixed Python import grammar must be valid")
});

static PYTHON_BINDING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\w+(?:\.\w+)*|\*)(?:\s+as\s+\w+)?$").unwrap());

static PYTHON_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:async\s+def|def|class)\s+").unwrap());

static PYTHON_TYPE_CHECKING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^if\s+(?:typing\.)?TYPE_CHECKING\s*:").unwrap());
