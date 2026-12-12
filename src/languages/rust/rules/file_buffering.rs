use std::borrow::Cow;

use super::*;

const RULE: &str = "rust-unbuffered-file-write-in-loop";
const SMALL_WRITE: usize = 64;

struct Function {
    parameters: usize,
    parameters_end: usize,
    open: usize,
    end: usize,
}

struct Binding<'a> {
    name: &'a str,
    start: usize,
    end: usize,
    function: usize,
    file: bool,
}

type Scope = (usize, usize);

struct FileTypes {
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

    fn standard_writeln_at(&self, offset: usize) -> bool {
        !in_ranges(&self.macros, offset)
            && self
                .visible_imports(&self.roots["writeln"], offset)
                .all(|kind| kind == ImportKind::Writeln)
    }
}

struct IterationEffects<'a> {
    deferred: Vec<(usize, usize)>,
    mutations: Vec<(&'a str, usize)>,
    boundaries: Vec<(&'a str, usize)>,
}

impl<'a> IterationEffects<'a> {
    fn new(file: &'a RustFile<'_>) -> Self {
        let deferred = deferred_ranges(file);
        let mutations = MUTATION
            .captures_iter(&file.masked)
            .filter_map(|capture| {
                let assignment = capture.get(1);
                let name = assignment.or_else(|| capture.get(2))?;
                if assignment.is_some() {
                    let prefix = file.masked[..name.start()].trim_end();
                    if prefix.ends_with("let") || prefix.ends_with("let mut") {
                        return None;
                    }
                }
                let position = capture.get(0)?.start();
                (!macro_receiver_borrow(file, position)).then_some((name.as_str(), position))
            })
            .collect();
        let boundaries = BOUNDARY
            .captures_iter(&file.masked)
            .filter_map(|capture| {
                let position = capture.get(0)?.start();
                let name = capture.get(1)?.as_str();
                (!in_ranges(&deferred, position)).then_some((name, position))
            })
            .collect();
        Self {
            deferred,
            mutations,
            boundaries,
        }
    }

    fn disrupts_binding(
        &self,
        bindings: &[Binding<'_>],
        functions: &[Function],
        binding_index: usize,
        current: &RustLoop,
    ) -> bool {
        let binding = &bindings[binding_index];
        let function = binding.function;
        let mutation_window = binding.start + 1..binding.end.min(current.body_end);
        let iteration = current.body_start..current.body_end;
        let same_binding = |name, position| {
            name == binding.name
                && resolves_to(bindings, name, position, function) == Some(binding_index)
        };
        // A mutation anywhere before the loop ends can affect the write,
        // including a mutation later in the same iteration.
        self.mutations.iter().any(|&(changed, position)| {
            mutation_window.contains(&position) && same_binding(changed, position)
        }) || self.boundaries.iter().any(|&(writer, position)| {
            iteration.contains(&position)
                && same_binding(writer, position)
                && containing_function(functions, position) == Some(function)
        })
    }
}

fn in_ranges(ranges: &[Scope], offset: usize) -> bool {
    ranges
        .iter()
        .any(|&(start, end)| start <= offset && offset < end)
}

pub(super) fn analyze(
    path: &str,
    file: &RustFile<'_>,
    loops: &[RustLoop],
    findings: &mut Vec<Finding>,
) {
    // This runs inside the existing loop-performance timer and shares its loops/masks.
    let Some(writes) = write_candidates(file, loops) else {
        return;
    };
    let blocks = blocks(&file.masked);
    let types = standard_file_paths(&file.masked, &blocks);
    let functions = functions(file);
    let bindings = bindings(file, &types, &functions, &blocks);
    if !bindings.iter().any(|binding| binding.file) {
        return;
    }
    let effects = IterationEffects::new(file);
    let mut checked = BTreeSet::new();
    for write in writes {
        let Some((loop_index, binding_index)) =
            write.loop_writer(loops, &functions, &bindings, &effects.deferred)
        else {
            continue;
        };
        // Only a small write starts a group; subsequent writes share its effects decision.
        if !write.is_small(file, &types)
            || !checked.insert((loop_index, binding_index))
            || effects.disrupts_binding(&bindings, &functions, binding_index, &loops[loop_index])
        {
            continue;
        }
        let name = bindings[binding_index].name;
        findings.push(finding(
            RULE,
            path,
            file.line_at(write.start),
            &format!(
                "small direct writes to std::fs::File `{name}` repeat inside a loop; buffering may help when streaming visibility is not required"
            ),
        ));
    }
}

fn write_candidates<'a>(
    file: &'a RustFile<'_>,
    loops: &[RustLoop],
) -> Option<impl Iterator<Item = WriteCall<'a>> + 'a> {
    if loops.is_empty()
        || !file.masked.contains("File")
        || !(file.masked.contains("write_all") || file.masked.contains("writeln"))
    {
        return None;
    }
    let mut writes = WRITES
        .captures_iter(&file.masked)
        .filter_map(WriteCall::from_capture)
        .filter(|write| {
            // A field's final component is not a local variable of the same name.
            !file.excluded(write.start)
                && !file.masked[..write.start].trim_end().ends_with(['.', ':'])
        })
        .peekable();
    writes.peek()?;
    Some(writes)
}

enum WriteKind {
    Bytes,
    Writeln { qualified: bool },
}

struct WriteCall<'a> {
    receiver: &'a str,
    start: usize,
    end: usize,
    kind: WriteKind,
}

impl<'a> WriteCall<'a> {
    fn from_capture(capture: regex::Captures<'a>) -> Option<Self> {
        let whole = capture.get(0)?;
        let (receiver, kind) = match capture.get(1) {
            Some(receiver) => (receiver, WriteKind::Bytes),
            None => (
                capture.get(2)?,
                WriteKind::Writeln {
                    qualified: whole.as_str().starts_with("std"),
                },
            ),
        };
        Some(Self {
            receiver: receiver.as_str(),
            start: whole.start(),
            end: whole.end(),
            kind,
        })
    }

    fn loop_writer(
        &self,
        loops: &[RustLoop],
        functions: &[Function],
        bindings: &[Binding<'_>],
        deferred: &[Scope],
    ) -> Option<(usize, usize)> {
        if in_ranges(deferred, self.start) {
            return None;
        }
        let (loop_index, current) = loops
            .iter()
            .enumerate()
            .filter(|(_, current)| (current.body_start..current.body_end).contains(&self.start))
            .min_by_key(|(_, current)| current.body_end - current.body_start)?;
        let function = containing_function(functions, self.start)?;
        // A nested function declared in a loop does not execute on each iteration.
        if functions[function].open >= current.body_start {
            return None;
        }
        let binding_index = resolves_to(bindings, self.receiver, self.start, function)?;
        let binding = &bindings[binding_index];
        (binding.file && binding.start < current.body_start).then_some((loop_index, binding_index))
    }

    fn is_small(&self, file: &RustFile<'_>, types: &FileTypes) -> bool {
        match self.kind {
            WriteKind::Bytes => file
                .matching(self.end - 1, b'(', b')')
                .is_some_and(|close| small_payload(file, self.end, close)),
            WriteKind::Writeln { qualified } => {
                (qualified || types.standard_writeln_at(self.start))
                    && formatted_write(file, self.end)
            }
        }
    }
}

fn resolves_to(
    bindings: &[Binding<'_>],
    name: &str,
    offset: usize,
    function: usize,
) -> Option<usize> {
    bindings
        .iter()
        .enumerate()
        .filter(|(_, binding)| {
            binding.name == name
                && binding.function == function
                && binding.start <= offset
                && offset < binding.end
        })
        .max_by_key(|(_, binding)| binding.start)
        .map(|(index, _)| index)
}

fn functions(file: &RustFile<'_>) -> Vec<Function> {
    RUST_FUNCTION_DECLARATION
        .find_iter(&file.masked)
        .filter_map(|declaration| {
            let parameters = declaration.end() - 1;
            let parameters_end = file.matching(parameters, b'(', b')')?;
            let open = parameters_end + 1 + file.masked[parameters_end + 1..].find('{')?;
            if file.masked[parameters_end + 1..open].contains(';') {
                return None;
            }
            Some(Function {
                parameters,
                parameters_end,
                open,
                end: file.matching(open, b'{', b'}')?,
            })
        })
        .collect()
}

fn containing_function(functions: &[Function], offset: usize) -> Option<usize> {
    functions
        .iter()
        .enumerate()
        .filter(|(_, function)| function.open < offset && offset < function.end)
        .min_by_key(|(_, function)| function.end - function.open)
        .map(|(index, _)| index)
}

fn blocks(masked: &str) -> Vec<(usize, usize)> {
    let mut stack = Vec::new();
    let mut result = Vec::new();
    for (offset, byte) in masked.bytes().enumerate() {
        if byte == b'{' {
            stack.push(offset);
        } else if byte == b'}'
            && let Some(open) = stack.pop()
        {
            result.push((open, offset));
        }
    }
    result
}

fn enclosing_block(blocks: &[Scope], offset: usize) -> Option<Scope> {
    // Blocks were collected in closing order, innermost first.
    blocks
        .iter()
        .copied()
        .find(|&(start, end)| start < offset && offset < end)
}

fn bindings<'a>(
    file: &'a RustFile<'_>,
    types: &FileTypes,
    functions: &[Function],
    blocks: &[Scope],
) -> Vec<Binding<'a>> {
    let mut result = Vec::new();
    for (index, function) in functions.iter().enumerate() {
        for (start, end) in top_level_ranges(
            &file.masked,
            function.parameters + 1,
            function.parameters_end,
        ) {
            let Some((pattern, annotation)) = file.masked[start..end].split_once(':') else {
                continue;
            };
            let Some(name) = simple_binding_name(pattern) else {
                continue;
            };
            // Generic File type parameters are not std::fs::File imports.
            result.push(Binding {
                name,
                start: function.open,
                end: function.end,
                function: index,
                file: standard_type(annotation, types, end - annotation.len()),
            });
        }
    }
    // Keep insertion order: later bindings win when their scope starts tie.
    append_local_bindings(file, types, functions, blocks, &mut result);
    append_pattern_shadows(file, functions, blocks, &mut result);
    result
}

fn simple_binding_name(pattern: &str) -> Option<&str> {
    let name = pattern.trim().trim_start_matches("mut ").trim();
    IDENTIFIER.is_match(name).then_some(name)
}

fn append_local_bindings<'a>(
    file: &'a RustFile<'_>,
    types: &FileTypes,
    functions: &[Function],
    blocks: &[Scope],
    result: &mut Vec<Binding<'a>>,
) {
    for capture in LET.captures_iter(&file.masked) {
        let whole = capture.get(0).unwrap();
        let pattern = capture.get(1).unwrap();
        let prefix = file.masked[..whole.start()].trim_end();
        if prefix.ends_with("if") || prefix.ends_with("while") {
            continue;
        }
        let Some(function) = containing_function(functions, whole.start()) else {
            continue;
        };
        let Some((_, end)) = enclosing_block(blocks, whole.start()) else {
            continue;
        };
        let (names, annotation) = pattern
            .as_str()
            .split_once(':')
            .map_or((pattern.as_str(), None), |(names, annotation)| {
                (names, Some(annotation))
            });
        let file_name = simple_binding_name(names).filter(|_| {
            annotation.is_some_and(|annotation| standard_type(annotation, types, whole.start()))
                || (whole.as_str().ends_with('=') && file_constructor(file, whole.end(), types))
        });
        let scope = whole.end()..end;
        if let Some(name) = file_name {
            result.push(Binding {
                name,
                start: scope.start,
                end: scope.end,
                function,
                file: true,
            });
        } else {
            result.extend(shadow_bindings(names, scope, function));
        }
    }
}

fn append_pattern_shadows<'a>(
    file: &'a RustFile<'_>,
    functions: &[Function],
    blocks: &[Scope],
    result: &mut Vec<Binding<'a>>,
) {
    // Pattern bindings in loop/conditional/match headers must not inherit a
    // same-name outer File. Their scope ends at the enclosing braced body.
    for capture in PATTERN.captures_iter(&file.masked) {
        let whole = capture.get(0).unwrap();
        let Some(function) = containing_function(functions, whole.start()) else {
            continue;
        };
        let Some(relative_open) = file.masked[whole.end()..].find(['{', ';']) else {
            continue;
        };
        let open = whole.end() + relative_open;
        // matching rejects a semicolon before the opening brace.
        let Some(end) = file.matching(open, b'{', b'}') else {
            continue;
        };
        let pattern = capture.get(1).or_else(|| capture.get(2)).unwrap().as_str();
        result.extend(shadow_bindings(pattern, open..end, function));
    }
    for capture in MATCH_ARM.captures_iter(&file.masked) {
        let whole = capture.get(0).unwrap();
        let Some(function) = containing_function(functions, whole.start()) else {
            continue;
        };
        let end =
            enclosing_block(blocks, whole.end()).map_or(functions[function].end, |(_, end)| end);
        let pattern = capture.get(1).unwrap().as_str();
        result.extend(shadow_bindings(pattern, whole.start()..end, function));
    }
}

fn shadow_bindings(
    pattern: &str,
    scope: std::ops::Range<usize>,
    function: usize,
) -> impl Iterator<Item = Binding<'_>> {
    NAME.find_iter(pattern)
        .map(|name| name.as_str())
        .filter(|&name| !matches!(name, "mut" | "ref"))
        .map(move |name| Binding {
            name,
            start: scope.start,
            end: scope.end,
            function,
            file: false,
        })
}

fn standard_type(mut value: &str, types: &FileTypes, offset: usize) -> bool {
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

fn file_constructor(file: &RustFile<'_>, start: usize, types: &FileTypes) -> bool {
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

fn standard_file_paths(masked: &str, blocks: &[Scope]) -> FileTypes {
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

fn deferred_ranges(file: &RustFile<'_>) -> Vec<(usize, usize)> {
    let mut result = Vec::new();
    for capture in DEFERRED.find_iter(&file.masked) {
        let body = if capture.as_str().ends_with('{') {
            capture.end() - 1
        } else {
            skip_ascii_whitespace(&file.masked, capture.end())
        };
        let end = if file.masked.as_bytes().get(body) == Some(&b'{') {
            file.matching(body, b'{', b'}').map(|end| end + 1)
        } else {
            // Expression closures can be nested in call arguments. Stopping at
            // the statement boundary is intentionally conservative.
            file.masked[body..].find(';').map(|end| body + end)
        };
        if let Some(end) = end {
            result.push((capture.start(), end));
        }
    }
    // Unknown macro expansion is not evidence of an executed direct write.
    let invocations = RUST_MACRO_EXPRESSION
        .find_iter(&file.masked)
        .filter(|invocation| {
            let name = invocation
                .as_str()
                .split('!')
                .next()
                .unwrap_or("")
                .rsplit("::")
                .next()
                .unwrap_or("")
                .trim();
            name != "writeln"
        });
    for invocation in invocations.chain(MACRO_DEFINITION.find_iter(&file.masked)) {
        let open = invocation.end() - 1;
        let opening = file.masked.as_bytes()[open];
        let closing = match opening {
            b'(' => b')',
            b'[' => b']',
            _ => b'}',
        };
        if let Some(end) = file.matching(open, opening, closing) {
            result.push((invocation.start(), end + 1));
        }
    }
    result
}

fn macro_receiver_borrow(file: &RustFile<'_>, position: usize) -> bool {
    let prefix = file.masked[..position].trim_end();
    let Some(prefix) = prefix.strip_suffix('(').map(str::trim_end) else {
        return false;
    };
    let Some(prefix) = prefix.strip_suffix('!').map(str::trim_end) else {
        return false;
    };
    prefix.ends_with("writeln")
}

fn small_payload(file: &RustFile<'_>, start: usize, end: usize) -> bool {
    let raw_argument = &file.comments_masked[start..end];
    let argument = raw_argument.trim();
    if argument.is_empty() {
        return false;
    }
    if let Some(literal) = argument
        .strip_prefix('b')
        .filter(|value| value.starts_with(['"', 'r']))
    {
        return literal_size(literal).is_some_and(|size| size > 0 && size <= SMALL_WRITE);
    }
    let Some(array) = argument
        .strip_prefix('&')
        .map(str::trim)
        .filter(|value| value.starts_with('[') && value.ends_with(']'))
    else {
        return false;
    };
    let array_start = start + raw_argument.len() - raw_argument.trim_start().len() + argument.len()
        - array.len()
        + 1;
    let array = &array[1..array.len() - 1];
    let masked_array = &file.masked[array_start..array_start + array.len()];
    if let Some(separator) = repeat_separator(masked_array) {
        return !array[..separator].trim().is_empty()
            && array[separator + 1..]
                .trim()
                .parse::<usize>()
                .is_ok_and(|count| count > 0 && count <= SMALL_WRITE);
    }
    let count = top_level_ranges(masked_array, 0, masked_array.len())
        .into_iter()
        .filter(|&(start, end)| !array[start..end].trim().is_empty())
        .count();
    count > 0 && count <= SMALL_WRITE
}

fn repeat_separator(masked: &str) -> Option<usize> {
    let mut depth = 0_usize;
    for (index, byte) in masked.bytes().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b';' if depth == 0 => return Some(index),
            _ => {}
        }
    }
    None
}

fn literal_size(value: &str) -> Option<usize> {
    if rust_literal_end(value.as_bytes(), 0)? != value.len() {
        return None;
    }
    rust_string_body(value).map(str::len)
}

fn formatted_write(file: &RustFile<'_>, after_receiver: usize) -> bool {
    let start = skip_ascii_whitespace(&file.comments_masked, after_receiver);
    if file.comments_masked.as_bytes().get(start) == Some(&b')') {
        return true;
    }
    if file.comments_masked.as_bytes().get(start) != Some(&b',') {
        return false;
    }
    let literal = skip_ascii_whitespace(&file.comments_masked, start + 1);
    let Some(end) = rust_literal_end(file.comments_masked.as_bytes(), literal) else {
        return false;
    };
    let value = &file.comments_masked[literal..end];
    // The format's arguments can still be large. This is contextual advice,
    // not a claim that formatted output or a loop is a measured bottleneck.
    literal_size(value).is_some_and(|size| size <= SMALL_WRITE)
}

static WRITES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"\b([A-Za-z_]\w*)\s*\.\s*write_all\s*\(|\b(?:std\s*::\s*)?writeln\s*!\s*\(\s*(?:&\s*mut\s+)?([A-Za-z_]\w*)\b"
).unwrap()
});
static IMPORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\buse\s+([^;]+);").unwrap());
static TYPE_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:struct|enum|type|trait|mod|union)\s+([A-Za-z_]\w*)").unwrap()
});
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*$").unwrap());
static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*\b").unwrap());
static LET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\blet\s+([^=;]+)[=;]").unwrap());
static PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bfor\s+([^;{}]+?)\s+in\b|\b(?:if|while)\s+let\s+([^=;{}]+)=").unwrap()
});
static CONSTRUCTOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*((?:::)?[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*)\s*::\s*(?:create|create_new|open)\s*\(").unwrap()
});
static EXTRACTED_RESULT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:\?\s*;|\.\s*(?:unwrap\s*\(\s*\)|expect\s*\([^()]*\))\s*;)").unwrap()
});
static MUTATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*=[^=]|&\s*mut\s+([A-Za-z_]\w*)\b").unwrap());
static BOUNDARY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*(?:flush|sync_all|sync_data)\s*\(\s*\)").unwrap()
});
static DEFERRED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\|[^|;{}]*\|(?:\s*->\s*[^{};]+)?|\basync\s+(?:move\s+)?\{").unwrap()
});
static SHADOWED_WRITELN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmacro_rules\s*!\s*writeln\b").unwrap());
static MACRO_DEFINITION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmacro_rules\s*!\s*[A-Za-z_]\w*\s*[\(\[{]").unwrap());
static MODULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmod\s+[A-Za-z_]\w*\s*\{").unwrap());
static GENERICS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:fn\s+[A-Za-z_]\w*|impl)\s*<").unwrap());
static MATCH_ARM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:[{},]|^)\s*([^;{}=]+)=>").unwrap());

#[cfg(test)]
mod tests;
