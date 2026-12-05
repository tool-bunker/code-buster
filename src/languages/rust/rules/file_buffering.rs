use super::*;

const RULE: &str = "rust-unbuffered-file-write-in-loop";
const SMALL_WRITE: usize = 64;

struct Function {
    declaration: usize,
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

struct FileTypes {
    paths: BTreeMap<String, Vec<(usize, usize)>>,
    imports: Vec<(String, String, (usize, usize))>,
    shadowed: BTreeMap<String, Vec<(usize, usize)>>,
    macros: Vec<(usize, usize)>,
    modules: Vec<(usize, usize)>,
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

    fn contains_at(&self, path: &str, offset: usize) -> bool {
        let root = path
            .trim_start_matches("::")
            .split("::")
            .next()
            .unwrap_or("");
        let mut imports = self
            .imports
            .iter()
            .filter(|(_, alias, scope)| alias == root && self.visible(*scope, offset));
        if imports.next().is_some_and(|(import, _, _)| {
            !import.trim_start_matches("::").starts_with("std::") && import != "std"
        }) || imports.next().is_some()
            || self
                .shadowed
                .get(root)
                .is_some_and(|scopes| scopes.iter().any(|&scope| self.visible(scope, offset)))
        {
            return false;
        }
        self.paths.get(path).is_some_and(|scopes| {
            scopes.iter().any(|&(start, end)| {
                (matches!(path, "std::fs::File" | "::std::fs::File")
                    && start <= offset
                    && offset < end)
                    || self.visible((start, end), offset)
            })
        })
    }

    fn standard_writeln_at(&self, offset: usize) -> bool {
        !self
            .macros
            .iter()
            .any(|&(start, end)| start <= offset && offset < end)
            && !self.imports.iter().any(|(path, alias, scope)| {
                alias == "writeln"
                    && path.trim_start_matches("::") != "std::writeln"
                    && self.visible(*scope, offset)
            })
    }
}

struct IterationEffects<'a> {
    deferred: Vec<(usize, usize)>,
    mutations: Vec<(&'a str, usize)>,
    boundaries: Vec<(&'a str, usize)>,
}

impl<'a> IterationEffects<'a> {
    fn new(file: &'a RustFile<'_>) -> Self {
        let mutations = MUTATION
            .captures_iter(&file.masked)
            .filter_map(|capture| {
                let name = capture.get(1).or_else(|| capture.get(2))?;
                let prefix = file.masked[..name.start()].trim_end();
                if capture.get(1).is_some()
                    && (prefix.ends_with("let") || prefix.ends_with("let mut"))
                {
                    return None;
                }
                Some((name.as_str(), capture.get(0)?.start()))
            })
            .collect();
        let boundaries = BOUNDARY
            .captures_iter(&file.masked)
            .filter_map(|capture| Some((capture.get(1)?.as_str(), capture.get(0)?.start())))
            .collect();
        Self {
            deferred: deferred_ranges(file),
            mutations,
            boundaries,
        }
    }

    fn is_deferred(&self, offset: usize) -> bool {
        self.deferred
            .iter()
            .any(|&(start, end)| start <= offset && offset < end)
    }

    fn disrupts_binding(
        &self,
        file: &RustFile<'_>,
        bindings: &[Binding<'_>],
        functions: &[Function],
        binding_index: usize,
        current: &RustLoop,
        offset: usize,
    ) -> bool {
        let binding = &bindings[binding_index];
        let function = binding.function;
        self.mutations.iter().any(|&(changed, position)| {
            changed == binding.name
                && binding.start < position
                && position < binding.end.min(current.body_end)
                // A mutation after the write can affect the next iteration too.
                && (position < offset || position >= current.body_start)
                && resolves_to(bindings, changed, position, function) == Some(binding_index)
                && !macro_receiver_borrow(file, position)
        }) || self.boundaries.iter().any(|&(writer, position)| {
            writer == binding.name
                && current.body_start <= position
                && position < current.body_end
                && !self.is_deferred(position)
                && containing_function(functions, position) == Some(function)
                && resolves_to(bindings, writer, position, function) == Some(binding_index)
        })
    }
}

pub(super) fn analyze(
    path: &str,
    file: &RustFile<'_>,
    loops: &[RustLoop],
    findings: &mut Vec<Finding>,
) {
    // This runs inside the existing loop-performance timer and shares its loops/masks.
    if loops.is_empty()
        || !file.masked.contains("File")
        || !(file.masked.contains("write_all") || file.masked.contains("writeln"))
        || !WRITES.is_match(&file.masked)
    {
        return;
    }
    let blocks = blocks(&file.masked);
    let types = standard_file_paths(&file.masked, &blocks);
    let functions = functions(file);
    let bindings = bindings(file, &types, &functions, &blocks);
    if !bindings.iter().any(|binding| binding.file) {
        return;
    }
    let effects = IterationEffects::new(file);
    let mut reported = BTreeSet::new();
    for capture in WRITES.captures_iter(&file.masked) {
        let whole = capture.get(0).unwrap();
        let offset = whole.start();
        let name = capture.get(1).or_else(|| capture.get(2)).unwrap();
        // A field's final component is not a local variable of the same name.
        if file.excluded(offset)
            || file.masked[..offset].trim_end().ends_with(['.', ':'])
            || effects.is_deferred(offset)
        {
            continue;
        }
        let Some((loop_index, current)) = loops
            .iter()
            .enumerate()
            .filter(|(_, current)| current.body_start <= offset && offset < current.body_end)
            .min_by_key(|(_, current)| current.body_end - current.body_start)
        else {
            continue;
        };
        let Some(function) = containing_function(&functions, offset) else {
            continue;
        };
        // A nested function declared in a loop does not execute on each iteration.
        if functions[function].open >= current.body_start {
            continue;
        }
        let Some(binding_index) = resolves_to(&bindings, name.as_str(), offset, function) else {
            continue;
        };
        let binding = &bindings[binding_index];
        if !binding.file
            || binding.start >= current.body_start
            || effects.disrupts_binding(file, &bindings, &functions, binding_index, current, offset)
        {
            continue;
        }
        let small = if capture.get(1).is_some() {
            let open = whole.end() - 1;
            file.matching(open, b'(', b')')
                .is_some_and(|close| small_payload(file, open + 1, close))
        } else {
            (whole.as_str().starts_with("std") || types.standard_writeln_at(offset))
                && formatted_write(file, whole.end())
        };
        if small && reported.insert((loop_index, binding_index)) {
            findings.push(finding(
                RULE,
                path,
                file.line_at(offset),
                &format!(
                    "small direct writes to std::fs::File `{}` repeat inside a loop; buffering may help when streaming visibility is not required",
                    binding.name
                ),
            ));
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
                declaration: declaration.start(),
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
        } else if byte == b'}' {
            if let Some(open) = stack.pop() {
                result.push((open, offset));
            }
        }
    }
    result
}

fn block_scope(blocks: &[(usize, usize)], offset: usize, length: usize) -> (usize, usize) {
    blocks
        .iter()
        .filter(|&&(start, end)| start < offset && offset < end)
        .min_by_key(|&&(start, end)| end - start)
        .copied()
        .unwrap_or((0, length))
}

fn block_end(blocks: &[(usize, usize)], offset: usize) -> Option<usize> {
    blocks
        .iter()
        .filter(|&&(start, end)| start < offset && offset < end)
        .min_by_key(|&&(start, end)| end - start)
        .map(|&(_, end)| end)
}

fn bindings<'a>(
    file: &'a RustFile<'_>,
    types: &FileTypes,
    functions: &[Function],
    blocks: &[(usize, usize)],
) -> Vec<Binding<'a>> {
    let mut result = Vec::new();
    for (index, function) in functions.iter().enumerate() {
        for (start, end) in top_level_ranges(
            &file.masked,
            function.parameters + 1,
            function.parameters_end,
        ) {
            let parameter = &file.masked[start..end];
            let Some(colon) = parameter.find(':') else {
                continue;
            };
            let pattern = parameter[..colon].trim().trim_start_matches("mut ").trim();
            if !IDENTIFIER.is_match(pattern) {
                continue;
            }
            // Generic File type parameters are not std::fs::File imports.
            let generic = &file.masked[function.declaration..function.parameters];
            result.push(Binding {
                name: pattern,
                start: function.open,
                end: function.end,
                function: index,
                file: standard_type(&parameter[colon + 1..], types, start + colon + 1)
                    && !generic
                        .split(['<', '>', ',', ':', ' '])
                        .any(|word| types.paths.contains_key(word)),
            });
        }
    }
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
        let Some(end) = block_end(blocks, whole.start()) else {
            continue;
        };
        let (names, annotation) = pattern
            .as_str()
            .split_once(':')
            .map_or((pattern.as_str(), None), |(names, annotation)| {
                (names, Some(annotation))
            });
        let simple = names.trim().trim_start_matches("mut ").trim();
        let proven = IDENTIFIER.is_match(simple)
            && (annotation
                .is_some_and(|annotation| standard_type(annotation, types, whole.start()))
                || (whole.as_str().ends_with('=') && file_constructor(file, whole.end(), types)));
        for name in NAME.find_iter(names) {
            if matches!(name.as_str(), "mut" | "ref") {
                continue;
            }
            result.push(Binding {
                name: name.as_str(),
                start: whole.end(),
                end,
                function,
                file: proven,
            });
        }
    }
    // Pattern bindings in loop/conditional/match headers must not inherit a
    // same-name outer File. Their scope ends at the enclosing braced body.
    for capture in PATTERN.captures_iter(&file.masked) {
        let whole = capture.get(0).unwrap();
        let Some(function) = containing_function(functions, whole.start()) else {
            continue;
        };
        let Some(relative_open) = file.masked[whole.end()..].find('{') else {
            continue;
        };
        let open = whole.end() + relative_open;
        if file.masked[whole.end()..open].contains(';') {
            continue;
        }
        let Some(end) = file.matching(open, b'{', b'}') else {
            continue;
        };
        for name in NAME.find_iter(capture.get(1).or_else(|| capture.get(2)).unwrap().as_str()) {
            if matches!(name.as_str(), "mut" | "ref") {
                continue;
            }
            result.push(Binding {
                name: name.as_str(),
                start: open,
                end,
                function,
                file: false,
            });
        }
    }
    for capture in MATCH_ARM.captures_iter(&file.masked) {
        let whole = capture.get(0).unwrap();
        let Some(function) = containing_function(functions, whole.start()) else {
            continue;
        };
        let end = block_end(blocks, whole.end()).unwrap_or(functions[function].end);
        for name in NAME.find_iter(capture.get(1).unwrap().as_str()) {
            result.push(Binding {
                name: name.as_str(),
                start: whole.start(),
                end,
                function,
                file: false,
            });
        }
    }
    result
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
    let compact = value
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>();
    types.contains_at(&compact, offset)
}

fn file_constructor(file: &RustFile<'_>, start: usize, types: &FileTypes) -> bool {
    let Some(capture) = CONSTRUCTOR.captures(&file.masked[start..]) else {
        return false;
    };
    let path = capture
        .get(1)
        .unwrap()
        .as_str()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>();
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

fn standard_file_paths(masked: &str, blocks: &[(usize, usize)]) -> FileTypes {
    // Discover the few aliases whose competing bindings can affect this rule.
    // The second pass stores only those imports, not every unrelated use leaf.
    let mut roots = BTreeSet::from(["std".to_owned(), "writeln".to_owned()]);
    for capture in IMPORT.captures_iter(masked) {
        flatten_import(capture.get(1).unwrap().as_str(), |path, alias| {
            if matches!(
                path.trim_start_matches("::"),
                "std" | "std::fs" | "std::fs::File"
            ) {
                roots.insert(alias.to_owned());
            }
        });
    }
    let mut imports = Vec::new();
    for capture in IMPORT.captures_iter(masked) {
        let whole = capture.get(0).unwrap();
        let mut scope = None;
        flatten_import(capture.get(1).unwrap().as_str(), |path, alias| {
            if roots.contains(alias) {
                let scope =
                    *scope.get_or_insert_with(|| block_scope(blocks, whole.start(), masked.len()));
                imports.push((path.to_owned(), alias.to_owned(), scope));
            }
        });
    }
    let modules = MODULE
        .find_iter(masked)
        .filter_map(|module| {
            let open = module.end() - 1;
            Some((open, matching_delimiter(masked, open, b'{', b'}')?))
        })
        .collect();
    let mut shadowed: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    for capture in TYPE_DECLARATION.captures_iter(masked) {
        let name = capture.get(1).unwrap();
        shadowed
            .entry(name.as_str().to_owned())
            .or_default()
            .push(block_scope(blocks, name.start(), masked.len()));
    }
    for capture in GENERICS.captures_iter(masked) {
        let whole = capture.get(0).unwrap();
        let Some(open) = masked[whole.end()..]
            .find('{')
            .map(|open| whole.end() + open)
        else {
            continue;
        };
        let Some(end) = matching_delimiter(masked, open, b'{', b'}') else {
            continue;
        };
        for parameter in capture.get(1).unwrap().as_str().split(',') {
            let name = parameter.split(':').next().unwrap_or("").trim();
            shadowed
                .entry(name.to_owned())
                .or_default()
                .push((whole.start(), end));
        }
    }
    let macros = SHADOWED_WRITELN
        .find_iter(masked)
        .map(|definition| {
            let (_, end) = block_scope(blocks, definition.start(), masked.len());
            (definition.start(), end)
        })
        .collect();
    let mut result = FileTypes {
        paths: BTreeMap::new(),
        imports,
        shadowed,
        macros,
        modules,
    };
    let mut paths = vec![("std::fs::File".to_owned(), (0, masked.len()))];
    for (path, alias, scope) in &result.imports {
        let suffix = match path.trim_start_matches("::") {
            "std::fs::File" => "",
            "std::fs" => "::File",
            "std" => "::fs::File",
            _ => continue,
        };
        paths.push((format!("{alias}{suffix}"), *scope));
    }
    for (path, scope) in paths {
        if path == "std::fs::File" {
            result
                .paths
                .entry(format!("::{path}"))
                .or_default()
                .push(scope);
        }
        result.paths.entry(path).or_default().push(scope);
    }
    result
}

// Walk each use tree forward with a reusable path and saved prefix lengths.
// Nesting adds heap-backed offsets, not recursive frames or suffix rescans.
// Wildcards are deliberately not binding evidence.
fn flatten_import(tree: &str, mut emit: impl FnMut(&str, &str)) {
    let mut depth = 0usize;
    for byte in tree.bytes() {
        match byte {
            b'{' => depth += 1,
            b'}' if depth == 0 => return,
            b'}' => depth -= 1,
            _ => {}
        }
    }
    if depth != 0 {
        return;
    }
    let mut path = String::new();
    let mut prefixes = Vec::new();
    let mut start = 0;
    for (offset, byte) in tree.bytes().enumerate().chain([(tree.len(), b',')]) {
        match byte {
            b'{' => {
                prefixes.push(path.len());
                path.extend(tree[start..offset].chars().filter(|c| !c.is_whitespace()));
                start = offset + 1;
            }
            b',' | b'}' => {
                let leaf = tree[start..offset].trim();
                if !leaf.is_empty() {
                    let prefix_length = path.len();
                    let mut parts = leaf.split_whitespace();
                    let mut explicit_alias = None;
                    while let Some(part) = parts.next() {
                        if part == "as" {
                            explicit_alias = parts.next();
                            break;
                        }
                        path.push_str(part);
                    }
                    let imported = path.strip_suffix("::self").unwrap_or(&path);
                    let alias = explicit_alias.or_else(|| imported.rsplit("::").next());
                    if let Some(alias) = alias.filter(|alias| IDENTIFIER.is_match(alias)) {
                        emit(imported, alias);
                    }
                    path.truncate(prefix_length);
                }
                if byte == b'}' {
                    let Some(prefix_length) = prefixes.pop() else {
                        return;
                    };
                    path.truncate(prefix_length);
                }
                start = offset + 1;
            }
            _ => {}
        }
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
    LazyLock::new(|| Regex::new(r"\b(?:fn\s+[A-Za-z_]\w*|impl)\s*<([^>{}]+)>").unwrap());
static MATCH_ARM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:[{},]|^)\s*([^;{}=]+)=>").unwrap());

#[cfg(test)]
mod tests;
