mod file_types;

use super::*;
use file_types::{FileTypes, file_constructor, standard_file_paths, standard_type};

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
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*$").unwrap());
static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*\b").unwrap());
static LET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\blet\s+([^=;]+)[=;]").unwrap());
static PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bfor\s+([^;{}]+?)\s+in\b|\b(?:if|while)\s+let\s+([^=;{}]+)=").unwrap()
});
static MUTATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*=[^=]|&\s*mut\s+([A-Za-z_]\w*)\b").unwrap());
static BOUNDARY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*(?:flush|sync_all|sync_data)\s*\(\s*\)").unwrap()
});
static DEFERRED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\|[^|;{}]*\|(?:\s*->\s*[^{};]+)?|\basync\s+(?:move\s+)?\{").unwrap()
});
static MACRO_DEFINITION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmacro_rules\s*!\s*[A-Za-z_]\w*\s*[\(\[{]").unwrap());
static MATCH_ARM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:[{},]|^)\s*([^;{}=]+)=>").unwrap());

#[cfg(test)]
mod tests;
