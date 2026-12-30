use super::syntax::{
    code_before_comment, code_outside_triple_quoted_strings, continued_string_quote_after,
    identifier_token_occurs, leading_indent, mask_strings, strip_quoted_strings,
};
use super::{FUNCTION, PYTHON_NUMPY_GROW, PYTHON_SIMPLE_ASSIGNMENT, PythonLine, PythonScanState};
use crate::languages::bracket_delta;
use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

impl PythonScanState {
    pub(super) fn scan<'a>(&mut self, index: usize, raw: &'a str) -> PythonLine<'a> {
        let starts_in_continued_string = self.continued_string_quote.is_some();
        let code = self.scan_code(raw, starts_in_continued_string);
        let comment = if starts_in_continued_string {
            ""
        } else {
            &raw[code_before_comment(raw).len()..]
        };
        let stripped = strip_quoted_strings(&code);
        let line = stripped.trim();
        let function_name = if line.starts_with("def") || line.starts_with("async") {
            let locations = self
                .function_capture_locations
                .get_or_insert_with(|| FUNCTION.capture_locations());
            FUNCTION
                .captures_read(locations, line)
                .and_then(|_| locations.get(1))
                .map(|(start, end)| start..end)
        } else {
            None
        };
        let indent = leading_indent(raw);
        let in_import_continuation = self.import_continuation_depth > 0;
        let in_expression_continuation = self.expression_depth > 0;
        let expression_start = self.expression_start;
        let in_type_checking_block = self
            .type_checking_indent
            .is_some_and(|value| indent > value);
        self.update_type_checking_scope(line, indent);
        let in_async_function = self.update_function_scope(line, indent);
        let in_loop = self.update_loop_scope(line, indent);

        PythonLine {
            index,
            raw,
            code,
            stripped,
            comment,
            indent,
            in_import_continuation,
            in_expression_continuation,
            expression_start,
            in_type_checking_block,
            in_async_function,
            in_loop,
            saw_code: self.saw_code,
            function_name,
        }
    }

    pub(super) fn scan_code<'a>(
        &mut self,
        raw: &'a str,
        starts_in_continued_string: bool,
    ) -> Cow<'a, str> {
        if starts_in_continued_string {
            self.continued_string_quote =
                continued_string_quote_after(raw, self.continued_string_quote);
            return Cow::Borrowed("");
        }

        // Without an active string or quote/comment bytes, the scanner would
        // copy this UTF-8 line unchanged and cannot update string state.
        if self.triple_quoted_string_delimiter.is_none()
            && !raw.bytes().any(|byte| matches!(byte, b'\'' | b'"' | b'#'))
        {
            return Cow::Borrowed(raw);
        }

        let mut scanned =
            code_outside_triple_quoted_strings(raw, self.triple_quoted_string_delimiter.take());
        self.triple_quoted_string_delimiter = scanned.1;
        self.continued_string_quote = self
            .triple_quoted_string_delimiter
            .is_none()
            .then(|| continued_string_quote_after(&scanned.0, None))
            .flatten();
        scanned.0.truncate(code_before_comment(&scanned.0).len());
        Cow::Owned(scanned.0)
    }

    fn update_type_checking_scope(&mut self, line: &str, indent: usize) {
        if self.type_checking_indent.is_some_and(|value| {
            !line.is_empty() && indent <= value && !is_type_checking_header(line)
        }) {
            self.type_checking_indent = None;
        }
        if is_type_checking_header(line) {
            self.type_checking_indent = Some(indent);
        }
    }

    fn update_function_scope(&mut self, line: &str, indent: usize) -> bool {
        if !line.is_empty() {
            while self
                .function_scopes
                .last()
                .is_some_and(|(scope_indent, _)| indent <= *scope_indent)
            {
                self.function_scopes.pop();
            }
        }
        if is_python_function_header(line) {
            self.function_scopes
                .push((indent, line.starts_with("async def ")));
        }
        self.function_scopes
            .last()
            .is_some_and(|(_, is_async)| *is_async)
    }

    fn update_loop_scope(&mut self, line: &str, indent: usize) -> bool {
        self.leave_completed_loop_scopes(line, indent);
        let inside_loop = self.inside_tracked_loop();
        if inside_loop && is_python_function_header(line) {
            self.loop_suspension_indents.push(indent);
            return false;
        }
        let starts_while = line.starts_with("while ");
        if self.loop_suspension_indents.is_empty() && is_python_loop_header(line) {
            self.loop_indents.push(indent);
        }
        inside_loop || starts_while
    }

    fn leave_completed_loop_scopes(&mut self, line: &str, indent: usize) {
        if line.is_empty() {
            return;
        }
        pop_dedented_scopes(&mut self.loop_suspension_indents, indent);
        pop_dedented_scopes(&mut self.loop_indents, indent);
    }

    fn inside_tracked_loop(&self) -> bool {
        !self.loop_indents.is_empty() && self.loop_suspension_indents.is_empty()
    }

    pub(super) fn update_performance_facts(&mut self, current: &PythonLine<'_>) {
        self.update_logging_bindings(current);
        if is_python_function_header(current.line()) {
            self.list_variables.clear();
            self.string_variables.clear();
            self.immutable_sequence_variables.clear();
            self.sequence_variable_indents.clear();
            self.variable_assignment_indents.clear();
        }
        // Every declaration alternative requires an assignment or annotation.
        // Keep annotations without initializers, including function parameters.
        if current.code.bytes().any(|byte| matches!(byte, b'=' | b':')) {
            for capture in PYTHON_LIST_DECLARATION.captures_iter(&current.code) {
                self.list_variables.insert(capture[1].to_owned());
                self.sequence_variable_indents
                    .insert(capture[1].to_owned(), current.indent);
            }
            for capture in PYTHON_STRING_DECLARATION.captures_iter(&current.code) {
                self.string_variables
                    .insert(capture[1].to_owned(), current.indent);
            }
            for capture in PYTHON_IMMUTABLE_SEQUENCE_DECLARATION.captures_iter(&current.code) {
                self.immutable_sequence_variables
                    .insert(capture[1].to_owned());
                self.sequence_variable_indents
                    .insert(capture[1].to_owned(), current.indent);
            }
        }
        let assignment = {
            let locations = self
                .assignment_capture_locations
                .get_or_insert_with(|| PYTHON_SIMPLE_ASSIGNMENT.capture_locations());
            PYTHON_SIMPLE_ASSIGNMENT
                .captures_read(locations, current.line())
                .and_then(|_| locations.get(1))
        };
        if let Some((start, end)) = assignment
            && !PYTHON_NUMPY_GROW.is_match(current.line())
        {
            self.variable_assignment_indents
                .insert(current.line()[start..end].to_owned(), current.indent);
        }
        if current.line().starts_with("import")
            && let Some(capture) = NUMPY_IMPORT.captures(current.line())
        {
            self.numpy_aliases.insert(
                capture
                    .get(1)
                    .map_or("numpy", |alias| alias.as_str())
                    .to_owned(),
            );
        }
    }

    fn update_logging_bindings(&mut self, current: &PythonLine<'_>) {
        let line = current.line();
        if line.is_empty() {
            return;
        }
        self.logging_bindings
            .retain(|_, (indent, _)| *indent <= current.indent);
        if is_python_function_header(line) {
            self.logging_bindings
                .retain(|name, _| !identifier_token_occurs(line, name));
        }
        if line.starts_with("import")
            && let Some(import) = STANDARD_LOGGING_IMPORT.captures(line)
        {
            let name = import.get(1).map_or("logging", |alias| alias.as_str());
            self.logging_bindings
                .insert(name.to_owned(), (current.indent, true));
        }
        // A factory needs an existing module binding, and an assignment cannot
        // invalidate a binding when none remain after scope/import updates.
        if self.logging_bindings.is_empty() {
            return;
        }
        if let Some(assignment) = LOGGING_ASSIGNMENT.captures(line) {
            let name = &assignment[1];
            let is_logger = STANDARD_LOGGER_FACTORY
                .captures(&assignment[2])
                .is_some_and(|factory| {
                    self.logging_bindings
                        .get(&factory[1])
                        .is_some_and(|(_, module)| *module)
                });
            self.logging_bindings.remove(name);
            if is_logger {
                self.logging_bindings
                    .insert(name.to_owned(), (current.indent, false));
            }
        }
    }

    pub(super) fn finish(&mut self, current: &PythonLine<'_>) {
        if is_executable_python_line(current) {
            self.saw_code = true;
        }
        self.update_import_continuation(current);
        let previous_depth = self.expression_depth;
        self.expression_depth = (previous_depth + bracket_delta(&current.stripped)).max(0);
        if previous_depth == 0 && self.expression_depth > 0 {
            self.expression_start = Some(current.index);
        } else if self.expression_depth == 0 {
            self.expression_start = None;
        }
    }

    fn update_import_continuation(&mut self, current: &PythonLine<'_>) {
        let starts_import = is_import(current.line());
        if !current.in_import_continuation && !starts_import {
            return;
        }
        let bracket_delta = bracket_delta(&mask_strings(current.raw));
        if current.in_import_continuation {
            self.import_continuation_depth += bracket_delta;
        } else if bracket_delta > 0 {
            self.import_continuation_depth = bracket_delta;
        }
    }
}

fn pop_dedented_scopes(scopes: &mut Vec<usize>, indent: usize) {
    while scopes.last().is_some_and(|scope| indent <= *scope) {
        scopes.pop();
    }
}

pub(super) fn is_python_function_header(line: &str) -> bool {
    line.starts_with("def ") || line.starts_with("async def ")
}

fn is_type_checking_header(line: &str) -> bool {
    matches!(line, "if TYPE_CHECKING:" | "if typing.TYPE_CHECKING:")
}

pub(super) fn is_python_loop_header(line: &str) -> bool {
    (line.starts_with("while ") || line.starts_with("for ") || line.starts_with("async for "))
        && line.ends_with(':')
}

fn is_executable_python_line(current: &PythonLine<'_>) -> bool {
    let line = current.line();
    if line.is_empty()
        || current.in_import_continuation
        || current.in_type_checking_block
        || is_type_checking_header(line)
    {
        return false;
    }
    !["#", "import ", "from ", "\"\"\"", "'''", "__"]
        .iter()
        .any(|prefix| line.starts_with(prefix))
}

pub(super) fn is_import(line: &str) -> bool {
    line.starts_with("import ") || line.starts_with("from ")
}

static PYTHON_LIST_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b([A-Za-z_]\w*)\s*(?::\s*(?:list|List)\s*\[[^\]\n]+\](?:\s*=\s*[^#]+)?|=\s*(?:\[[^\]\n]*\]|list\s*\())",
    )
    .unwrap()
});

static PYTHON_STRING_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b([A-Za-z_]\w*)\s*(?::\s*str\b(?:\s*=\s*[^#]+)?|=\s*[rRuU]{0,2}(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'))"#,
    )
    .unwrap()
});

static PYTHON_IMMUTABLE_SEQUENCE_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b([A-Za-z_]\w*)\s*(?::\s*(?:tuple(?:\[[^\]\n]+\])?|bytes)\b(?:\s*=\s*[^#]+)?|=\s*(?:tuple\s*\(|bytes\s*\(|[bB](?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|\(\s*\)|\([^()\n]*,[^()\n]*\)))"#,
    )
    .unwrap()
});

static NUMPY_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*import\s+numpy(?:\s+as\s+([A-Za-z_]\w*))?\s*$").unwrap());

static STANDARD_LOGGING_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^import\s+logging(?:\s+as\s+([A-Za-z_]\w*))?\s*$").unwrap());

static LOGGING_ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^((?:self\.)?[A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(.*)$").unwrap());

static STANDARD_LOGGER_FACTORY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z_]\w*)\.(?:getLogger|Logger|LoggerAdapter)\s*\(").unwrap()
});
