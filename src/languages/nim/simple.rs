use super::CachedRegex;
use super::{
    Finding, LineContext, Severity, add_line, leading_indent, push, without_comment,
    writes_unescaped_markup,
};

macro_rules! add_simple_finding {
    ($findings:expr, $context:expr, $code:literal, $message:literal, $confidence:literal, $severity:expr) => {
        add_line(
            $findings,
            $context,
            $code,
            $message,
            $confidence,
            Some($severity),
        )
    };
}

pub(super) fn analyze_simple(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    analyze_text_formatting(context, findings);
    analyze_test_and_markup(context, findings);
    analyze_pointer_and_input(context, findings);
    analyze_readability(context, findings);
    analyze_allocation_simplifications(context, findings);
    analyze_imports_and_exceptions(context, findings);
    analyze_declaration_simplifications(context, findings);
    analyze_type_usage(context, findings);
    analyze_public_contracts(context, findings);
    analyze_runtime_hazards(context, findings);
}

fn analyze_text_formatting(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let line = context.line;
    let lower = context.lower;
    if lower.contains("formatfloat") && lower.contains("replace") && line.contains("'.', ','") {
        add_simple_finding!(
            findings,
            context,
            "nim-forced-decimal-comma-output",
            "formatted number is forced to use a decimal comma",
            "high",
            Severity::Info
        );
    }
    if line.contains("replace") && line.contains(r"\t") && SOURCE_TEXT_WORD.is_match(line) {
        add_simple_finding!(
            findings,
            context,
            "nim-global-tab-replace",
            "tabs are replaced across an entire source/text value",
            "medium",
            Severity::Warn
        );
    }
    if lower.contains(".strip") && (lower.contains("chars=") || lower.contains("chars =")) {
        add_simple_finding!(
            findings,
            context,
            "nim-strip-chars-string-set",
            "strip(chars=\"...\") treats the string as a set of characters",
            "medium",
            Severity::Info
        );
    }
}

fn analyze_test_and_markup(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let line = context.line;
    let lower = context.lower;
    if lower.contains("skip")
        && (context.path.to_ascii_lowercase().contains("test") || lower.contains("test"))
        && !context.raw.contains('#')
    {
        add_simple_finding!(
            findings,
            context,
            "nim-skip-test-without-comment",
            "test appears to be skipped without an explanatory comment",
            "low",
            Severity::Info
        );
    }
    if writes_unescaped_markup(line) {
        add_simple_finding!(
            findings,
            context,
            "nim-xml-output-unescaped",
            "dynamic value is written into XML without visible escaping",
            "medium",
            Severity::Warn
        );
    }
}

fn analyze_pointer_and_input(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let line = context.line;
    let lower = context.lower;
    if (line.starts_with("proc ") || line.starts_with("func "))
        && (line.contains("ptr ") || line.contains(": pointer"))
        && POINTER_SIZE.is_match(line)
    {
        add_simple_finding!(
            findings,
            context,
            "nim-pointer-with-separate-size",
            "proc takes a pointer and a separate size parameter",
            "low",
            Severity::Info
        );
    }
    if (lower.contains("parseint(readline")
        || lower.contains("parsefloat(readline")
        || lower.contains("parsebool(readline"))
        && !lower.contains("strip")
    {
        add_simple_finding!(
            findings,
            context,
            "nim-readline-without-strip",
            "readLine result is parsed without trimming",
            "medium",
            Severity::Info
        );
    }
}

fn analyze_readability(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let lower = context.lower;
    if lower.contains("not not ") {
        add_simple_finding!(
            findings,
            context,
            "nim-double-negation",
            "double boolean negation reduces readability",
            "low",
            Severity::Info
        );
    }
    if lower.contains("gethomedir()") && lower.contains("strip") {
        add_simple_finding!(
            findings,
            context,
            "nim-home-dir-strip",
            "home directory path is normalized with strip",
            "low",
            Severity::Info
        );
    }
    if lower.contains(".strip")
        && (lower.contains("leading=false") || lower.contains("trailing=false"))
    {
        add_simple_finding!(
            findings,
            context,
            "nim-strip-one-sided-wrapper",
            "one-sided strip is used directly",
            "low",
            Severity::Info
        );
    }
}

fn analyze_allocation_simplifications(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let line = context.line;
    let lower = context.lower;
    if lower.contains(".map(") && lower.contains(".filter(") {
        add_simple_finding!(
            findings,
            context,
            "nim-functional-alloc-chain",
            "functional chain creates intermediate sequence allocations",
            "low",
            Severity::Info
        );
    }
    if line.starts_with("let ") && LITERAL_LET.is_match(line) {
        add_simple_finding!(
            findings,
            context,
            "nim-could-be-const",
            "let with a literal value could be const",
            "low",
            Severity::Info
        );
    }
}

fn analyze_imports_and_exceptions(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let line = context.line;
    if STD_IMPORT.is_match(line) {
        add_simple_finding!(
            findings,
            context,
            "nim-std-import",
            "standard-library import should use std/ prefix",
            "medium",
            Severity::Info
        );
    }
    if line == "except:" || line.starts_with("except CatchableError") {
        add_simple_finding!(
            findings,
            context,
            "nim-broad-except",
            "broad exception handler catches too much",
            "medium",
            Severity::Warn
        );
    }
    if line.starts_with("except ")
        && context.index + 1 < context.lines.len()
        && context.lines[context.index + 1].trim() == "discard"
    {
        add_simple_finding!(
            findings,
            context,
            "nim-empty-except-body",
            "exception handler discards the failure",
            "medium",
            Severity::Warn
        );
    }
    if CAST_USAGE.is_match(line) {
        add_simple_finding!(
            findings,
            context,
            "nim-cast-usage",
            "cast used to reinterpret types",
            "medium",
            Severity::Warn
        );
    }
    if line.starts_with("case ") {
        let nearby = context.lines[context.index + 1..]
            .iter()
            .take(10)
            .copied()
            .collect::<Vec<_>>()
            .join("\n");
        if STRING_CASE.is_match(&nearby) {
            add_simple_finding!(
                findings,
                context,
                "nim-case-on-string",
                "case statement branches on a string value",
                "low",
                Severity::Info
            );
        }
    }
}

fn analyze_declaration_simplifications(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let line = context.line;
    if REDUNDANT_INIT.is_match(line) {
        add_simple_finding!(
            findings,
            context,
            "nim-redundant-type-init",
            "variable has redundant explicit default initialization",
            "low",
            Severity::Info
        );
    }
    if let Some(captures) = TYPE_PREFIX_PROC.captures(line)
        && captures[1].eq_ignore_ascii_case(&captures[3])
    {
        add_simple_finding!(
            findings,
            context,
            "nim-type-prefix-proc-naming",
            "proc name repeats the first parameter type prefix",
            "low",
            Severity::Info
        );
    }
    if WHILE_INDEX.is_match(line) {
        add_simple_finding!(
            findings,
            context,
            "nim-while-index-loop",
            "index-controlled while loop can use iteration",
            "medium",
            Severity::Info
        );
    }
    if line.starts_with("return ")
        && !line.starts_with("return if ")
        && is_trailing_proc_return(context)
    {
        add_simple_finding!(
            findings,
            context,
            "nim-return-instead-of-result",
            "return at end of proc could use the result variable",
            "low",
            Severity::Info
        );
    }
}

fn is_trailing_proc_return(context: &LineContext<'_>) -> bool {
    if context.indent == 0 {
        return false;
    }
    let next_code_indent = context.lines[context.index + 1..]
        .iter()
        .map(|raw| (raw, without_comment(raw).trim()))
        .find(|(_, trimmed)| !trimmed.is_empty())
        .map(|(raw, _)| leading_indent(raw));
    if next_code_indent.is_some_and(|next_indent| next_indent > 0) {
        return false;
    }
    let enclosing_proc_indent = context.lines[..context.index].iter().rev().find_map(|raw| {
        let trimmed = without_comment(raw).trim();
        (trimmed.starts_with("proc ")
            || trimmed.starts_with("func ")
            || trimmed.starts_with("method "))
        .then(|| leading_indent(raw))
    });
    enclosing_proc_indent.is_some_and(|proc_indent| context.indent == proc_indent + 2)
}

fn analyze_type_usage(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let line = context.line;
    if line.contains("not ") && line.contains(".isNil") {
        add_simple_finding!(
            findings,
            context,
            "nim-negated-isnil",
            "negated isNil expression",
            "medium",
            Severity::Info
        );
    }
    if line.starts_with("method ") {
        add_simple_finding!(
            findings,
            context,
            "nim-method-dispatch",
            "runtime method dispatch used",
            "medium",
            Severity::Info
        );
    }
    if NONREF_INHERITANCE.is_match(line) && !line.contains("ref object") {
        add_simple_finding!(
            findings,
            context,
            "nim-nonref-inheritance",
            "non-ref object inheritance used",
            "medium",
            Severity::Warn
        );
    }
}

fn analyze_public_contracts(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let line = context.line;
    if let Some(captures) = CALLABLE.captures(line)
        && captures[1].matches(',').count() >= 5
    {
        let count = captures[1].matches(',').count() + 1;
        push(
            findings,
            "nim-too-many-parameters",
            context.path,
            context.index + 1,
            format!("proc has {count} parameters (more than 6)"),
            "medium",
            Some(Severity::Warn),
        );
    }
    if EXPORTED_PROC.is_match(line) && !line.contains("{.raises:") {
        add_simple_finding!(
            findings,
            context,
            "nim-missing-raises",
            "exported proc lacks {.raises.} contract",
            "low",
            Severity::Info
        );
    }
    if EXPORTED_PROC.is_match(line)
        && (context.index == 0 || !context.lines[context.index - 1].trim().starts_with("##"))
    {
        add_simple_finding!(
            findings,
            context,
            "nim-missing-doc",
            "exported proc or func lacks a doc comment",
            "low",
            Severity::Info
        );
    }
}

fn analyze_runtime_hazards(context: &LineContext<'_>, findings: &mut Vec<Finding>) {
    let line = context.line;
    if line.contains("raise newException(Exception") {
        add_simple_finding!(
            findings,
            context,
            "nim-generic-exception-raise",
            "generic Exception raised",
            "medium",
            Severity::Warn
        );
    }
    if PROCESS_EXEC.is_match(line) && (line.contains('&') || line.contains('$')) {
        add_simple_finding!(
            findings,
            context,
            "nim-exec-dynamic-command",
            "process execution uses a dynamically built command",
            "medium",
            Severity::Warn
        );
    }
    if SLEEP_CALL.is_match(line)
        && context.lines[..context.index]
            .iter()
            .rev()
            .take(80)
            .any(|previous| GAME_LOOP_DECLARATION.is_match(previous.trim()))
    {
        add_simple_finding!(
            findings,
            context,
            "nim-sleep-in-game-loop",
            "sleep used in game-loop function",
            "medium",
            Severity::Warn
        );
    }
}

regexes! {
    SOURCE_TEXT_WORD = r"(?i)source|content|text|raw|file";
    POINTER_SIZE = r"\b(?:len|size|count)?\w*\s*:\s*int";
    LITERAL_LET = r#"=\s*(?:-?\d[\d_]*(?:\.\d[\d_]*)?|true|false|"[^"]*")\s*$"#;
    STD_IMPORT = r"^(?:import|from)\s+(?:os|strutils|sequtils|tables|sets|json|times)(?:\b|,)";
    CAST_USAGE = r"\bcast\s*\[";
    STRING_CASE = r#"\bof\s+["']"#;
    REDUNDANT_INIT = r#"^var\s+\w+\s*:\s*(int|string|float\w*|bool)\s*=\s*(0|""|0\.0|false)$"#;
    TYPE_PREFIX_PROC = r"^(?:proc|func)\s+([A-Za-z_]\w*)_([A-Za-z_]\w*)\s*\(\s*\w+\s*:\s*(?:var\s+|ref\s+|ptr\s+)?([A-Za-z_]\w*)";
    WHILE_INDEX = r"^while\s+\w+\s*<\s*\w+\.len";
    NONREF_INHERITANCE = r"=\s*object\s+of\s+";
    CALLABLE = r"^(?:proc|func|method)\s+[^\(]+\(([^)]*)\)";
    EXPORTED_PROC = r"^(?:proc|func)\s+\w+\*";
    PROCESS_EXEC = r"\b(?:execCmd|execShellCmd|execProcess|startProcess)\s*\(";
    SLEEP_CALL = r"\bsleep\s*\(";
    GAME_LOOP_DECLARATION = r"^(?:proc|func)\s+(?:update|draw|tick)";
}
