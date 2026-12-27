use std::collections::BTreeMap;

use super::RULE;
use crate::findings::{Finding, Severity};
use crate::languages::python::rules::analyze_with_functions;
use crate::source_analysis_context::SourceAnalysisContext;

fn findings(source: &str) -> Vec<Finding> {
    let sources = BTreeMap::from([("resource.py".to_owned(), source.to_owned())]);
    analyze_with_functions(&SourceAnalysisContext::unchanged(&sources), &[], Some(RULE))
}

fn lines(source: &str) -> Vec<usize> {
    findings(source)
        .into_iter()
        .map(|finding| finding.line)
        .collect()
}

#[test]
fn reports_each_direct_return_with_stable_source_evidence() {
    let source = "def load(path):\n    with open(path) as file:\n        if ready:\n            return file\n        return (file)\n";
    let findings = findings(source);
    assert_eq!(findings.len(), 2);
    for (finding, line) in findings.iter().zip([4, 5]) {
        assert_eq!(finding.code, RULE);
        assert_eq!(finding.path, "resource.py");
        assert_eq!(finding.line, line);
        assert_eq!(finding.end_line, line);
        assert_eq!(finding.severity, Severity::Warn);
        assert_eq!(finding.confidence, "medium");
        assert!(finding.related_files.is_empty());
    }
}

#[test]
fn handles_multiline_declarations_context_items_and_returns() {
    let source = r#"def load(
    path,
):
    with (
        open(
            path,
            encoding="utf-8",
        ) as file,
        lock(),
    ):
        if ready:
            return (
                file
            )
"#;
    assert_eq!(lines(source), [12]);
    assert_eq!(
        lines(
            "def load(path):\n    with open(path) \\\n            as file:\n        return file\n"
        ),
        [4],
    );
    assert_eq!(
        lines("async def load(path):\n    with open(path) as file:\n        return(file)\n"),
        [3],
    );
}

#[test]
fn retains_context_ownership_across_nested_blocks() {
    assert_eq!(
        lines(
            "def load(path):\n    with lock():\n        with open(path) as file:\n            for item in values:\n                if item:\n                    return file\n"
        ),
        [6],
    );
    assert_eq!(
        lines(
            "def load(path):\n    with open(path) as first, open(path) as second:\n        if ready:\n            return first\n        return second\n"
        ),
        [4, 5],
    );
}

#[test]
fn accepts_contents_attributes_copies_and_valid_contextmanager_yields() {
    for expression in [
        "file.read()",
        "file.name",
        "list(file)",
        "file.readlines()",
        "file or fallback",
        "wrapper(file)",
        "(file,)",
    ] {
        let source =
            format!("def load(path):\n    with open(path) as file:\n        return {expression}\n");
        assert!(findings(&source).is_empty(), "{expression}");
    }
    for source in [
        "from contextlib import contextmanager\n@contextmanager\ndef load(path):\n    with open(path) as file:\n        yield file\n",
        "def load(path):\n    with open(path) as file:\n        consume(file)\n    return file\n",
        "def load(path):\n    with custom_open(path) as file:\n        return file\n",
        "import io\ndef load(path):\n    with io.open(path) as file:\n        return file\n",
        "def load(path):\n    with open(path) as file:\n        alias = file\n        return alias\n",
    ] {
        assert!(findings(source).is_empty(), "{source}");
    }
}

#[test]
fn separates_nested_function_returns_and_reuses_outer_binding_afterward() {
    let source = r#"def load(path):
    with open(path) as file:
        def deferred():
            return file
        def nested():
            with open(path) as inner:
                return inner
        if ready:
            return file
        return deferred
"#;
    assert_eq!(lines(source), [7, 9]);
    assert!(
            findings("def load(path):\n    with open(path) as file:\n        def deferred(file):\n            return file\n        return deferred\n").is_empty()
        );
}

#[test]
fn rejects_shadowed_or_ambiguous_open_bindings() {
    for source in [
        "def open(path):\n    return custom(path)\ndef load(path):\n    with open(path) as file:\n        return file\n",
        "from custom import open\ndef load(path):\n    with open(path) as file:\n        return file\n",
        "from custom import *\ndef load(path):\n    with open(path) as file:\n        return file\n",
        "open = custom\ndef load(path):\n    with open(path) as file:\n        return file\n",
        "def load(path, open):\n    with open(path) as file:\n        return file\n",
        "def load(\n    path,\n    open,\n):\n    with open(path) as file:\n        return file\n",
        "def load(path):\n    open = custom\n    with open(path) as file:\n        return file\n",
        "def load(path):\n    with open(path) as file:\n        return file\n    open = custom\n",
        "def outer(open):\n    def load(path):\n        with open(path) as file:\n            return file\n",
        "def outer():\n    def middle():\n        def load(path):\n            with open(path) as file:\n                return file\n    open = custom\n",
        "def load(path):\n    for open in factories:\n        with open(path) as file:\n            return file\n",
        "def load(path):\n    with factory() as open:\n        with open(path) as file:\n            return file\n",
        "def load(path):\n    match factory:\n        case open:\n            with open(path) as file:\n                return file\n",
        "def load(path):\n    exec(code)\n    with open(path) as file:\n        return file\n",
    ] {
        assert!(findings(source).is_empty(), "{source}");
    }
    assert_eq!(
        lines(
            "def custom(open):\n    return open(path)\ndef load(path):\n    with open(path) as file:\n        return file\n"
        ),
        [5],
    );
}

#[test]
fn rejects_rebound_handles_and_nested_ownership_mutation() {
    for body in [
        "        file = other\n        return file\n",
        "        file: object = other\n        return file\n",
        "        (file, other) = values\n        return file\n",
        "        for file in values:\n            return file\n",
        "        for file\tin values:\n            return file\n",
        "        with custom() as file:\n            return file\n",
        "        with custom() as file, lock() as guard:\n            return file\n",
        "        with custom() as\tfile:\n            return file\n",
        "        if (file := replacement):\n            return file\n",
        "        del file\n        return file\n",
        "        if ready: del file\n        return file\n",
        "        consume(); del file\n        return file\n",
        "        def file():\n            pass\n        return file\n",
        "        class file:\n            pass\n        return file\n",
        "        try:\n            run()\n        except Error as file:\n            return file\n",
        "        def replace():\n            nonlocal file\n            file = other\n        replace()\n        return file\n",
        "        for value in values:\n            if value:\n                return file\n            file = replacement\n",
    ] {
        let source = format!("def load(path):\n    with open(path) as file:\n{body}");
        assert!(findings(&source).is_empty(), "{source}");
    }
    assert_eq!(
        lines(
            "def load(path):\n    with open(path) as file:\n        with open(path) as file:\n            return file\n"
        ),
        [4],
    );
}

#[test]
fn lifetime_rules_route_through_python_for_framework_projects() {
    for rule in [RULE, "py-loop-closure-capture"] {
        let metadata = crate::rule_catalog::RULE_METADATA
            .iter()
            .find(|metadata| metadata.id == rule)
            .unwrap();
        assert_eq!(metadata.packs, ["python"]);
    }
    let source = "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/resource')\ndef load(path):\n    with open(path) as file:\n        return file\n\ndef make():\n    callbacks = []\n    for item in ['a', 'b']:\n        callbacks.append(lambda: item)\n    return callbacks\n";
    let sources = BTreeMap::from([("app.py".to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);
    for (rule, line) in [(RULE, 6), ("py-loop-closure-capture", 11)] {
        let results = analyze_with_functions(&context, &[], Some(rule));
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].code, rule);
        assert_eq!(results[0].path, "app.py");
        assert_eq!(results[0].line, line);
    }
}

#[test]
fn distinguishes_later_context_walrus_rebinding_from_handle_reads() {
    for context in [
        "nullcontext(file := replacement)",
        "nullcontext(transform(value=(file := replacement)))",
        "open(other_path := path) as other, nullcontext(file := replacement)",
    ] {
        let source = format!(
            "def load(path):\n    with open(path) as file, {context}:\n        return file\n"
        );
        assert!(findings(&source).is_empty(), "{source}");
    }
    for context in [
        "nullcontext(file)",
        "nullcontext(value=file)",
        "nullcontext(other_file := file)",
        "nullcontext('file := replacement')",
        "nullcontext(file == replacement)",
        "nullcontext(file := replacement), open(path) as file",
    ] {
        let source = format!(
            "def load(path):\n    with open(path) as file, {context}:\n        return file\n"
        );
        assert_eq!(lines(&source), [3], "{source}");
    }
    let source = "def load(path):\n    with (\n        open(path) as file,\n        nullcontext(\n            file := replacement,\n        ),\n    ):\n        return file\n";
    assert!(findings(source).is_empty());
}

#[test]
fn ignores_comments_and_quoted_examples_without_moving_locations() {
    let source = r#"# def example():
#     with open(path) as file:
#         return file
example = '''def example():
    with open(path) as file:
        return file
'''
def load(path):
    text = "with open(path) as file: return file"
    with open("return file # not a comment") as file:
        note = "return file"
        # return file
        return file  # the actual return
"#;
    assert_eq!(lines(source), [13]);
}

#[test]
fn respects_selected_rule_without_changing_unclosed_resource_results() {
    let source = "def load(path):\n    with open(path) as file:\n        return file\n\ndef leaked(path):\n    handle = open(path)\n    consume(handle)\n";
    let sources = BTreeMap::from([("resource.py".to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let all = analyze_with_functions(&context, &[], None);
    for rule in [RULE, "py-resource-not-closed"] {
        let selected = analyze_with_functions(&context, &[], Some(rule));
        assert_eq!(
            selected,
            all.iter()
                .filter(|finding| finding.code == rule)
                .cloned()
                .collect::<Vec<_>>(),
        );
        assert_eq!(selected.len(), 1);
    }
    assert_eq!(
        analyze_with_functions(&context, &[], Some("py-resource-not-closed"))[0].line,
        6,
    );
}

#[test]
fn distinguishes_inline_rebinding_from_lambda_and_mapping_colons() {
    for statement in [
        "note = lambda: file",
        "note = lambda: lambda: file",
        "note = lambda file=replacement: file",
        "note: Callable = lambda: file",
        "note = {'entry': file}",
        "note: dict[str, file]",
        "consume(value=file)",
        "if check({'entry': file}): consume(value=file)",
        "if (lambda: file)(): consume(value=file)",
        "if lambda: file: consume(value=file)",
    ] {
        let source = format!(
            "def load(path):\n    with open(path) as file:\n        {statement}\n        return file\n"
        );
        let results = findings(&source);
        assert_eq!(results.len(), 1, "{source}");
        assert_eq!(results[0].code, RULE);
        assert_eq!(results[0].path, "resource.py");
        assert_eq!(results[0].line, 4);
        assert_eq!(results[0].confidence, "medium");
    }
    for statement in [
        "if ready: file = replacement",
        "if check({'entry': file}): file = replacement",
        "if (lambda: file)(): file = replacement",
        "if lambda: file: file = replacement",
        "if ready: file: object",
        "if ready: del file",
        "if ready: consume(file := replacement)",
        "while ready: file = replacement",
        "with lock(): file = replacement",
    ] {
        let source = format!(
            "def load(path):\n    with open(path) as file:\n        {statement}\n        return file\n"
        );
        assert!(findings(&source).is_empty(), "{source}");
    }
}

#[test]
fn nested_lambda_expressions_preserve_builtin_open_and_resource_evidence() {
    // A small fixed nesting depth exercises suffix traversal without timing
    // assertions or an unbounded adversarial fixture.
    let nested = format!("{}open", "lambda: ".repeat(24));
    let source = format!(
        "def load(path):\n    factory = {nested}\n    parameter = lambda open=None: open\n    with open(path) as file:\n        observer = {nested}\n        return file\n"
    );
    let results = findings(&source);
    assert_eq!(results.len(), 1);
    let result = &results[0];
    assert_eq!(result.code, RULE);
    assert_eq!(result.path, "resource.py");
    assert_eq!(result.line, 6);
    assert_eq!(result.confidence, "medium");
    assert!(result.related_files.is_empty());
}

#[test]
fn distinguishes_assignment_targets_from_expression_reads() {
    for code in [
        "file = other",
        "file = target = other",
        "target = file = other",
        "(file, other) = values",
        "file: object",
        "file: object = other",
        "if ready: file = other",
        "if ready: del file",
        "if (file := other):",
        "consume(file := other)",
        "while (file := other): consume(value=file)",
        "if lambda option=other: option: file = other",
    ] {
        assert!(super::may_bind_name(code, "file"), "{code}");
    }
    for code in [
        "target = file",
        "consume(file=other)",
        "consume(value=file)",
        "file == other",
        "other != file",
        "other <= file",
        "other >= file",
        "if ready: consume(file=other)",
        "if file: consume(value=other)",
        "if file: del other",
        "other_file := file",
        "consume(other_file := file)",
    ] {
        assert!(!super::may_bind_name(code, "file"), "{code}");
    }
}
