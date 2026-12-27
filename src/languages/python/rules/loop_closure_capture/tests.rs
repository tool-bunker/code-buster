use std::collections::{BTreeMap, BTreeSet};

use super::RULE;
use crate::findings::{Finding, Severity};
use crate::languages::python::rules::analyze_with_functions;
use crate::source_analysis_context::SourceAnalysisContext;

fn findings(source: &str) -> Vec<Finding> {
    let sources = BTreeMap::from([("callbacks.py".to_owned(), source.to_owned())]);
    analyze_with_functions(&SourceAnalysisContext::unchanged(&sources), &[], Some(RULE))
}

fn factory(body: &str) -> String {
    format!(
        "def make(items):\n    callbacks = []\n    for item in items:\n{body}    return callbacks\n"
    )
}

#[test]
fn groups_shared_binding_with_precise_creation_and_escape_evidence() {
    let source = factory(
        "        callbacks.append(lambda: item)\n        def callback():\n            return item\n        callbacks.append(callback)\n        callbacks.append(lambda: str(item))\n",
    );
    let results = findings(&source);
    assert_eq!(results.len(), 1);
    let result = &results[0];
    assert_eq!(result.code, RULE);
    assert_eq!(result.path, "callbacks.py");
    assert_eq!(result.line, 4);
    assert_eq!(result.end_line, 4);
    assert_eq!(result.severity, Severity::Warn);
    assert_eq!(result.confidence, "medium");
    assert_eq!(
        result.message,
        "deferred callbacks capture the shared for-loop binding `item`"
    );
    assert!(result.related_files.is_empty());
    assert_eq!(
        result
            .code_flow
            .iter()
            .map(|step| step.line)
            .collect::<Vec<_>>(),
        [3, 4, 5, 8, 9],
    );
    assert!(
        result
            .code_flow
            .iter()
            .all(|step| step.path == "callbacks.py")
    );
}

#[test]
fn handles_multiline_loops_appends_and_named_function_declarations() {
    let source = r#"def make(
    items,
):
    callbacks = (
        []
    )
    for item in (
        items
    ):
        callbacks.append(
            (
                lambda: (
                    transform(item)
                )
            ),
        )
        def callback(
            other=None,
        ):
            if ready:
                return transform(
                    item
                )
            return item
        callbacks.append(
            callback,
        )
    return (
        callbacks
    )
"#;
    let results = findings(source);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].line, 10);
    assert_eq!(
        results[0]
            .code_flow
            .iter()
            .map(|step| step.line)
            .collect::<Vec<_>>(),
        [7, 10, 17, 28],
    );
}

#[test]
fn excludes_value_capture_shadowed_parameters_and_immediate_calls() {
    for body in [
        "        callbacks.append(lambda item=item: item)\n",
        "        callbacks.append(lambda item: item)\n",
        "        callbacks.append(lambda other=item: other)\n",
        "        callbacks.append(lambda options={1: item}: options)\n",
        "        def callback(other=item):\n            return other\n        callbacks.append(callback)\n",
        "        callbacks.append((lambda: item)())\n",
        "        callbacks.append(functools.partial(transform, item))\n",
        "        def callback(item=item):\n            return item\n        callbacks.append(callback)\n",
        "        def callback(item: object = item):\n            return item\n        callbacks.append(callback)\n",
        "        def callback():\n            if ready: return transform(item=1)\n        callbacks.append(callback)\n",
        "        def callback(item):\n            return item\n        callbacks.append(callback)\n",
        "        def callback():\n            return item\n        callbacks.append(callback())\n",
        "        def callback():\n            item = current()\n            return item\n        callbacks.append(callback)\n",
        "        callbacks.append(lambda: object.item)\n",
        "        callbacks.append(lambda: transform(item=1))\n",
        "        callbacks.append(lambda: [item for item in values])\n",
    ] {
        let source = factory(body);
        assert!(findings(&source).is_empty(), "{source}");
    }
}

#[test]
fn keeps_real_free_reads_inside_nested_calls_and_keyword_values() {
    for body in [
        "        callbacks.append(lambda: transform(item=item))\n",
        "        callbacks.append(lambda other=item: item)\n",
        "        def callback(other=item) -> object:\n            return item\n        callbacks.append(callback)\n",
        "        def callback(other: object = item) -> object:\n            if ready: return transform(item=item)\n        callbacks.append(callback)\n",
    ] {
        let source = factory(body);
        assert_eq!(findings(&source).len(), 1, "{source}");
    }
}

#[test]
fn requires_fresh_local_container_and_deferred_escape() {
    for source in [
        "def make(items, callbacks):\n    for item in items:\n        callbacks.append(lambda: item)\n    return callbacks\n",
        "callbacks = []\ndef make(items):\n    for item in items:\n        callbacks.append(lambda: item)\n    return callbacks\n",
        "def make(items):\n    callbacks = existing\n    for item in items:\n        callbacks.append(lambda: item)\n    return callbacks\n",
        "def make(items):\n    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n    consume(callbacks)\n",
        "def make(items):\n    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n    return callbacks[0]()\n",
        "def make(items):\n    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n    if ready:\n        return callbacks\n",
        "def make(items):\n    callbacks = []\n    for item in items:\n        callback = lambda: item\n        callback()\n    return callbacks\n",
        "def make(items):\n    return [lambda: item for item in items]\n",
    ] {
        assert!(findings(source).is_empty(), "{source}");
    }
}

#[test]
fn rejects_lists_consumed_cleared_aliased_or_rebound_within_iteration() {
    for operation in [
        "        consume(callbacks)\n",
        "        callbacks.clear()\n",
        "        callbacks = []\n",
        "        callbacks[:] = []\n",
        "        del callbacks[:]\n",
        "        callbacks.pop()()\n",
        "        callbacks.append(callbacks.pop()())\n",
        "        callbacks.append(consume(callbacks))\n",
        "        for callback in callbacks:\n            callback()\n",
        "        saved = callbacks\n",
        "        exec ('callbacks.clear()')\n",
        "        eval ('callbacks.clear()')\n",
    ] {
        let source = factory(&format!(
            "        callbacks.append(lambda: item)\n{operation}"
        ));
        assert!(findings(&source).is_empty(), "{source}");
    }
    for operation in [
        "    callbacks.clear()\n",
        "    callbacks = []\n",
        "    consume(callbacks)\n",
        "    alias = callbacks\n",
        "    item = stable\n",
    ] {
        let source = format!(
            "def make(items):\n    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n{operation}    return callbacks\n"
        );
        assert!(findings(&source).is_empty(), "{source}");
    }
    for preparation in [
        "    def reset():\n        callbacks.clear()\n",
        "    reset = lambda: callbacks.clear()\n",
    ] {
        let source = format!(
            "def make(items):\n{preparation}    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n        reset()\n    return callbacks\n"
        );
        assert!(findings(&source).is_empty(), "{source}");
    }
}

#[test]
fn abstains_when_shared_binding_or_iteration_flow_is_ambiguous() {
    for operation in [
        "        item = stable\n",
        "        item: object = stable\n",
        "        del item\n",
        "        if ready: item = stable\n",
        "        for item in others:\n            pass\n",
        "        break\n",
        "        if ready:\n            continue\n",
        "        if ready:\n            return callbacks\n",
        "        if (item := stable):\n            pass\n",
        "        def replace():\n            nonlocal item\n            item = stable\n        replace()\n",
    ] {
        let source = factory(&format!(
            "        callbacks.append(lambda: item)\n{operation}"
        ));
        assert!(findings(&source).is_empty(), "{source}");
    }
}

#[test]
fn excludes_inline_loop_exits_without_borrowing_nested_callback_exits() {
    for operation in [
        "        if True: break\n",
        "        if ready: continue\n",
        "        if ready: return None\n",
        "        if ready: return(callbacks)\n",
        "        if ready: raise Error()\n",
        "        if ready: raise(Error())\n",
        "        if check({'key': item}): break\n",
        "        if lambda: True: break\n",
        "        if ready:\n            pass\n        else: break\n",
    ] {
        let source = factory(&format!(
            "        callbacks.append(lambda: item)\n{operation}"
        ));
        assert!(findings(&source).is_empty(), "{source}");
    }
    for operation in [
        "        note = 'if True: break'\n",
        "        note = {'exit': 'break'}\n",
        "        # if True: break\n",
        "        if check({'key': item}): consume(item)\n",
        "        def nested():\n            if ready: return None\n            raise Error()\n",
        "        deferred = lambda: 'if True: break'\n",
    ] {
        let source = factory(&format!(
            "        callbacks.append(lambda: item)\n{operation}"
        ));
        let results = findings(&source);
        assert_eq!(results.len(), 1, "{source}");
        assert_eq!(results[0].code, RULE);
        assert_eq!(results[0].path, "callbacks.py");
        assert_eq!(results[0].line, 4);
        assert_eq!(results[0].confidence, "medium");
    }
}

#[test]
fn does_not_borrow_escape_or_binding_evidence_across_function_boundaries() {
    for source in [
        "def make(items):\n    callbacks = []\n    for item in items:\n        def inner():\n            callbacks.append(lambda: item)\n        inner()\n    return callbacks\n",
        "def make(items):\n    callbacks = []\n    for item in items:\n        def callback():\n            def nested(item):\n                return item\n            return nested(1)\n        callbacks.append(callback)\n    return callbacks\n",
        "def make(items):\n    callbacks = []\n    for item in items:\n        def callback():\n            return item\n        callback = safe\n        callbacks.append(callback)\n    return callbacks\n",
        "def make(items):\n    callbacks = []\n    for item in items:\n        def callback():\n            return item\n        def callback(other=item):\n            return other\n        callbacks.append(callback)\n    return callbacks\n",
        "def make(items):\n    callbacks = []\n    for item in items:\n        @decorate\n        def callback():\n            return item\n        callbacks.append(callback)\n    return callbacks\n",
        "def make(items):\n    callbacks = []\n    for item in items:\n        callbacks.append(lambda: item)\n    def escaped():\n        return callbacks\n    return escaped\n",
    ] {
        assert!(findings(source).is_empty(), "{source}");
    }
    let source = "def outer(items):\n    def make(values):\n        callbacks = []\n        for item in values:\n            callbacks.append(lambda: item)\n        return callbacks\n    return make(items)\n";
    let results = findings(source);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].line, 5);
}

#[test]
fn ignores_comments_strings_and_attribute_lookalikes() {
    let source = r#"example = '''def make(items):
    callbacks = []
    for item in items:
        callbacks.append(lambda: item)
    return callbacks
'''
def make(items):
    callbacks = []
    for item in items:
        # callbacks.append(lambda: item)
        text = "callbacks.append(lambda: item)"
        callbacks.append(lambda: "item")
        callbacks.append(lambda: object.item)
        callbacks.append(lambda item=item: item) # lambda: item
    return callbacks
"#;
    assert!(findings(source).is_empty());
    let source = factory(
        "        text = 'lambda: item # not source'\n        callbacks.append(lambda: item) # actual capture\n",
    );
    assert_eq!(findings(&source)[0].line, 5);
}

#[test]
fn keeps_separate_loop_bindings_and_excludes_singleton_list_literals() {
    let source = "def make(items):\n    callbacks = []\n    for first in items:\n        callbacks.append(lambda: first)\n    for second in items:\n        callbacks.append(lambda: second)\n    return callbacks\n";
    // Further loops before the direct escape are outside the ownership proof.
    assert!(findings(source).is_empty());
    for iterable in ["[]", "[only]"] {
        let source = format!(
            "def make():\n    callbacks = []\n    for item in {iterable}:\n        callbacks.append(lambda: item)\n    return callbacks\n"
        );
        assert!(findings(&source).is_empty(), "{source}");
    }
    let source = "def make():\n    callbacks = []\n    for item in [first, second]:\n        callbacks.append(lambda: item)\n    return callbacks\n";
    assert_eq!(findings(source).len(), 1);
}

#[test]
fn preserves_literal_cardinality_for_deferred_loop_captures() {
    for iterable in [
        r#"["a", "b"]"#,
        r#"["", ""]"#,
        r#"["a,b", "c#d",]"#,
        r#"[transform("a,b"), {"key": ("c", "d")}]"#,
        "[\n        'first', # ignored, comma\n        transform('second', nested('third')),\n    ]",
        "['first', \\\n        'second']",
    ] {
        let source = format!(
            "def make():\n    callbacks = []\n    for item in {iterable}:\n        callbacks.append(lambda: item)\n    return callbacks\n"
        );
        let results = findings(&source);
        assert_eq!(results.len(), 1, "{source}");
        let result = &results[0];
        assert_eq!(result.code, RULE);
        assert_eq!(result.path, "callbacks.py");
        assert_eq!(result.line, source.lines().count() - 1);
        assert_eq!(result.confidence, "medium");
        assert!(result.related_files.is_empty());
        assert_eq!(result.code_flow[0].line, 3);
        assert_eq!(
            result.code_flow.last().unwrap().line,
            source.lines().count()
        );
    }
    for iterable in [
        "[]",
        r#"["a"]"#,
        r#"["a",]"#,
        r#"["a,b#c",]"#,
        r#"[transform("a", "b")]"#,
        r#"[("a", "b"),]"#,
        "[\n        'only', # not another, element\n    ]",
    ] {
        let source = format!(
            "def make():\n    callbacks = []\n    for item in {iterable}:\n        callbacks.append(lambda: item)\n    return callbacks\n"
        );
        assert!(findings(&source).is_empty(), "{source}");
    }
}

#[test]
fn selected_rule_and_linter_policy_leave_other_rules_unchanged() {
    let source = format!(
        "{}\ndef load(path):\n    with open(path) as file:\n        return file\n",
        factory("        callbacks.append(lambda: item)\n")
    );
    let sources = BTreeMap::from([("callbacks.py".to_owned(), source)]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let all = analyze_with_functions(&context, &[], None);
    assert_eq!(
        all.iter()
            .filter(|finding| {
                matches!(finding.code.as_str(), RULE | "py-return-closed-resource")
            })
            .map(|finding| finding.code.as_str())
            .collect::<Vec<_>>(),
        ["py-return-closed-resource", RULE],
    );
    for rule in [RULE, "py-return-closed-resource"] {
        let selected = analyze_with_functions(&context, &[], Some(rule));
        assert_eq!(selected.len(), 1);
        assert_eq!(
            selected,
            all.iter()
                .filter(|finding| finding.code == rule)
                .cloned()
                .collect::<Vec<_>>(),
        );
    }
    for config in [
        "[tool.ruff.lint]\nignore = ['B023']\n",
        "[tool.pylint.messages_control]\ndisable = ['cell-var-from-loop']\n",
    ] {
        let auxiliary = BTreeMap::from([("pyproject.toml".to_owned(), config.to_owned())]);
        let base = BTreeMap::new();
        let changed = BTreeSet::new();
        let context =
            SourceAnalysisContext::with_auxiliary(&sources, &base, &changed, false, &auxiliary);
        assert!(analyze_with_functions(&context, &[], Some(RULE)).is_empty());
        assert_eq!(
            analyze_with_functions(&context, &[], Some("py-return-closed-resource")).len(),
            1,
        );
    }
}
