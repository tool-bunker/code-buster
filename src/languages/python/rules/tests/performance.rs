use super::super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::BTreeMap;

#[test]
fn reports_python_loop_performance_patterns() {
    let sources = BTreeMap::from([(
        "performance.py".to_owned(),
        "def scan(blocked: list[str], values: list[str]):\n\
+    output: str = \"\"\n\
+    for value in values:\n\
+        matcher = re.compile(r\"^[a-z]+$\")\n\
+        if value in blocked:\n\
+            output += value\n"
            .replace("\n+", "\n"),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code.starts_with("py-") && finding.code.contains("loop"))
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("py-regex-compile-in-loop".to_owned(), 4),
            ("py-linear-membership-in-loop".to_owned(), 5),
            ("py-string-concat-in-loop".to_owned(), 6),
        ]
    );
}

#[test]
fn distinguishes_bytes_from_text_in_loop_accumulators() {
    for (prefix, is_text) in [
        ("", true),
        ("r", true),
        ("R", true),
        ("u", true),
        ("U", true),
        ("b", false),
        ("B", false),
        ("br", false),
        ("rb", false),
        ("BR", false),
        ("RB", false),
    ] {
        let source = format!(
            "def collect(chunks):\n    result = {prefix}\"\"\n    for chunk in chunks:\n        result += chunk\n    return result\n"
        );
        let sources = BTreeMap::from([("accumulator.py".to_owned(), source)]);
        let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
        let string_lines = findings
            .iter()
            .filter(|finding| finding.code == "py-string-concat-in-loop")
            .map(|finding| finding.line)
            .collect::<Vec<_>>();
        assert_eq!(
            string_lines,
            if is_text { vec![4] } else { vec![] },
            "literal prefix {prefix:?}"
        );
        if prefix == "b" {
            assert_eq!(
                findings
                    .iter()
                    .filter(|finding| finding.code == "py-sequence-rebuild-in-loop")
                    .map(|finding| finding.line)
                    .collect::<Vec<_>>(),
                vec![4]
            );
        }
    }
}

#[test]
fn preserves_annotation_only_performance_facts_with_unicode_identifiers() {
    let sources = BTreeMap::from([(
        "annotations.py".to_owned(),
        r#"def scan(items, bloqué: list[str], outpüt: str, payload: bytes, coords: tuple):
    consume(items)
    for item in items:
        if item in bloqué:
            outpüt += item
        payload += item
        coords += (item,)

def unrelated(items):
    for item in items:
        outpüt += item
        payload += item
        if item in bloqué:
            consume(item)
"#
        .to_owned(),
    )]);
    let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
    assert_eq!(
        findings
            .iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "py-linear-membership-in-loop"
                        | "py-string-concat-in-loop"
                        | "py-sequence-rebuild-in-loop"
                )
            })
            .map(|finding| (finding.code.as_str(), finding.line))
            .collect::<Vec<_>>(),
        [
            ("py-linear-membership-in-loop", 4),
            ("py-string-concat-in-loop", 5),
            ("py-sequence-rebuild-in-loop", 6),
            ("py-sequence-rebuild-in-loop", 7),
        ]
    );
}

#[test]
fn membership_advice_requires_a_list_reused_by_the_repeating_loop() {
    let source = r#"def scan(items, blocked: list[str]):
    for item in items:
        labels = [entry.name for entry in item.labels]
        if "hold" in labels:
            continue
        for candidate in item.candidates:
            if candidate in labels:
                consume(candidate)
        if item.name in blocked:
            consume(item)
    # if "hold" in labels:
    example = 'if "hold" in labels:'
"#;
    let sources = BTreeMap::from([("membership.py".to_owned(), source.to_owned())]);
    let selected = analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|finding| finding.code == "py-linear-membership-in-loop")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        selected,
        vec![
            ("membership.py".to_owned(), 7),
            ("membership.py".to_owned(), 9),
        ],
    );
}

#[test]
fn reports_front_removal_only_for_proven_lists_inside_loops() {
    let sources = BTreeMap::from([(
        "queue.py".to_owned(),
        "def drain(queue: list[str], custom):\n\
+    while queue:\n\
+        consume(queue.pop(0))\n\
+        custom.pop(0)\n\
+    queue.pop(0)\n\
+    # queue.pop(0)\n\
+    example = 'queue.pop(0)'\n"
            .replace("\n+", "\n"),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "py-list-front-removal-in-loop")
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>(),
        vec![("queue.py".to_owned(), 3)]
    );
}

#[test]
fn accepts_python_loop_performance_safe_variants() {
    let sources = BTreeMap::from([(
        "safe_performance.py".to_owned(),
        "def scan(pattern: str, allowed: set[str], values: list[str]):\n\
+    matcher = re.compile(r\"^[a-z]+$\")\n\
+    output = []\n\
+    for value in values:\n\
+        dynamic = re.compile(pattern)\n\
+        message: str = \"\"\n\
+        message += value\n\
+        if value in allowed:\n\
+            output.append(value)\n\
+        copied = [item for item in values]\n\
+        def deferred():\n\
+            return re.compile(r\"deferred\")\n\
+    return \"\".join(output)\n\
+\n\
+def first_match(values: list[str]):\n\
+    message: str = \"\"\n\
+    for value in values:\n\
+        message += value\n\
+        break\n\
+    return message\n\
+# re.compile(\"commented\")\n\
+example = 're.compile(\"literal\")'\n"
            .replace("\n+", "\n"),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "py-regex-compile-in-loop"
                    | "py-linear-membership-in-loop"
                    | "py-string-concat-in-loop"
            )
        })
        .collect::<Vec<_>>();
    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}

#[test]
fn reports_conservative_python_efficiency_patterns() {
    let sources = BTreeMap::from([(
        "efficiency.py".to_owned(),
        r#"import numpy as np
import logging
def inefficient(values: list[int], groups, batches):
    result = []
    payload: bytes = b""
    coordinates: tuple[int, ...] = ()
    array = np.array([])
    if any(
        [
            validate(value)
            for value in values
        ]
    ):
        consume()
    flattened = sum(
        groups,
        [],
    )
    logging.debug(f"flattened={len(flattened)}")
    logging.info("count={}".format(len(flattened)))
    logging.debug("count=" + str(len(flattened)))
    for value in values:
        duplicates = values.count(value)
        position = values.index(value)
        result = result + [value]
        payload += bytes(value)
        coordinates += (value,)
        array = np.concatenate(
            (array, batches[value]),
        )
    return result, payload, coordinates, array
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "py-eager-any-all-comprehension"
                    | "py-list-search-in-loop"
                    | "py-sequence-rebuild-in-loop"
                    | "py-quadratic-list-flattening"
                    | "py-numpy-grow-in-loop"
                    | "py-logging-eager-format"
            )
        })
        .map(|finding| (finding.code, finding.path, finding.line, finding.confidence))
        .collect::<Vec<_>>();

    assert_eq!(
        selected,
        vec![
            (
                "py-eager-any-all-comprehension".to_owned(),
                "efficiency.py".to_owned(),
                8,
                "medium".to_owned(),
            ),
            (
                "py-quadratic-list-flattening".to_owned(),
                "efficiency.py".to_owned(),
                15,
                "medium".to_owned(),
            ),
            (
                "py-logging-eager-format".to_owned(),
                "efficiency.py".to_owned(),
                19,
                "medium".to_owned(),
            ),
            (
                "py-list-search-in-loop".to_owned(),
                "efficiency.py".to_owned(),
                23,
                "medium".to_owned(),
            ),
            (
                "py-list-search-in-loop".to_owned(),
                "efficiency.py".to_owned(),
                24,
                "medium".to_owned(),
            ),
            (
                "py-sequence-rebuild-in-loop".to_owned(),
                "efficiency.py".to_owned(),
                25,
                "medium".to_owned(),
            ),
            (
                "py-sequence-rebuild-in-loop".to_owned(),
                "efficiency.py".to_owned(),
                26,
                "medium".to_owned(),
            ),
            (
                "py-sequence-rebuild-in-loop".to_owned(),
                "efficiency.py".to_owned(),
                27,
                "medium".to_owned(),
            ),
            (
                "py-numpy-grow-in-loop".to_owned(),
                "efficiency.py".to_owned(),
                28,
                "medium".to_owned(),
            ),
        ]
    );
}

#[test]
fn accepts_python_efficiency_safe_variants() {
    let sources = BTreeMap::from([(
        "efficient.py".to_owned(),
        r#"import numpy as np
from itertools import chain

def efficient(values: list[int], groups, batches, custom):
    ready = any(validate(value) for value in values)
    flags = all([True, False])
    nested = any([validate(value) for value in group] for group in groups)
    numpy_all = np.all([validate(value) for value in values])
    flattened = list(chain.from_iterable(groups))
    total = sum(values, 0)
    logger.debug("values=%s", values)
    logger.warning(f"values={values}")
    metrics.debug(f"values={values}")
    result = []
    array = np.array([])
    for value in values:
        result += [value]
        custom.count(value)
        chunk = np.concatenate((array, batches[value]))
        refreshed = batches[value].copy()
        refreshed = np.concatenate((refreshed, batches[value]))
        local = []
        local = local + [value]
    payload: bytes = b""
    payload += b"suffix"
    return ready, flags, nested, numpy_all, flattened, total, result, chunk, payload

def concatenate_fresh_batches(batches):
    for batch in batches:
        array = batch.copy()
        array = np.concatenate((array, batch))
    return array

def first_match(values: list[int]):
    for value in values:
        position = values.index(value)
        break
    return position

async def await_everything(coros):
    return any([await coro for coro in coros])

def validate_everything(forms):
    # List comprehension ensures validate() is called for all forms.
    return all([form.validate() for form in forms])

# any([check(value) for value in values])
example = 'sum(groups, [])'
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "py-eager-any-all-comprehension"
                    | "py-list-search-in-loop"
                    | "py-sequence-rebuild-in-loop"
                    | "py-quadratic-list-flattening"
                    | "py-numpy-grow-in-loop"
                    | "py-logging-eager-format"
            )
        })
        .collect::<Vec<_>>();

    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}

#[test]
fn distinguishes_mapping_lookups_from_database_work_in_loops() {
    let sources = BTreeMap::from([(
        "lookups.py".to_owned(),
        r#"def scan(connections, session, cursor, store):
    for connection in connections:
        href = connection.get('href')
        kind = connection.get('kind', 'video')
        cached = store.get('key')
        model = session.get(User, key)
        result = cursor.execute(query)
        # session.get(User, key)
        example = "cursor.execute(query)"
        model = session.get(
            models.User,
            key,
        )
        cached = session.get(
            'setting',
            fallback,
        )
    return session.get(User, key)
"#
        .to_owned(),
    )]);
    let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.code == "py-query-in-loop")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [6, 7, 10]
    );
}

#[test]
fn requires_standard_logging_provenance_for_deferred_formatting_advice() {
    let sources = BTreeMap::from([
            (
                "bound.py".to_owned(),
                "import logging as log\nlogger = log.getLogger(__name__)\nlogger.debug(f'value={value}')\n"
                    .to_owned(),
            ),
            (
                "module.py".to_owned(),
                "import logging\nlogging.info(\n    f'value={value}',\n)\n".to_owned(),
            ),
            (
                "custom.py".to_owned(),
                "logger = CustomLogger()\nlogger.debug(f'value={value}')\nself.logger.info(f'value={value}')\n"
                    .to_owned(),
            ),
            (
                "shadow.py".to_owned(),
                "import logging\nlogging = CustomLogger()\nlogging.info(f'value={value}')\n"
                    .to_owned(),
            ),
            (
                "parameter.py".to_owned(),
                "import logging\ndef run(logging):\n    logging.debug(f'value={value}')\n"
                    .to_owned(),
            ),
            (
                "safe.py".to_owned(),
                "import logging\nlogging.debug('value=%s', value)\n# logging.info(f'value={value}')\nexample = \"logging.info(f'value={value}')\"\n"
                    .to_owned(),
            ),
        ]);
    let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.code == "py-logging-eager-format")
            .map(|finding| (finding.path.as_str(), finding.line))
            .collect::<Vec<_>>(),
        [("bound.py", 3), ("module.py", 2)]
    );
}
