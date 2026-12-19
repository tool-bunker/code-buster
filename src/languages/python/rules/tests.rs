use super::analyze;
use super::analyze_with_functions;
use super::syntax::code_outside_triple_quoted_strings;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::{BTreeMap, BTreeSet};

mod control_flow;
mod language_checks;
mod performance;
mod runtime;
mod security;

#[test]
fn keeps_file_state_and_mock_evidence_deterministic_across_workers() {
    let sources = BTreeMap::from([
            (
                "src/app/service.py".to_owned(),
                "from deps.client import fetch\nasync def handle():\n    time.sleep(1)\n    return fetch()\n".to_owned(),
            ),
            (
                "src/app/sync.py".to_owned(),
                "example = '''async def hidden():\n    time.sleep(1)\n'''\ndef handle():\n    time.sleep(1)\n".to_owned(),
            ),
            (
                "src/app/shadow.py".to_owned(),
                "async def fetch():\n    return 1\nfetch()\ndef fetch():\n    return 2\nfetch()\nasync def save(\n):\n    return 3\nsave()\n".to_owned(),
            ),
            (
                "tests/test_service.py".to_owned(),
                "from app.service import handle\nfrom unittest.mock import patch\n\ndef test_handle():\n    with patch('deps.client.fetch'):\n        handle()\n".to_owned(),
            ),
        ]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let run = |workers| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap()
            .install(|| analyze(&context))
    };
    let findings = run(1);
    assert_eq!(findings, run(4));
    for (code, path, line) in [
        ("py-async-blocking-call", "src/app/service.py", 3),
        ("py-coroutine-not-awaited", "src/app/shadow.py", 10),
        ("py-test-mocked-target-wrong", "tests/test_service.py", 5),
    ] {
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.code == code)
                .map(|finding| (finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            vec![(path, line)],
        );
    }
}

#[test]
fn selected_rules_preserve_shared_failure_precedence() {
    let sources = BTreeMap::from([(
            "app.py".to_owned(),
            "def BadName(values=[]):\n    return values\ntry:\n    run()\nexcept Exception:\n    pass\ntry:\n    run()\nexcept Exception as error:\n    log(error)\nsubprocess.run(command)\nsubprocess.run(command, check=True)\ntempfile.mktemp()\n".to_owned(),
        )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let functions = crate::function_sources::extract(context.sources());
    let all = analyze_with_functions(&context, &functions, None);
    for code in [
        "py-function-naming",
        "py-mutable-default",
        "py-exception-swallowed",
        "py-broad-except",
        "py-subprocess-run-unchecked",
        "py-subprocess-no-timeout",
        "py-tempfile-mktemp",
    ] {
        let expected = all
            .iter()
            .filter(|finding| finding.code == code)
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            analyze_with_functions(&context, &functions, Some(code)),
            expected,
            "{code}",
        );
    }
    assert_eq!(
        all.iter()
            .filter(|finding| finding.code == "py-subprocess-no-timeout")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![12],
    );
}

#[test]
fn reports_complete_python_rule_family() {
    let sources = BTreeMap::from([(
        "app.py".to_owned(),
        "import os, sys\n\
+from module import *\n\
+value = eval(input())\n\
+import late\n\
+def BadName(items=[]):\n\
+    assert items\n\
+    requests.get(url, verify=False)\n\
+async def load():\n\
+    time.sleep(1)\n\
+password = \"real-secret-value\"\n\
+data = yaml.load(payload)\n\
+query = f\"SELECT * FROM users WHERE id = {value}\"\n\
+handle = open(\"data.txt\")\n\
+tempfile.mktemp()\n\
+if ready: run()\n\
+values = call( value )\n\
+total = first + \\\n+    second\n\
+try:\n\
+    run()\n\
+except Exception:\n\
+    print(error)\n\
+except:\n\
+    pass\n\
+pickle.load(stream)\n\
+hashlib.md5(data)\n\
+debug = True\n\
+subprocess.run(command, shell=True)\n"
            .replace("\n+", "\n"),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let findings = analyze(&context);
    assert!(findings.iter().all(|finding| {
        finding.path == "app.py"
            && finding.end_line == finding.line
            && finding.confidence == "medium"
    }));
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("py-multiple-imports", 1),
            ("py-wildcard-import", 2),
            ("py-eval-exec", 3),
            ("py-import-not-top", 4),
            ("py-function-naming", 5),
            ("py-mutable-default", 5),
            ("py-assert-runtime", 6),
            ("py-requests-timeout", 7),
            ("py-insecure-tls", 7),
            ("py-async-blocking-call", 9),
            ("py-hardcoded-secret", 10),
            ("py-yaml-load", 11),
            ("py-sql-string-build", 12),
            ("py-open-no-encoding", 13),
            ("py-tempfile-mktemp", 14),
            ("py-compound-statement", 15),
            ("py-extraneous-whitespace", 16),
            ("py-backslash-continuation", 17),
            ("py-broad-except", 21),
            ("py-logging-exception", 22),
            ("py-exception-swallowed", 23),
            ("py-pickle", 25),
            ("py-weak-hash", 26),
            ("py-debug-enabled", 27),
            ("py-subprocess-shell", 28),
            ("py-subprocess-run-unchecked", 28),
        ]
    );
}

#[test]
fn distinguishes_multiline_stderr_diagnostics_from_stdout_exception_prints() {
    let cases = [
        (
            "blank.py",
            "try:\n    run()\nexcept EOFError:\n    print()\n    stop()\n",
        ),
        (
            "blank_lines.py",
            "try:\r\n    run()\r\nexcept EOFError:\r\n    print(\r\n        # spacer\r\n    )\r\n    stop()\r\n",
        ),
        (
            "stderr.py",
            "try:\n    run()\nexcept ValueError as error:\n    print(\n        f'Invalid value: {error}',\n        file=sys.stderr,\n    )\n",
        ),
        (
            "stderr_single.py",
            "try:\n    run()\nexcept ValueError as error:\n    print(error, file = sys.stderr)\n",
        ),
        (
            "stdout.py",
            "try:\n    run()\nexcept ValueError as error:\n    print(\n        error,\n        file=sys.stdout,\n    )\n",
        ),
        (
            "nested.py",
            "try:\n    run()\nexcept ValueError as error:\n    print(render(error, file=sys.stderr))\n",
        ),
        (
            "string.py",
            "try:\n    run()\nexcept ValueError as error:\n    print('file=sys.stderr', error)\n",
        ),
        (
            "neighbor.py",
            "try:\n    run()\nexcept ValueError as error:\n    print(error)\n    print('diagnostic', file=sys.stderr)\n",
        ),
    ];
    let sources = cases
        .into_iter()
        .map(|(path, source)| (path.to_owned(), source.to_owned()))
        .collect::<BTreeMap<_, _>>();
    let selected = analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|finding| finding.code == "py-logging-exception")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        selected,
        vec![
            ("neighbor.py".to_owned(), 4),
            ("nested.py".to_owned(), 4),
            ("stdout.py".to_owned(), 4),
            ("string.py".to_owned(), 4),
        ],
    );
}

#[test]
fn groups_runtime_assertions_per_file() {
    let sources = BTreeMap::from([(
        "service.py".to_owned(),
        "assert configured\nassert handler is not None\n".to_owned(),
    )]);

    assert_eq!(
        analyze(&SourceAnalysisContext::unchanged(&sources))
            .into_iter()
            .filter(|finding| finding.code == "py-assert-runtime")
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>(),
        [("service.py".to_owned(), 1)]
    );
}

#[test]
fn accepts_package_facades_and_explicit_wildcard_suppressions() {
    let sources = BTreeMap::from([
        (
            "package/__init__.py".to_owned(),
            "from .api import *\nfrom package.models import *\n__all__ = [\"run\"]\n".to_owned(),
        ),
        (
            "module.py".to_owned(),
            "from package import *\nfrom generated import *  # noqa: F403\n".to_owned(),
        ),
        (
            "unbounded/__init__.py".to_owned(),
            "from .api import *\n".to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "py-wildcard-import")
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>(),
        vec![("module.py".to_owned(), 1)]
    );
}

#[test]
fn preserves_import_and_async_scope_state() {
    let sources = BTreeMap::from([(
        "state.py".to_owned(),
        "from package import (\n\
+    value,\n\
+)\n\
+import still_top\n\
+work = True\n\
+import late\n\
+async def load():\n\
+    time.sleep(1)\n\
+time.sleep(1)\n"
            .replace("\n+", "\n"),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .iter()
            .map(|finding| (finding.code.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![("py-import-not-top", 6), ("py-async-blocking-call", 8)]
    );
}

#[test]
fn accepts_explicit_safe_python_variants() {
    let sources = BTreeMap::from([(
        "main.py".to_owned(),
        "from ruamel.yaml import YAML\n\
yaml = YAML(typ=\"safe\")\n\
data = yaml.load(payload)\n\
requests.get(url, timeout=10, verify=True)\n\
digest = hashlib.md5(payload, usedforsecurity=False)\n\
with pytest.raises(FileNotFoundError):\n\
    open(\"missing.txt\")\n\
binary = open(\"image.bin\", \"wb\")\n\
cursor.execute(\"SELECT id FROM jobs WHERE id = %s\", (job_id,))\n\
def do_GET(self):\n\
    pass\n\
def setUp(self):\n\
    pass\n\
def visit_Name(self):\n\
    pass\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert!(analyze(&context).is_empty());
}

#[test]
fn honors_pylint_and_ruff_project_suppressions() {
    let sources = BTreeMap::from([(
        "app.py".to_owned(),
        "value = 1\n\
import late\n\
def CamelCase(values=[]):\n\
    try:\n\
        return values\n\
    except Exception:\n\
        return []\n\
    except:\n\
        return None\n"
            .to_owned(),
    )]);
    let auxiliary = BTreeMap::from([(
        "pyproject.toml".to_owned(),
        "[tool.pylint.messages_control]\n\
disable = [\"invalid-name\", \"dangerous-default-value\", \"broad-exception-caught\"]\n\
[tool.ruff.lint]\n\
ignore = [\"E402\", \"E722\"]\n"
            .to_owned(),
    )]);
    let base = BTreeMap::new();
    let changed = BTreeSet::new();
    let context =
        SourceAnalysisContext::with_auxiliary(&sources, &base, &changed, false, &auxiliary);

    assert!(analyze(&context).is_empty());
}

#[test]
fn reports_mock_targets_patched_at_the_provider() {
    let sources = BTreeMap::from([
        (
            "src/app/service.py".to_owned(),
            "from deps.client import fetch\n\ndef handle():\n    return fetch()\n".to_owned(),
        ),
        (
            "src/app/unused.py".to_owned(),
            "from deps.client import remove\n\ndef handle():\n    return 1\n".to_owned(),
        ),
        (
            "tests/test_unused.py".to_owned(),
            r#"from app.unused import handle
from unittest.mock import patch

def test_unused_dependency():
    with patch("deps.client.remove"):
        handle()
"#
            .to_owned(),
        ),
        (
            "tests/test_service.py".to_owned(),
            r#"from app.service import handle
from unittest.mock import patch

def test_wrong_target():
    with patch("deps.client.fetch"):
        handle()

def test_consumer_target():
    with patch("app.service.fetch"):
        handle()

EXAMPLE = """with patch("deps.client.fetch"):
    handle()
"""
# with patch("deps.client.fetch"): handle()
"#
            .to_owned(),
        ),
    ]);

    assert_eq!(
        analyze(&SourceAnalysisContext::unchanged(&sources))
            .into_iter()
            .filter(|finding| finding.code == "py-test-mocked-target-wrong")
            .map(|finding| {
                (
                    finding.path,
                    finding.line,
                    finding.end_line,
                    finding.confidence,
                )
            })
            .collect::<Vec<_>>(),
        vec![(
            "tests/test_service.py".to_owned(),
            5,
            5,
            "medium".to_owned()
        )]
    );
}

#[test]
fn preserves_literal_boundaries_when_plain_lines_resume() {
    let sources = BTreeMap::from([(
        "boundaries.py".to_owned(),
        r#"Øresund = tempfile.mktemp()
text = r"""
tempfile.mktemp()
"""; tempfile.mktemp()
continued = "escaped \
tempfile.mktemp() \
end"
literal = r"tempfile.mktemp() # not a comment"
quoted = "escaped \" # tempfile.mktemp()"
# tempfile.mktemp()
tempfile.mktemp()  # real call
"#
        .to_owned(),
    )]);

    let selected = analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|finding| finding.code == "py-tempfile-mktemp")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        selected,
        [
            ("boundaries.py".to_owned(), 1),
            ("boundaries.py".to_owned(), 4),
            ("boundaries.py".to_owned(), 11),
        ]
    );
}

#[test]
fn preserves_import_bindings_and_credentials_after_non_assignment_lines() {
    let sources = BTreeMap::from([
        (
            "bindings.py".to_owned(),
            r#"import numpy as np
import logging as log
values = np.array([])
logger = log.getLogger(__name__)
pass

for item in items:
    values = np.append(values, item)
    logger.debug(f"{item}")
password = "R7qM4aZ9tB2nV6xP"
"#
            .to_owned(),
        ),
        (
            "mapping.py".to_owned(),
            r#"settings = {
    "api_key": "P9cL3wX7mD2fQ8sH",
}
"#
            .to_owned(),
        ),
    ]);
    assert_eq!(
        analyze(&SourceAnalysisContext::unchanged(&sources))
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "py-numpy-grow-in-loop" | "py-logging-eager-format" | "py-hardcoded-secret"
                )
            })
            .map(|finding| (finding.code, finding.path, finding.line))
            .collect::<Vec<_>>(),
        vec![
            (
                "py-numpy-grow-in-loop".to_owned(),
                "bindings.py".to_owned(),
                8
            ),
            (
                "py-logging-eager-format".to_owned(),
                "bindings.py".to_owned(),
                9
            ),
            (
                "py-hardcoded-secret".to_owned(),
                "bindings.py".to_owned(),
                10
            ),
            ("py-hardcoded-secret".to_owned(), "mapping.py".to_owned(), 2),
        ]
    );
}

#[test]
fn scans_unicode_before_python_string_literals() {
    assert_eq!(
        code_outside_triple_quoted_strings("label = \"Øresund\"", None),
        ("label = \"Øresund\"".to_owned(), None)
    );
}

fn is_added_python_rule(code: &str) -> bool {
    matches!(
        code,
        "py-coroutine-not-awaited"
            | "py-exception-swallowed"
            | "py-resource-not-closed"
            | "py-finally-control-flow"
            | "py-unsafe-archive-extract"
            | "py-insecure-random-token"
            | "py-query-in-loop"
            | "py-subprocess-no-timeout"
            | "py-unbounded-retry-loop"
            | "py-raise-destroys-traceback"
            | "py-sensitive-data-logging"
            | "py-test-mocked-target-wrong"
    )
}
