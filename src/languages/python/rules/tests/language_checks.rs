use super::super::analyze;
use super::super::analyze_with_functions;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn naming_monkey_patch_contracts_require_executable_references() {
    let source = r#"def StringAssignment(): return None
example = "client.method = StringAssignment"
def DocAssignment(): return None
"""
client.method = DocAssignment
"""
def QuotedTarget(): return None
patches.patch("QuotedTarget", real_replacement)
def RealReplacement(): return None
client.method = RealReplacement
def RealPatch(): return None
patches.patch("client.method", RealPatch)
def ContinuedExample(): return None
example = "first\
client.method = ContinuedExample"
def StringPatch(): return None
example = "patches.patch(target, StringPatch)"
"#;
    let sources = BTreeMap::from([("contracts.py".to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let functions = crate::function_sources::extract(context.sources());
    let all = analyze_with_functions(&context, &functions, None);
    let selected = all
        .into_iter()
        .filter(|finding| finding.code == "py-function-naming")
        .collect::<Vec<_>>();
    assert_eq!(
        selected
            .iter()
            .map(|finding| (
                finding.path.as_str(),
                finding.line,
                finding.confidence.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![
            ("contracts.py", 1, "medium"),
            ("contracts.py", 3, "medium"),
            ("contracts.py", 7, "medium"),
            ("contracts.py", 13, "medium"),
            ("contracts.py", 16, "medium"),
        ]
    );
    assert_eq!(
        analyze_with_functions(&context, &functions, Some("py-function-naming")),
        selected,
    );
}

#[test]
fn naming_com_contracts_require_executable_class_and_interface_markers() {
    let cases = [
        (
            "class Adapter(comtypes.COMObject):\n    _com_interfaces_ = [IAdapter]\n    def RequiredName(self): return None\n",
            None,
        ),
        (
            "class Adapter(comtypes.COMObject):\n    _com_interfaces_: list = [IAdapter]\n    def RequiredName(self): return None\n",
            None,
        ),
        (
            "class Adapter(comtypes.COMObject):\n    def prepare(self):\n        _com_interfaces_ = [IAdapter]\n    def OrdinaryName(self): return None\n",
            Some(4),
        ),
        (
            "class Adapter(comtypes.COMObject):\n    _com_interfaces_notes = [IAdapter]\n    def OrdinaryName(self): return None\n",
            Some(3),
        ),
        (
            "class Adapter(comtypes.COMObject):\n    \"\"\"\n    _com_interfaces_ = [IAdapter]\n    \"\"\"\n    def OrdinaryName(self): return None\n",
            Some(5),
        ),
        (
            "\"\"\"\nclass Adapter(comtypes.COMObject):\n    _com_interfaces_ = [IAdapter]\n\"\"\"\nif enabled:\n    def OrdinaryName(): return None\n",
            Some(6),
        ),
    ];
    for (source, expected) in cases {
        let sources = BTreeMap::from([("adapter.py".to_owned(), source.to_owned())]);
        let selected = analyze(&SourceAnalysisContext::unchanged(&sources))
            .into_iter()
            .filter(|finding| finding.code == "py-function-naming")
            .map(|finding| finding.line)
            .collect::<Vec<_>>();
        assert_eq!(
            selected,
            expected.into_iter().collect::<Vec<_>>(),
            "{source}"
        );
    }
}

#[test]
fn honors_inline_function_naming_suppressions() {
    let sources = BTreeMap::from([(
        "api.py".to_owned(),
        "def Path(  # noqa: N802\n\
    value: str,\n\
):\n\
    return value\n\
def Legacy():  # pylint: disable=invalid-name\n\
    return None\n\
def ReportMe():\n\
    return None\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "py-function-naming")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![7]);
}

#[test]
fn accepts_descriptor_attributes_and_attached_override_contracts() {
    let sources = BTreeMap::from([(
        "attributes.py".to_owned(),
        r#"class Attributes:
    @classproperty
    def IE_NAME(cls):
        return cls.__name__

    @classproperty(cache=True)
    def FormatSort(cls):
        return Sorter

    @helpers.classproperty(
        cache=True,
        options={"brackets": ("(", ")")},
    )
    # The decorator still belongs to this definition.
    def _VALID_URL(
        cls,
    ):
        return cls.pattern

    @property
    def API_URL(self):
        return self.url

    @API_URL.setter
    def API_URL(self, value):
        self.url = value

    @API_URL.deleter
    def API_URL(self):
        del self.url

    @Base.API_URL.getter
    def API_URL(self):
        return self.url

    @cached_property
    def DEVICE_ID(self):
        return generate_id()

    @functools.cached_property
    def CLIENT_ID(self):
        return load_id()

    @builtins.property
    def DISPLAY_NAME(self):
        return self.name

    @descriptors.cached_property(
        ttl=60,
    )
    def CACHE_KEY(self):
        return self.key

    @typing.override
    @instrument(
        label="property",
        options={
            "nested": (1, 2),
        },
    )
    def shouldRollover(self, record):
        return False
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert!(
        analyze(&context)
            .iter()
            .all(|finding| finding.code != "py-function-naming")
    );
}

#[test]
fn reports_ordinary_names_without_borrowing_descriptor_decorators() {
    let cases = [
        (
            "ordinary.py",
            "def OrdinaryBadName():\n    return None\n",
            1,
        ),
        (
            "unrelated.py",
            "@instrument\ndef OrdinaryBadName():\n    return None\n",
            2,
        ),
        (
            "configured.py",
            "@instrument(\n    property=True,\n    label='@cached_property',\n)\ndef OrdinaryBadName():\n    return None\n",
            5,
        ),
        (
            "lookalike.py",
            "@cached_property_wrapper\ndef OrdinaryBadName():\n    return None\n",
            2,
        ),
        (
            "member.py",
            "@property.instrument\ndef OrdinaryBadName():\n    return None\n",
            2,
        ),
        (
            "accessor.py",
            "class Attributes:\n    @Base.VALUE.getter\n    def OtherName(self):\n        return None\n",
            3,
        ),
        (
            "neighbor.py",
            "class Attributes:\n    @property\n    def VALUE(self):\n        return None\n\n    @instrument\n    def OrdinaryBadName(self):\n        return None\n",
            7,
        ),
        (
            "nested.py",
            "class Attributes:\n    @property\n    def VALUE(self):\n        def OrdinaryBadName():\n            return None\n        return OrdinaryBadName()\n",
            4,
        ),
        (
            "comment.py",
            "# @property\ndef OrdinaryBadName():\n    return None\n",
            2,
        ),
        (
            "string.py",
            "\"\"\"\n@property\n\"\"\"\ndef OrdinaryBadName():\n    return None\n",
            4,
        ),
        (
            "wrapped.py",
            "@instrument(property)\ndef OrdinaryBadName():\n    return None\n",
            2,
        ),
    ];
    for (path, source, line) in cases {
        let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let selected = analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "py-function-naming")
            .map(|finding| (finding.path, finding.line, finding.confidence))
            .collect::<Vec<_>>();

        assert_eq!(
            selected,
            [(path.to_owned(), line, "medium".to_owned())],
            "{path}"
        );
    }
}

#[test]
fn honors_inline_and_legacy_broad_exception_suppressions() {
    let inline_sources = BTreeMap::from([
        (
            "inline.py".to_owned(),
            "try:\n    run()\nexcept Exception:  # noqa: BLE001\n    recover()\n".to_owned(),
        ),
        (
            "pylint_inline.py".to_owned(),
            "try:\n    run()\nexcept Exception:  # pylint: disable=broad-except\n    recover()\n"
                .to_owned(),
        ),
    ]);
    let inline_context = SourceAnalysisContext::unchanged(&inline_sources);
    assert!(
        analyze(&inline_context)
            .iter()
            .all(|finding| finding.code != "py-broad-except")
    );

    let policy_sources = BTreeMap::from([(
        "policy.py".to_owned(),
        "try:\n    run()\nexcept Exception:\n    recover()\n".to_owned(),
    )]);
    let auxiliary = BTreeMap::from([(
        "pyproject.toml".to_owned(),
        "[tool.pylint.\"MESSAGES CONTROL\"]\ndisable = [\"broad-except\"]\n".to_owned(),
    )]);
    let base = BTreeMap::new();
    let changed = BTreeSet::new();
    let policy_context =
        SourceAnalysisContext::with_auxiliary(&policy_sources, &base, &changed, false, &auxiliary);
    assert!(
        analyze(&policy_context)
            .iter()
            .all(|finding| finding.code != "py-broad-except")
    );
}

#[test]
fn groups_broad_exception_evidence_per_file() {
    let sources = BTreeMap::from([(
        "worker.py".to_owned(),
        "try:\n    first()\nexcept Exception:\n    recover_first()\n\
             try:\n    second()\nexcept BaseException:\n    recover_second()\n"
            .to_owned(),
    )]);

    let findings = analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|finding| finding.code == "py-broad-except")
        .collect::<Vec<_>>();

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].line, 3);
}

#[test]
fn accepts_broad_exception_observation_before_unconditional_rethrow() {
    let sources = BTreeMap::from([(
            "telemetry.py".to_owned(),
            "try:\n    run()\nexcept Exception as error:\n    record(error)\n    mark_failed()\n    raise\n\
try:\n    run()\nexcept:  # noqa: E722\n    clean_up()\n    raise\n"
                .to_owned(),
        )]);

    assert!(
        analyze(&SourceAnalysisContext::unchanged(&sources))
            .iter()
            .all(|finding| !matches!(finding.code.as_str(), "py-bare-except" | "py-broad-except"))
    );
}

#[test]
fn accepts_reviewed_security_and_exception_boundaries() {
    let sources = BTreeMap::from([(
        "boundaries.py".to_owned(),
        r#"try:
    parse(value)
except Exception as error:
    raise DomainError("invalid value") from error

ConsoleMessage(
    "details",
    debug=True,
)
query = text(
    f"SELECT * FROM {table}"  # noqa: S608
    f" WHERE id = {column}"
)

try:
    parse(other)
except Exception:
    recover()

raise ValueError(f"Task {task} is unsupported. Select task from {available_tasks}.")
prompt = f"Select from your existing {kind} credential blocks"

debug = True
unsafe_query = f"SELECT * FROM users WHERE id = {user_id}"
secure_column = "is_secure" if "is_secure" in columns else "secure"
cursor.execute(f"SELECT {secure_column} FROM cookies")
app.run(debug=True)
"#
        .to_owned(),
    )]);

    let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.code == "py-broad-except")
            .count(),
        1
    );
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.code == "py-debug-enabled")
            .count(),
        2
    );
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.code == "py-sql-string-build")
            .count(),
        1
    );
}

#[test]
fn accepts_python_protocols_and_multiline_headers() {
    let sources = BTreeMap::from([(
        "protocols.py".to_owned(),
        r#"from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from package import Model
from runtime import value

class Handler:
    @override
    def shouldRollover(self, record):
        return False

    def visit_FunctionDef(self, node):
        return node

    def open(self):
        return None

if (loaded := load(
    value
)):
    consume(loaded)
items = [item for item in values if (selected := choose(item))]
handle = open("data.txt")
if ready: run()
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "py-import-not-top"
                    | "py-function-naming"
                    | "py-open-no-encoding"
                    | "py-compound-statement"
            )
        })
        .map(|finding| finding.code)
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            "py-open-no-encoding".to_owned(),
            "py-compound-statement".to_owned()
        ]
    );
}

fn encoding_findings(source: &str) -> Vec<usize> {
    let sources = BTreeMap::from([("app.py".to_owned(), source.to_owned())]);
    analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|f| f.code == "py-open-no-encoding")
        .map(|f| f.line)
        .collect()
}

#[test]
fn encoding_checks_follow_only_direct_binary_guards_for_the_same_mode() {
    let source = r#"if 'b' in flags:
    handle = open(path, flags)
if mode == "rb":
    return_value = open(path, mode=mode)
if flags == 'wb': # bytes
    handle = open(
        path, mode = flags,
    )
if 'b' in flags:
    handle = open(path, mode)
if mode == 'rb' or ready:
    handle = open(path, mode)
if mode == 'rb':
    mode = 'r'
    handle = open(path, mode)
if 'b' not in flags:
    handle = open(path, flags)
if mode == 'rb':
    handle = open(path, 'r')
handle = open(path, mode)
"#;
    assert_eq!(encoding_findings(source), [10, 12, 15, 17, 19, 20]);
}

#[test]
fn encoding_evidence_belongs_to_the_individual_open_call() {
    let source = r#"open(path, flags).close()
open(path, mode).read().close()
open("rb")
open("encoding=ascii", "r")
open(path, mode = 'rb')
open(path, encoding = codec)
open(path, 'r', -1, 'utf-8')
open(path, 'rb'); open(other)
open(path, encoding='utf8'); open(other)
open(path, 'r', errors=lookup('rb'))
open(path, encoding=None)
open(path, mode='rb' if binary else 'r')
open(path).close(); open(other)
"#;
    assert_eq!(encoding_findings(source), [2, 3, 4, 8, 9, 10, 11, 12, 13]);
}
