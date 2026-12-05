use std::collections::BTreeMap;

use crate::findings::Finding;

fn findings(entries: &[(&str, &str)]) -> Vec<Finding> {
    let sources = entries
        .iter()
        .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
        .collect::<BTreeMap<_, _>>();
    super::super::analyze(&sources)
        .into_iter()
        .filter(|finding| finding.code == "go-copy-lock-receiver")
        .collect()
}

#[test]
fn reports_direct_named_and_embedded_standard_locks_at_method_declarations() {
    let findings = findings(&[(
        "state.go",
        "package state\nimport \"sync\"\ntype State struct { mu sync.Mutex }\nfunc (s State) Read() {}\ntype Shared struct { sync.RWMutex }\nfunc (Shared) Write() {}\n",
    )]);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].path, "state.go");
    assert_eq!(findings[0].line, 4);
    assert_eq!(findings[1].line, 6);
    assert!(findings.iter().all(|finding| finding.confidence == "high"));
    assert!(
        findings
            .iter()
            .all(|finding| finding.severity.as_str() == "warn")
    );
    assert!(
        findings
            .iter()
            .all(|finding| finding.related_files.is_empty())
    );
}

#[test]
fn supports_aliased_imports_grouped_types_and_multiline_receivers() {
    let findings = findings(&[(
        "state.go",
        r#"package state
import (
    "fmt"
    locks /* sync binding */ "sync"
)
type (
    State struct {
        left, right locks.
            Mutex `json:"lock"`
        nested struct { text string }
    }
)
func (
    state State,
) Read(
) { fmt.Println(state) }
func (state State) Write() {}
"#,
    )]);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].line, 13);
    assert_eq!(findings[1].line, 17);
}

#[test]
fn pointer_receivers_and_pointer_or_container_fields_do_not_copy_the_lock() {
    let findings = findings(&[(
        "safe.go",
        r#"package state
import "sync"
type State struct { mu sync.Mutex }
func (s *State) Read() {}
type Pointers struct {
    mutex *sync.Mutex
    *sync.RWMutex
    locks []sync.Mutex
    mapping map[string]sync.Mutex
    callback func() sync.Mutex
}
func (s Pointers) Read() {}
"#,
    )]);
    assert!(findings.is_empty());
}

#[test]
fn nonstandard_sync_packages_and_mutex_shaped_types_are_not_evidence() {
    let findings = findings(&[
        (
            "custom/state.go",
            "package state\nimport sync \"example.org/sync\"\ntype State struct { mu sync.Mutex }\nfunc (s State) Read() {}\n",
        ),
        (
            "local/state.go",
            "package state\ntype Mutex struct {}\ntype State struct { mu Mutex }\nfunc (s State) Read() {}\n",
        ),
        (
            "alias/state.go",
            "package state\nimport \"sync\"\ntype Mutex sync.Mutex\ntype State struct { mu Mutex }\nfunc (s State) Read() {}\n",
        ),
        (
            "dot/state.go",
            "package state\nimport . \"sync\"\ntype State struct { mu Mutex }\nfunc (s State) Read() {}\n",
        ),
    ]);
    assert!(findings.is_empty());
}

#[test]
fn same_package_cross_file_types_do_not_leak_across_directories_or_packages() {
    let findings = findings(&[
        (
            "state/type.go",
            "package state\nimport locks \"sync\"\ntype State struct { mu locks.RWMutex }\n",
        ),
        (
            "state/method.go",
            "package state\nfunc (s State) Read() {}\nfunc (s *State) Write() {}\n",
        ),
        (
            "state/external.go",
            "package state_test\ntype State struct {}\nfunc (s State) Read() {}\n",
        ),
        (
            "other/state.go",
            "package state\ntype State struct {}\nfunc (s State) Read() {}\n",
        ),
        (
            "imported/state.go",
            "package state\nimport State \"example.org/state\"\nfunc (s State) Read() {}\n",
        ),
    ]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "state/method.go");
    assert_eq!(findings[0].line, 2);
}

#[test]
fn duplicate_type_bindings_and_known_import_shadowing_abstain() {
    let findings = findings(&[
        (
            "duplicate/a.go",
            "package state\nimport \"sync\"\ntype State struct { mu sync.Mutex }\nfunc (s State) Read() {}\n",
        ),
        ("duplicate/b.go", "package state\ntype ( State = Other )\n"),
        (
            "shadow/a.go",
            "package state\nimport locks \"sync\"\ntype State struct { mu locks.Mutex }\nfunc (s State) Read() {}\n",
        ),
        (
            "shadow/b.go",
            "package state\nvar (\n first, locks = something, other\n)\n",
        ),
        (
            "imports/state.go",
            "package state\nimport ( locks \"sync\"; locks \"custom/sync\" )\ntype State struct { mu locks.Mutex }\nfunc (s State) Read() {}\n",
        ),
        (
            "receiver/type.go",
            "package state\nimport \"sync\"\ntype State struct { mu sync.Mutex }\n",
        ),
        (
            "receiver/method.go",
            "package state\nimport State \"other/state\"\nfunc (s State) Read() {}\n",
        ),
    ]);
    assert!(findings.is_empty());
}

#[test]
fn comments_raw_strings_and_struct_tags_do_not_declare_methods_or_locks() {
    let findings = findings(&[(
        "masked.go",
        r#"package state
import "sync"
// type Comment struct { mu sync.Mutex }
// func (s Comment) Read() {}
/* type Block struct { sync.RWMutex }
func (s Block) Read() {} */
var example = `type Raw struct { mu sync.Mutex }
func (s Raw) Read() {}`
var quoted = "type Quoted struct { sync.Mutex }; func (s Quoted) Read() {}"
type Safe struct {
    // mu sync.Mutex
    text string `mu sync.Mutex`
}
func (s Safe) Read() {}
type Real struct { mu sync.Mutex }
var fakeMethod = `func (s Real) Example() {}`
func (s Real) Actual() {}
"#,
    )]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].line, 17);
}

#[test]
fn unsupported_alias_generic_and_nested_bindings_are_not_inferred() {
    let findings = findings(&[(
        "unsupported.go",
        r#"package state
import "sync"
type State struct { mu sync.Mutex }
type Alias = State
func (s Alias) Read() {}
type Generic[T any] struct { mu sync.Mutex }
func (s Generic[T]) Read() {}
type Shadowed[sync any] struct { mu sync.Mutex }
func (s Shadowed[sync]) Read() {}
type Outer struct { state State }
func (s Outer) Read() {}
type Inline struct { nested struct { mu sync.Mutex } }
func (s Inline) Read() {}
type Array struct { locks [2]sync.Mutex }
func (s Array) Read() {}
func local() {
    type Local struct { mu sync.Mutex }
}
"#,
    )]);
    assert!(findings.is_empty());
}

#[test]
fn comment_import_examples_cannot_supply_standard_library_evidence() {
    let findings = findings(&[
        (
            "comments.go",
            "package state\nimport (\n // \"sync\"\n sync \"example.org/sync\"\n)\ntype State struct { mu sync.Mutex }\nfunc (s State) Read() {}\n",
        ),
        (
            "noimport/state.go",
            "package state\nvar example = `import \"sync\"`\ntype State struct { mu sync.Mutex }\nfunc (s State) Read() {}\n",
        ),
    ]);
    assert!(findings.is_empty());
}

#[test]
fn import_evidence_is_file_local_and_package_names_must_not_be_partial_matches() {
    let findings = findings(&[
        (
            "file_local/type.go",
            "package state\ntype State struct { mu sync.Mutex }\nfunc (s State) Read() {}\n",
        ),
        (
            "file_local/import.go",
            "package state\nimport \"sync\"\nvar _ sync.Mutex\n",
        ),
        (
            "unicode/type.go",
            "package state\nimport \"sync\"\ntype State struct { mu sync.Mutex }\n",
        ),
        (
            "unicode/method.go",
            "package stateé\nfunc (s State) Read() {}\n",
        ),
    ]);
    assert!(findings.is_empty());
}

#[test]
fn an_unused_pointer_field_does_not_hide_a_real_value_lock() {
    let findings = findings(&[(
        "mixed.go",
        "package state\nimport locks `sync`\ntype State struct {\n pointer *locks.Mutex\n value locks.RWMutex\n}\nfunc (s State) Read() {}\n",
    )]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].line, 7);
}

#[test]
fn import_comments_do_not_terminate_single_import_evidence() {
    for (declaration, alias) in [
        (r#"import /* lock; from std */ "sync""#, "sync"),
        ("import /* lock;\nfrom std */ \"sync\"", "sync"),
        (r#"import /* lock; */ locks /* alias; */ "sync""#, "locks"),
        ("import /* lock;\r\nfrom std */ `sync`", "sync"),
        ("import (\n/* lock; */ \"sync\"\n)", "sync"),
    ] {
        let source = format!(
            "package state\n{declaration}\ntype State struct {{ mu {alias}.Mutex }}\nfunc (s State) Read() {{}}\n"
        );
        let found = findings(&[("state.go", &source)]);
        assert_eq!(found.len(), 1, "{source}");
        assert_eq!(found[0].path, "state.go");
        assert_eq!(found[0].line, source.lines().count());
        assert_eq!(found[0].confidence, "high");
        assert!(found[0].related_files.is_empty());
    }
    for declaration in [
        r#"import /* "sync"; */ "example.org/sync""#,
        "import /* \"sync\";\nnot evidence */ \"example.org/sync\"",
    ] {
        let source = format!(
            "package state\n{declaration}\ntype State struct {{ mu sync.Mutex }}\nfunc (s State) Read() {{}}\n"
        );
        assert!(findings(&[("state.go", &source)]).is_empty(), "{source}");
    }
}
