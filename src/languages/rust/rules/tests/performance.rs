use super::*;

#[test]
fn reports_constant_regex_and_linear_membership_inside_loops() {
    let source = r#"fn scan(blocked: Vec<String>, values: Vec<String>) {
    for value in values {
        let matcher = Regex::new(r"^[a-z]+$").unwrap();
        if blocked.contains(&value) && matcher.is_match(&value) {}
    }
}"#;

    assert_eq!(
        findings(source)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "rust-regex-created-in-loop" | "rust-linear-membership-in-loop"
                )
            })
            .map(|finding| (finding.code, finding.line, finding.confidence))
            .collect::<Vec<_>>(),
        vec![
            (
                "rust-regex-created-in-loop".to_owned(),
                3,
                "high".to_owned(),
            ),
            (
                "rust-linear-membership-in-loop".to_owned(),
                4,
                "high".to_owned(),
            ),
        ]
    );
}

#[test]
fn accepts_dynamic_regex_sets_and_non_repeated_construction() {
    let source = r####"fn scan(pattern: &str, allowed: HashSet<String>, values: Vec<String>) {
    let stable = Regex::new(r"^[a-z]+$").unwrap();
    for value in values {
        let dynamic = Regex::new(pattern).unwrap();
        if allowed.contains(&value) && dynamic.is_match(&value) && stable.is_match(&value) {}
        // Regex::new("commented")
        let example = r#"Regex::new("literal")"#;
    }
}"####;

    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-regex-created-in-loop" | "rust-linear-membership-in-loop"
            )
        })
        .collect::<Vec<_>>();
    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}
#[test]
fn reports_front_removal_and_sync_locks_across_await() {
    let source = r#"use parking_lot::Mutex;

async fn process(values: &Mutex<Vec<u8>>, mut queue: Vec<u8>) {
    let guard = values.lock();
    consume(&guard).await;
    while ready() {
        queue.remove(0);
    }
}

async fn safe(values: &Mutex<Vec<u8>>, mut queue: Vec<u8>) {
    {
        let guard = values.lock();
        consume(&guard);
    }
    consume(&queue).await;
    if ready() {
        queue.remove(0);
    }
}"#;

    assert_eq!(
        findings(source)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "rust-sync-lock-across-await" | "rust-vec-front-removal-in-loop"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("rust-sync-lock-across-await".to_owned(), 4),
            ("rust-vec-front-removal-in-loop".to_owned(), 7),
        ]
    );
}

#[test]
fn reports_variable_chars_nth_traversal_only_inside_loops() {
    let source = r#"fn scan(text: &str) {
    for index in 0..text.len() {
        let current = text
            .chars()
            .nth(index);
        consume(current);
    }
    let first = text.chars().nth(0);
    let selected = text.chars().nth(position);
    // text.chars().nth(index)
    let example = "text.chars().nth(index)";
    for character in text.chars() {
        consume(character);
    }
}"#;

    assert_eq!(
        findings(source)
            .into_iter()
            .filter(|finding| finding.code == "rust-chars-nth-in-loop")
            .map(|finding| (finding.path, finding.line, finding.confidence))
            .collect::<Vec<_>>(),
        vec![("src/lib.rs".to_owned(), 3, "high".to_owned(),)]
    );
}

#[test]
fn reports_map_format_and_front_insertion_performance_issues() {
    let source = r#"use std::collections::HashMap;

fn render(values: Vec<u8>, mut queue: Vec<u8>, key: String, mut labels: HashMap<String, String>) -> String {
    let mut output = String::new();
    if !labels.contains_key(&key) {
        labels.insert(key, "new".to_owned());
    }
    for value in values {
        output.push_str(&format!("{value:02x}"));
        queue.insert(0, value);
    }
    (0..4).map(|value| format!("{value:x}")).collect::<String>()
}"#;

    let sources = BTreeMap::from([("src/lib.rs".to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let functions = function_sources::extract_in_context(&context);
    let all = findings(source);
    for expected in &all {
        let selected = Some(expected.code.as_str());
        let inputs = if needs_functions(selected) {
            functions.as_slice()
        } else {
            &[]
        };
        let focused = analyze_profiled(&context, inputs, false, selected);
        assert_eq!(
            focused.findings,
            std::slice::from_ref(expected),
            "{}",
            expected.code
        );
    }

    assert_eq!(
        all.into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "rust-map-double-lookup"
                        | "rust-format-append"
                        | "rust-vec-front-insertion-in-loop"
                        | "rust-format-collect"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("rust-vec-front-insertion-in-loop".to_owned(), 10),
            ("rust-map-double-lookup".to_owned(), 5),
            ("rust-format-append".to_owned(), 9),
            ("rust-format-collect".to_owned(), 12),
        ]
    );
}

#[test]
fn accepts_single_lookups_direct_formatting_and_non_loop_front_insertion() {
    let source = r#"use std::collections::HashMap;
use std::fmt::Write as _;

fn render(mut values: Vec<u8>, key: String, mut labels: HashMap<String, String>) -> String {
    let mut output = String::new();
    labels.insert(key, "new".to_owned());
    values.insert(0, 1);
    let _ = write!(output, "{:02x}", values.len());
    (0..4).map(|value| value.to_string()).collect::<String>()
}"#;

    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-map-double-lookup"
                    | "rust-format-append"
                    | "rust-vec-front-insertion-in-loop"
                    | "rust-format-collect"
            )
        })
        .collect::<Vec<_>>();
    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}
