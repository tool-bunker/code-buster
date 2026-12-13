mod comments;
mod mutable_state;
mod peer_naming;
mod policy_literals;

use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn reports_all_clean_code_rules_in_repository_order() {
    let sources = sources(&[
        ("lib/account.dart", "class Account {\n  int balance = 0;\n}"),
        ("lib/comment.dart", "// final result = legacy.load();"),
        ("lib/download.dart", "if (size >= 30) stop();"),
        (
            "lib/registration.dart",
            "void registerUser() {\n  validate();\n  database.save(user);\n  client.post(request);\n  File('audit').writeAsString(event);\n  normalize();\n  updateCache();\n  notifyUser();\n  finish();\n}",
        ),
        (
            "lib/decision.dart",
            "void decide() {\n  if (a) act();\n  if (b) act();\n  if (c) act();\n  if (d) act();\n  if (e) act();\n  if (f) act();\n  if (g) act();\n  if (h) act();\n  if (i) act();\n}",
        ),
        ("lib/upload.dart", "if (size > 30) reject();"),
        ("src/api.ts", "export class Foo {}"),
        ("lib/services/PaymentService.dart", ""),
        ("lib/services/audit_service.dart", ""),
        ("lib/services/cache_service.dart", ""),
        ("lib/services/mail_service.dart", ""),
        ("lib/services/order_service.dart", ""),
        ("lib/services/user_service.dart", ""),
    ]);
    let base = self::sources(&[("lib/decision.dart", "void decide() { act(); }")]);
    let changed = set(&["lib/account.dart"]);
    let context = SourceAnalysisContext::new(&sources, &base, &changed, true);
    let findings = analyze(&context);

    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding.code.as_str(),
                finding.severity.as_str(),
                finding.path.as_str(),
                finding.line,
                finding.end_line,
                finding.confidence.as_str(),
            ))
            .collect::<Vec<_>>(),
        vec![
            (
                "public-mutable-state",
                "info",
                "lib/account.dart",
                2,
                0,
                "high",
            ),
            (
                "commented-out-code",
                "info",
                "lib/comment.dart",
                1,
                0,
                "high",
            ),
            ("placeholder-identifier", "info", "src/api.ts", 1, 0, "high",),
            (
                "mixed-boundary-responsibility",
                "info",
                "lib/registration.dart",
                1,
                0,
                "medium",
            ),
            (
                "repeated-policy-literal",
                "info",
                "lib/download.dart",
                1,
                0,
                "medium",
            ),
            (
                "inconsistent-peer-file-naming",
                "info",
                "lib/services/PaymentService.dart",
                1,
                0,
                "high",
            ),
            (
                "changed-public-api-without-test",
                "info",
                "lib/account.dart",
                1,
                0,
                "medium",
            ),
            (
                "changed-complexity-regression",
                "info",
                "lib/decision.dart",
                1,
                0,
                "high",
            ),
        ]
    );
    assert_eq!(
        findings[0].message,
        "public mutable field `balance` exposes writable state"
    );
    assert_eq!(
        findings[3].message,
        "registerUser directly coordinates persistence, network, filesystem boundaries"
    );
    assert_eq!(
        findings[4].message,
        "policy literal `30` for `size` appears 2 times without a shared name"
    );
    assert_eq!(
        findings[4].related_files,
        vec!["lib/upload.dart".to_owned()]
    );
    assert_eq!(
        findings[7].message,
        "decide complexity increased from 1 to 10"
    );
}

#[test]
fn mixed_boundary_ignores_control_blocks_and_regex_exec_calls() {
    let sources = sources(&[(
        "src/plugin.ts",
        "export async function main(source: string) {\n\
  if (source.length > 0) {\n\
    readFile(source);\n\
    logger.warn(source);\n\
    fetch(source);\n\
  }\n\
}\n\
export function handler(source: string) {\n\
  const matcher = /asset/g;\n\
  matcher.exec(source);\n\
  readFile(source);\n\
  logger.warn(source);\n\
  return source;\n\
}",
    )]);
    let context = unchanged(&sources);

    assert!(mixed_boundary_responsibilities(&context).is_empty());
}

#[test]
fn changed_public_api_accepts_a_concept_related_changed_test() {
    let sources = sources(&[(
        "lib/user_service.dart",
        "class UserService { void save() {} }",
    )]);
    let base = BTreeMap::new();
    let uncovered_paths = set(&["lib/user_service.dart"]);
    let uncovered = SourceAnalysisContext::new(&sources, &base, &uncovered_paths, true);
    assert_eq!(changed_public_api_without_test(&uncovered).len(), 1);

    let covered_paths = set(&["lib/user_service.dart", "test/user_service_test.dart"]);
    let covered = SourceAnalysisContext::new(&sources, &base, &covered_paths, true);
    assert!(changed_public_api_without_test(&covered).is_empty());
}

#[test]
fn complexity_regression_requires_a_large_threshold_crossing() {
    let sources = sources(&[
        (
            "lib/large.dart",
            "void decide() {\nif(a){}\nif(b){}\nif(c){}\nif(d){}\nif(e){}\nif(f){}\nif(g){}\nif(h){}\nif(i){}\n}",
        ),
        (
            "lib/small.dart",
            "void choose() {\nif(a){}\nif(b){}\nif(c){}\n}",
        ),
    ]);
    let base = self::sources(&[
        ("lib/large.dart", "void decide() { act(); }"),
        ("lib/small.dart", "void choose() { act(); }"),
    ]);
    let changed = BTreeSet::new();
    let context = SourceAnalysisContext::new(&sources, &base, &changed, true);

    let findings = changed_complexity_regressions(&context);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "lib/large.dart");
}

#[test]
fn requires_external_apis_for_structural_boundary_advice() {
    let sources = sources(&[
        (
            "src/state.rs",
            "fn reload_buffer() {\n  let values = state.update(cx);\n  headers.insert(key, value);\n  let file = buffer.file();\n  client.send(values);\n  std::thread::spawn(move || finish());\n  prepare();\n  normalize();\n  finish();\n}",
        ),
        (
            "src/comments.rs",
            "fn render() {\n  let sample = r###\"\ndatabase.save(value);\nclient.post(value);\nFile(path);\n\"###;\n  // database.save(value); client.post(value); File(path);\n  prepare();\n  finish();\n}",
        ),
        (
            "src/service.dart",
            "void registerUser() {\n  database.save(user);\n  client.post(request);\n  File(path).writeAsString(event);\n  prepare();\n  normalize();\n  notify();\n  finish();\n}",
        ),
    ]);
    let context = unchanged(&sources);
    let findings = mixed_boundary_responsibilities(&context);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "mixed-boundary-responsibility");
    assert_eq!(findings[0].path, "src/service.dart");
    assert_eq!(findings[0].line, 1);
    assert_eq!(findings[0].confidence, "medium");
    assert!(findings[0].related_files.is_empty());
}

#[test]
fn complexity_growth_ignores_comment_decisions_and_raw_sample_bodies() {
    let source = "fn decide() {\n  let example = r###\"\nif a { act(); }\nif b { act(); }\nif c { act(); }\nif d { act(); }\nif e { act(); }\nif f { act(); }\nif g { act(); }\nif h { act(); }\nif i { act(); }\n\"###;\n  // if a && b || c { act(); }\n  run();\n}";
    let sources = sources(&[("src/decision.rs", source)]);
    let base = self::sources(&[("src/decision.rs", "fn decide() { run(); }")]);
    let changed = set(&["src/decision.rs"]);
    let context = SourceAnalysisContext::new(&sources, &base, &changed, true);
    assert!(changed_complexity_regressions(&context).is_empty());
}

#[test]
fn preserves_explicit_process_boundary_positives() {
    let sources = sources(&[(
        "src/publish.dart",
        "void publish() {\n  database.save(record);\n  client.post(request);\n  Process.run(command, args);\n  prepare();\n  normalize();\n  notify();\n  finish();\n}",
    )]);
    let context = unchanged(&sources);
    let findings = mixed_boundary_responsibilities(&context);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "src/publish.dart");
    assert_eq!(
        findings[0].message,
        "publish directly coordinates persistence, network, process boundaries"
    );
}

fn unchanged(sources: &BTreeMap<String, String>) -> SourceAnalysisContext<'_> {
    SourceAnalysisContext::unchanged(sources)
}

fn sources(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
        .collect()
}

fn set(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|path| (*path).to_owned()).collect()
}
