use crate::languages::dart::test_helpers::Fixture;

use super::*;

#[test]
fn finds_core_style_security_and_idiomatic_risks() {
    let fixture = Fixture::new([(
        "lib/risky.dart",
        "void run(dynamic input, String command) async {\n\tprint(input);  \n  late String value;\n  final token = Random();\n  try {\n    Process.run(command, const [], runInShell: true);\n  } catch (_) {}\n}",
    )]);
    let codes = analyze(&fixture.context())
        .into_iter()
        .map(|finding| finding.code)
        .collect::<BTreeSet<_>>();

    assert!(codes.contains("dart-dynamic"));
    assert!(codes.contains("dart-print"));
    assert!(codes.contains("dart-late-mutable"));
    assert!(codes.contains("dart-insecure-random"));
    assert!(codes.contains("dart-process-shell"));
    assert!(codes.contains("dart-broad-catch"));
}

#[test]
fn reports_analyzer_suppression_and_blocking_async_operations() {
    let fixture = Fixture::new([(
        "lib/io.dart",
        "// ignore_for_file: avoid_print\nFuture<String> load(File file) async {\n  return file.readAsStringSync();\n}",
    )]);
    let findings = analyze(&fixture.context());

    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![("dart-analyzer-ignore", 1), ("dart-blocking-in-async", 3),]
    );
}

#[test]
fn reports_only_mutable_late_declarations() {
    let fixture = Fixture::new([(
        "lib/declarations.dart",
        "void declarations() {\n  var template = 'late String inside a string';\n  final chocolate = 'Chocolate tree';\n  // late String insideAComment;\n  late final String immutable;\n  late String mutable;\n  late Map<String?, Object?> Function(Map<String?, Object?> value)\n    multilineMutable;\n  builder..late = true;\n}",
    )]);
    let findings = analyze(&fixture.context())
        .into_iter()
        .filter(|finding| finding.code == "dart-late-mutable")
        .collect::<Vec<_>>();

    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.line, finding.end_line))
            .collect::<Vec<_>>(),
        [(6, 6), (7, 8)]
    );
}

#[test]
fn allows_print_only_in_command_line_main() {
    let fixture = Fixture::new([
        (
            "tool/report.dart",
            "void main() {\n  print('machine-readable report');\n}\nvoid debug() {\n  print('temporary diagnostic');\n}",
        ),
        (
            "lib/application.dart",
            "void main() {\n  print('application diagnostic');\n}",
        ),
    ]);
    let findings = analyze(&fixture.context())
        .into_iter()
        .filter(|finding| finding.code == "dart-print")
        .collect::<Vec<_>>();

    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.path.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![("lib/application.dart", 2), ("tool/report.dart", 5)]
    );
}

#[test]
fn requires_credential_entropy_and_excludes_public_or_fixture_values() {
    let fixture = Fixture::new([
        (
            "lib/secrets.dart",
            "const tokenGroup = 'md.comp.assist-chip';\nconst tokenPath = '/path/to/token';\nconst passwordTextFieldKeyValue = 'passwordField';\nconst accessToken = '0123456789abcdef';\nconst privateKey = '-----BEGIN PRIVATE KEY-----data-----END PRIVATE KEY-----';\nconst nonceUrl = 'https://api.example.com/v1/secure/nonce';\nconst allowlistedUserAgentToken = 'Product-v3.5.9';",
        ),
        (
            "test/show_instance_test.dart",
            "const showToken = 'show-token-3165';\nconst accessToken = '0123456789abcdef';",
        ),
    ]);
    let findings = analyze(&fixture.context())
        .into_iter()
        .filter(|finding| finding.code == "dart-hardcoded-secret")
        .collect::<Vec<_>>();

    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.path.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("lib/secrets.dart", 4),
            ("lib/secrets.dart", 5),
            ("test/show_instance_test.dart", 2),
        ]
    );
}

#[test]
fn ignores_secret_shaped_assignments_inside_multiline_string_fixtures() {
    let fixture = Fixture::new([(
        "test/rules_test.dart",
        "const fixture = '''\nconst nonce = \"4AEemGb0xJptoIGFP3Nd\";\n''';\nconst nonce = '4AEemGb0xJptoIGFP3Nd';",
    )]);

    let findings = analyze(&fixture.context())
        .into_iter()
        .filter(|finding| finding.code == "dart-hardcoded-secret")
        .collect::<Vec<_>>();

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].line, 4);
}

#[test]
fn reports_unreachable_statements_and_accepts_typed_safe_process_code() {
    let fixture = Fixture::new([
        (
            "lib/storage.dart",
            "String? read(String key) {\n  return null;\n  print('disabled implementation');\n}",
        ),
        (
            "lib/safe.dart",
            "void run(String input) {\n  try {\n    Process.run('git', <String>['status']);\n  } on ProcessException catch (error) {\n    printError(error);\n  }\n}",
        ),
    ]);
    let findings = analyze(&fixture.context());

    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.code == "dart-unreachable-statement")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![3]
    );
    assert!(!findings.iter().any(|finding| {
        finding.path == "lib/safe.dart"
            && matches!(
                finding.code.as_str(),
                "dart-process-shell" | "dart-broad-catch"
            )
    }));
}
