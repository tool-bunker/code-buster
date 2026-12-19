#[test]
fn summary_reports_project_wide_dart_oop_findings() {
    let root = TempDirectory::new("cbr-oop-dart");
    root.write(
        "lib/first.dart",
        br#"void createAddress(String street, String city, String postalCode) {}
void validateAddress(String postalCode, String street, String city) {}
"#,
    );
    root.write(
        "lib/second.dart",
        b"void updateAddress(String street, String city, String postalCode) {}\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let oop_findings = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter(|finding| {
            finding["code"]
                .as_str()
                .is_some_and(|code| code.starts_with("oop-"))
        })
        .collect::<Vec<_>>();

    assert_eq!(oop_findings.len(), 1);
    assert_eq!(oop_findings[0]["code"], "oop-data-clump");
    assert_eq!(oop_findings[0]["path"], "lib/first.dart");
    assert_eq!(
        oop_findings[0]["message"],
        "Parameters city, postalCode, street recur together in 3 declarations across 2 files"
    );
    assert_eq!(
        oop_findings[0]["related_files"],
        serde_json::json!(["lib/second.dart"])
    );
}

#[test]
fn summary_reports_flutter_quality_rules_when_framework_is_detected() {
    let root = TempDirectory::new("cbr-flutter-quality");
    root.write(
        "pubspec.yaml",
        b"name: app\nflutter:\n  uses-material-design: true\n",
    );
    root.write(
        "lib/card.dart",
        br#"class UserCard extends StatelessWidget {
  final String name;
  UserCard({required this.name});
  Widget build(BuildContext context) => Text(name);
}
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let finding = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .find(|finding| finding["code"] == "flutter-widget-missing-const-constructor")
        .expect("Flutter const-constructor finding must exist");

    assert_eq!(finding["path"], "lib/card.dart");
    assert_eq!(finding["line"], 1);
    assert_eq!(finding["end_line"], 0);
    assert_eq!(
        finding["message"],
        "UserCard is immutable but its constructor is not const"
    );
    assert_eq!(finding["severity"], "info");
    assert_eq!(finding["confidence"], "high");
}

#[test]
fn summary_reports_complete_mvvm_rule_family() {
    let root = TempDirectory::new("cbr-mvvm-rules");
    root.write(
        "code-buster.toml",
        b"languages = [\"dart\"]\n[architecture]\nprofile = \"dart-mvvm\"\n",
    );
    root.write(
        "pubspec.yaml",
        b"dependencies:\n  flutter:\n    sdk: flutter\n",
    );
    root.write(
        "lib/views/login_page.dart",
        b"import '../data/login_repository.dart';\nclass LoginPage {}\n",
    );
    root.write(
        "lib/data/login_repository.dart",
        b"class LoginRepository {}\n",
    );
    root.write(
        "lib/models/user_model.dart",
        b"import 'package:flutter/widgets.dart';\nclass UserModel {}\n",
    );
    root.write(
        "lib/view_models/login_view_model.dart",
        br#"class LoginViewModel {
  Widget build(BuildContext context) {
    Navigator.of(context);
    return const SizedBox();
  }
}
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let mvvm_codes = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter_map(|finding| finding["code"].as_str())
        .filter(|code| code.starts_with("mvvm-"))
        .collect::<std::collections::BTreeSet<_>>();

    assert_eq!(
        mvvm_codes,
        std::collections::BTreeSet::from([
            "mvvm-forbidden-dependency",
            "mvvm-model-imports-ui",
            "mvvm-viewmodel-performs-navigation",
            "mvvm-viewmodel-returns-widget",
            "mvvm-viewmodel-ui-context",
        ])
    );
}

#[test]
fn dart_measures_complexity_on_normalized_source_and_length_on_physical_lines() {
    let root = TempDirectory::new("cbr-dart-complexity");
    root.write(
        "code-buster.toml",
        br#"languages = ["dart"]

[analysis]
complexity_threshold = 2
cognitive_complexity_threshold = 2
max_function_lines = 3
"#,
    );
    root.write(
        "lib/main.dart",
        br#"void nested() {
  if (first) {
    if (second) {
      run();
    }
  }
}
"#,
    );

    let output = run_complexity(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("complexity must emit JSON");
    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array");

    assert!(findings.iter().any(|finding| {
        finding["code"] == "long-function"
            && finding["message"] == "nested has 7 lines (threshold 3)"
    }));
    assert!(findings.iter().any(|finding| {
        finding["code"] == "complex-function"
            && finding["message"] == "nested complexity=3 cognitive=2"
    }));
}

#[test]
fn summary_uses_canonical_group_for_aggregated_dart_rules() {
    let root = TempDirectory::new("cbr-dart-policy-group");
    root.write(
        "code-buster.toml",
        br#"languages = ["dart"]
rule_groups = ["dart-style"]
"#,
    );
    root.write(
        "lib/main.dart",
        br#"void main() {
  try {
    run();
  } catch (_) {}
  print('done');
}
"#,
    );

    let output = run_summary(&root.path, &["--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let codes = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter_map(|finding| finding["code"].as_str())
        .collect::<Vec<_>>();

    assert!(codes.contains(&"dart-print"));
    assert!(!codes.contains(&"dart-broad-catch"));
    assert_eq!(report["advisorySummary"]["groups"]["reliability"], 1);
}

#[test]
fn summary_reports_dart_package_cycles() {
    let root = TempDirectory::new("cbr-dart-package-cycle");
    root.write(
        "code-buster.toml",
        br#"languages = ["dart"]

[architecture]
profile = "dart-mvvm"

[rules.mode]
dart-package-cycle = "report"
"#,
    );
    root.write(
        "packages/alpha/lib/alpha.dart",
        b"import 'package:beta/beta.dart';\n\nint alpha() => beta();\n",
    );
    root.write(
        "packages/beta/lib/beta.dart",
        b"import 'package:alpha/alpha.dart';\n\nint beta() => alpha();\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--no-cache"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let finding = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .find(|finding| finding["code"] == "dart-package-cycle")
        .expect("package dependency cycle must be reported");

    assert_eq!(finding["path"], "alpha");
    assert_eq!(finding["line"], 1);
    assert_eq!(finding["end_line"], 0);
    assert_eq!(
        finding["message"],
        "Dart package cycle: alpha -> beta -> alpha"
    );
    assert_eq!(finding["related_files"], serde_json::json!(["beta"]));
}
