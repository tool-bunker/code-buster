use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::collect_auxiliary_files;

#[test]
fn loads_manifests_locks_and_supported_ci_without_arbitrary_yaml() {
    let root = tempfile::tempdir().expect("temporary repository must be created");
    let member = root.path().join("member");
    let workflows = root.path().join(".github/workflows");
    fs::create_dir_all(&member).unwrap();
    fs::create_dir_all(&workflows).unwrap();
    fs::create_dir_all(root.path().join(".github/other")).unwrap();
    fs::create_dir_all(root.path().join(".builds/nested")).unwrap();
    fs::create_dir_all(root.path().join("fixtures/.builds")).unwrap();
    for path in [
        ".build.yml",
        ".builds/linux.yml",
        ".builds/freebsd.yaml",
        ".build.yaml",
        ".builds/notes.txt",
        ".builds/nested/ci.yml",
        "fixtures/.build.yml",
        "fixtures/.builds/ci.yml",
        "member/.build.yml",
    ] {
        fs::write(
            root.path().join(path),
            "tasks:\n  - test: |\n      cargo test",
        )
        .unwrap();
    }
    fs::write(root.path().join("package.json"), "{}").unwrap();
    fs::write(root.path().join("Cargo.lock"), "version = 4").unwrap();
    fs::write(root.path().join("Makefile"), "lint:\n\tcargo clippy").unwrap();
    fs::write(root.path().join(".pre-commit-config.yaml"), "repos: []").unwrap();
    fs::write(
        root.path().join("biome.jsonc"),
        "{\"linter\":{\"rules\":{}}}",
    )
    .unwrap();
    fs::write(root.path().join(".gitlab-ci.yml"), "test: cargo test").unwrap();
    fs::write(
        root.path().join("azure-pipelines.yml"),
        "script: cargo test",
    )
    .unwrap();
    fs::write(root.path().join("Jenkinsfile"), "sh 'cargo test'").unwrap();
    fs::write(workflows.join("ci.yml"), "run: cargo test").unwrap();
    fs::write(workflows.join("audit.yaml"), "run: cargo audit").unwrap();
    fs::write(workflows.join("notes.txt"), "cargo test").unwrap();
    fs::write(root.path().join(".github/other/ci.yml"), "run: cargo test").unwrap();
    fs::write(root.path().join("random.yaml"), "run: cargo test").unwrap();
    fs::write(member.join(".gitlab-ci.yml"), "test: cargo test").unwrap();
    fs::write(member.join("Cargo.toml"), "[package]\nname='member'").unwrap();
    fs::write(member.join("Cargo.lock"), "version = 4").unwrap();
    fs::write(
        member.join("analysis_options.yaml"),
        "include: package:lints/recommended.yaml",
    )
    .unwrap();

    let files = auxiliary_files(root.path());

    assert_eq!(
        files.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            ".build.yml",
            ".builds/freebsd.yaml",
            ".builds/linux.yml",
            ".github/workflows/audit.yaml",
            ".github/workflows/ci.yml",
            ".gitlab-ci.yml",
            ".pre-commit-config.yaml",
            "Cargo.lock",
            "Jenkinsfile",
            "Makefile",
            "azure-pipelines.yml",
            "biome.jsonc",
            "member/Cargo.lock",
            "member/Cargo.toml",
            "member/analysis_options.yaml",
            "package.json",
        ]
    );
}

#[test]
fn skips_test_manifests_and_tolerates_malformed_production_metadata() {
    let root = tempfile::tempdir().expect("temporary repository must be created");
    let member = root.path().join("member");
    let tests = root.path().join("tests/registry");
    let tests_common = root.path().join("devel-common/src/tests_common");
    fs::create_dir_all(&member).unwrap();
    fs::create_dir_all(&tests).unwrap();
    fs::create_dir_all(&tests_common).unwrap();
    fs::write(member.join("package.json"), [0xff, b'{']).unwrap();
    fs::write(tests.join("package.json"), [0xff]).unwrap();
    fs::write(tests_common.join("package.json"), [0xff]).unwrap();

    let files = auxiliary_files(root.path());

    assert_eq!(
        files.keys().map(String::as_str).collect::<Vec<_>>(),
        ["member/package.json"]
    );
    assert_eq!(files["member/package.json"], "\u{fffd}{");
}

#[test]
fn collects_groovy_and_kotlin_gradle_cache_inputs_with_existing_role_filters() {
    let root = tempfile::tempdir().unwrap();
    for directory in ["app", "tests/sample", "build/generated/app", "vendor/app"] {
        fs::create_dir_all(root.path().join(directory)).unwrap();
        for name in ["build.gradle", "build.gradle.kts"] {
            fs::write(
                root.path().join(directory).join(name),
                "plugins { id(\"org.springframework.boot\") }",
            )
            .unwrap();
        }
    }
    let files = auxiliary_files(root.path());
    assert_eq!(
        files.keys().map(String::as_str).collect::<Vec<_>>(),
        ["app/build.gradle", "app/build.gradle.kts"]
    );
}

fn auxiliary_files(root: &Path) -> BTreeMap<String, String> {
    let inspection =
        crate::repository_defaults::RepositoryDefaults::inspect(root, true, true, true);
    collect_auxiliary_files(&inspection.metadata_files)
}
