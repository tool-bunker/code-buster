use super::{
    BACKUP_FILE_REGEX, Config, normalize_path,
    patterns::{PathPattern, compile_patterns},
};
use regex::Regex;
use std::{borrow::Cow, path::Path, sync::LazyLock};

pub(super) fn classify_file_role(relative: &str, policy: &RepositoryPolicy) -> SourceRole {
    let role = classify_path(relative, policy);
    // Production and test paths need no further checks against the original case.
    if matches!(role, SourceRole::Production | SourceRole::Test) {
        return role;
    }
    let normalized = normalize_path(relative);
    let segments = normalized.split('/').collect::<Vec<_>>();
    let name = segments.last().copied().unwrap_or_default();
    match role {
        SourceRole::Example if !is_example_path(&segments) => SourceRole::Production,
        SourceRole::Vendored if !is_vendored_file_path(name, &segments, policy) => {
            SourceRole::Production
        }
        SourceRole::Generated
            if !is_generated_file_name(name) && !is_generated_directory(&segments) =>
        {
            SourceRole::Production
        }
        _ => role,
    }
}

const VENDORED_PATH_SEGMENTS: &[&str] = &[
    "vendor",
    "vendored",
    "_vendor",
    "_vendored",
    "externals",
    "third_party",
    "thirdparty",
    "3rdparty",
    "thirdparty_files",
    "compiled",
    "cargokit",
    "libfreetype",
    "libharfbuzz",
    "libpipewire",
    "upstream",
    "zlib",
    "libjavajpeg",
    "liblcms",
    "libpng",
    "giflib",
];

fn is_vendored_file_path(name: &str, segments: &[&str], policy: &RepositoryPolicy) -> bool {
    VERSIONED_VENDOR_ASSET.is_match(name)
        || (policy.bundled_toolchain && is_bundled_toolchain_path(segments))
        || VENDORED_PATH_SEGMENTS.iter().any(|candidate| {
            segments
                .iter()
                .any(|segment| segment.eq_ignore_ascii_case(candidate))
        })
}

pub(super) fn excludes_source_role(
    role: SourceRole,
    include_all: bool,
    include_tests: bool,
    include_examples: bool,
    include_vendored: bool,
) -> bool {
    match role {
        SourceRole::Test => !include_all && !include_tests,
        SourceRole::Example => !include_all && !include_examples,
        SourceRole::Vendored => !include_all && !include_vendored,
        SourceRole::Generated => true,
        SourceRole::Production => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SourceRole {
    Production,
    Test,
    Example,
    Vendored,
    Generated,
}

impl SourceRole {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Test => "test",
            Self::Example => "example",
            Self::Vendored => "vendored",
            Self::Generated => "generated",
        }
    }

    pub(crate) fn excluded(self, config: &Config) -> bool {
        excludes_source_role(
            self,
            config.include_all,
            config.include_tests,
            config.include_examples,
            config.include_vendored,
        )
    }
}

pub(super) struct Overrides {
    production: Vec<PathPattern>,
    test: Vec<PathPattern>,
    generated: Vec<PathPattern>,
}

impl Overrides {
    pub(super) fn new(config: &Config) -> Result<Self, String> {
        Ok(Self {
            production: compile_patterns(&config.classification_production)?,
            test: compile_patterns(&config.classification_test)?,
            generated: compile_patterns(&config.classification_generated)?,
        })
    }

    pub(super) fn has_production(&self) -> bool {
        !self.production.is_empty()
    }

    pub(super) fn matches(&self, relative: &str) -> Option<(SourceRole, &str)> {
        // Generated always wins. Explicit production rescues test paths.
        [
            (SourceRole::Generated, &self.generated),
            (SourceRole::Production, &self.production),
            (SourceRole::Test, &self.test),
        ]
        .into_iter()
        .find_map(|(role, patterns)| {
            patterns
                .iter()
                .find(|pattern| pattern.matcher.is_match(relative))
                .map(|pattern| (role, pattern.normalized.as_str()))
        })
    }
}

pub(crate) struct TargetClassification {
    pub role: SourceRole,
    pub source: &'static str,
    pub matched: Option<String>,
}

pub(crate) fn classify_target(
    root: &Path,
    relative: &str,
    config: &Config,
) -> Result<TargetClassification, String> {
    if let Some((role, pattern)) = Overrides::new(config)?.matches(relative) {
        return Ok(TargetClassification {
            role,
            source: "code-buster.toml",
            matched: Some(pattern.to_owned()),
        });
    }
    let path = root.join(relative);
    let mut role = source_file_role(&path, relative, &RepositoryPolicy::infer(root));
    if role == SourceRole::Production
        && relative.ends_with(".css")
        && path.is_file()
        && std::fs::read(path).is_ok_and(|bytes| super::bundled_icons::matches(relative, &bytes))
    {
        role = SourceRole::Vendored;
    }
    Ok(TargetClassification {
        role,
        source: "built-in language/framework defaults",
        matched: None,
    })
}

pub(super) fn source_file_role(
    path: &Path,
    relative: &str,
    policy: &RepositoryPolicy,
) -> SourceRole {
    match classify_file_role(relative, policy) {
        SourceRole::Test if next_api_handler(path, relative, policy) => SourceRole::Production,
        SourceRole::Test if is_dart_test_library(path, relative, policy) => SourceRole::Production,
        SourceRole::Production if is_rust_ui_fixture(path, relative) => SourceRole::Test,
        role => role,
    }
}

// A URL segment such as complete-tests can look like a test directory.
// Traverse it, but only reclassify the framework handler itself.
pub(super) fn possible_api_slug(directory: &str) -> bool {
    directory.ends_with("-tests")
        && directory.contains("api/")
        && directory.split('/').any(|part| part == "app")
}

fn next_api_handler(path: &Path, relative: &str, policy: &RepositoryPolicy) -> bool {
    let Some((directory, "route.ts" | "route.js" | "route.jsx" | "route.tsx")) =
        relative.rsplit_once('/')
    else {
        return false;
    };
    if !possible_api_slug(directory)
        || classify_file_role(directory.trim_end_matches("-tests"), policy)
            != SourceRole::Production
    {
        return false;
    }
    let Some(owner) = path
        .ancestors()
        .skip(1)
        .take(relative.split('/').count())
        .find(|dir| dir.join("package.json").is_file())
    else {
        return false;
    };
    let Ok(local) = path.strip_prefix(owner) else {
        return false;
    };
    let raw = local.to_string_lossy();
    let local = normalize_path(&raw);
    let local = local.strip_prefix("src/").unwrap_or(&local);
    let Some(route) = local.strip_prefix("app/") else {
        return false;
    };
    let endpoint = route
        .split('/')
        .find(|part| !(part.starts_with('(') && part.ends_with(')')));
    endpoint == Some("api") && declares_next(owner)
}

fn declares_next(owner: &Path) -> bool {
    let Some(package) = std::fs::read(owner.join("package.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return false;
    };
    ["dependencies", "devDependencies"].iter().any(|key| {
        package[*key]["next"]
            .as_str()
            .is_some_and(|version| !version.trim().is_empty())
    })
}

// A reusable Dart test suite can be a package API under lib/. Keep the
// normal test classification for executable suites and test directories.
fn is_dart_test_library(path: &Path, relative: &str, policy: &RepositoryPolicy) -> bool {
    static SUITE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^void\s+test[A-Z]\w*\s*\(").unwrap());
    static MAIN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^\s*(?:(?:void|Future<void>)\s+)?main\s*\(").unwrap());
    static TEST_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?m)^\s*import\s+['"]package:test/test\.dart['"]"#).unwrap()
    });
    let Some(stem) = relative.strip_suffix("_tests.dart") else {
        return false;
    };
    if !relative.split('/').any(|part| part == "lib")
        || classify_file_role(&format!("{stem}.dart"), policy) != SourceRole::Production
    {
        return false;
    }
    let Ok(source) = std::fs::read_to_string(path) else {
        return false;
    };
    let code = crate::languages::dart::comments::directive_source(&source);
    TEST_IMPORT.is_match(&code) && SUITE.is_match(&code) && !MAIN.is_match(&code)
}

pub(super) fn coverage_reason(role: SourceRole) -> &'static str {
    if role == SourceRole::Production {
        "policy_ignored"
    } else {
        role.label()
    }
}

#[derive(Default)]
pub(super) struct RepositoryPolicy {
    bundled_toolchain: bool,
    postgresql: bool,
}

impl RepositoryPolicy {
    pub(super) fn infer(root: &Path) -> Self {
        Self {
            bundled_toolchain: root.join("src").is_dir()
                && ["lib/libc", "lib/libcxx", "lib/libcxxabi", "lib/include"]
                    .iter()
                    .all(|path| root.join(path).is_dir()),
            postgresql: root.join("configure.ac").is_file()
                && root.join("src/backend").is_dir()
                && root.join("contrib").is_dir(),
        }
    }
}

fn classify_path(relative: &str, policy: &RepositoryPolicy) -> SourceRole {
    let normalized = normalize_classification_path(relative);
    let segments = normalized.split('/').collect::<Vec<_>>();
    let name = segments.last().copied().unwrap_or_default();

    if is_camel_case_test_path(relative) || is_classified_test(&normalized, name, &segments, policy)
    {
        return SourceRole::Test;
    }
    if is_generated_file_name(name) {
        return SourceRole::Generated;
    }
    if VERSIONED_VENDOR_ASSET.is_match(name) {
        return SourceRole::Vendored;
    }
    if is_example_path(&segments) {
        return SourceRole::Example;
    }
    if VENDORED_PATH_SEGMENTS
        .iter()
        .any(|candidate| segments.contains(candidate))
    {
        return SourceRole::Vendored;
    }
    if policy.bundled_toolchain && is_bundled_toolchain_path(&segments) {
        return SourceRole::Vendored;
    }
    if is_generated_directory(&segments) {
        return SourceRole::Generated;
    }
    SourceRole::Production
}

fn is_bundled_toolchain_path(segments: &[&str]) -> bool {
    segments.len() >= 2
        && segments[0] == "lib"
        && matches!(
            segments[1],
            "include" | "libc" | "libcxx" | "libcxxabi" | "libtsan" | "libunwind"
        )
}

pub(crate) fn is_builtin_production_path(relative: &str) -> bool {
    classify_path(relative, &RepositoryPolicy::default()) == SourceRole::Production
}

fn is_camel_case_test_path(relative: &str) -> bool {
    let (directories, name) = relative
        .rsplit_once(['/', '\\'])
        .map_or(("", relative), |(directories, name)| (directories, name));
    if directories.split(['/', '\\']).any(has_camel_case_test_name) {
        return true;
    }
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    matches!(
        extension,
        "cs" | "java" | "kt" | "kts" | "fs" | "fsx" | "swift"
    ) && has_camel_case_test_name(name)
}

fn has_camel_case_test_name(segment: &str) -> bool {
    let base = segment.split(['.', '_', '-']).next().unwrap_or_default();
    base.rsplit_once("Test").is_some_and(|(prefix, suffix)| {
        !prefix.is_empty()
            && (suffix.is_empty()
                || suffix == "s"
                || suffix == "Utilities"
                || suffix.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

fn is_rust_ui_fixture(path: &Path, relative: &str) -> bool {
    relative.ends_with(".rs")
        && relative.split('/').any(|segment| segment == "ui")
        && path.with_extension("stderr").is_file()
}

fn is_test_file_name(name: &str) -> bool {
    matches!(
        name,
        "conftest.py" | "pytest.py" | "testing.py" | "testutils.py"
    ) || (name.starts_with("test_") && name.ends_with(".py"))
        || (name.starts_with("tests_") && name.ends_with(".rs"))
        || TEST_SETUP_FILE_REGEX.is_match(name)
        || TEST_FILE_REGEX.is_match(name)
}

fn is_generated_file_name(name: &str) -> bool {
    name.contains(".generated.")
        || name.contains("_generated.")
        || BACKUP_FILE_REGEX.is_match(name)
        || [".gen.go", ".pb.go", ".pb.cc", ".pb.h"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

const TEST_PATH_SEGMENTS: &[&str] = &[
    "test",
    "tests",
    "_testing",
    "tests_common",
    "__test__",
    "__tests__",
    "test_suite",
    "test_utils",
    "testing_utils",
    "testassets",
    "testenv",
    "testkit",
    "test_assets",
    "testdata",
    "test_data",
    "integration_test",
    "integration_tests",
    "test_integration",
    "test_fixes",
    "testcase",
    "testcases",
    "test_case",
    "test_cases",
    "test_fixture",
    "test_fixtures",
    "compile_fail",
    "compile-fail",
    "__testfixtures__",
    "test_profile",
    "test_release",
    "automated_tests",
    "testing",
    "manual_tests",
    "testresults",
    "__fixtures__",
    ".fixtures",
    "fixture",
    "fixtures",
    "qa",
];

const TEST_PATH_SUFFIXES: &[&str] = &[
    ".test",
    ".tests",
    ".unittest",
    ".unittests",
    ".integrationtest",
    ".integrationtests",
];

const UNIT_TEST_PATH_SEGMENTS: &[&str] = &["test-unit", "tests-unit", "unit-tests"];

const FUZZ_PATH_SEGMENTS: &[&str] = &["fuzz", "fuzzing", "fuzz_targets"];

const TEST_SEGMENT_PREFIXES: &[&str] = &[
    "test-",
    "tests-",
    "testing-",
    "fixture-",
    "fixtures-",
    "pytest-",
    "pytest_",
    "test_case_",
    "test_cases_",
    "test_fixture_",
    "test_fixtures_",
];
const TEST_SEGMENT_SUFFIXES: &[&str] = &[
    "-test",
    "-tests",
    "-testing",
    "-fixture",
    "-fixtures",
    "-e2e",
];
const EXAMPLE_SEGMENT_PREFIXES: &[&str] = &["example_", "example-", "bench-", "benchmark-"];
const EXAMPLE_SEGMENT_SUFFIXES: &[&str] = &[
    "_example",
    "-example",
    "_examples",
    "-examples",
    "-bench",
    "-benchmark",
    ".benchmark",
    ".benchmarks",
    "-docs",
];

fn is_classified_test(
    normalized: &str,
    name: &str,
    segments: &[&str],
    policy: &RepositoryPolicy,
) -> bool {
    segments
        .iter()
        .any(|segment| segment.ends_with("_test") || segment.ends_with("_tests"))
        || is_test_file_name(name)
        || is_test_path(normalized, name, segments)
        || policy.postgresql && segments.first() == Some(&"contrib") && segments.contains(&"sql")
}

fn is_test_path(normalized: &str, name: &str, segments: &[&str]) -> bool {
    TEST_HELPER_REGEX.is_match(name)
        || segments.first() == Some(&"t")
        || is_source_test_path(normalized)
        || is_resource_test_corpus(segments)
        || TEST_PATH_SEGMENTS
            .iter()
            .any(|candidate| segments.contains(candidate))
        || FUZZ_PATH_SEGMENTS
            .iter()
            .any(|candidate| segments.contains(candidate))
        || segments.iter().copied().any(is_test_path_segment)
}

fn is_resource_test_corpus(segments: &[&str]) -> bool {
    segments
        .windows(2)
        .any(|parts| parts == ["resources", "corpus"])
        || segments.windows(3).any(|parts| {
            parts[0] == "resources" && parts[1] == "inline" && matches!(parts[2], "err" | "ok")
        })
        || segments.windows(2).any(|parts| {
            parts[0].ends_with("_testing") && matches!(parts[1], "integration" | "unit")
        })
}

fn is_source_test_path(normalized: &str) -> bool {
    SRC_TEST_REGEX.is_match(normalized)
        || is_nested_or_terminal_path(normalized, "/src/it/", "/src/it", "src/it")
        || is_nested_or_terminal_path(
            normalized,
            "/src/testfixtures/",
            "/src/testfixtures",
            "src/testfixtures",
        )
}

fn is_nested_or_terminal_path(
    normalized: &str,
    nested: &str,
    terminal: &str,
    entire: &str,
) -> bool {
    normalized.contains(nested) || normalized.ends_with(terminal) || normalized == entire
}

fn is_test_path_segment(segment: &str) -> bool {
    TEST_PATH_SUFFIXES
        .iter()
        .any(|suffix| segment.ends_with(suffix))
        || segment.contains(".tests.")
        || has_any_affix(segment, TEST_SEGMENT_PREFIXES, TEST_SEGMENT_SUFFIXES)
        || segment == "e2e"
        || UNIT_TEST_PATH_SEGMENTS.contains(&segment)
}

fn is_playground_example(segments: &[&str]) -> bool {
    segments.iter().enumerate().any(|(i, part)| {
        matches!(*part, "playground" | "playgrounds")
            && !segments[..i].windows(2).any(|s| s == ["src", "routes"])
            && !segments[..i]
                .windows(3)
                .any(|s| s == ["src", "lib", "components"])
    })
}

fn is_example_path(segments: &[&str]) -> bool {
    segments.first() == Some(&"templates")
        || is_playground_example(segments)
        || [
            "example",
            "examples",
            "sample",
            "samples",
            "demo",
            "demos",
            "docs_src",
            "benches",
            "bench",
            "benchmark",
            "benchmarks",
            "profiling",
            "jmh",
            "storybook",
            "evals",
        ]
        .iter()
        .any(|candidate| segments.contains(candidate))
        || segments.iter().any(|segment| {
            !segment.contains('.')
                && has_any_affix(segment, EXAMPLE_SEGMENT_PREFIXES, EXAMPLE_SEGMENT_SUFFIXES)
        })
        || segments.last().is_some_and(|name| {
            let stem = name.split('.').next().unwrap_or(name);
            matches!(stem, "bench" | "benchmark")
                || name.ends_with("-example.html")
                || name.ends_with("_example.html")
                || name.ends_with("-example.htm")
                || name.ends_with("_example.htm")
        })
}

fn has_any_affix(value: &str, prefixes: &[&str], suffixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| value.starts_with(prefix))
        || suffixes.iter().any(|suffix| value.ends_with(suffix))
}

fn is_generated_directory(segments: &[&str]) -> bool {
    let build_index = segments.iter().position(|segment| *segment == "build");
    let source_build = build_index.is_some_and(|index| {
        index > 0 && ["command", "commands", "cmd", "cmds"].contains(&segments[index - 1])
    });
    let built_documentation = segments
        .windows(2)
        .any(|pair| ["doc", "docs"].contains(&pair[0]) && ["html", "_build"].contains(&pair[1]));
    (!source_build && build_index.is_some())
        || built_documentation
        || ["dist", "obj", ".dart_tool", "openapi-gen"]
            .iter()
            .any(|candidate| segments.contains(candidate))
}

fn normalize_classification_path(path: &str) -> Cow<'_, str> {
    if path
        .bytes()
        .any(|byte| byte == b'\\' || byte.is_ascii_uppercase())
    {
        Cow::Owned(path.replace('\\', "/").to_ascii_lowercase())
    } else {
        Cow::Borrowed(path)
    }
}

static TEST_FILE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:_tests?\.(?:dart|go|py|rs)|(?:^|_)tests?\.rs|_spec\.rb|\.(?:test|spec|e2e)\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)|[._-](?:fixture|testkit)\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)|tests?\.java|\.snap)$").unwrap()
});
static TEST_SETUP_FILE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:jest|vitest)\.setup|setup[-_.]?tests?)\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$")
        .unwrap()
});
static TEST_HELPER_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:test_?util|test_?helpers?)\.[^.]+$").unwrap());
static SRC_TEST_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|/)src/(?:test(?:fixtures)?|[^/]+[-_]test(?:fixtures)?)(?:/|$)").unwrap()
});
static VERSIONED_VENDOR_ASSET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[a-z0-9_-]+@\d+(?:\.\d+){0,2}(?:\.min)?\.(?:css|js)$").unwrap()
});

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn classifies_openapi_codegen_directories_as_generated() {
        assert_eq!(
            classify_path(
                "app/ui/openapi-gen/requests/core/request.ts",
                &RepositoryPolicy::default()
            ),
            SourceRole::Generated
        );
    }

    #[test]
    fn classifies_embedded_toolchain_libraries_only_with_complete_layout_evidence() {
        let root = tempfile::tempdir().expect("temporary repository must be created");
        fs::create_dir_all(root.path().join("src")).expect("source directory");
        fs::create_dir_all(root.path().join("lib/libc")).expect("libc directory");
        let incomplete = RepositoryPolicy::infer(root.path());
        assert_eq!(
            classify_path("lib/include/project.h", &incomplete),
            SourceRole::Production
        );

        for path in ["lib/libcxx", "lib/libcxxabi", "lib/include"] {
            fs::create_dir_all(root.path().join(path)).expect("toolchain directory");
        }
        let bundled = RepositoryPolicy::infer(root.path());
        for path in [
            "lib/include",
            "lib/include/arm_cmse.h",
            "lib/libc",
            "lib/libc/musl/src/math/sin.c",
            "lib/libcxx/src/vector.cpp",
            "lib/libcxxabi/src/cxa_exception.cpp",
            "lib/libtsan/tsan_rtl.cpp",
            "lib/libunwind/src/UnwindLevel1.c",
        ] {
            assert_eq!(
                classify_path(path, &bundled),
                SourceRole::Vendored,
                "{path}"
            );
            assert_eq!(
                classify_file_role(path, &bundled),
                SourceRole::Vendored,
                "{path}"
            );
        }
        assert_eq!(
            classify_path("lib/std/array_list.zig", &bundled),
            SourceRole::Production
        );
    }

    #[test]
    fn classifies_built_documentation_as_generated() {
        for path in [
            "doc/html/kubernetes.client.api.html",
            "docs/_build/html/index.html",
        ] {
            assert_eq!(
                classify_path(path, &RepositoryPolicy::default()),
                SourceRole::Generated,
                "{path}"
            );
        }
    }

    #[test]
    fn classifies_packaged_test_support_as_test_code() {
        for path in [
            "devel-common/src/tests_common/pytest_plugin.py",
            "conftest.py",
            "test_worker.py",
            "tools/hw-oracle/test_hw_oracle.py",
            "src/feature/test_parser.py",
            "numpy/ma/testutils.py",
            "django/contrib/staticfiles/testing.py",
            "packages/pytest-home-assistant/pytest_homeassistant/plugins.py",
            "packages/pytest_helpers/plugin.py",
            "celery/contrib/pytest.py",
            "t/unit/app/test_app.py",
            "pandas/_testing/contexts.py",
            "pkgs/http_client_conformance_tests/lib/src/abort_server.dart",
            "lib/src/abort_tests.dart",
            "vitest.setup.ts",
            "jest.setup.js",
            "setupTests.ts",
            "src/Features/CSharpTest/ParserTests.cs",
            "src/EditorFeatures/CSharpTest2/CompletionTests.cs",
            "src/Workspaces/CoreTestUtilities/TestHost.cs",
            "src/Scripting/CSharpTest.Desktop/SessionTests.cs",
            "src/orchestration/OpenCode.fixture.ts",
            "src/orchestration/OpenCode.testkit.ts",
            "src/components/__test__/DialogHarness.svelte",
            "src/lib/__test__/fixtures.ts",
            "src/testkit/ProviderReplay.ts",
            "crates/ty_python_semantic/resources/corpus/cyclic_symbol.py",
            "crates/ruff_python_parser/resources/inline/err/invalid.py",
            "crates/ruff_python_parser/resources/inline/ok/valid.py",
        ] {
            assert_eq!(
                classify_path(path, &RepositoryPolicy::default()),
                SourceRole::Test,
                "{path}"
            );
        }
        assert_eq!(
            classify_path(
                "src/common_testing/runtime.py",
                &RepositoryPolicy::default()
            ),
            SourceRole::Production
        );
        assert_eq!(
            classify_path("src/Contest/Score.cs", &RepositoryPolicy::default()),
            SourceRole::Production
        );
        for path in [
            "src/testament.py",
            "src/latest.py",
            "src/test_service.rs",
            "src/__test_helpers__/runtime.ts",
            "src/__test__.ts",
        ] {
            assert_eq!(
                classify_path(path, &RepositoryPolicy::default()),
                SourceRole::Production,
                "{path}"
            );
        }
        assert_eq!(
            classify_path(
                "src/components/MicrophoneTest.tsx",
                &RepositoryPolicy::default()
            ),
            SourceRole::Production
        );
    }

    #[test]
    fn classifies_playgrounds_benchmarks_and_named_examples() {
        for path in [
            "playground/worker/main.ts",
            "tools/playgrounds/parser/main.js",
            "scripts/benchmark.js",
            "tools/bench.ts",
            "tasks/micro-benchmark/src/main.rs",
            "profiling/parser/main.py",
            "tasks/integrated-benchmark/src/main.rs",
            "modules/core/src/jmh/java/org/example/ParserBenchmark.java",
            "framework-docs/src/main/java/org/example/Example.java",
            "pkgs/flutter_http_example/lib/main.dart",
            "docs/html-formatter-example.html",
            "packages/example-server/src/main.ts",
        ] {
            assert_eq!(
                classify_path(path, &RepositoryPolicy::default()),
                SourceRole::Example,
                "{path}"
            );
        }
    }

    #[test]
    fn keeps_example_named_production_source_files() {
        for path in [
            "src/cargo_example.rs",
            "docs/tools/markdown-it-rule-example.js",
            "src/example-server.ts",
        ] {
            assert_eq!(
                classify_path(path, &RepositoryPolicy::default()),
                SourceRole::Production,
                "{path}"
            );
        }
    }

    #[test]
    fn classifies_versioned_web_assets_as_vendored() {
        assert_eq!(
            classify_path(
                "docs/assets/css-vars-ponyfill@2.js",
                &RepositoryPolicy::default()
            ),
            SourceRole::Vendored
        );
    }

    #[test]
    fn classifies_bundled_external_dependencies_as_vendored() {
        for path in [
            "sklearn/externals/array_api_compat/common/_linalg.py",
            "src/pip/_vendor/urllib3/connection.py",
            "src/application/_vendored/compat.py",
            "src/ray/thirdparty/dlmalloc.c",
            "src/3rdparty/fmt/base.h",
            "python/ray/_private/thirdparty/pynvml/pynvml.py",
            "python/ray/thirdparty_files/colorama.py",
            "src/native/libfreetype/src/base/ftinit.c",
            "src/native/libharfbuzz/hb-buffer.cc",
            "src/native/libpipewire/include/spa/utils/defs.h",
            "native/dependency/upstream/src/runtime.c",
            "native/zlib/trees.c",
            "native/libjavajpeg/jquant1.c",
            "native/liblcms/cmsxform.c",
            "native/libpng/png.c",
            "native/giflib/dgif_lib.c",
        ] {
            assert_eq!(
                classify_path(path, &RepositoryPolicy::default()),
                SourceRole::Vendored,
                "{path}"
            );
        }
    }

    #[test]
    fn preserves_case_insensitive_vendored_directory_classification() {
        assert_eq!(
            classify_file_role(
                "apps/mobile/Vendor/framework/Headers/library.h",
                &RepositoryPolicy::default()
            ),
            SourceRole::Vendored
        );
    }

    #[test]
    fn excludes_file_level_examples_and_vendored_assets_unless_requested() {
        assert!(super::excludes_source_role(
            SourceRole::Example,
            false,
            false,
            false,
            false
        ));
        assert!(super::excludes_source_role(
            SourceRole::Vendored,
            false,
            false,
            false,
            false
        ));
        assert!(!super::excludes_source_role(
            SourceRole::Example,
            false,
            false,
            true,
            false
        ));
        assert!(!super::excludes_source_role(
            SourceRole::Vendored,
            false,
            false,
            false,
            true
        ));
    }

    #[test]
    fn classifies_end_to_end_test_suffixes_without_excluding_production_names() {
        let policy = RepositoryPolicy::default();
        for extension in ["js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts"] {
            let path = format!("scripts/scenarios/navigation.e2e.{extension}");
            assert_eq!(classify_path(&path, &policy), SourceRole::Test, "{path}");
        }
        for path in [
            "src/e2e.ts",
            "src/e2e-client.ts",
            "src/navigation.e2e-helper.ts",
            "src/navigation.e2e.rs",
        ] {
            assert_eq!(
                classify_path(path, &policy),
                SourceRole::Production,
                "{path}"
            );
        }
    }

    #[test]
    fn preserves_production_and_test_support_classification() {
        assert_eq!(
            classify_path("src/resolve_latest.rs", &RepositoryPolicy::default()),
            SourceRole::Production
        );
        assert_eq!(
            classify_path(
                "pnpr/.fixtures/package/package.json",
                &RepositoryPolicy::default()
            ),
            SourceRole::Test
        );

        for path in [
            "crates/testing-utils/src/lib.rs",
            "crates/pnpr-fixtures/src/lib.rs",
            "tasks/ecosystem-e2e/src/main.rs",
        ] {
            assert_eq!(
                classify_path(path, &RepositoryPolicy::default()),
                SourceRole::Test,
                "{path}"
            );
        }
    }
}
