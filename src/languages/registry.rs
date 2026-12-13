use std::collections::BTreeMap;
use std::sync::LazyLock;

use crate::model::analysis::RepositoryMetadataFile;
use regex::Regex;

#[derive(Clone, Copy, Debug)]
pub struct Language {
    pub id: &'static str,
    aliases: &'static [&'static str],
    extensions: &'static [&'static str],
}

impl Language {
    fn matches(self, value: &str) -> bool {
        self.id.eq_ignore_ascii_case(value)
            || self
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(value))
    }
}

const HTML: Language = Language {
    id: "html",
    aliases: &["htm"],
    extensions: &[".html", ".htm", ".svelte"],
};
const CSS: Language = Language {
    id: "css",
    aliases: &[],
    extensions: &[".css"],
};
const FRONTEND_LANGUAGES: &[Language] = &[HTML, CSS];

pub const LANGUAGES: &[Language] = &[
    Language {
        id: "cpp",
        aliases: &["c++"],
        extensions: &[".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"],
    },
    Language {
        id: "objective-c",
        aliases: &["objc", "objectivec"],
        extensions: &[".m", ".mm"],
    },
    Language {
        id: "csharp",
        aliases: &["cs"],
        extensions: &[".cs"],
    },
    Language {
        id: "dart",
        aliases: &[],
        extensions: &[".dart"],
    },
    Language {
        id: "rust",
        aliases: &["rs"],
        extensions: &[".rs"],
    },
    Language {
        id: "mojo",
        aliases: &[],
        extensions: &[".mojo"],
    },
    Language {
        id: "odin",
        aliases: &["odinlang"],
        extensions: &[".odin"],
    },
    Language {
        id: "nim",
        aliases: &[],
        extensions: &[".nim", ".nims"],
    },
    Language {
        id: "python",
        aliases: &["py"],
        extensions: &[".py"],
    },
    Language {
        id: "javascript",
        aliases: &["js"],
        extensions: &[".js", ".jsx", ".mjs", ".cjs"],
    },
    Language {
        id: "typescript",
        aliases: &["ts"],
        extensions: &[".ts", ".tsx", ".mts", ".cts"],
    },
    Language {
        id: "go",
        aliases: &["golang"],
        extensions: &[".go", ".mod"],
    },
    HTML,
    CSS,
    Language {
        id: "java",
        aliases: &[],
        extensions: &[".java"],
    },
    Language {
        id: "wren",
        aliases: &[],
        extensions: &[".wren"],
    },
    Language {
        id: "sql",
        aliases: &["postgres", "postgresql", "mysql"],
        extensions: &[".sql"],
    },
    Language {
        id: "shell",
        aliases: &["sh", "bash", "zsh", "ksh"],
        extensions: &[".sh", ".bash", ".zsh", ".ksh"],
    },
    Language {
        id: "lua",
        aliases: &["luau"],
        extensions: &[".lua", ".luau"],
    },
];

fn resolve_language(value: &str) -> Option<Language> {
    LANGUAGES
        .iter()
        .copied()
        .find(|candidate| candidate.matches(value))
}

pub fn canonical_name(value: &str) -> Option<&'static str> {
    resolve_language(value).map(|language| language.id)
}

fn select_once(selected: &mut Vec<Language>, definition: Language) {
    if !selected.iter().any(|item| item.id == definition.id) {
        selected.push(definition);
    }
}

pub fn select(language: &str, languages: &[String]) -> Result<Vec<Language>, String> {
    let requested = if languages.is_empty() {
        vec![language.to_owned()]
    } else {
        languages.to_vec()
    };
    if requested.is_empty()
        || requested
            .iter()
            .any(|value| value.eq_ignore_ascii_case("auto"))
    {
        return Ok(LANGUAGES.to_vec());
    }

    let mut selected = Vec::new();
    for requested_name in requested {
        if requested_name.eq_ignore_ascii_case("frontend")
            || requested_name.eq_ignore_ascii_case("web")
        {
            for definition in FRONTEND_LANGUAGES.iter().copied() {
                select_once(&mut selected, definition);
            }
            continue;
        }
        let definition = resolve_language(&requested_name)
            .ok_or_else(|| format!("Unknown Code Buster language: {requested_name}"))?;
        select_once(&mut selected, definition);
    }
    Ok(selected)
}

/// Built once per selection, including for files counted only for coverage.
pub(crate) struct ExtensionIndex(BTreeMap<String, Language>);

impl ExtensionIndex {
    pub(crate) fn new(selected: &[Language]) -> Self {
        let mut index = BTreeMap::new();
        for language in selected {
            for extension in language.extensions {
                let key = extension
                    .strip_prefix('.')
                    .unwrap_or(extension)
                    .to_ascii_lowercase();
                // Preserve selection order if multiple languages claim a suffix.
                index.entry(key).or_insert(*language);
            }
        }
        Self(index)
    }

    pub(crate) fn get(&self, extension: &str) -> Option<Language> {
        let extension = extension.strip_prefix('.').unwrap_or(extension);
        if extension.bytes().any(|byte| byte.is_ascii_uppercase()) {
            self.0.get(&extension.to_ascii_lowercase()).copied()
        } else {
            self.0.get(extension).copied()
        }
    }
}

pub fn detect_versions(metadata_files: &[RepositoryMetadataFile]) -> BTreeMap<String, String> {
    detect_versions_ordered(metadata_files)
        .into_iter()
        .collect()
}

pub fn detect_versions_ordered(metadata_files: &[RepositoryMetadataFile]) -> Vec<(String, String)> {
    let mut versions = Vec::new();
    for file in metadata_files {
        let name = file.relative.rsplit('/').next();
        let source = file.source.as_str();
        match name {
            Some("pubspec.yaml") => put(&mut versions, "dart", capture(&YAML_SDK_REGEX, source)),
            Some("package.json") => package_json(&mut versions, source),
            Some("go.mod") => put(&mut versions, "go", capture(&GO_REGEX, source)),
            Some("Cargo.toml") => {
                put(&mut versions, "rust", capture(&RUST_REGEX, source));
            }
            Some("pyproject.toml") => {
                put(&mut versions, "python", capture(&PYTHON_REGEX, source));
            }
            Some("pom.xml") => put(&mut versions, "java", capture(&MAVEN_REGEX, source)),
            Some("gradle.properties") => {
                put(&mut versions, "java", capture(&GRADLE_REGEX, source));
            }
            _ => {}
        }
    }
    versions
}

fn package_json(versions: &mut Vec<(String, String)>, source: &str) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(source) else {
        return;
    };
    put(
        versions,
        "node",
        value
            .get("engines")
            .and_then(|engines| engines.get("node"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    );
    for section in ["dependencies", "devDependencies"] {
        put(
            versions,
            "typescript",
            value
                .get(section)
                .and_then(|dependencies| dependencies.get("typescript"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
        );
    }
}

fn capture(regex: &Regex, source: &str) -> Option<String> {
    regex
        .captures(source)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str().trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn put(versions: &mut Vec<(String, String)>, language: &str, version: Option<String>) {
    if let Some(version) = version
        && !versions.iter().any(|(existing, _)| existing == language)
    {
        versions.push((language.to_owned(), version));
    }
}

static YAML_SDK_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s{2}sdk:\s*["']?([^"'\n]+)"#).unwrap());
static GO_REGEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*go\s+(\S+)").unwrap());
static RUST_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*rust-version\s*=\s*["']([^"']+)"#).unwrap());
static PYTHON_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"requires-python\s*=\s*["']([^"']+)"#).unwrap());
static MAVEN_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<maven\.compiler\.(?:release|source)>\s*([^<]+)").unwrap());
static GRADLE_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*(?:javaVersion|java_version)\s*=\s*(\S+)").unwrap());
