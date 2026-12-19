mod dependencies;
mod members;
mod node;
mod production;
mod undeclared;

use crate::dependency_graph::DependencyGraph;
use crate::function_sources::{
    mask_javascript_strings_and_comments_with_interpolations, visit_javascript_comments,
};
use crate::model::analysis::PreparedPreview;
use crate::trivial_wrappers::source_language;
use regex::Regex;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::findings::{Finding, Severity};

pub fn analyze(
    prepared: &PreparedPreview,
    graph: &DependencyGraph,
    manifests: &BTreeMap<String, String>,
    tests: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let sources = &prepared.sources;
    let mut masked = BTreeMap::new();
    let mut findings = re_export_findings(sources, &mut masked);
    if prepared.changed_base_revision.is_some() {
        return findings;
    }
    let privacy = PackagePrivacy::from_auxiliary(manifests);
    if privacy.dart.has_private() {
        findings.extend(dependencies::analyze(
            &privacy.dart,
            sources
                .iter()
                .filter(|(path, _)| path.ends_with(".dart"))
                .map(|(path, source)| (path.as_str(), source.as_str(), None)),
            tests,
            sources,
        ));
    }
    if privacy.rust.has_private() || privacy.javascript.iter().any(|(_, private)| *private) {
        mask_remaining_sources(sources, &mut masked);
        findings.extend(dependencies::analyze(
            &privacy.rust,
            masked
                .iter()
                .filter(|(path, _)| path.ends_with(".rs"))
                .map(|(&path, mask)| (path, sources[path].as_str(), Some(mask.as_str()))),
            tests,
            sources,
        ));
        let package_findings = node::analyze(prepared, graph, manifests, &privacy, &masked, tests);
        let unreachable = package_findings
            .iter()
            .filter(|f| f.code == "dead-file")
            .map(|f| f.path.as_str())
            .collect::<BTreeSet<_>>();
        findings.extend(
            dead_export_findings(
                &masked,
                &privacy,
                &script_references(sources, manifests),
                &members::references(sources, &masked),
            )
            .into_iter()
            .filter(|f| !unreachable.contains(f.path.as_str())),
        );
        findings.extend(package_findings);
    }
    findings
}

pub(crate) fn package_manifests<'a>(
    root: &Path,
    sources: impl Iterator<Item = &'a String>,
) -> BTreeMap<String, String> {
    let mut candidates = BTreeSet::<PathBuf>::new();
    for source_path in sources {
        let names: &[&str] = match source_language(source_path) {
            Some("dart") => &["pubspec.yaml", "pubspec.lock"],
            Some("javascript" | "typescript") => &[
                "package.json",
                "package-lock.json",
                "tsconfig.json",
                "jsconfig.json",
            ],
            Some("rust") => &["Cargo.toml"],
            _ => continue,
        };
        for directory in Path::new(source_path).ancestors().skip(1) {
            candidates.extend(names.iter().map(|name| directory.join(name)));
        }
    }
    let mut manifests = BTreeMap::new();
    for relative in candidates {
        let Ok(source) = fs::read_to_string(root.join(&relative)) else {
            continue;
        };
        let path = relative.to_string_lossy().replace('\\', "/");
        // Only presence matters for the loader. Never read or cache YAML contents.
        if let Some(dir) = path.strip_suffix("package.json")
            && root.join(dir).join("config").is_dir()
            && let Some(config) = node::yaml_configs(dir).find(|file| root.join(file).is_file())
        {
            manifests.insert(config, String::new());
        }
        manifests.insert(path, source);
    }
    manifests
}

#[derive(Default)]
struct PackagePrivacy {
    rust: dependencies::Packages,
    dart: dependencies::Packages,
    javascript: Vec<(String, bool)>,
    kit: BTreeSet<String>,
    scripts: node::ScriptEntries,
}

impl PackagePrivacy {
    fn from_auxiliary(auxiliary: &BTreeMap<String, String>) -> Self {
        let mut privacy = Self::default();
        for (path, source) in auxiliary {
            if let Some(root) = manifest_root(path, "Cargo.toml") {
                privacy.rust.insert(root, dependencies::cargo(path, source));
            } else if let Some(root) = manifest_root(path, "pubspec.yaml") {
                let lock = path
                    .strip_suffix("pubspec.yaml")
                    .and_then(|dir| auxiliary.get(&format!("{dir}pubspec.lock")));
                privacy.dart.insert(
                    root,
                    dependencies::pubspec(path, source, lock.map(String::as_str)),
                );
            } else if let Some(root) = manifest_root(path, "package.json") {
                let package =
                    serde_json::from_str::<NodePackagePrivacy>(source).unwrap_or_default();
                if package.has_kit() {
                    privacy.kit.insert(root.clone());
                }
                privacy.scripts.record(&root, &package);
                privacy.javascript.push((root, package.private));
            }
        }
        privacy
            .javascript
            .sort_by_key(|entry| Reverse(entry.0.len()));
        privacy
    }

    fn source_is_private(&self, path: &str) -> bool {
        if path.ends_with(".rs") {
            return self.rust.owner(path).is_some();
        }
        self.javascript
            .iter()
            .find(|(root, _)| path_is_below(root, path))
            .is_some_and(|(_, private)| *private)
    }
}

fn manifest_root(path: &str, manifest: &str) -> Option<String> {
    path.strip_suffix(manifest)
        .map(|root| root.trim_end_matches('/').to_owned())
}

fn path_is_below(root: &str, path: &str) -> bool {
    root.is_empty()
        || path
            .strip_prefix(root)
            .is_some_and(|relative| relative.starts_with('/'))
}

#[derive(Default, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct NodePackagePrivacy {
    private: bool,
    dependencies: serde_json::Value,
    dev_dependencies: serde_json::Value,
    scripts: serde_json::Value,
    main: serde_json::Value,
    module: serde_json::Value,
    bin: serde_json::Value,
    exports: serde_json::Value,
}

impl NodePackagePrivacy {
    fn has_kit(&self) -> bool {
        [&self.dependencies, &self.dev_dependencies]
            .iter()
            .any(|deps| {
                deps.get("@sveltejs/kit")
                    .and_then(|v| v.as_str())
                    .is_some_and(|v| !v.trim().is_empty())
            })
    }
}

fn kit_route_export(path: &str, name: &str, privacy: &PackagePrivacy) -> bool {
    let Some((dir, file)) = path.rsplit_once('/') else {
        return false;
    };
    if !file.starts_with('+') {
        return false;
    }
    let Some((root, _)) = privacy
        .javascript
        .iter()
        .find(|(root, _)| path_is_below(root, path))
    else {
        return false;
    };
    let route = dir[root.len()..].trim_start_matches('/');
    if !privacy.kit.contains(root) || !path_is_below("src/routes", &format!("{route}/{file}")) {
        return false;
    }
    let module = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    match module {
        "+page" | "+layout" | "+page.server" | "+layout.server" => {
            matches!(
                name,
                "load" | "ssr" | "csr" | "prerender" | "trailingSlash" | "config"
            ) || module == "+page.server" && name == "actions"
                || module.starts_with("+page") && name == "entries"
        }
        "+server" => matches!(
            name,
            "GET"
                | "HEAD"
                | "POST"
                | "PUT"
                | "PATCH"
                | "DELETE"
                | "OPTIONS"
                | "fallback"
                | "prerender"
                | "trailingSlash"
                | "config"
                | "entries"
        ),
        _ => false,
    }
}

fn re_export_findings<'a>(
    sources: &'a BTreeMap<String, String>,
    masked: &mut BTreeMap<&'a str, String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let mut group: Option<Finding> = None;
        let mut line = 1;
        let mut previous = 0;
        for offset in re_export_offsets(path, source, masked) {
            line += source[previous..offset]
                .bytes()
                .filter(|&b| b == b'\n')
                .count();
            previous = offset;
            if let Some(first) = &mut group {
                first.related_files.push(format!("{path}:{line}"));
                continue;
            }
            group = finding(
                "re-export",
                path,
                line,
                "module API is forwarded through a re-export facade",
                "medium",
            );
        }
        if let Some(mut first) = group {
            if !first.related_files.is_empty() {
                first.message = format!(
                    "module API is forwarded through {} re-exports",
                    first.related_files.len() + 1
                );
            }
            findings.push(first);
        }
    }
    findings
}

fn re_export_offsets<'a>(
    path: &'a str,
    source: &str,
    masked: &mut BTreeMap<&'a str, String>,
) -> Vec<usize> {
    static RUST: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(pub)\s+use\b").unwrap());
    static DART: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?m)^[ \t]*(export)\s+['"]"#).unwrap());
    match source_language(path) {
        Some("rust") if source.contains("pub") && source.contains("use") => {
            let code = masked
                .entry(path)
                .or_insert_with(|| crate::rust_rules::source_lexical_mask(source));
            RUST.captures_iter(code)
                .filter_map(|m| Some(m.get(1)?.start()))
                .collect()
        }
        Some("javascript" | "typescript") if source.contains("export") => {
            let code = masked.entry(path).or_insert_with(|| {
                mask_javascript_strings_and_comments_with_interpolations(source)
            });
            crate::dependency_graph::javascript_re_export_offsets(source, code)
        }
        Some("dart") if source.contains("export") => {
            let directives = crate::dart_core_rules::directive_source(source);
            DART.captures_iter(&directives)
                .filter_map(|m| Some(m.get(1)?.start()))
                .collect()
        }
        _ => Vec::new(),
    }
}

fn mask_remaining_sources<'a>(
    sources: &'a BTreeMap<String, String>,
    masked: &mut BTreeMap<&'a str, String>,
) {
    for (path, source) in sources {
        let mask = match source_language(path) {
            Some("rust") => crate::rust_rules::source_lexical_mask,
            Some("javascript" | "typescript") => {
                mask_javascript_strings_and_comments_with_interpolations
            }
            _ => continue,
        };
        masked.entry(path).or_insert_with(|| mask(source));
    }
}

// JSDoc type expressions can depend on an exported value even when there
// are no executable references to it.
fn script_references(
    sources: &BTreeMap<String, String>,
    auxiliary: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    static TYPE_QUERY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"@[a-zA-Z]+\s*\{[^}]*?\btypeof\s+([\w$]+)").unwrap());
    let mut references = BTreeSet::new();
    for (path, source) in sources.iter().chain(auxiliary) {
        if path.rsplit_once('.').is_some_and(|(_, ext)| {
            ext.eq_ignore_ascii_case("svelte") || ext.eq_ignore_ascii_case("vue")
        }) {
            for script in crate::html_rules::component_scripts(source) {
                crate::dependency_graph::named_script_imports(script, &mut references);
            }
            continue;
        }
        if !source.contains("typeof")
            || !matches!(source_language(path), Some("javascript" | "typescript"))
        {
            continue;
        }
        visit_javascript_comments(source, |range| {
            let comment = &source[range];
            if comment.starts_with("/**") {
                references.extend(
                    TYPE_QUERY
                        .captures_iter(comment)
                        .filter_map(|c| c.get(1).map(|name| name.as_str().to_owned())),
                );
            }
        });
    }
    references
}

fn dead_export_findings(
    sources: &BTreeMap<&str, String>,
    privacy: &PackagePrivacy,
    references: &BTreeSet<String>,
    members: &BTreeMap<String, BTreeSet<&str>>,
) -> Vec<Finding> {
    static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\w$]+").unwrap());
    let mut declarations = Vec::new();
    let mut counts = BTreeMap::<(bool, &str), u8>::new();
    for (&path, masked) in sources {
        let rust = path.ends_with(".rs");
        let private = privacy.source_is_private(path)
            && !crate::function_sources::ambient_declaration_module(path);
        for (index, line) in masked.lines().enumerate() {
            if private
                && let Some(name) = exported_declaration_name(path, line.trim())
                && !kit_route_export(path, name, privacy)
            {
                declarations.push((path, index + 1, (rust, name)));
            }
            for word in IDENTIFIER.find_iter(line) {
                let count = counts.entry((rust, word.as_str())).or_default();
                *count = count.saturating_add(1);
            }
        }
    }
    declarations
        .into_iter()
        .filter(|(_, _, key)| counts.get(key) == Some(&1))
        .filter(|(path, _, (rust, name))| {
            *rust
                || !(references.contains(*name)
                    || members
                        .get(*path)
                        .is_some_and(|names| names.contains(*name)))
        })
        .map(|(path, line, (_, name))| (path, line, name))
        .filter(|(_, _, name)| !matches!(*name, "main" | "run"))
        .filter_map(|(path, line, name)| {
            finding(
                "dead-export",
                path,
                line,
                &format!("`{name}` is exported but has no references in selected sources"),
                "low",
            )
        })
        .collect()
}

fn exported_declaration_name<'a>(path: &str, line: &'a str) -> Option<&'a str> {
    let declaration = if path.ends_with(".rs") {
        line.strip_prefix("pub ")?
    } else if matches!(
        path.rsplit_once('.').map(|(_, extension)| extension),
        Some("js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts")
    ) {
        // Default exports can be imported under any name.
        line.strip_prefix("export ")?
    } else {
        return None;
    };

    let declaration = declaration.strip_prefix("async ").unwrap_or(declaration);
    let declaration = declaration.strip_prefix("unsafe ").unwrap_or(declaration);
    for prefix in [
        "const fn ",
        "static mut ",
        "fn ",
        "struct ",
        "enum ",
        "trait ",
        "const ",
        "static ",
        "type ",
        "function ",
        "class ",
        "interface ",
        "let ",
        "var ",
    ] {
        if let Some(rest) = declaration.strip_prefix(prefix) {
            let name_end = rest
                .find(|ch: char| !(ch.is_alphanumeric() || matches!(ch, '_' | '$')))
                .unwrap_or(rest.len());
            return (name_end > 0).then(|| &rest[..name_end]);
        }
    }
    None
}

fn finding(
    code: &str,
    path: &str,
    line: usize,
    message: &str,
    confidence: &str,
) -> Option<Finding> {
    let metadata = crate::rule_catalog::metadata(code)?;
    Some(Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)?,
        path: path.to_owned(),
        line,
        end_line: line,
        message: message.to_owned(),
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{PackagePrivacy, dead_export_findings, re_export_findings};

    fn masked_sources(sources: &BTreeMap<String, String>) -> BTreeMap<&str, String> {
        let mut masked = BTreeMap::new();
        super::mask_remaining_sources(sources, &mut masked);
        masked
    }

    #[test]
    fn reports_re_exports_for_supported_module_syntaxes() {
        let sources = BTreeMap::from([
            (
                "lib.rs".to_owned(),
                "pub use crate::api::Client;".to_owned(),
            ),
            (
                "index.ts".to_owned(),
                "export { Button } from './button';".to_owned(),
            ),
            ("models.dart".to_owned(), "export 'user.dart';".to_owned()),
        ]);

        let findings = re_export_findings(&sources, &mut BTreeMap::new());

        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.code == "re-export"));
    }

    #[test]
    fn reports_only_exports_without_repository_local_references() {
        let sources = BTreeMap::from([
            (
                "lib.rs".to_owned(),
                "pub fn orphaned() {}\npub fn used() {}\nfn caller() { used(); }".to_owned(),
            ),
            (
                "index.ts".to_owned(),
                "export class Lonely {}\nexport function called() {}\ncalled();".to_owned(),
            ),
        ]);
        let privacy = PackagePrivacy::from_auxiliary(&BTreeMap::from([
            (
                "Cargo.toml".to_owned(),
                "[package]\nname = \"private\"\npublish = false".to_owned(),
            ),
            ("package.json".to_owned(), r#"{"private": true}"#.to_owned()),
        ]));

        let findings = dead_export_findings(
            &masked_sources(&sources),
            &privacy,
            &Default::default(),
            &Default::default(),
        );

        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            vec![("index.ts", 1), ("lib.rs", 1)]
        );
    }

    #[test]
    fn scopes_private_exports_to_the_nearest_package_manifest() {
        let sources = BTreeMap::from([
            (
                "src/public.rs".to_owned(),
                "pub fn public_root() {}".to_owned(),
            ),
            (
                "crates/tool/src/lib.rs".to_owned(),
                "pub fn private_rust() {}".to_owned(),
            ),
            (
                "web/public.ts".to_owned(),
                "export function publicNode() {}".to_owned(),
            ),
            (
                "web/packages/tool/index.ts".to_owned(),
                "export function privateNode() {}".to_owned(),
            ),
        ]);
        let privacy = PackagePrivacy::from_auxiliary(&BTreeMap::from([
            (
                "Cargo.toml".to_owned(),
                "[package]\nname = \"public\"".to_owned(),
            ),
            (
                "crates/tool/Cargo.toml".to_owned(),
                "[package]\nname = \"tool\"\npublish = false".to_owned(),
            ),
            ("web/package.json".to_owned(), "{}".to_owned()),
            (
                "web/packages/tool/package.json".to_owned(),
                r#"{"private": true}"#.to_owned(),
            ),
        ]));

        let findings = dead_export_findings(
            &masked_sources(&sources),
            &privacy,
            &Default::default(),
            &Default::default(),
        );

        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.path.as_str())
                .collect::<Vec<_>>(),
            ["crates/tool/src/lib.rs", "web/packages/tool/index.ts"]
        );
    }
}
