use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;

use super::{finding, production};
use crate::dependency_graph::dart_directive_sites;
use crate::findings::Finding;

struct Dependency {
    renamed_from: Option<String>,
    name: String,
    line: usize,
    candidate: bool,
}

pub(super) struct Package {
    path: String,
    dependencies: BTreeMap<String, Dependency>,
    development: production::Declarations,
    indirect: BTreeSet<String>,
}

// Keep public and unparseable boundaries so their sources cannot be
// attributed to a private parent package.
#[derive(Default)]
pub(super) struct Packages(BTreeMap<String, Option<Package>>);

impl Packages {
    pub(super) fn insert(&mut self, root: String, package: Option<Package>) {
        self.0.insert(root, package);
    }

    pub(super) fn has_private(&self) -> bool {
        self.0.values().any(Option::is_some)
    }

    pub(super) fn owner(&self, path: &str) -> Option<&Package> {
        let mut directory = path;
        while let Some((parent, _)) = directory.rsplit_once('/') {
            if let Some(package) = self.0.get(parent) {
                return package.as_ref();
            }
            directory = parent;
        }
        self.0.get("")?.as_ref()
    }
}

#[derive(Deserialize)]
struct CargoManifest {
    package: toml::Value,
    #[serde(default)]
    dependencies: BTreeMap<toml::Spanned<String>, toml::Value>,
    #[serde(default, rename = "dev-dependencies")]
    development: BTreeMap<toml::Spanned<String>, toml::Value>,
    #[serde(default)]
    target: BTreeMap<String, toml::Value>,
}

pub(super) fn cargo(path: &str, source: &str) -> Option<Package> {
    let manifest: CargoManifest = toml::from_str(source).ok()?;
    if manifest.package.get("publish")?.as_bool()? {
        return None;
    }
    let mut dependencies = BTreeMap::new();
    let newlines: Vec<_> = source.match_indices('\n').map(|(i, _)| i).collect();
    for (key, spec) in manifest.dependencies {
        let line = newlines.partition_point(|&offset| offset < key.span().start) + 1;
        let name = key.into_inner();
        let candidate = spec.is_str()
            || (spec.get("version").is_some_and(toml::Value::is_str)
                && !["path", "git", "workspace"]
                    .iter()
                    .any(|key| spec.get(key).is_some())
                && spec.get("optional").and_then(toml::Value::as_bool) != Some(true));
        dependencies.insert(
            name.replace('-', "_"),
            Dependency {
                renamed_from: spec
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned),
                name,
                line,
                candidate,
            },
        );
    }
    let mut development = production::Declarations::default();
    for key in manifest.development.into_keys() {
        let line = newlines.partition_point(|&offset| offset < key.span().start) + 1;
        let name = key.into_inner();
        let local = name.replace('-', "_");
        if !dependencies.contains_key(&local)
            && !manifest.target.values().any(|target| {
                target
                    .get("dependencies")
                    .and_then(toml::Value::as_table)
                    .is_some_and(|deps| deps.keys().any(|key| key.replace('-', "_") == local))
            })
        {
            development.insert(local, (name, line));
        }
    }
    Some(Package {
        path: path.to_owned(),
        dependencies,
        development,
        indirect: BTreeSet::new(),
    })
}

pub(super) fn pubspec(path: &str, source: &str, lock: Option<&str>) -> Option<Package> {
    let manifest = crate::model::yaml::load_one(source)?;
    if manifest.data.as_mapping_get("publish_to")?.data.as_str()? != "none" {
        return None;
    }
    let overrides = manifest.data.as_mapping_get("dependency_overrides");
    let mut dependencies = BTreeMap::new();
    let runtime = manifest.data.as_mapping_get("dependencies");
    let mut development = production::Declarations::default();
    if let Some(dev) = manifest
        .data
        .as_mapping_get("dev_dependencies")
        .and_then(|v| v.data.as_mapping())
    {
        for key in dev.keys() {
            let name = key.data.as_str()?;
            if runtime.is_none_or(|deps| deps.data.as_mapping_get(name).is_none()) {
                development.insert(name.to_owned(), (name.to_owned(), key.span.start.line()));
            }
        }
    }
    let indirect = lock
        .map(|source| super::undeclared::dart(source, &manifest))
        .unwrap_or_default();
    let Some(runtime) = runtime else {
        return Some(Package {
            path: path.to_owned(),
            dependencies,
            development,
            indirect,
        });
    };
    for (key, spec) in runtime.data.as_mapping()? {
        let name = key.data.as_str()?;
        let candidate = spec.data.as_str().is_some()
            && overrides.is_none_or(|o| o.data.as_mapping_get(name).is_none())
            && !source.contains(&format!("packages/{name}/"));
        dependencies.insert(
            name.to_owned(),
            Dependency {
                renamed_from: None,
                name: name.to_owned(),
                line: key.span.start.line(),
                candidate,
            },
        );
    }
    Some(Package {
        path: path.to_owned(),
        dependencies,
        development,
        indirect,
    })
}

// Generated paths resolve under the local crate names at the call site.
// Protocol XML can introduce bitflags, so avoid claiming it is unused.
fn generated_references(masked: &str, package: &Package, references: &mut BTreeSet<&str>) {
    static GENERATOR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\b\w+\s*::\s*",
            r"(?:generate_interfaces|generate_client_code|generate_server_code)\s*!\s*[({\[]",
        ))
        .unwrap()
    });
    if !masked.contains("generate_") {
        return;
    }
    for call in GENERATOR.find_iter(masked) {
        let Some((name, invocation)) = call.as_str().split_once("::") else {
            continue;
        };
        let Some(dep) = package.dependencies.get(name.trim_end()) else {
            continue;
        };
        if dep.renamed_from.as_ref().unwrap_or(&dep.name) != "wayland-scanner"
            || masked[..call.start()].trim_end().ends_with("::")
        {
            continue;
        }
        if invocation.trim_start().starts_with("generate_interfaces") {
            references.insert("wayland_backend");
        } else {
            references.insert("bitflags");
        }
    }
}

#[derive(Default)]
struct Usage<'a> {
    imports: BTreeSet<&'a str>,
    referenced: BTreeSet<&'a str>,
    incomplete: bool,
}

impl<'a> Usage<'a> {
    fn rust(&mut self, masked: &'a str, package: &Package) {
        static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*\b").unwrap());
        static INCLUDE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\binclude\s*!").unwrap());
        self.incomplete |= INCLUDE.is_match(masked);
        for word in WORD.find_iter(masked) {
            if package.dependencies.contains_key(word.as_str()) {
                // A local identifier can hide a use, but alone cannot establish
                // that we have seen any dependency imports in this package.
                self.referenced.insert(word.as_str());
                if masked[word.end()..].trim_start().starts_with("::")
                    || matches!(
                        masked[..word.start()].split_whitespace().next_back(),
                        Some("use" | "crate")
                    )
                {
                    self.imports.insert(word.as_str());
                }
            }
        }
    }

    fn dart(&mut self, source: &'a str, package: &Package, mut record: impl FnMut(&str, usize)) {
        for (uri, offset) in dart_directive_sites(source) {
            if let Some((name, _)) = uri
                .strip_prefix("package:")
                .and_then(|uri| uri.split_once('/'))
            {
                record(name, offset);
                if package.dependencies.contains_key(name) {
                    self.imports.insert(name);
                    self.referenced.insert(name);
                }
            }
        }
    }

    fn observe(
        &mut self,
        path: &str,
        source: &'a str,
        mask: Option<&'a str>,
        package: &Package,
        record: impl FnMut(&str, usize),
    ) {
        if let Some(mask) = mask {
            self.rust(mask, package);
            generated_references(mask, package, &mut self.referenced);
            if !package.development.is_empty() {
                production::rust_imports(path, &package.path, source, mask, record);
            }
        } else if production::dart_path(path, &package.path) {
            self.dart(source, package, record);
        } else {
            self.dart(source, package, |_, _| {});
        }
    }

    fn findings(&self, package: &Package, tests: &TestImports) -> Vec<Finding> {
        if self.incomplete || self.imports.is_empty() {
            return Vec::new();
        }
        package
            .dependencies
            .iter()
            .filter(|(name, dep)| dep.candidate && !self.referenced.contains(name.as_str()))
            .filter_map(|(name, dep)| tests.finding(&package.path, &dep.name, name, dep.line))
            .collect()
    }
}

pub(super) fn analyze<'a>(
    packages: &Packages,
    sources: impl Iterator<Item = (&'a str, &'a str, Option<&'a str>)>,
    tests: &BTreeMap<String, String>,
    raw: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let mut usage = BTreeMap::new();
    let mut development = production::Evidence::default();
    let mut missing = super::undeclared::Evidence::default();
    for (path, source, mask) in sources.filter(|(path, ..)| !tests.contains_key(*path)) {
        let Some(package) = packages.owner(path) else {
            continue;
        };
        let (_, references, _) = usage
            .entry(&package.path)
            .or_insert_with(|| (package, Usage::default(), TestImports::default()));
        let record = |name: &str, offset| {
            development.record(&package.path, &package.development, name, path);
            if package.indirect.contains(name) {
                missing.record(&package.path, name, path, offset);
            }
        };
        references.observe(path, source, mask, package, record);
    }
    let mut findings = development.findings();
    findings.extend(missing.findings(raw));
    for (path, source) in tests {
        let Some(package) = packages.owner(path) else {
            continue;
        };
        let Some((_, _, evidence)) = usage.get_mut(&package.path) else {
            continue;
        };
        let mut file = Usage::default();
        let masked;
        if package.path.ends_with("Cargo.toml") && path.ends_with(".rs") {
            masked = crate::rust_rules::source_lexical_mask(source);
            file.rust(&masked, package);
            generated_references(&masked, package, &mut evidence.generated);
        } else if package.path.ends_with("pubspec.yaml") && path.ends_with(".dart") {
            file.dart(source, package, |_, _| {});
        }
        for name in file.imports {
            evidence.record(name, path);
        }
    }
    for (package, used, evidence) in usage.values() {
        findings.extend(used.findings(package, evidence));
    }
    findings
}

#[derive(Default)]
pub(super) struct TestImports {
    files: BTreeMap<String, BTreeSet<String>>,
    generated: BTreeSet<&'static str>,
}

impl TestImports {
    pub(super) fn record(&mut self, name: &str, path: &str) {
        self.files
            .entry(name.to_owned())
            .or_default()
            .insert(path.to_owned());
    }

    pub(super) fn finding(
        &self,
        path: &str,
        name: &str,
        local: &str,
        line: usize,
    ) -> Option<Finding> {
        if let Some(files) = self.files.get(local) {
            let mut result = finding(
                "test-only-dependency",
                path,
                line,
                &format!("`{name}` is a runtime dependency imported only by test files"),
                "low",
            )?;
            result.related_files.extend(files.iter().cloned());
            return Some(result);
        }
        // Possible generated usage alone cannot establish a test-only import.
        if self.generated.contains(local) {
            return None;
        }
        finding(
            "unused-dependency",
            path,
            line,
            &format!("`{name}` has no visible imports in this private package"),
            "low",
        )
    }
}
