mod aliases;
mod client;
mod deployment;

use super::dependencies::TestImports;
use super::{PackagePrivacy, manifest_root, path_is_below};
use crate::dead_analysis::dead_file_findings;
use crate::dependency_graph::{
    DependencyGraph, javascript_package_imports, resolve_javascript_import,
};

use crate::findings::Finding;
use crate::model::analysis::{PreparedPreview, is_tooling_source_path};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

type Sources<'a> = BTreeMap<String, &'a str>;

#[derive(Default)]
pub(super) struct ScriptEntries {
    generated_types: BTreeMap<String, String>,
    tooling: BTreeSet<String>,
    runtime: BTreeSet<String>,
}

impl ScriptEntries {
    pub(super) fn record(&mut self, root: &str, package: &super::NodePackagePrivacy) {
        for entry in [
            &package.main,
            &package.module,
            &package.bin,
            &package.exports,
        ] {
            self.runtime_entry(root, entry);
        }
        let Some(scripts) = package.scripts.as_object() else {
            return;
        };
        for (name, command) in scripts {
            if let Some(output) = generated_type_output(command) {
                self.generated_types
                    .insert(package_path(root, output), root.to_owned());
            }
            let Some(file) = script_path(command) else {
                continue;
            };
            let path = package_path(root, file);
            let kind = name.split(':').next().unwrap_or(name);
            if matches!(kind, "build" | "test" | "lint" | "typecheck")
                && is_tooling_source_path(&path)
            {
                self.tooling.insert(path);
            } else {
                self.runtime.insert(path);
            }
        }
    }

    pub(super) fn generated_type_owner(&self, path: &str) -> Option<&str> {
        self.generated_types.get(path).map(String::as_str)
    }

    fn runtime_entry(&mut self, root: &str, entry: &Value) {
        match entry {
            Value::String(file) => {
                self.runtime.insert(package_path(root, file));
            }
            Value::Object(map) => map
                .values()
                .for_each(|value| self.runtime_entry(root, value)),
            Value::Array(list) => list
                .iter()
                .for_each(|value| self.runtime_entry(root, value)),
            _ => {}
        }
    }

    fn exclusive(
        &self,
        prepared: &PreparedPreview,
        graph: &DependencyGraph,
        tests: &BTreeMap<String, String>,
    ) -> BTreeSet<String> {
        let mut entries = self.tooling.clone();
        if !entries.is_empty() {
            retain_support(&mut entries, prepared, graph, tests, &BTreeSet::new());
            entries.retain(|file| !self.runtime.contains(file));
        }
        entries
    }
}

pub(super) fn package_path(root: &str, file: &str) -> String {
    let file = file.strip_prefix("./").unwrap_or(file);
    if root.is_empty() {
        file.to_owned()
    } else {
        format!("{root}/{file}")
    }
}

// Only accept a direct generator with one literal overwrite target. Shell
// pipelines, variables and append redirects do not establish file ownership.
fn generated_type_output(command: &Value) -> Option<&str> {
    static OUTPUT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"\A[ \t]*(?:(?:npx|pnpm(?: exec)?|bunx)[ \t]+)?",
            r"supabase[ \t]+gen[ \t]+types[ \t]+typescript",
            r"(?:[ \t]+[a-zA-Z0-9_.,=:/-]+)*[ \t]*>[ \t]*([a-zA-Z0-9_./-]+\.ts)[ \t]*\z",
        ))
        .unwrap()
    });
    let text = command.as_str()?;
    OUTPUT.captures(text)?.get(1).map(|m| m.as_str())
}

fn script_path(command: &Value) -> Option<&str> {
    let mut args = command.as_str()?.split_whitespace();
    if !matches!(args.next()?, "node" | "tsx" | "ts-node" | "bun") {
        return None;
    }
    args.next()
}

fn declared(package: &Value, name: &str) -> bool {
    ["dependencies", "devDependencies"]
        .iter()
        .any(|field| package[field].get(name).is_some())
}

struct BuildContext<'a> {
    prepared: &'a PreparedPreview,
    runtime: &'a BTreeSet<String>,
    graph: &'a DependencyGraph,
    manifests: &'a BTreeMap<String, String>,
    masked: &'a BTreeMap<&'a str, String>,
}

impl BuildContext<'_> {
    // Limit this to development declarations. A bundler still needs its imports declared.
    fn filter(
        &self,
        root: &str,
        package: &Value,
        sources: &Sources<'_>,
        mut findings: Vec<Finding>,
    ) -> Vec<Finding> {
        if findings.is_empty() {
            return findings;
        }
        let mut build = self.client_modules(root, package, sources);
        build.extend(aliases::development(self, root, package, sources));
        build.extend(deployment::settings(self, root, package, sources));
        if build.is_empty() {
            return findings;
        }
        let mut shared = self.shared_modules(&build);
        if declared(package, "@sveltejs/kit") {
            shared.extend(self.server_libraries(&package_path(root, "src/"), sources, &build));
        }
        let protected = crate::dead_analysis::reachable_from(self.graph, &shared);
        findings.retain_mut(|finding| {
            finding
                .related_files
                .retain(|path| !build.contains(path) || protected.contains(path));
            !finding.related_files.is_empty()
        });
        findings
    }

    // Follow imports from outside the build, including sibling packages.
    fn shared_modules(&self, build: &BTreeSet<String>) -> BTreeSet<String> {
        let mut shared: BTreeSet<_> = self.prepared.config.entry_points.iter().cloned().collect();
        shared.extend(build.intersection(self.runtime).cloned());
        for path in self.graph.nodes() {
            if build.contains(path)
                || crate::function_sources::ambient_declaration_module(path)
                || self.prepared.selected_test_files.contains(path)
            {
                continue;
            }
            shared.extend(
                self.graph
                    .dependencies(path)
                    .filter(|target| build.contains(*target))
                    .map(str::to_owned),
            );
        }
        shared
    }
}

pub(super) fn analyze(
    prepared: &PreparedPreview,
    graph: &DependencyGraph,
    manifests: &BTreeMap<String, String>,
    privacy: &PackagePrivacy,
    masked: &BTreeMap<&str, String>,
    tests: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let build = BuildContext {
        runtime: &privacy.scripts.runtime,
        prepared,
        graph,
        manifests,
        masked,
    };
    let packages = private_sources(prepared, privacy);
    let scripts = privacy.scripts.exclusive(prepared, graph, tests);
    let mut support = support_files(prepared, graph, &scripts);
    let mut evidence = test_imports(tests, privacy, &packages, &mut support, &scripts);
    retain_support(&mut support, prepared, graph, tests, &scripts);
    support.retain(|path| !privacy.scripts.runtime.contains(path));
    support.extend(tests.keys().cloned());
    let index = super::undeclared::Npm::new(manifests);
    let mut missing = super::undeclared::Evidence::default();
    let mut findings = Vec::new();
    for (path, text) in manifests {
        let Some(root) = manifest_root(path, "package.json") else {
            continue;
        };
        let Some(sources) = packages.get(root.as_str()) else {
            continue;
        };
        let Ok(package) = serde_json::from_str::<Value>(text) else {
            continue;
        };
        if package.get("workspaces").is_some() {
            continue;
        }
        let mut loads_config = false;
        let mut indirect = BTreeSet::new();
        let (imports, development) = imports(
            path,
            text,
            &package,
            sources,
            masked,
            &support,
            |file, specifier, offset| {
                let name = package_name(specifier);
                if package["dependencies"].get(name).is_some() {
                    indirect.extend(index.peers(&root, name));
                    loads_config |= specifier == "config";
                }
                if index.missing(path, &package, file, specifier, name) {
                    missing.record(path, name, file, offset);
                }
            },
        );
        findings.extend(build.filter(&root, &package, sources, development));
        let Some(imports) = imports else { continue };
        if loads_config {
            indirect.extend(config_parser(path, &package, manifests));
        }
        findings.extend(unused_dependencies(
            &package,
            path,
            text,
            &used_packages(&imports, sources, tests),
            &indirect,
            &evidence.remove(root.as_str()).unwrap_or_default(),
        ));
        findings.extend(disconnected_modules(
            prepared, graph, &package, sources, &imports,
        ));
    }
    findings.extend(missing.findings(&prepared.sources));
    findings
}

fn private_sources<'a>(
    prepared: &'a PreparedPreview,
    privacy: &'a PackagePrivacy,
) -> BTreeMap<&'a str, Sources<'a>> {
    let mut packages = BTreeMap::<&str, Sources<'_>>::new();
    for file in &prepared.files {
        if !matches!(file.language.as_str(), "javascript" | "typescript") {
            continue;
        }
        if let Some((root, true)) = privacy
            .javascript
            .iter()
            .find(|(root, _)| path_is_below(root, &file.path))
        {
            packages
                .entry(root)
                .or_default()
                .insert(file.path.clone(), &prepared.sources[&file.path]);
        }
    }
    packages
}

fn test_imports<'a>(
    tests: &BTreeMap<String, String>,
    privacy: &'a PackagePrivacy,
    packages: &BTreeMap<&str, Sources<'_>>,
    support: &mut BTreeSet<String>,
    scripts: &BTreeSet<String>,
) -> BTreeMap<&'a str, TestImports> {
    let mut evidence = BTreeMap::<&str, TestImports>::new();
    for (path, source) in tests {
        if !matches!(
            super::source_language(path),
            Some("javascript" | "typescript")
        ) {
            continue;
        }
        let Some((root, true)) = privacy
            .javascript
            .iter()
            .find(|(root, _)| path_is_below(root, path))
        else {
            continue;
        };
        let masked = super::mask_javascript_strings_and_comments_with_interpolations(source);
        let dir = path.rsplit_once('/').map_or(".", |(dir, _)| dir);
        if let Some(imports) = javascript_package_imports(source, &masked, |specifier, _| {
            if let Some(files) = packages.get(root.as_str())
                && let Some(target) = resolve_javascript_import(files, dir, specifier)
                && (test_helper(target)
                    || (scripts.contains(path) && is_tooling_source_path(target)))
            {
                support.insert(target.to_owned());
            }
        }) {
            for import in imports.into_iter().chain(type_references(path, source)) {
                evidence
                    .entry(root)
                    .or_default()
                    .record(package_name(import), path);
            }
        }
    }
    evidence
}

fn test_helper(path: &str) -> bool {
    static HELPER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?:(?:(?:^|[/._-])(?i:test)|Test)[._-]?(?i:utils?|helpers?|support|harness)|[._-]harness)\.[^.]+$",
        )
        .unwrap()
    });
    HELPER.is_match(path)
}

fn support_files(
    prepared: &PreparedPreview,
    graph: &DependencyGraph,
    scripts: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut support = scripts.clone();
    for script in scripts {
        support.extend(
            graph
                .dependencies(script)
                .filter(|path| is_tooling_source_path(path))
                .map(str::to_owned),
        );
    }
    for path in prepared.sources.keys() {
        let file = path.rsplit('/').next().unwrap_or(path);
        if file.contains(".bench.") || file.contains(".benchmark.") {
            support.insert(path.clone());
        }
    }
    support
}

fn retain_support(
    support: &mut BTreeSet<String>,
    prepared: &PreparedPreview,
    graph: &DependencyGraph,
    tests: &BTreeMap<String, String>,
    scripts: &BTreeSet<String>,
) {
    if support.is_empty() {
        return;
    }
    // A runtime import or explicit entry takes precedence over a helper name.
    for path in graph
        .nodes()
        .filter(|path| !tests.contains_key(*path) && !scripts.contains(*path))
    {
        for target in graph.dependencies(path) {
            support.remove(target);
        }
    }
    for entry in &prepared.config.entry_points {
        support.remove(entry);
    }
}

type Imports<'a> = BTreeMap<&'a str, Vec<&'a str>>;

fn imports<'a>(
    manifest: &str,
    text: &str,
    package: &Value,
    sources: &'a Sources<'_>,
    masked: &BTreeMap<&str, String>,
    support: &BTreeSet<String>,
    mut inspect: impl FnMut(&'a str, &str, usize),
) -> (Option<Imports<'a>>, Vec<Finding>) {
    let declarations = super::production::node_declarations(package, text);
    let mut evidence = super::production::Evidence::default();
    let mut imports = Imports::new();
    for (path, source) in sources {
        let Some(code) = masked.get(path.as_str()) else {
            continue;
        };
        let check = !support.contains(path) && super::production::application_path(path, manifest);
        let values = javascript_package_imports(source, code, |specifier, offset| {
            if check {
                inspect(path, specifier, offset);
                evidence.record(manifest, &declarations, package_name(specifier), path);
            }
        });
        if let Some(values) = values {
            imports.insert(path, values);
        }
    }
    (
        (imports.len() == sources.len()).then_some(imports),
        evidence.findings(),
    )
}

// Type directives are evidence of package usage only, never runtime edges.
fn type_references<'a>(path: &str, source: &'a str) -> Vec<&'a str> {
    static REFERENCE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"^///\s*<reference\s+types\s*=\s*(?:"([^"]+)"|'([^']+)')\s*/>\s*$"#)
            .unwrap()
    });
    let mut names = Vec::new();
    if !source.contains("<reference") || super::source_language(path) != Some("typescript") {
        return names;
    }
    let mut end = Some(0);
    super::visit_javascript_comments(source, |range| {
        let Some(start) = end.take() else { return };
        if !source[start..range.start]
            .trim_start_matches('\u{feff}')
            .trim()
            .is_empty()
        {
            return;
        }
        let comment = &source[range.clone()];
        end = Some(range.end);
        if let Some(captures) = REFERENCE.captures(comment)
            && let Some(name) = captures.get(1).or_else(|| captures.get(2))
        {
            names.push(name.as_str());
        }
    });
    names
}

pub(super) fn package_name(specifier: &str) -> &str {
    let mut parts = specifier.match_indices('/');
    if specifier.starts_with('@') {
        parts.next();
    }
    parts.next().map_or(specifier, |(end, _)| &specifier[..end])
}

fn used_packages<'a>(
    imports: &Imports<'a>,
    sources: &Sources<'a>,
    tests: &BTreeMap<String, String>,
) -> BTreeSet<&'a str> {
    imports
        .iter()
        .filter(|(path, _)| !tests.contains_key(**path))
        .flat_map(|(path, names)| {
            names
                .iter()
                .copied()
                .chain(type_references(path, sources[*path]))
        })
        .map(package_name)
        .collect()
}

fn unused_dependencies(
    package: &Value,
    path: &str,
    text: &str,
    used: &BTreeSet<&str>,
    indirect: &BTreeSet<&str>,
    evidence: &TestImports,
) -> Vec<Finding> {
    let Some(dependencies) = package["dependencies"].as_object() else {
        return Vec::new();
    };
    if !dependencies.keys().any(|name| used.contains(name.as_str())) {
        return Vec::new();
    }
    dependencies
        .iter()
        .filter(|(name, _)| !used.contains(name.as_str()) && !indirect.contains(name.as_str()))
        .filter(|(name, version)| dependency_candidate(package, name, version))
        .filter_map(|(name, _)| {
            let line = dependency_line(text, name)?;
            evidence.finding(path, name, name, line)
        })
        .collect()
}

pub(super) fn yaml_configs(dir: &str) -> impl Iterator<Item = String> + '_ {
    [
        "default",
        "production",
        "local",
        "custom-environment-variables",
    ]
    .into_iter()
    .flat_map(move |base| ["yml", "yaml"].map(|ext| format!("{dir}config/{base}.{ext}")))
}

fn config_parser(
    manifest: &str,
    package: &Value,
    manifests: &BTreeMap<String, String>,
) -> Option<&'static str> {
    let dependencies = &package["dependencies"];
    if !registry_version(&dependencies["config"]) {
        return None;
    }
    // node-config tries yaml first and falls back to js-yaml.
    let parser = ["yaml", "js-yaml"]
        .into_iter()
        .find(|name| dependencies.get(name).is_some())?;
    yaml_configs(manifest.strip_suffix("package.json")?)
        .any(|file| manifests.contains_key(&file))
        .then_some(parser)
}

fn configured_plugin(package: &Value, name: &str) -> bool {
    [
        "/prettier/plugins",
        "/babel/plugins",
        "/babel/presets",
        "/postcss/plugins",
    ]
    .iter()
    .filter_map(|path| package.pointer(path).and_then(Value::as_array))
    .flatten()
    .filter_map(|plugin| plugin.as_str().or_else(|| plugin.get(0)?.as_str()))
    .any(|plugin| package_name(plugin) == name)
}

fn registry_version(version: &Value) -> bool {
    version.as_str().is_some_and(|v| {
        v.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '^' | '~' | '*'))
    })
}

fn dependency_candidate(package: &Value, name: &str, version: &Value) -> bool {
    if configured_plugin(package, name) || name.starts_with("@types/") || !registry_version(version)
    {
        return false;
    }
    if [
        "peerDependencies",
        "optionalDependencies",
        "devDependencies",
    ]
    .iter()
    .any(|section| package[section].get(name).is_some())
    {
        return false;
    }
    let binary = name.rsplit('/').next().unwrap_or(name);
    !package["scripts"].as_object().is_some_and(|scripts| {
        scripts
            .values()
            .filter_map(Value::as_str)
            .any(|s| s.contains(binary))
    })
}

pub(super) fn dependency_line(text: &str, name: &str) -> Option<usize> {
    let key = serde_json::to_string(name).ok()?;
    let mut offsets = text
        .match_indices(&key)
        .filter(|(start, _)| text[start + key.len()..].trim_start().starts_with(':'));
    let (offset, _) = offsets.next()?;
    offsets
        .next()
        .is_none()
        .then(|| text[..offset].bytes().filter(|b| *b == b'\n').count() + 1)
}

fn disconnected_modules(
    prepared: &PreparedPreview,
    graph: &DependencyGraph,
    package: &Value,
    sources: &Sources<'_>,
    imports: &Imports<'_>,
) -> Vec<Finding> {
    let roots = prepared
        .config
        .entry_points
        .iter()
        .filter(|path| sources.contains_key(*path))
        .cloned()
        .collect::<BTreeSet<_>>();
    if roots.is_empty()
        || ["main", "module", "exports", "bin", "imports", "browser"]
            .iter()
            .any(|key| package.get(key).is_some())
    {
        return Vec::new();
    }
    if !imports.iter().all(|(path, values)| {
        values
            .iter()
            .all(|specifier| resolved(graph, package, sources, path, specifier))
    }) {
        return Vec::new();
    }
    let directories = roots
        .iter()
        .map(|path| path.rsplit_once('/').map_or("", |(dir, _)| dir))
        .collect::<BTreeSet<_>>();
    let eligible = sources
        .keys()
        .filter(|path| directories.iter().any(|dir| path_is_below(dir, path)))
        .filter(|path| !path.contains(".d.") && !path.contains(".config."))
        .cloned()
        .collect::<Vec<_>>();
    dead_file_findings(graph, &roots, &eligible)
}

fn resolved(
    graph: &DependencyGraph,
    package: &Value,
    sources: &Sources<'_>,
    path: &str,
    specifier: &str,
) -> bool {
    if !specifier.starts_with('.') {
        return specifier.starts_with("node:")
            || [
                "dependencies",
                "devDependencies",
                "peerDependencies",
                "optionalDependencies",
            ]
            .iter()
            .any(|section| package[section].get(package_name(specifier)).is_some());
    }
    let dir = path.rsplit_once('/').map_or(".", |(dir, _)| dir);
    resolve_javascript_import(sources, dir, specifier)
        .is_some_and(|target| graph.dependencies(path).any(|edge| edge == target))
}
