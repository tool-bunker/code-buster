use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;

use crate::discovery::is_builtin_production_path;
use crate::github_actions_rules::{is_github_workflow, verification};
use crate::model::analysis::{PreparedPreview, RepositoryMetadataFile};
use crate::options::PreviewOptions;
use crate::repository_contract_rules;
use crate::repository_defaults::skill_directory;
use crate::repository_policy_rules;

pub(super) fn collect(
    options: &PreviewOptions,
    selected: &PreparedPreview,
    project: &PreparedPreview,
) -> BTreeMap<String, String> {
    let root = Path::new(&project.root);
    let mut auxiliary = collect_auxiliary_files(&project.metadata_files);
    collect_flutter_asset_existence(root, &project.sources, &mut auxiliary);
    auxiliary.extend(repository_contract_rules::manifest_existence_markers(
        root, &auxiliary,
    ));
    auxiliary.extend(repository_policy_rules::codeowners_existence_markers(
        root, &auxiliary,
    ));
    if let Some(base) = selected.changed_base_revision.as_deref() {
        let root = Path::new(&selected.root);
        if let Some(package) = git_file(root, base, "package.json") {
            auxiliary.insert("@base/package.json".to_owned(), package);
        }
        if (options.only.is_empty() || options.only == verification::RULE)
            && selected
                .changed_paths
                .iter()
                .any(|path| is_github_workflow(path))
            && let Some(source) = git_file(root, base, "code-buster.toml")
        {
            auxiliary.insert(verification::BASE_CONFIG.to_owned(), source);
        }
    }
    auxiliary
}

pub(super) fn load_base_sources(
    root: &Path,
    base: Option<&str>,
    changed_paths: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let Some(base) = base else {
        return BTreeMap::new();
    };
    changed_paths
        .iter()
        .map(|path| (path.clone(), git_file(root, base, path).unwrap_or_default()))
        .collect()
}

fn git_file(root: &Path, revision: &str, path: &str) -> Option<String> {
    // A path may be newly added or untracked, so a base blob is optional.
    let output = Command::new("git")
        .args(["-C"])
        .arg(root)
        .args(["show", &format!("{revision}:./{path}")])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

fn collect_auxiliary_files(metadata_files: &[RepositoryMetadataFile]) -> BTreeMap<String, String> {
    metadata_files
        .iter()
        .filter(|file| is_auxiliary_metadata_file(&file.relative))
        .map(|file| (file.relative.clone(), file.source.clone()))
        .collect()
}

fn is_auxiliary_metadata_file(relative: &str) -> bool {
    let path = Path::new(relative);
    if skill_directory(path).is_some() {
        return true;
    }
    let production_parent = path.parent().is_none_or(|parent| {
        parent.as_os_str().is_empty()
            || is_builtin_production_path(&parent.to_string_lossy().replace('\\', "/"))
    });
    let codeowners = matches!(
        relative,
        "CODEOWNERS" | ".github/CODEOWNERS" | "docs/CODEOWNERS"
    );
    if !production_parent && !codeowners {
        return false;
    }
    let name = path.file_name().and_then(|name| name.to_str());
    let named_auxiliary = name.is_some_and(|name| {
        [
            ".java-version",
            ".node-version",
            ".nvmrc",
            ".pre-commit-config.yaml",
            ".pre-commit-config.yml",
            ".python-version",
            "biome.json",
            "biome.jsonc",
            "Cargo.lock",
            "Cargo.toml",
            "analysis_options.yaml",
            "build.gradle",
            "build.gradle.kts",
            "deno.json",
            "deno.jsonc",
            "feature-flags.json",
            "feature_flags.json",
            "l10n.yaml",
            "package.json",
            "pom.xml",
            "pubspec.yaml",
            "pyproject.toml",
            "rust-toolchain.toml",
            "svelte.config.js",
            "svelte.config.mjs",
            "svelte.config.cjs",
            "svelte.config.ts",
            "Makefile",
        ]
        .contains(&name)
            || name == "tsconfig.json"
            || (name.starts_with("tsconfig.") && name.ends_with(".json"))
    });
    codeowners || named_auxiliary || is_ci_auxiliary_path(path)
}

fn is_ci_auxiliary_path(relative: &Path) -> bool {
    let file_name = relative.file_name().and_then(|name| name.to_str());
    let root_ci = relative.components().count() == 1
        && file_name.is_some_and(|name| {
            matches!(
                name,
                ".build.yml" | ".gitlab-ci.yml" | "azure-pipelines.yml" | "Jenkinsfile"
            )
        });
    let yaml_manifest = matches!(
        relative.parent(),
        Some(parent) if parent == Path::new(".github/workflows") || parent == Path::new(".builds")
    ) && relative
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| matches!(extension, "yml" | "yaml"));
    root_ci || yaml_manifest
}

fn collect_flutter_asset_existence(
    root: &Path,
    sources: &BTreeMap<String, String>,
    auxiliary: &mut BTreeMap<String, String>,
) {
    for source in sources.values() {
        for capture in FLUTTER_ASSET_REFERENCE.captures_iter(source) {
            let Some(asset) = capture.get(1).map(|value| value.as_str()) else {
                continue;
            };
            auxiliary
                .entry(format!("@exists/{asset}"))
                .or_insert_with(|| root.join(asset).is_file().to_string());
        }
    }
}

static FLUTTER_ASSET_REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:Image\.asset|AssetImage)\s*\(\s*["'](assets/[^"']+)["']"#).unwrap()
});

#[cfg(test)]
mod tests;
