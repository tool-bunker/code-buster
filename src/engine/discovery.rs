use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use rayon::prelude::*;
use regex::Regex;

use crate::config::{Config, absolute_root};
use crate::languages::{self, Language};
use crate::model::analysis::{
    AnalysisProfile, ChangedLineRange, GeneratedProvenance, PreparedPreview, ProcessingDiagnostic,
    SourceFile,
};
use crate::options::PreviewOptions;
use crate::repository_defaults::{
    RepositoryDefaults, RepositoryDirectoryCache, RepositoryDirectoryEntry, RepositoryInspection,
};

mod git_scope;
pub(crate) use git_scope::deleted_workflows;

mod test_data;

pub fn prepare(options: &PreviewOptions) -> Result<PreparedPreview, String> {
    prepare_with_scope(options, true)
}

pub(crate) fn prepare_full(options: &PreviewOptions) -> Result<PreparedPreview, String> {
    prepare_with_scope(options, false)
}

fn complete_reference_scope(config: &Config) -> bool {
    config.ignore_patterns.is_empty()
        && config.includes.is_empty()
        && config.excludes.is_empty()
        && config.changed_base.is_none()
}

fn auto_language_requested(config: &Config) -> bool {
    (config.languages.is_empty() && config.language == "auto")
        || config
            .languages
            .iter()
            .any(|language| language.eq_ignore_ascii_case("auto"))
}

fn apply_repository_defaults(config: &mut Config, defaults: RepositoryDefaults) {
    config.frameworks = defaults.frameworks;
    if !config.include_all {
        config.ignore_patterns.extend(defaults.ignores);
    }
    if !config.include_all && !config.include_tests {
        config
            .ignore_patterns
            .extend(config.classification_test.iter().cloned());
    }
    config
        .ignore_patterns
        .extend(config.classification_generated.iter().cloned());
}

fn prepare_with_scope(
    options: &PreviewOptions,
    use_git_scope: bool,
) -> Result<PreparedPreview, String> {
    let root = absolute_root(&options.root)?;
    let mut config = Config::load(root.clone(), options)?;
    super::execution_plan::validate_selection(options, &config)?;
    if !use_git_scope {
        config.changed_base = None;
    }
    let (changed_base_revision, changed, changed_line_ranges) = match &config.changed_base {
        Some(base) => {
            let scope = git_scope::read(&root, base)?;
            (Some(scope.revision), scope.paths, scope.line_ranges)
        }
        None => (None, BTreeSet::new(), BTreeMap::new()),
    };
    let complete_reference_scope = complete_reference_scope(&config);
    let RepositoryInspection {
        defaults,
        metadata_files,
        directories,
    } = RepositoryDefaults::inspect(
        &root,
        config.include_all || config.include_tests,
        config.include_all || config.include_examples,
        config.include_all || config.include_vendored,
    );
    apply_repository_defaults(&mut config, defaults);
    let auto_requested = auto_language_requested(&config);
    let selected = languages::select(&config.language, &config.languages)?;
    let policy = RepositoryPolicy::infer(&root);
    let mut discovery = Discovery::new(config, selected, policy, changed, directories)?;
    discovery.walk_root()?;
    if auto_requested && complete_reference_scope {
        test_data::classify(&mut discovery)?;
    }
    discovery
        .files
        .sort_by(|left, right| left.path.cmp(&right.path));
    discovery
        .excluded_source_files
        .sort_by(|left, right| left.path.cmp(&right.path));
    discovery
        .generated_provenance
        .sort_by(|left, right| left.path.cmp(&right.path));
    if auto_requested {
        let detected = detected_languages(&root, &discovery.files);
        if let Some(language) = detected.first() {
            discovery.config.language = language.clone();
            discovery.config.languages = detected;
        }
    }

    let sources = discovery.sources;
    let diagnostics = discovery.diagnostics;
    let language_versions = languages::detect_versions(&metadata_files);
    let root = root
        .to_str()
        .ok_or_else(|| "analysis root must be valid UTF-8".to_owned())?
        .to_owned();
    Ok(PreparedPreview {
        root,
        config: discovery.config,
        files: discovery.files,
        excluded_source_files: discovery.excluded_source_files,
        sources,
        inferred_test_files: discovery.inferred_test_files,
        coverage: discovery.coverage,
        language_versions,
        generated_provenance: discovery.generated_provenance,
        changed_line_ranges,
        changed_paths: discovery.changed,
        changed_base_revision,
        diagnostics,
        metrics_cache_path: None,
        graph_cache_hit: false,
        findings_cache_hit: false,
        duration_milliseconds: 0,
        stage_durations_milliseconds: BTreeMap::new(),
        rule_family_durations_milliseconds: BTreeMap::new(),
        analysis_profile: AnalysisProfile::default(),
        metadata_files,
    })
}

fn detected_languages(root: &Path, files: &[SourceFile]) -> Vec<String> {
    let mut counts = BTreeMap::<&str, usize>::new();
    for file in files {
        *counts.entry(file.language.as_str()).or_default() += 1;
    }
    let manifests = manifest_languages(root);
    let one_language_only = counts.len() == 1;
    languages::LANGUAGES
        .iter()
        .filter(|language| {
            counts.get(language.id).copied().unwrap_or_default() >= 2
                || manifests.contains(language.id)
                || (one_language_only && counts.get(language.id).copied().unwrap_or_default() > 0)
        })
        .map(|language| language.id.to_owned())
        .collect()
}

fn manifest_languages(root: &Path) -> BTreeSet<&'static str> {
    let mut manifests = BTreeSet::new();
    for (manifest, language) in [
        ("pubspec.yaml", "dart"),
        ("Cargo.toml", "rust"),
        ("package.json", "javascript"),
        ("deno.json", "javascript"),
        ("deno.jsonc", "javascript"),
    ] {
        if root.join(manifest).is_file() {
            manifests.insert(language);
        }
    }
    if let Ok(entries) = fs::read_dir(root) {
        for name in entries
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|file_type| file_type.is_file()))
            .map(|entry| entry.file_name().to_string_lossy().to_ascii_lowercase())
        {
            if name.ends_with(".csproj") {
                manifests.insert("csharp");
            }
            if name.ends_with(".nimble") {
                manifests.insert("nim");
            }
        }
    }
    manifests
}

enum EntryKind {
    Directory,
    File,
    Other,
}

struct DiscoveryEntry {
    kind: EntryKind,
    path: PathBuf,
    relative: String,
    name: String,
}

enum DirectoryAction {
    Skip,
    Count(&'static str),
    Traverse,
}

struct Discovery {
    config: Config,
    selected: Vec<Language>,
    extensions: languages::ExtensionIndex,
    policy: RepositoryPolicy,
    changed: BTreeSet<String>,
    directories: RepositoryDirectoryCache,
    ignores: Vec<PathPattern>,
    includes: Vec<PathPattern>,
    excludes: Vec<PathPattern>,
    production: Vec<PathPattern>,
    classified_test: Vec<PathPattern>,
    classified_generated: Vec<PathPattern>,
    files: Vec<SourceFile>,
    excluded_source_files: Vec<SourceFile>,
    sources: BTreeMap<String, String>,
    inferred_test_files: BTreeSet<String>,
    coverage: BTreeMap<String, usize>,
    generated_provenance: Vec<GeneratedProvenance>,
    diagnostics: Vec<ProcessingDiagnostic>,
}

impl Discovery {
    fn new(
        config: Config,
        selected: Vec<Language>,
        policy: RepositoryPolicy,
        changed: BTreeSet<String>,
        directories: RepositoryDirectoryCache,
    ) -> Result<Self, String> {
        Ok(Self {
            ignores: compile_patterns(&config.ignore_patterns)?,
            includes: compile_patterns(&config.includes)?,
            excludes: compile_patterns(&config.excludes)?,
            production: compile_patterns(&config.classification_production)?,
            classified_test: compile_patterns(&config.classification_test)?,
            classified_generated: compile_patterns(&config.classification_generated)?,
            config,
            extensions: languages::ExtensionIndex::new(&selected),
            selected,
            policy,
            changed,
            directories,
            files: Vec::new(),
            excluded_source_files: Vec::new(),
            sources: BTreeMap::new(),
            inferred_test_files: BTreeSet::new(),
            coverage: BTreeMap::new(),
            generated_provenance: Vec::new(),
            diagnostics: Vec::new(),
        })
    }

    fn walk_root(&mut self) -> Result<(), String> {
        let root = self.config.root.clone();
        let mut git_rules = Vec::new();
        self.scan_directory(&root, &mut git_rules)
    }

    fn scan_directory(
        &mut self,
        directory: &Path,
        git_rules: &mut Vec<GitIgnoreRule>,
    ) -> Result<(), String> {
        let inherited_rules = git_rules.len();
        let ignore_file = directory.join(".gitignore");
        if ignore_file.is_file() {
            self.read_gitignore(&ignore_file, git_rules)?;
        }

        let entries = self.directory_entries(directory)?;
        for entry in entries {
            self.process_entry(entry, git_rules)?;
        }
        git_rules.truncate(inherited_rules);
        Ok(())
    }

    fn directory_entries(&mut self, directory: &Path) -> Result<Vec<DiscoveryEntry>, String> {
        if let Some(entries) = self.directories.remove(directory) {
            return entries
                .into_iter()
                .map(|entry| self.cached_entry(entry))
                .collect();
        }

        let entries = fs::read_dir(directory)
            .map_err(|error| format!("failed to read {}: {error}", directory.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("failed to read {}: {error}", directory.display()))?;
        let mut entries = entries
            .into_iter()
            .map(|entry| (entry.path(), entry))
            .collect::<Vec<_>>();
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        entries
            .into_iter()
            .filter_map(|(path, entry)| self.classify_entry(path, entry).transpose())
            .collect()
    }

    fn cached_entry(&self, entry: RepositoryDirectoryEntry) -> Result<DiscoveryEntry, String> {
        Ok(DiscoveryEntry {
            kind: if entry.is_directory {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            relative: relative_path(&self.config.root, &entry.path)?,
            path: entry.path,
            name: entry.name,
        })
    }

    fn classify_entry(
        &self,
        path: PathBuf,
        entry: fs::DirEntry,
    ) -> Result<Option<DiscoveryEntry>, String> {
        let file_type = entry
            .file_type()
            .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;
        if file_type.is_symlink() {
            return Ok(None);
        }

        let name = entry.file_name().to_string_lossy().into_owned();
        let relative = relative_path(&self.config.root, &path)?;
        let kind = if file_type.is_dir() {
            EntryKind::Directory
        } else if file_type.is_file() {
            EntryKind::File
        } else {
            EntryKind::Other
        };
        Ok(Some(DiscoveryEntry {
            kind,
            path,
            relative,
            name,
        }))
    }

    fn process_entry(
        &mut self,
        entry: DiscoveryEntry,
        git_rules: &mut Vec<GitIgnoreRule>,
    ) -> Result<(), String> {
        match entry.kind {
            EntryKind::Directory => {
                self.process_directory(&entry.path, &entry.name, &entry.relative, git_rules)
            }
            EntryKind::File => self.consider_file(&entry.path, &entry.relative, git_rules),
            EntryKind::Other => Ok(()),
        }
    }

    fn process_directory(
        &mut self,
        path: &Path,
        name: &str,
        relative: &str,
        git_rules: &mut Vec<GitIgnoreRule>,
    ) -> Result<(), String> {
        match self.directory_action(name, relative, git_rules) {
            DirectoryAction::Skip => Ok(()),
            DirectoryAction::Count(reason) => self.count_excluded_directory(path, reason),
            DirectoryAction::Traverse => self.scan_directory(path, git_rules),
        }
    }

    fn directory_action(
        &self,
        name: &str,
        relative: &str,
        git_rules: &[GitIgnoreRule],
    ) -> DirectoryAction {
        if is_default_ignored_directory(name, relative) || name.starts_with('.') {
            return DirectoryAction::Skip;
        }
        if name.to_ascii_lowercase().ends_with(".framework") {
            return DirectoryAction::Count("generated");
        }
        let role = classify_file_role(relative, &self.policy);
        if self.production.is_empty()
            && excludes_source_role(
                role,
                self.config.include_all,
                self.config.include_tests,
                self.config.include_examples,
                self.config.include_vendored,
            )
        {
            return DirectoryAction::Count(coverage_reason(role));
        }
        if self.production.is_empty()
            && matches_prefixes(&relative_with_slash(relative), &self.ignores)
        {
            return DirectoryAction::Count(coverage_reason(role));
        }
        if is_git_ignored(&relative_with_slash(relative), true, git_rules) {
            return DirectoryAction::Count("policy_ignored");
        }
        DirectoryAction::Traverse
    }

    fn consider_file(
        &mut self,
        path: &Path,
        relative: &str,
        git_rules: &[GitIgnoreRule],
    ) -> Result<(), String> {
        let forced_production = matches_any(relative, &self.production);
        let forced_generated = matches_any(relative, &self.classified_generated);
        let extension = extension(path);
        let Some(language) = self.language_for_path(path, extension) else {
            self.record_unrecognized_extension(extension);
            return Ok(());
        };

        let exclusion_reason = (!forced_production)
            .then(|| self.exclusion_reason(path, relative, git_rules))
            .flatten();
        let unchanged = self.config.changed_base.is_some() && !self.changed.contains(relative);
        if forced_generated || exclusion_reason.is_some() || unchanged {
            let generated = GeneratedEvidence::detect(path, relative, extension)?;
            if self.should_exclude_generated(
                relative,
                git_rules,
                forced_production,
                forced_generated,
                generated,
            ) {
                self.record_generated(relative, forced_generated, generated);
            } else if let Some(reason) = exclusion_reason {
                self.record(reason);
                self.record_excluded_source(relative, language.id, reason);
            } else {
                self.record("unchanged");
            }
            return Ok(());
        }

        let bytes = fs::read(path)
            .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        if self.should_exclude_bundled_vendor(relative, forced_production, &bytes) {
            self.record("vendored");
            return Ok(());
        }
        let generated = GeneratedEvidence::from_bytes(relative, extension, &bytes);
        if self.should_exclude_generated(relative, git_rules, forced_production, false, generated) {
            self.record_generated(relative, false, generated);
            return Ok(());
        }
        let source = decode_source(bytes, relative, &mut self.coverage, &mut self.diagnostics);
        self.record("selected");
        self.files.push(SourceFile {
            path: relative.to_owned(),
            language: language.id.to_owned(),
        });
        self.sources.insert(relative.to_owned(), source);
        Ok(())
    }

    fn language_for_path(&self, path: &Path, extension: &str) -> Option<Language> {
        let shebang_language = extension
            .is_empty()
            .then(|| language_from_shebang(path, &self.selected))
            .flatten();
        shebang_language.or_else(|| self.extensions.get(extension))
    }

    fn record_unrecognized_extension(&mut self, extension: &str) {
        if looks_like_unsupported_source(extension) {
            self.record("unsupported");
        } else if looks_binary(extension) {
            self.record("binary");
        }
    }

    fn should_exclude_bundled_vendor(
        &self,
        relative: &str,
        forced_production: bool,
        bytes: &[u8],
    ) -> bool {
        !forced_production
            && excludes_source_role(
                SourceRole::Vendored,
                self.config.include_all,
                self.config.include_tests,
                self.config.include_examples,
                self.config.include_vendored,
            )
            && (has_bundled_vendor_header(bytes)
                || has_bundled_typescript_library_header(relative, bytes))
    }

    fn should_exclude_generated(
        &self,
        relative: &str,
        git_rules: &[GitIgnoreRule],
        forced_production: bool,
        forced_generated: bool,
        generated: GeneratedEvidence,
    ) -> bool {
        forced_generated
            || (!forced_production
                && generated.any()
                && !is_explicitly_git_included(relative, git_rules))
    }

    fn record_generated(
        &mut self,
        relative: &str,
        forced_generated: bool,
        generated: GeneratedEvidence,
    ) {
        self.record("generated");
        self.generated_provenance.push(GeneratedProvenance {
            path: relative.to_owned(),
            reason: generated.reason(forced_generated).to_owned(),
            source: if forced_generated {
                "code-buster.toml"
            } else {
                "built-in generated policy"
            }
            .to_owned(),
        });
    }

    fn exclusion_reason(
        &self,
        path: &Path,
        relative: &str,
        git_rules: &[GitIgnoreRule],
    ) -> Option<&'static str> {
        if is_git_ignored(relative, false, git_rules) {
            return Some("git_ignored");
        }
        let mut role = if matches_any(relative, &self.classified_test) {
            SourceRole::Test
        } else {
            classify_file_role(relative, &self.policy)
        };
        if role == SourceRole::Production && is_rust_ui_fixture(path, relative) {
            role = SourceRole::Test;
        }
        let ignored_by_role = excludes_source_role(
            role,
            self.config.include_all,
            self.config.include_tests,
            self.config.include_examples,
            self.config.include_vendored,
        );
        let ignored_by_policy = ignored_by_role
            || matches_prefixes(relative, &self.ignores)
            || matches_prefixes(relative, &self.excludes)
            || (!self.includes.is_empty() && !matches_prefixes(relative, &self.includes));
        ignored_by_policy.then(|| coverage_reason(role))
    }

    fn count_excluded_directory(&mut self, directory: &Path, reason: &str) -> Result<(), String> {
        let mut pending = VecDeque::from([directory.to_owned()]);
        // Small or narrow trees need no worker pool. Only excluded directories
        // have a fixed classification independent of their parent's ignore rules.
        while pending.len() < 16 {
            let Some(path) = pending.pop_front() else {
                return Ok(());
            };
            let mut excluded = self.read_excluded_directory(&path, reason)?;
            pending.extend(excluded.directories.drain(..));
            self.record_excluded_directory(excluded, reason);
        }

        // A wide directory must not hold up the next batch of unrelated reads.
        let queue = Mutex::new(pending);
        let workers = rayon::current_num_threads().min(8);
        let results = (0..workers)
            .into_par_iter()
            .map(|_| self.drain_excluded_directories(&queue, reason))
            .collect::<Result<Vec<_>, _>>()?;
        // Completion order must not decide which unreadable path is reported.
        if let Some((_, error)) = results
            .iter()
            .filter_map(|result| result.error.as_ref())
            .min()
        {
            return Err(error.clone());
        }
        for result in results {
            self.record_excluded_directory(result, reason);
        }
        Ok(())
    }

    fn drain_excluded_directories(
        &self,
        queue: &Mutex<VecDeque<PathBuf>>,
        reason: &str,
    ) -> Result<ExcludedDirectory, String> {
        let lock = || {
            queue
                .lock()
                .map_err(|_| "excluded directory queue lock failed".to_owned())
        };
        let mut result = ExcludedDirectory::default();
        loop {
            let Some(path) = lock()?.pop_front() else {
                return Ok(result);
            };
            match self.read_excluded_directory(&path, reason) {
                Ok(excluded) => {
                    if !excluded.directories.is_empty() {
                        lock()?.extend(excluded.directories);
                    }
                    result.count += excluded.count;
                    result.files.extend(excluded.files);
                }
                Err(error) => {
                    if result.error.as_ref().is_none_or(|(first, _)| path < *first) {
                        result.error = Some((path, error));
                    }
                }
            }
        }
    }

    fn record_excluded_directory(&mut self, excluded: ExcludedDirectory, reason: &str) {
        if excluded.count > 0 {
            *self.coverage.entry(reason.to_owned()).or_default() += excluded.count;
        }
        if reason == "generated" {
            self.generated_provenance
                .extend(excluded.files.into_iter().map(|file| GeneratedProvenance {
                    path: file.path,
                    reason: "inside generated output directory".to_owned(),
                    source: "built-in generated policy".to_owned(),
                }));
        } else {
            self.excluded_source_files.extend(excluded.files);
        }
    }

    fn read_excluded_directory(
        &self,
        directory: &Path,
        reason: &str,
    ) -> Result<ExcludedDirectory, String> {
        let mut result = ExcludedDirectory::default();
        if let Some(entries) = self.directories.get(directory) {
            for entry in entries {
                if entry.is_directory {
                    result.directories.push(entry.path.clone());
                } else if let Some(language) = self.extensions.get(extension(&entry.path)) {
                    result.record(&self.config.root, &entry.path, language, reason)?;
                }
            }
            return Ok(result);
        }

        let entries = fs::read_dir(directory)
            .map_err(|error| format!("failed to read {}: {error}", directory.display()))?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!(
                    "failed to read entry under {}: {error}",
                    directory.display()
                )
            })?;
            let kind = entry.file_type().map_err(|error| {
                format!("failed to inspect {}: {error}", entry.path().display())
            })?;
            if kind.is_dir() {
                result.directories.push(entry.path());
            } else if kind.is_file()
                && let Some(language) = self
                    .extensions
                    .get(extension(Path::new(&entry.file_name())))
            {
                result.record(&self.config.root, &entry.path(), language, reason)?;
            }
        }
        Ok(result)
    }

    fn record_excluded_source(&mut self, path: &str, language: &str, reason: &str) {
        if matches!(reason, "test" | "example") {
            self.excluded_source_files.push(SourceFile {
                path: path.to_owned(),
                language: language.to_owned(),
            });
        }
    }

    fn read_gitignore(&self, file: &Path, rules: &mut Vec<GitIgnoreRule>) -> Result<(), String> {
        let source = fs::read_to_string(file)
            .map_err(|error| format!("failed to read {}: {error}", file.display()))?;
        let parent = file
            .parent()
            .ok_or_else(|| format!("gitignore path has no parent: {}", file.display()))?;
        let base = relative_path(&self.config.root, parent)?;
        for raw_line in source.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let negated = line.starts_with('!');
            let without_negation = line.strip_prefix('!').unwrap_or(line);
            let anchored = without_negation.starts_with('/');
            let directory_only = without_negation.ends_with('/');
            let pattern = without_negation.trim_matches('/').to_owned();
            rules.push(GitIgnoreRule {
                base: if base == "." {
                    String::new()
                } else {
                    base.clone()
                },
                matcher: compile_glob(&pattern)?,
                pattern,
                negated,
                directory_only,
                anchored,
            });
        }
        Ok(())
    }

    fn record(&mut self, reason: &str) {
        *self.coverage.entry(reason.to_owned()).or_default() += 1;
    }
}

#[derive(Default)]
struct ExcludedDirectory {
    error: Option<(PathBuf, String)>,
    directories: Vec<PathBuf>,
    files: Vec<SourceFile>,
    count: usize,
}

impl ExcludedDirectory {
    fn record(
        &mut self,
        root: &Path,
        path: &Path,
        language: Language,
        reason: &str,
    ) -> Result<(), String> {
        let path = relative_path(root, path)?;
        self.count += 1;
        if matches!(reason, "test" | "example" | "generated") {
            self.files.push(SourceFile {
                path,
                language: language.id.to_owned(),
            });
        }
        Ok(())
    }
}

fn classify_file_role(relative: &str, policy: &RepositoryPolicy) -> SourceRole {
    let role = classify_path(relative, policy);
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

fn has_bundled_vendor_header(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(1024)];
    std::str::from_utf8(prefix).is_ok_and(|header| {
        header.contains("Highlight.js v")
            && header.contains("Josh Goebel")
            && header.contains("License:")
    })
}

fn has_bundled_typescript_library_header(relative: &str, bytes: &[u8]) -> bool {
    let name = relative.rsplit(['/', '\\']).next().unwrap_or(relative);
    if !TYPESCRIPT_STANDARD_LIBRARY.is_match(name) {
        return false;
    }
    let prefix = &bytes[..bytes.len().min(1024)];
    std::str::from_utf8(prefix).is_ok_and(|header| {
        header.starts_with("/*!")
            && header.contains("Copyright (c) Microsoft Corporation. All rights reserved.")
            && header.contains("Licensed under the Apache License, Version 2.0")
    })
}

fn excludes_source_role(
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

#[derive(Clone, Copy)]
struct GeneratedEvidence {
    by_name: bool,
    by_header: bool,
    by_minification: bool,
}

impl GeneratedEvidence {
    fn detect(path: &Path, relative: &str, extension: &str) -> Result<Self, String> {
        Ok(Self {
            by_name: is_generated_by_name(relative),
            by_header: has_generated_header(path)?,
            by_minification: is_minified_bundle(path, extension)?,
        })
    }

    fn from_bytes(relative: &str, extension: &str, bytes: &[u8]) -> Self {
        Self {
            by_name: is_generated_by_name(relative),
            by_header: has_generated_header_bytes(bytes),
            by_minification: is_minified_bundle_bytes(bytes, extension),
        }
    }

    fn any(self) -> bool {
        self.by_name || self.by_header || self.by_minification
    }

    fn reason(self, forced: bool) -> &'static str {
        if forced {
            "matched classification.generated override"
        } else if self.by_name {
            "matched generated filename convention"
        } else if self.by_header {
            "matched generated source header"
        } else {
            "matched minified bundle content"
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SourceRole {
    Production,
    Test,
    Example,
    Vendored,
    Generated,
}

pub struct TargetClassification {
    pub classification: &'static str,
    pub source: &'static str,
    pub matched: Option<String>,
}

pub fn classify_target(
    root: &Path,
    relative: &str,
    config: &Config,
) -> Result<TargetClassification, String> {
    if let Some(classification) = configured_target_classification(relative, config)? {
        return Ok(classification);
    }
    let mut role = classify_path(relative, &RepositoryPolicy::infer(root));
    if role == SourceRole::Production
        && relative.ends_with(".rs")
        && relative.split('/').any(|segment| segment == "ui")
        && is_rust_ui_fixture(&root.join(relative), relative)
    {
        role = SourceRole::Test;
    }
    let classification = match role {
        SourceRole::Production => "production",
        SourceRole::Test => "test",
        SourceRole::Example => "example",
        SourceRole::Vendored => "vendored",
        SourceRole::Generated => "generated",
    };
    Ok(TargetClassification {
        classification,
        source: "built-in language/framework defaults",
        matched: None,
    })
}

fn configured_target_classification(
    relative: &str,
    config: &Config,
) -> Result<Option<TargetClassification>, String> {
    let overrides = [
        ("production", &config.classification_production),
        ("test", &config.classification_test),
        ("generated", &config.classification_generated),
    ];
    for (classification, patterns) in overrides.into_iter().rev() {
        let compiled = compile_patterns(patterns)?;
        if let Some(pattern) = compiled
            .iter()
            .find(|pattern| pattern.matcher.is_match(relative))
        {
            return Ok(Some(TargetClassification {
                classification,
                source: "code-buster.toml",
                matched: Some(pattern.normalized.clone()),
            }));
        }
    }
    Ok(None)
}

fn coverage_reason(role: SourceRole) -> &'static str {
    match role {
        SourceRole::Test => "test",
        SourceRole::Example => "example",
        SourceRole::Vendored => "vendored",
        SourceRole::Generated => "generated",
        SourceRole::Production => "policy_ignored",
    }
}

#[derive(Default)]
struct RepositoryPolicy {
    bundled_toolchain: bool,
    postgresql: bool,
}

impl RepositoryPolicy {
    fn infer(root: &Path) -> Self {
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

fn is_example_path(segments: &[&str]) -> bool {
    segments.first() == Some(&"templates")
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
            "playground",
            "playgrounds",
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

#[derive(Debug)]
struct PathPattern {
    normalized: String,
    wildcard: bool,
    matcher: Regex,
}

fn compile_patterns(patterns: &[String]) -> Result<Vec<PathPattern>, String> {
    patterns
        .iter()
        .filter_map(|raw| {
            let normalized = raw.trim().replace('\\', "/").trim_matches('/').to_owned();
            (!normalized.is_empty()).then_some(normalized)
        })
        .map(|normalized| {
            Ok(PathPattern {
                wildcard: normalized.contains('*'),
                matcher: compile_glob(&normalized)?,
                normalized,
            })
        })
        .collect()
}

fn matches_any(relative: &str, patterns: &[PathPattern]) -> bool {
    patterns
        .iter()
        .any(|pattern| pattern.matcher.is_match(relative))
}

fn matches_prefixes(relative: &str, patterns: &[PathPattern]) -> bool {
    let normalized = normalize_path(relative);
    patterns.iter().any(|pattern| {
        if pattern.wildcard {
            pattern.matcher.is_match(&normalized)
        } else {
            normalized.starts_with(&pattern.normalized)
                || normalized.contains(&format!("/{}", pattern.normalized))
        }
    })
}

fn compile_glob(pattern: &str) -> Result<Regex, String> {
    let mut expression = String::from("^");
    let characters = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    while index < characters.len() {
        if characters[index] == '*' {
            if characters.get(index + 1) == Some(&'*') {
                if characters.get(index + 2) == Some(&'/') {
                    expression.push_str("(?:.*/)?");
                    index += 3;
                    continue;
                }
                expression.push_str(".*");
                index += 2;
                continue;
            }
            expression.push_str("[^/]*");
        } else {
            expression.push_str(&regex::escape(&characters[index].to_string()));
        }
        index += 1;
    }
    expression.push('$');
    Regex::new(&expression).map_err(|error| format!("invalid path pattern `{pattern}`: {error}"))
}

struct GitIgnoreRule {
    base: String,
    pattern: String,
    matcher: Regex,
    negated: bool,
    directory_only: bool,
    anchored: bool,
}

fn is_git_ignored(relative: &str, is_directory: bool, rules: &[GitIgnoreRule]) -> bool {
    let normalized = normalize_path(relative);
    let normalized = normalized.trim_end_matches('/');
    applicable_git_ignore_rules(normalized, rules).fold(false, |ignored, (rule, local)| {
        evaluate_git_ignore_rule(rule, local, is_directory).unwrap_or(ignored)
    })
}

fn applicable_git_ignore_rules<'path, 'rules>(
    relative: &'path str,
    rules: &'rules [GitIgnoreRule],
) -> impl Iterator<Item = (&'rules GitIgnoreRule, &'path str)> {
    rules.iter().filter_map(move |rule| {
        path_relative_to_gitignore(relative, &rule.base).map(|local| (rule, local))
    })
}

fn path_relative_to_gitignore<'a>(relative: &'a str, base: &str) -> Option<&'a str> {
    if base.is_empty() {
        return Some(relative);
    }
    if relative == base {
        return Some("");
    }
    relative.strip_prefix(base)?.strip_prefix('/')
}

fn evaluate_git_ignore_rule(rule: &GitIgnoreRule, local: &str, is_directory: bool) -> Option<bool> {
    git_ignore_rule_matches(rule, local, is_directory).then_some(!rule.negated)
}

fn git_ignore_rule_matches(rule: &GitIgnoreRule, local: &str, is_directory: bool) -> bool {
    let wildcard = rule.pattern.contains('*');
    let matches = git_ignore_pattern_matches(rule, local, wildcard)
        || (!rule.anchored
            && local
                .split('/')
                .any(|segment| git_ignore_pattern_matches(rule, segment, wildcard)));
    matches && (!rule.directory_only || is_directory || path_is_below_pattern(local, &rule.pattern))
}

fn git_ignore_pattern_matches(rule: &GitIgnoreRule, candidate: &str, wildcard: bool) -> bool {
    if wildcard {
        rule.matcher.is_match(candidate)
    } else {
        candidate == rule.pattern || path_is_below_pattern(candidate, &rule.pattern)
    }
}

fn path_is_below_pattern(path: &str, pattern: &str) -> bool {
    path.strip_prefix(pattern)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

fn is_explicitly_git_included(relative: &str, rules: &[GitIgnoreRule]) -> bool {
    let normalized = normalize_path(relative);
    rules.iter().rev().any(|rule| {
        if !rule.negated
            || (!rule.base.is_empty()
                && normalized != rule.base
                && !normalized.starts_with(&format!("{}/", rule.base)))
        {
            return false;
        }
        let local = if rule.base.is_empty() {
            normalized.as_ref()
        } else if normalized == rule.base {
            ""
        } else {
            &normalized[rule.base.len() + 1..]
        };
        rule.matcher.is_match(local)
            || local
                .split('/')
                .any(|segment| rule.matcher.is_match(segment))
    })
}

fn decode_source(
    mut bytes: Vec<u8>,
    relative: &str,
    coverage: &mut BTreeMap<String, usize>,
    diagnostics: &mut Vec<ProcessingDiagnostic>,
) -> String {
    if bytes.starts_with(&[0xff, 0xfe]) {
        return decode_utf16(&bytes, true);
    }
    if bytes.starts_with(&[0xfe, 0xff]) {
        return decode_utf16(&bytes, false);
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        bytes.drain(..3);
    }
    match String::from_utf8(bytes) {
        Ok(source) => source,
        Err(error) => {
            *coverage.entry("malformed_encoding".to_owned()).or_default() += 1;
            diagnostics.push(ProcessingDiagnostic {
                code: "malformed-utf8",
                severity: "warning",
                stage: "source-decoding",
                message: "Invalid UTF-8 bytes were replaced during source decoding.".to_owned(),
                path: relative.to_owned(),
            });
            String::from_utf8_lossy(&error.into_bytes()).into_owned()
        }
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
    let (pairs, _) = bytes[2..].as_chunks::<2>();
    let code_units = pairs
        .iter()
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes(*pair)
            } else {
                u16::from_be_bytes(*pair)
            }
        })
        .collect::<Vec<_>>();
    String::from_utf16_lossy(&code_units)
}

fn relative_path(root: &Path, path: &Path) -> Result<String, String> {
    path.strip_prefix(root)
        .map_err(|error| format!("failed to relativize {}: {error}", path.display()))?
        .to_str()
        .map(|value| {
            let normalized = if cfg!(windows) {
                value.replace('\\', "/")
            } else {
                value.to_owned()
            };
            if normalized.is_empty() {
                ".".to_owned()
            } else {
                normalized
            }
        })
        .ok_or_else(|| format!("path must be valid UTF-8: {}", path.display()))
}

fn normalize_path(path: &str) -> Cow<'_, str> {
    if path.contains('\\') {
        Cow::Owned(path.replace('\\', "/"))
    } else {
        Cow::Borrowed(path)
    }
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

fn extension(path: &Path) -> &str {
    path.extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
}

fn relative_with_slash(relative: &str) -> String {
    format!("{relative}/")
}

fn is_default_ignored_directory(name: &str, relative: &str) -> bool {
    let ignored = [
        ".git",
        ".svn",
        "node_modules",
        "obj",
        "dist",
        "build",
        ".idea",
        ".vscode",
    ];
    ignored.contains(&name) && !(name == "build" && is_source_build_directory(relative))
}

fn is_source_build_directory(relative: &str) -> bool {
    let segments = relative
        .replace('\\', "/")
        .to_ascii_lowercase()
        .split('/')
        .map(str::to_owned)
        .collect::<Vec<_>>();
    segments.last().is_some_and(|value| value == "build")
        && segments
            .get(segments.len().saturating_sub(2))
            .is_some_and(|value| ["command", "commands", "cmd", "cmds"].contains(&value.as_str()))
}
fn looks_binary(extension: &str) -> bool {
    extension_matches(
        extension,
        &[
            "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "pdf", "zip", "gz", "tar", "jar",
            "dll", "so", "dylib", "exe", "wasm",
        ],
    )
}

fn looks_like_unsupported_source(extension: &str) -> bool {
    extension_matches(
        extension,
        &[
            "go", "kt", "kts", "swift", "rs", "php", "rb", "scala", "ex", "exs", "fs", "fsx", "vb",
            "r", "jl", "zig", "m", "mm",
        ],
    )
}

fn extension_matches(extension: &str, candidates: &[&str]) -> bool {
    candidates
        .iter()
        .any(|candidate| extension.eq_ignore_ascii_case(candidate))
}

fn language_from_shebang(path: &Path, selected: &[Language]) -> Option<Language> {
    let interpreter = shebang_interpreter(path)?;
    selected.iter().copied().find(|language| match language.id {
        "lua" => LUA_COMMAND_REGEX.is_match(&interpreter),
        "shell" => crate::languages::shell::is_shell_interpreter(&interpreter),
        _ => false,
    })
}

fn shebang_interpreter(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut bytes = [0_u8; 256];
    let length = file.read(&mut bytes).ok()?;
    if length == 0 || bytes[..length].contains(&0) {
        return None;
    }
    let first_line = String::from_utf8_lossy(&bytes[..length]);
    crate::languages::shell::interpreter_from_shebang(first_line.lines().next().unwrap_or_default())
        .map(str::to_owned)
}

const GENERATED_FILE_SUFFIXES: &[&str] = &[
    ".g.dart",
    ".freezed.dart",
    ".pb.dart",
    ".pbenum.dart",
    ".pbjson.dart",
    ".pbserver.dart",
    ".designer.cs",
    ".generated.cs",
    ".g.cs",
    ".g.i.cs",
    ".min.js",
    ".min.css",
    ".gen.dart",
    ".mocks.dart",
    ".gr.dart",
];
const TREE_SITTER_GENERATED: &[&str] = &[
    "/tree_sitter/parser.h",
    "/tree_sitter/alloc.h",
    "/tree_sitter/array.h",
];

fn is_generated_by_name(relative: &str) -> bool {
    let lower = relative.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or_default();
    name.contains("_generated.")
        || GENERATED_FILE_SUFFIXES
            .iter()
            .any(|suffix| lower.ends_with(suffix))
        || is_generated_web_name(name)
        || is_localization_output(name)
        || TREE_SITTER_GENERATED
            .iter()
            .any(|suffix| lower.ends_with(suffix))
}

fn is_generated_web_name(name: &str) -> bool {
    BACKUP_FILE_REGEX.is_match(name)
        || GENERATED_WEB_REGEX.is_match(name)
        || HASHED_WEB_REGEX.is_match(name)
}

fn is_localization_output(name: &str) -> bool {
    name == "app_localizations.dart"
        || name.starts_with("app_localizations_") && name.ends_with(".dart")
}

fn has_generated_header(path: &Path) -> Result<bool, String> {
    let mut file =
        File::open(path).map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    let mut bytes = vec![0_u8; 4096];
    let length = file
        .read(&mut bytes)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    Ok(has_generated_header_bytes(&bytes[..length]))
}

fn has_generated_header_bytes(bytes: &[u8]) -> bool {
    let length = bytes.len().min(4096);
    let header = String::from_utf8_lossy(&bytes[..length]).to_ascii_lowercase();
    is_generated_header(&header)
}

fn is_generated_header(header: &str) -> bool {
    let header = header.strip_prefix('\u{feff}').unwrap_or(header);
    if PANDOC_GENERATOR_REGEX.is_match(header)
        || GENERATED_STRUCTURE_MARKER_GROUPS
            .iter()
            .any(|markers| markers.iter().all(|marker| header.contains(marker)))
    {
        return true;
    }
    if !has_generated_text(header) {
        return false;
    }
    has_generated_text(leading_comment_header(header))
}

fn has_generated_text(header: &str) -> bool {
    GENERATED_HEADER_REGEX.is_match(header)
        || has_generated_comment_header(header)
        || GENERATED_HEADER_MARKERS
            .iter()
            .any(|marker| header.contains(marker))
        || GENERATED_HEADER_MARKER_GROUPS
            .iter()
            .any(|markers| markers.iter().all(|marker| header.contains(marker)))
}

fn leading_comment_header(header: &str) -> &str {
    let header = header
        .strip_prefix("@charset \"")
        .and_then(|charset| charset.split_once('"'))
        .and_then(|(encoding, rest)| {
            if encoding.is_empty() || encoding.contains(['\r', '\n']) {
                None
            } else {
                rest.strip_prefix(';')
            }
        })
        .unwrap_or(header);
    let mut remaining = header;
    loop {
        remaining = remaining.trim_start();
        if remaining.starts_with("#[") || remaining.starts_with("#![") {
            let open = if remaining.starts_with("#![") { 2 } else { 1 };
            let Some(close) =
                crate::trivial_wrappers::matching_delimiter(remaining, open, b'[', b']')
            else {
                return &header[..header.len() - remaining.len()];
            };
            remaining = &remaining[close + 1..];
            continue;
        }
        let block = [("/*", "*/"), ("<!--", "-->"), ("--[[", "]]")]
            .into_iter()
            .find(|(opening, _)| remaining.starts_with(opening));
        let end = if let Some((opening, closing)) = block {
            header_comment_end(remaining, opening, closing)
        } else if remaining.starts_with("//")
            || remaining.starts_with("--")
            || remaining.starts_with('#')
        {
            remaining.find('\n').map(|end| end + 1)
        } else {
            return &header[..header.len() - remaining.len()];
        };
        let Some(end) = end else {
            // The bounded file sample can end inside its leading comment.
            return header;
        };
        remaining = &remaining[end..];
    }
}

fn header_comment_end(comment: &str, opening: &str, closing: &str) -> Option<usize> {
    let bytes = comment.as_bytes();
    let mut depth = 1;
    let mut offset = opening.len();
    while offset < bytes.len() {
        if bytes[offset..].starts_with(closing.as_bytes()) {
            depth -= 1;
            offset += closing.len();
            if depth == 0 {
                return Some(offset);
            }
        } else if opening == "/*" && bytes[offset..].starts_with(b"/*") {
            depth += 1;
            offset += 2;
        } else {
            offset += 1;
        }
    }
    None
}

fn has_generated_comment_header(header: &str) -> bool {
    GENERATED_COMMENT_HEADER_REGEX
        .find_iter(header)
        .any(|marker| {
            header[..marker.start()]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
                < 12
        })
}

const GENERATED_HEADER_MARKERS: &[&str] = &[
    "generated code - do not modify",
    "file generated from ",
    "amalgamated source file",
    "this file is an amalgamation of",
    "automatically generated code do not modify",
    "generated file - do not edit",
    "generated file. do not edit",
    "auto generated file, do not edit",
    "this class is generated.",
    "this file is generated.",
    "this is generated code.",
    "generated by:javacc",
    "//{{no_dependencies}}",
    "no linting because it's generated code",
    "scanner generated by flex",
    "@generated",
];

const GENERATED_HEADER_MARKER_GROUPS: &[&[&str]] = &[
    &["automatically generated", "do not modify"],
    &["do not edit", "autogenerated"],
    &["do not edit", "auto-generated"],
    &["generated by ", "do not edit"],
    &["generated by ", "do not modify"],
    &["antlr generated code", "do not edit"],
    &["generated from ", " by antlr "],
    &["emscripten bindings", "eslint-disable", "@ts-nocheck"],
];

const GENERATED_STRUCTURE_MARKER_GROUPS: &[&[&str]] = &[
    &[
        "static const unsigned char llparse_blob0[] = {",
        "static const unsigned char llparse_blob1[] = {",
        "__internal__span_cb)(",
    ],
    &[
        "#include \"tree_sitter/parser.h\"",
        "#define language_version ",
        "#define state_count ",
    ],
];

fn is_minified_bundle(path: &Path, extension: &str) -> Result<bool, String> {
    if !extension_matches(extension, &["js", "mjs", "cjs", "css"]) {
        return Ok(false);
    }
    let metadata = fs::metadata(path)
        .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;
    if metadata.len() < 2 * 1024 {
        return Ok(false);
    }
    let sample = read_bundle_sample(path, metadata.len())?;
    let stats = BundleSampleStats::from_sample(&sample);
    if stats.indicates_minification(metadata.len()) {
        return Ok(true);
    }
    Ok(is_javascript_bundle(extension) && has_compiled_javascript_markers(&sample, metadata.len()))
}

fn is_minified_bundle_bytes(bytes: &[u8], extension: &str) -> bool {
    if !extension_matches(extension, &["js", "mjs", "cjs", "css"]) || bytes.len() < 2 * 1024 {
        return false;
    }
    let file_length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let sample = &bytes[..bytes.len().min(64 * 1024)];
    let stats = BundleSampleStats::from_sample(sample);
    stats.indicates_minification(file_length)
        || (is_javascript_bundle(extension) && has_compiled_javascript_markers(sample, file_length))
}

fn read_bundle_sample(path: &Path, file_length: u64) -> Result<Vec<u8>, String> {
    let sample_length = usize::try_from(file_length.min(64 * 1024)).unwrap_or(64 * 1024);
    let mut file =
        File::open(path).map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    let mut sample = vec![0_u8; sample_length];
    file.read_exact(&mut sample)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    Ok(sample)
}

struct BundleSampleStats {
    length: usize,
    lines: usize,
    longest_line: usize,
}

impl BundleSampleStats {
    fn from_sample(sample: &[u8]) -> Self {
        let mut lines = 1;
        let mut current_line = 0;
        let mut longest_line = 0;
        for byte in sample {
            if *byte == b'\n' {
                lines += 1;
                longest_line = longest_line.max(current_line);
                current_line = 0;
            } else {
                current_line += 1;
            }
        }
        Self {
            length: sample.len(),
            lines,
            longest_line: longest_line.max(current_line),
        }
    }

    fn indicates_minification(&self, file_length: u64) -> bool {
        self.longest_line >= 2000 || (file_length >= 20 * 1024 && self.length / self.lines >= 500)
    }
}

fn is_javascript_bundle(extension: &str) -> bool {
    extension_matches(extension, &["js", "mjs", "cjs"])
}

fn has_compiled_javascript_markers(sample: &[u8], file_length: u64) -> bool {
    let source = String::from_utf8_lossy(sample);
    if file_length >= 1024 * 1024
        && source.contains("var __defProp = Object.defineProperty")
        && source.contains("var __copyProps =")
    {
        return true;
    }
    if source.contains("var __getOwnPropNames = Object.getOwnPropertyNames;")
        && source.contains("var __commonJS = ")
        && BUNDLED_NODE_MODULE_BOUNDARY.is_match(&source)
    {
        return true;
    }
    file_length >= 32 * 1024 && javascript_helper_count(&source) >= 4
}

fn javascript_helper_count(source: &str) -> usize {
    [
        "function _arrayLikeToArray(",
        "function _classCallCheck(",
        "function _createClass(",
        "function _createForOfIteratorHelper(",
        "function _defineProperties(",
        "function _iterableToArrayLimit(",
    ]
    .iter()
    .filter(|helper| source.contains(**helper))
    .count()
}

static TEST_FILE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:_tests?\.(?:dart|go|py|rs)|(?:^|_)tests?\.rs|_spec\.rb|\.(?:test|spec|e2e)\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)|[._-](?:fixture|testkit)\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)|tests?\.java|\.snap)$").unwrap()
});
static TEST_SETUP_FILE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:jest|vitest)\.setup|setup[-_.]?tests?)\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$")
        .unwrap()
});
static BACKUP_FILE_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.backup\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$").unwrap());
static TEST_HELPER_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:test_?util|test_?helpers?)\.[^.]+$").unwrap());
static SRC_TEST_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|/)src/(?:test(?:fixtures)?|[^/]+[-_]test(?:fixtures)?)(?:/|$)").unwrap()
});
static LUA_COMMAND_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:lua(?:5\.[1-4])?|luajit(?:2\.\d+)?|resty)$").unwrap());
static GENERATED_WEB_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.gen\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$").unwrap());
static HASHED_WEB_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-[0-9a-f]{8,}\.(?:js|css)$").unwrap());
static VERSIONED_VENDOR_ASSET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[a-z0-9_-]+@\d+(?:\.\d+){0,2}(?:\.min)?\.(?:css|js)$").unwrap()
});
static TYPESCRIPT_STANDARD_LIBRARY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^lib(?:\.(?:es(?:5|6|20[0-9]{2}|next)(?:\.[a-z0-9]+)*|dom(?:\.iterable|\.asynciterable)?|webworker(?:\.[a-z0-9]+)*|scripthost|decorators(?:\.legacy)?))?\.d\.ts$",
    )
    .unwrap()
});
static BUNDLED_NODE_MODULE_BOUNDARY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^// node_modules/[^\r\n]+\r?\nvar [a-zA-Z0-9_$]+ = __commonJS\(\{").unwrap()
});
static GENERATED_HEADER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?://|/\*)\s*(?:generated (?:code )?with\b|note:\s*this is generated code\b|do not change[,;:]?\s+this code is generated\b)").unwrap()
});
static PANDOC_GENERATOR_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?mi)^[ \t]*<meta[ \t]+name=["']generator["'][ \t]+content=["']pandoc(?:["' \t/>])"#,
    )
    .unwrap()
});
static GENERATED_COMMENT_HEADER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?mi)^[ \t]*(?://|#)[ \t]*(?:<auto-generated(?:[ \t]*/)?[ \t]*>|auto generated by\b|[^\n]*\bgenerated file\b[^\n]*\bdo not manually edit\b)",
    )
    .unwrap()
});

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{
        RepositoryPolicy, SourceRole, classify_file_role, classify_path,
        has_bundled_typescript_library_header, has_bundled_vendor_header, is_generated_header,
        language_from_shebang,
    };
    use crate::languages;

    #[test]
    fn detects_extensionless_shell_and_lua_shebang_languages() {
        let root = tempfile::tempdir().expect("temporary repository must be created");
        let shell_path = root.path().join("release");
        let lua_path = root.path().join("plugin");
        let python_path = root.path().join("script");
        fs::write(&shell_path, "#!/usr/bin/env -S bash -e\n").expect("shell fixture");
        fs::write(&lua_path, "#!/usr/bin/env lua5.4\n").expect("Lua fixture");
        fs::write(&python_path, "#!/usr/bin/env python3\n").expect("Python fixture");

        let selected = languages::select("auto", &[]).expect("language registry");
        assert_eq!(
            language_from_shebang(&shell_path, &selected).map(|language| language.id),
            Some("shell")
        );
        assert_eq!(
            language_from_shebang(&lua_path, &selected).map(|language| language.id),
            Some("lua")
        );
        assert_eq!(
            language_from_shebang(&python_path, &selected).map(|language| language.id),
            None
        );
    }

    #[test]
    fn recognizes_simple_and_compound_generated_headers() {
        assert!(is_generated_header("// generated file - do not edit"));
        assert!(is_generated_header(
            "// Licensed source\n// <auto-generated />"
        ));
        assert!(is_generated_header(
            "// Licensed source\n\n// NOTE: This is a generated file - do not manually edit!"
        ));
        assert!(is_generated_header(
            "# Auto generated by tools/make_width_tables.py"
        ));
        assert!(is_generated_header(
            "/* NOTE: This is generated code. Look in the source generator for details. */"
        ));
        assert!(is_generated_header(
            "// generated with @7nohe/openapi-react-query-codegen@1.6.2"
        ));
        assert!(is_generated_header(
            "#include \"tree_sitter/parser.h\"\n#define language_version 14\n#define state_count 25"
        ));
        assert!(is_generated_header(
            "// emscripten bindings\n/* eslint-disable */\n// @ts-nocheck"
        ));
        assert!(is_generated_header("/* amalgamated source file */"));
        assert!(is_generated_header(
            "// this file is an amalgamation of multiple different files.\n\
             // you probably shouldn't edit it directly."
        ));
        assert!(is_generated_header(
            "<!doctype html>\n<meta name=\"generator\" content=\"pandoc\" />"
        ));
        assert!(!is_generated_header(
            "// automatically generated documentation"
        ));
        assert!(!is_generated_header("// generated by maintainers"));
        assert!(!is_generated_header(
            "class Emitter {\n  void Write() {\n    writer.WriteLine(\"// <auto-generated/>\");\n  }\n}"
        ));
        let late_raw_marker = format!("{}// <auto-generated/>", "\n".repeat(12));
        assert!(!is_generated_header(&late_raw_marker));
    }

    #[test]
    fn recognizes_llparse_output_without_excluding_handwritten_parser_code() {
        assert!(is_generated_header(
            "typedef int (*parser__internal__span_cb)(void*);\n\
             static const unsigned char llparse_blob0[] = { 'a' };\n\
             static const unsigned char llparse_blob1[] = { 'b' };"
        ));
        assert!(!is_generated_header(
            "static const unsigned char llparse_blob0[] = { 'a' };"
        ));
        assert!(!is_generated_header(
            "typedef int (*parser__internal__span_cb)(void*);\n\
             int parser_execute(void* parser) { return 0; }"
        ));
    }

    #[test]
    fn keeps_authored_generators_in_production_discovery() {
        let root = tempfile::tempdir().expect("temporary repository");
        for (path, source) in [
            (
                "emitter.rs",
                "fn main() {\n    println!(\"// @generated by a tool - do not edit\");\n}\n",
            ),
            (
                "notice.rs",
                "const NOTICE: &str = r#\"\n// generated file - do not edit\n\"#;\n",
            ),
            (
                "Emitter.cs",
                "class Emitter {\n    string Emit() => \"// generated by a tool - do not edit\";\n}\n",
            ),
            (
                "output.rs",
                "// @generated by a tool - do not edit\nfn generated() {}\n",
            ),
        ] {
            fs::write(root.path().join(path), source).expect("source fixture");
        }
        let options = crate::options::PreviewOptions {
            root: root.path().to_owned(),
            ..Default::default()
        };
        let preview = super::prepare(&options).expect("production discovery");
        assert_eq!(
            preview
                .sources
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["Emitter.cs", "emitter.rs", "notice.rs"]
        );
        assert_eq!(preview.generated_provenance.len(), 1);
        assert_eq!(preview.generated_provenance[0].path, "output.rs");
    }

    #[test]
    fn preserves_generated_comment_headers_and_ignores_body_notices() {
        for header in [
            "\u{feff}// @generated\r\nfn generated() {}\r\n",
            "<!-- generated file - do not edit -->\n<html></html>",
            "# Licensed source\n# generated by a tool\n# do not edit\nvalue = 1",
            "/* Licensed source */\n/* generated file - do not edit */\nint value;",
            "/* @generated */ fn generated() {}",
            "/* license /* nested */ @generated */ fn generated() {}",
            "--[[\n@generated\n]]\nlocal value = 1",
            "-- @generated\nlocal value = 1",
            "#![cfg_attr(rustfmt, rustfmt::skip)]\n// generated by a tool. do not edit.\n#[cfg(test)]\nstruct Color;",
            "#[allow(dead_code)]\n// @generated\nfn generated() {}",
        ] {
            assert!(is_generated_header(header), "{header}");
        }
        assert!(!is_generated_header(
            "fn emit() {\n// @generated by a tool - do not edit\n}\n"
        ));
        assert!(!is_generated_header(
            "#[allow(dead_code)]\nfn emit() {\nprintln!(\"// @generated by a tool - do not edit\");\n}"
        ));
    }

    #[test]
    fn preserves_generated_css_headers_after_initial_charset() {
        for header in [
            "@charset \"utf-8\";\n/* @generated */\nbody { color: red; }",
            "\u{feff}@charset \"utf-8\";\r\n/* generated file - do not edit */\r\nbody {}",
            "@charset \"iso-8859-1\"; /* license */ /* @generated */ body {}",
        ] {
            assert!(is_generated_header(header), "{header}");
        }
        for header in [
            "@charset \"utf-8\";\nbody::before { content: \"/* @generated */\"; }",
            "@charset \"utf-8\";\nbody { color: red; }\n/* @generated */",
            "@charset \"utf-8\"\n/* @generated */",
            "@charset \"\";\n/* @generated */",
            "@charset \"@generated\";\nbody { color: red; }",
        ] {
            assert!(!is_generated_header(header), "{header}");
        }
    }

    #[test]
    fn recognizes_readable_bundles_from_helpers_and_dependency_boundaries() {
        let source = "var __getOwnPropNames = Object.getOwnPropertyNames;\n\
            var __commonJS = (cb, mod) => function __require() {};\n\
            // node_modules/package/dist/index.js\n\
            var require_package = __commonJS({\n\
            \"node_modules/package/dist/index.js\"(exports) {}\n\
            });\n";
        let bundle = format!("{source}{}", "const padding = 1;\n".repeat(128));
        assert!(super::is_minified_bundle_bytes(bundle.as_bytes(), "js"));
        assert!(!super::is_minified_bundle_bytes(bundle.as_bytes(), "ts"));
        let handwritten =
            bundle.replace("// node_modules/package/dist/index.js", "// local helper");
        assert!(!super::is_minified_bundle_bytes(
            handwritten.as_bytes(),
            "js"
        ));
        let unbundled = bundle.replace("var __commonJS = ", "var commonJS = ");
        assert!(!super::is_minified_bundle_bytes(unbundled.as_bytes(), "js"));
    }

    #[test]
    fn recognizes_only_licensed_bundled_typescript_standard_libraries() {
        let licensed =
            b"/*! *****************************************************************************\n\
            Copyright (c) Microsoft Corporation. All rights reserved.\n\
            Licensed under the Apache License, Version 2.0 (the \"License\");\n\
            ***************************************************************************** */\n";
        for path in ["compiler/dts/lib.es2015.core.d.ts", "types/lib.dom.d.ts"] {
            assert!(
                has_bundled_typescript_library_header(path, licensed),
                "{path}"
            );
        }
        for path in [
            "src/api.d.ts",
            "types/lib.custom.d.ts",
            "types/lib.deno.ns.d.ts",
        ] {
            assert!(
                !has_bundled_typescript_library_header(path, licensed),
                "{path}"
            );
        }
        assert!(!has_bundled_typescript_library_header(
            "types/lib.dom.d.ts",
            b"// Project-owned DOM declarations\ninterface Window {}"
        ));
    }

    #[test]
    fn classifies_testing_package_corpora_without_ignoring_integration_code() {
        for path in [
            "libs/runtime_testing/integration/worker_spawn/main.ts",
            "packages/runtime_testing/unit/basic.ts",
        ] {
            assert_eq!(
                classify_file_role(path, &RepositoryPolicy::default()),
                SourceRole::Test,
                "{path}"
            );
        }
        for path in [
            "src/integration/payment.ts",
            "libs/runtime_testing/api.ts",
            "src/common_testing/runtime.py",
        ] {
            assert_eq!(
                classify_file_role(path, &RepositoryPolicy::default()),
                SourceRole::Production,
                "{path}"
            );
        }
        assert!(super::excludes_source_role(
            SourceRole::Test,
            false,
            false,
            false,
            false
        ));
        assert!(!super::excludes_source_role(
            SourceRole::Test,
            false,
            true,
            false,
            false
        ));
    }

    #[test]
    fn excluded_subtrees_preserve_coverage_paths_and_provenance_across_workers() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(".gitignore"), "/artifacts/\n").unwrap();
        fs::write(root.path().join("main.rs"), "fn main() {}").unwrap();
        for role in ["artifacts", "tests", "sample.framework", "vendor"] {
            for i in 0..70 {
                let directory = root.path().join(format!("{role}/{i:02}/nested"));
                fs::create_dir_all(&directory).unwrap();
                fs::write(directory.join("code.RS"), "").unwrap();
                fs::write(directory.join("unselected.py"), "").unwrap();
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(
                root.path().join("tests"),
                root.path().join("artifacts/link"),
            )
            .unwrap();
            symlink(
                root.path().join("main.rs"),
                root.path().join("tests/link.rs"),
            )
            .unwrap();
        }
        let options = crate::options::PreviewOptions {
            root: root.path().to_owned(),
            language: Some("rust".to_owned()),
            ..Default::default()
        };
        for workers in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap();
            let result = pool.install(|| super::prepare(&options)).unwrap();
            assert_eq!(result.files.len(), 1);
            assert_eq!(result.files[0].path, "main.rs");
            for reason in ["test", "generated", "policy_ignored", "vendored"] {
                assert_eq!(result.coverage.get(reason), Some(&70), "{reason}");
            }
            assert_eq!(result.excluded_source_files.len(), 70);
            assert_eq!(result.generated_provenance.len(), 70);
            for (i, file) in result.excluded_source_files.iter().enumerate() {
                assert_eq!(file.path, format!("tests/{i:02}/nested/code.RS"));
                assert_eq!(file.language, "rust");
                assert_eq!(
                    result.generated_provenance[i].path,
                    format!("sample.framework/{i:02}/nested/code.RS")
                );
            }
        }
    }

    #[test]
    fn preserves_discovery_counts_and_explicit_source_role_inclusion() {
        let root = tempfile::tempdir().expect("temporary repository must be created");
        for directory in ["types", "libs/runtime_testing/integration"] {
            fs::create_dir_all(root.path().join(directory)).expect("fixture directory");
        }
        for (path, source) in [
            ("main.rs", "fn main() {}"),
            (
                "types/application.d.ts",
                "declare const application: unknown;",
            ),
            (
                "types/lib.es2015.core.d.ts",
                "/*! Copyright (c) Microsoft Corporation. All rights reserved.\nLicensed under the Apache License, Version 2.0 */",
            ),
            (
                "libs/runtime_testing/integration/case.ts",
                "console.log('fixture');",
            ),
            (
                "parser.c",
                "typedef int (*parser__internal__span_cb)(void*);\nstatic const unsigned char llparse_blob0[] = { 'a' };\nstatic const unsigned char llparse_blob1[] = { 'b' };",
            ),
        ] {
            fs::write(root.path().join(path), source).expect("source fixture");
        }
        let bundle = format!(
            "var __getOwnPropNames = Object.getOwnPropertyNames;\n\
             var __commonJS = (cb, mod) => function __require() {{}};\n\
             // node_modules/package/index.js\n\
             var require_package = __commonJS({{}});\n{}",
            "const padding = 1;\n".repeat(128)
        );
        fs::write(root.path().join("bundle.js"), bundle).expect("bundle fixture");
        let mut options = crate::options::PreviewOptions {
            root: root.path().to_owned(),
            ..Default::default()
        };
        let default = super::prepare(&options).expect("default discovery");
        assert_eq!(default.files.len(), 2);
        assert_eq!(default.coverage.get("selected"), Some(&2));
        assert_eq!(default.coverage.get("test"), Some(&1));
        assert_eq!(default.coverage.get("vendored"), Some(&1));
        assert_eq!(default.coverage.get("generated"), Some(&2));
        assert_eq!(default.excluded_source_files.len(), 1);
        assert_eq!(default.generated_provenance.len(), 2);

        options.include_tests = true;
        options.include_vendored = true;
        let included = super::prepare(&options).expect("included test and vendor discovery");
        assert_eq!(included.files.len(), 4);
        assert_eq!(included.coverage.get("generated"), Some(&2));
        assert!(included.excluded_source_files.is_empty());

        fs::write(
            root.path().join("code-buster.toml"),
            "[classification]\nproduction = [\"parser.c\", \"bundle.js\"]\n",
        )
        .expect("classification override");
        let overridden = super::prepare(&options).expect("explicit production discovery");
        assert_eq!(overridden.files.len(), 6);
        assert!(overridden.generated_provenance.is_empty());
    }

    #[test]
    fn keeps_application_ui_and_honors_explicit_compiler_fixture_inclusion() {
        let root = tempfile::tempdir().expect("temporary repository");
        for directory in ["ui", "src", "test_cases_fail", "test_fixture"] {
            fs::create_dir_all(root.path().join(directory)).expect("source directory");
        }
        for relative in [
            "ui/compile_error.rs",
            "ui/application.rs",
            "src/application.rs",
            "src/test_service.rs",
            "src/tests_full.rs",
            "test_cases_fail/invalid.rs",
            "test_fixture/helper.rs",
        ] {
            fs::write(root.path().join(relative), "fn sample() {}").expect("source fixture");
        }
        for relative in ["ui/compile_error.stderr", "src/application.stderr"] {
            fs::write(root.path().join(relative), "error: expected diagnostic")
                .expect("diagnostic fixture");
        }
        let mut options = crate::options::PreviewOptions {
            root: root.path().to_owned(),
            ..Default::default()
        };
        let selected = super::prepare(&options).expect("default discovery");
        assert_eq!(
            selected
                .sources
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "src/application.rs",
                "src/test_service.rs",
                "ui/application.rs"
            ]
        );
        assert!(
            selected
                .excluded_source_files
                .iter()
                .any(|file| { file.path == "ui/compile_error.rs" })
        );

        options.include_tests = true;
        let included = super::prepare(&options).expect("explicit test inclusion");
        assert!(included.sources.contains_key("ui/compile_error.rs"));
        assert!(included.sources.contains_key("src/tests_full.rs"));
        assert!(included.sources.contains_key("test_cases_fail/invalid.rs"));
        assert!(included.sources.contains_key("test_fixture/helper.rs"));

        options.include_tests = false;
        fs::write(
            root.path().join("code-buster.toml"),
            "[classification]\nproduction = ['ui/compile_error.rs', 'test_fixture/helper.rs']\n",
        )
        .expect("classification override");
        let overridden = super::prepare(&options).expect("production override");
        assert!(overridden.sources.contains_key("ui/compile_error.rs"));
        assert!(overridden.sources.contains_key("test_fixture/helper.rs"));
        assert!(!overridden.sources.contains_key("src/tests_full.rs"));
    }

    #[test]
    fn treats_compile_failure_corpora_as_tests_without_hiding_compiler_source() {
        let root = tempfile::tempdir().expect("temporary repository");
        let fixtures = [
            "compiler/compile_fail/src/lib.rs",
            "compiler/compile-fail/invalid.rs",
            "compiler/compile_failure/report.rs",
            "compiler/src/compile_fail.rs",
        ];
        for relative in fixtures {
            let path = root.path().join(relative);
            fs::create_dir_all(path.parent().expect("source parent")).expect("source directory");
            fs::write(path, "fn compiler_case() {}").expect("source fixture");
        }
        let mut options = crate::options::PreviewOptions {
            root: root.path().to_owned(),
            ..Default::default()
        };
        let selected = super::prepare(&options).expect("default discovery");
        assert_eq!(
            selected
                .sources
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "compiler/compile_failure/report.rs",
                "compiler/src/compile_fail.rs"
            ],
        );
        assert!(!super::is_builtin_production_path(
            "compiler/compile_fail/Cargo.toml"
        ));
        assert!(!super::is_builtin_production_path(
            "compiler/compile-fail/Cargo.toml"
        ));
        assert!(super::is_builtin_production_path(
            "compiler/compile_failure/Cargo.toml"
        ));

        options.include_tests = true;
        let included = super::prepare(&options).expect("explicit test inclusion");
        for path in fixtures {
            assert!(included.sources.contains_key(path), "{path}");
        }

        options.include_tests = false;
        fs::write(
            root.path().join("code-buster.toml"),
            "[classification]\nproduction = ['compiler/compile_fail/**']\n",
        )
        .expect("classification override");
        let overridden = super::prepare(&options).expect("production override");
        assert!(
            overridden
                .sources
                .contains_key("compiler/compile_fail/src/lib.rs")
        );
        assert!(
            !overridden
                .sources
                .contains_key("compiler/compile-fail/invalid.rs")
        );
    }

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
    fn recognizes_bundled_library_headers() {
        assert!(has_bundled_vendor_header(
            b"/*!\n Highlight.js v11.11.1\n (c) Josh Goebel\n License: BSD-3-Clause\n */"
        ));
        assert!(!has_bundled_vendor_header(
            b"// Project syntax highlighting implementation"
        ));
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
