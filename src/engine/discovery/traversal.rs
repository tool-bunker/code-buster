use super::classification::{coverage_reason, source_file_role};
use super::git_ignore::{
    GitIgnoreRule, is_explicitly_git_included, is_git_ignored, read_gitignore,
};
use super::patterns::matches_prefixes;
use super::*;
use crate::repository_defaults::RepositoryDirectoryEntry;
use rayon::prelude::*;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;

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

impl Discovery {
    pub(super) fn walk_root(&mut self) -> Result<(), String> {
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
            read_gitignore(&self.config.root, &ignore_file, git_rules)?;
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
        if !self.overrides.has_production() {
            let handler = role == SourceRole::Test && classification::possible_api_slug(relative);
            if (role.excluded(&self.config) && !handler)
                || matches_prefixes(&relative_with_slash(relative), &self.ignores)
            {
                return DirectoryAction::Count(coverage_reason(role));
            }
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
        let configured = self.overrides.matches(relative).map(|(role, _)| role);
        let forced_production = configured == Some(SourceRole::Production);
        let forced_generated = configured == Some(SourceRole::Generated);
        let extension = extension(path);
        let Some(language) = self.language_for_path(path, extension) else {
            self.collect_component(path, relative, git_rules, configured)?;
            self.record_unrecognized_extension(extension);
            return Ok(());
        };

        let role = configured.unwrap_or_else(|| source_file_role(path, relative, &self.policy));
        let exclusion_reason = (!forced_production)
            .then(|| self.exclusion_reason(relative, git_rules, role))
            .flatten();
        let unchanged = self
            .scope
            .as_ref()
            .is_some_and(|scope| !scope.paths.contains(relative));
        if forced_generated
            || exclusion_reason.is_some()
            || (unchanged && self.changed_report.is_none())
        {
            let generated = GeneratedEvidence::detect(path, relative, extension)?;
            let exclude_generated = self.should_exclude_generated(
                relative,
                git_rules,
                forced_production,
                forced_generated,
                generated,
            );
            for output in self.outputs() {
                if exclude_generated {
                    output.record_generated(relative, forced_generated, generated);
                } else if let Some(reason) = exclusion_reason {
                    output.record(reason);
                    output.record_excluded_source(relative, language.id, reason);
                } else {
                    output.record("unchanged");
                }
            }
            return Ok(());
        }

        let bytes = fs::read(path)
            .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        let generated = GeneratedEvidence::from_bytes(relative, extension, &bytes);
        let exclude_generated =
            self.should_exclude_generated(relative, git_rules, forced_production, false, generated);
        let vendored = self.should_exclude_bundled_vendor(relative, forced_production, &bytes);
        self.record_loaded(
            relative,
            language.id,
            bytes,
            unchanged,
            vendored,
            exclude_generated.then_some(generated),
        );
        if role == SourceRole::Test {
            for output in self
                .outputs()
                .filter(|output| output.sources.contains_key(relative))
            {
                output.selected_test_files.insert(relative.to_owned());
            }
        }
        Ok(())
    }

    // Vue, Astro and MDX are reference evidence only. Keep them out of selected file and line counts.
    fn collect_component(
        &mut self,
        path: &Path,
        relative: &str,
        git_rules: &[GitIgnoreRule],
        configured: Option<SourceRole>,
    ) -> Result<(), String> {
        if self.component_sources.is_none()
            || !["vue", "mdx", "astro"]
                .iter()
                .any(|ext| extension(path).eq_ignore_ascii_case(ext))
        {
            return Ok(());
        }
        let role = configured.unwrap_or_else(|| source_file_role(path, relative, &self.policy));
        let forced = configured == Some(SourceRole::Production);
        if !forced
            && (role == SourceRole::Generated
                || self.exclusion_reason(relative, git_rules, role).is_some())
        {
            return Ok(());
        }
        let bytes = fs::read(path)
            .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        let generated = GeneratedEvidence::from_bytes(relative, extension(path), &bytes);
        if !self.should_exclude_generated(relative, git_rules, forced, false, generated)
            && !self.should_exclude_bundled_vendor(relative, forced, &bytes)
            && let Some(components) = &mut self.component_sources
        {
            components.insert(relative.to_owned(), decode_source(bytes, relative).0);
        }
        Ok(())
    }

    fn record_loaded(
        &mut self,
        relative: &str,
        language: &str,
        bytes: Vec<u8>,
        unchanged: bool,
        vendored: bool,
        generated: Option<GeneratedEvidence>,
    ) {
        // Unchanged files contribute generated evidence to the report, but
        // vendor headers and decoding diagnostics belong only to the project.
        let report = match &mut self.changed_report {
            Some(report) if unchanged => {
                if let Some(evidence) = generated {
                    report.record_generated(relative, false, evidence);
                } else {
                    report.record("unchanged");
                }
                None
            }
            report => report.as_mut(),
        };
        if vendored {
            for output in std::iter::once(&mut self.inventory).chain(report) {
                output.record("vendored");
            }
        } else if let Some(evidence) = generated {
            for output in std::iter::once(&mut self.inventory).chain(report) {
                output.record_generated(relative, false, evidence);
            }
        } else {
            let (source, diagnostic) = decode_source(bytes, relative);
            if let Some(report) = report {
                report.record_selected(relative, language, source.clone(), diagnostic.clone());
            }
            self.inventory
                .record_selected(relative, language, source, diagnostic);
        }
    }

    fn outputs(&mut self) -> impl Iterator<Item = &mut Inventory> {
        std::iter::once(&mut self.inventory).chain(&mut self.changed_report)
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
            for output in self.outputs() {
                output.record("unsupported");
            }
        } else if looks_binary(extension) {
            for output in self.outputs() {
                output.record("binary");
            }
        }
    }

    fn should_exclude_bundled_vendor(
        &self,
        relative: &str,
        forced_production: bool,
        bytes: &[u8],
    ) -> bool {
        !forced_production
            && SourceRole::Vendored.excluded(&self.config)
            && (has_bundled_vendor_header(bytes)
                || has_bundled_typescript_library_header(relative, bytes)
                || bundled_icons::matches(relative, bytes))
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

    fn exclusion_reason(
        &self,
        relative: &str,
        git_rules: &[GitIgnoreRule],
        role: SourceRole,
    ) -> Option<&'static str> {
        if is_git_ignored(relative, false, git_rules) {
            return Some("git_ignored");
        }
        let ignored_by_role = role.excluded(&self.config);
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

        let Some(entries) = existing_excluded(fs::read_dir(directory))
            .map_err(|error| format!("failed to read {}: {error}", directory.display()))?
        else {
            return Ok(result);
        };
        for entry in entries {
            let Some(entry) = existing_excluded(entry).map_err(|error| {
                format!(
                    "failed to read entry under {}: {error}",
                    directory.display()
                )
            })?
            else {
                continue;
            };
            let Some(kind) = existing_excluded(entry.file_type()).map_err(|error| {
                format!("failed to inspect {}: {error}", entry.path().display())
            })?
            else {
                continue;
            };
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

    fn record_excluded_directory(&mut self, excluded: ExcludedDirectory, reason: &str) {
        if let Some(report) = &mut self.changed_report {
            report.record_excluded_directory(excluded.clone(), reason);
        }
        self.inventory.record_excluded_directory(excluded, reason);
    }
}

// Build tools can remove a queued directory before the coverage walk reaches
// it. Only excluded entries may disappear without invalidating the scan.
fn existing_excluded<T>(entry: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match entry {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        other => other.map(Some),
    }
}

impl Inventory {
    fn record_selected(
        &mut self,
        path: &str,
        language: &str,
        source: String,
        diagnostic: Option<ProcessingDiagnostic>,
    ) {
        if let Some(diagnostic) = diagnostic {
            self.diagnostics.push(diagnostic);
        }
        self.record("selected");
        self.files.push(SourceFile {
            path: path.to_owned(),
            language: language.to_owned(),
        });
        self.sources.insert(path.to_owned(), source);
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

    fn record_excluded_source(&mut self, path: &str, language: &str, reason: &str) {
        if matches!(reason, "test" | "example") {
            self.excluded_source_files.push(SourceFile {
                path: path.to_owned(),
                language: language.to_owned(),
            });
        }
    }

    fn record(&mut self, reason: &str) {
        *self.coverage.entry(reason.to_owned()).or_default() += 1;
    }
}

#[derive(Clone, Default)]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excluded_directory_removed_after_enumeration_is_not_a_scan_failure() {
        let root = tempfile::tempdir().unwrap();
        let disappearing = root.path().join("temporary");
        fs::create_dir(&disappearing).unwrap();
        let mut discovery = Discovery::new(
            Config::defaults(root.path().to_owned()),
            languages::select("auto", &[]).unwrap(),
            RepositoryPolicy::default(),
            None,
            RepositoryDirectoryCache::default(),
            false,
        )
        .unwrap();
        fs::remove_dir(&disappearing).unwrap();
        discovery
            .count_excluded_directory(&disappearing, "generated")
            .unwrap();
        assert!(discovery.inventory.coverage.is_empty());
        // A selected directory must still be readable.
        assert!(discovery.directory_entries(&disappearing).is_err());
        fs::write(&disappearing, "replaced with a file").unwrap();
        assert!(
            discovery
                .count_excluded_directory(&disappearing, "generated")
                .is_err()
        );
    }
}
