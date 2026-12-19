use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::config::{Config, absolute_root};
use crate::languages::{self, Language};
use crate::model::analysis::{
    AnalysisProfile, ChangedLineRange, GeneratedProvenance, PreparedPreview, ProcessingDiagnostic,
    RepositoryMetadataFile, SourceFile,
};
use crate::options::PreviewOptions;
use crate::repository_defaults::{
    RepositoryDefaults, RepositoryDirectoryCache, RepositoryInspection,
};

mod bundled_icons;
mod classification;
mod git_ignore;
mod git_scope;
mod patterns;
mod test_data;
mod traversal;

use classification::{Overrides, RepositoryPolicy, classify_file_role};
pub(crate) use classification::{
    SourceRole, TargetClassification, classify_target, is_builtin_production_path,
};
use patterns::{PathPattern, compile_patterns};

pub(crate) use git_scope::deleted_workflows;

pub fn prepare(options: &PreviewOptions) -> Result<PreparedPreview, String> {
    Ok(discover(options, false, None)?.selected)
}

pub(crate) struct AnalysisScope {
    pub selected: PreparedPreview,
    pub full: Option<PreparedPreview>,
}

pub(crate) fn prepare_analysis(options: &PreviewOptions) -> Result<AnalysisScope, String> {
    discover(options, true, None)
}

fn complete_reference_scope(config: &Config, include_project: bool) -> bool {
    (include_project || config.changed_base.is_none())
        && config.ignore_patterns.is_empty()
        && config.includes.is_empty()
        && config.excludes.is_empty()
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

#[derive(Default)]
pub(crate) struct DeadInputs {
    pub tests: BTreeMap<String, String>,
    pub components: BTreeMap<String, String>,
}

pub(crate) fn prepare_dead(
    options: &PreviewOptions,
    inputs: &mut DeadInputs,
) -> Result<PreparedPreview, String> {
    Ok(discover(options, false, Some(inputs))?.selected)
}

fn discover(
    options: &PreviewOptions,
    include_project: bool,
    inputs: Option<&mut DeadInputs>,
) -> Result<AnalysisScope, String> {
    let root = absolute_root(&options.root)?;
    let mut config = Config::load(root.clone(), options)?;
    super::execution_plan::validate_selection(options, &config)?;
    let scope = config
        .changed_base
        .as_deref()
        .map(|base| git_scope::read(&root, base))
        .transpose()?;
    let complete_reference_scope = complete_reference_scope(&config, include_project);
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
    let inputs = inputs.filter(|_| scope.is_none());
    let report_config = test_data::include_import_sources(&mut config, defaults, inputs.is_some());
    let auto_requested = auto_language_requested(&config);
    let selected = languages::select(&config.language, &config.languages)?;
    let policy = RepositoryPolicy::infer(&root);
    let mut discovery = Discovery::new(
        config,
        selected,
        policy,
        scope,
        directories,
        include_project,
    )?;
    discovery.walk_with_evidence(inputs, report_config, auto_requested)?;
    // Only the complete project has enough reference information to infer test data.
    if auto_requested && complete_reference_scope {
        test_data::classify(&mut discovery)?;
    }
    let manifests = auto_requested.then(|| manifest_languages(&root));
    let language_versions = languages::detect_versions(&metadata_files);
    let config = discovery.config;
    let (selected, full) = match discovery.changed_report {
        Some(report) => {
            let mut project_config = config.clone();
            project_config.changed_base = None;
            let full = discovery.inventory.finish(
                project_config,
                None,
                metadata_files.clone(),
                language_versions.clone(),
                manifests.as_ref(),
            )?;
            (report, Some(full))
        }
        None => (discovery.inventory, None),
    };
    Ok(AnalysisScope {
        selected: selected.finish(
            config,
            discovery.scope,
            metadata_files,
            language_versions,
            manifests.as_ref(),
        )?,
        full,
    })
}

#[derive(Default)]
struct Inventory {
    files: Vec<SourceFile>,
    excluded_source_files: Vec<SourceFile>,
    sources: BTreeMap<String, String>,
    selected_test_files: BTreeSet<String>,
    inferred_test_files: BTreeSet<String>,
    coverage: BTreeMap<String, usize>,
    generated_provenance: Vec<GeneratedProvenance>,
    diagnostics: Vec<ProcessingDiagnostic>,
}

impl Inventory {
    fn finish(
        mut self,
        mut config: Config,
        scope: Option<git_scope::GitScope>,
        metadata_files: Vec<RepositoryMetadataFile>,
        language_versions: BTreeMap<String, String>,
        manifests: Option<&BTreeSet<&str>>,
    ) -> Result<PreparedPreview, String> {
        self.files.sort_by(|left, right| left.path.cmp(&right.path));
        // A module gated from within its file cannot supply a production edge.
        // Filter before fingerprinting so edits to the gate invalidate cached edges.
        self.excluded_source_files.retain(|file| {
            file.language != "rust" || !rust_test_module(&config.root.join(&file.path))
        });
        self.excluded_source_files
            .sort_by(|left, right| left.path.cmp(&right.path));
        self.generated_provenance
            .sort_by(|left, right| left.path.cmp(&right.path));
        if let Some(manifests) = manifests {
            let detected = detected_languages(manifests, &self.files);
            if let Some(language) = detected.first() {
                config.language = language.clone();
                config.languages = detected;
            }
        }
        let (changed_base_revision, changed_paths, changed_line_ranges) = match scope {
            Some(scope) => (Some(scope.revision), scope.paths, scope.line_ranges),
            None => (None, BTreeSet::new(), BTreeMap::new()),
        };
        let malformed = self
            .diagnostics
            .iter()
            .filter(|d| d.code == "malformed-utf8")
            .count();
        if malformed > 0 {
            self.coverage
                .insert("malformed_encoding".to_owned(), malformed);
        }
        Ok(PreparedPreview {
            root: config
                .root
                .to_str()
                .ok_or_else(|| "analysis root must be valid UTF-8".to_owned())?
                .to_owned(),
            config,
            files: self.files,
            excluded_source_files: self.excluded_source_files,
            sources: self.sources,
            selected_test_files: self.selected_test_files,
            inferred_test_files: self.inferred_test_files,
            coverage: self.coverage,
            language_versions,
            generated_provenance: self.generated_provenance,
            changed_line_ranges,
            changed_paths,
            changed_base_revision,
            diagnostics: self.diagnostics,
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
}

fn detected_languages(manifests: &BTreeSet<&str>, files: &[SourceFile]) -> Vec<String> {
    let mut counts = BTreeMap::<&str, usize>::new();
    for file in files {
        *counts.entry(file.language.as_str()).or_default() += 1;
    }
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

struct Discovery {
    config: Config,
    selected: Vec<Language>,
    extensions: languages::ExtensionIndex,
    policy: RepositoryPolicy,
    scope: Option<git_scope::GitScope>,
    directories: RepositoryDirectoryCache,
    ignores: Vec<PathPattern>,
    includes: Vec<PathPattern>,
    excludes: Vec<PathPattern>,
    overrides: Overrides,
    component_sources: Option<BTreeMap<String, String>>,
    inventory: Inventory,
    // Only changed-file analysis needs a second inventory for the report.
    changed_report: Option<Inventory>,
}

impl Discovery {
    fn walk_with_evidence(
        &mut self,
        inputs: Option<&mut DeadInputs>,
        report_config: Option<Config>,
        auto_requested: bool,
    ) -> Result<(), String> {
        if inputs.is_some() && auto_requested {
            self.component_sources = Some(BTreeMap::new());
        }
        self.walk_root()?;
        if let Some(inputs) = inputs {
            test_data::collect_import_sources(self, &mut inputs.tests, report_config)?;
            inputs.components = self.component_sources.take().unwrap_or_default();
            if !self.config.include_tests && !self.config.include_all {
                inputs
                    .components
                    .retain(|path, _| !test_data::excluded_component(self, path));
            }
        }
        Ok(())
    }

    fn new(
        config: Config,
        selected: Vec<Language>,
        policy: RepositoryPolicy,
        scope: Option<git_scope::GitScope>,
        directories: RepositoryDirectoryCache,
        include_project: bool,
    ) -> Result<Self, String> {
        let changed_report = (include_project && scope.is_some()).then(Inventory::default);
        Ok(Self {
            ignores: compile_patterns(&config.ignore_patterns)?,
            includes: compile_patterns(&config.includes)?,
            excludes: compile_patterns(&config.excludes)?,
            overrides: Overrides::new(&config)?,
            config,
            extensions: languages::ExtensionIndex::new(&selected),
            selected,
            policy,
            scope,
            directories,
            component_sources: None,
            inventory: Inventory::default(),
            changed_report,
        })
    }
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

fn decode_source(mut bytes: Vec<u8>, relative: &str) -> (String, Option<ProcessingDiagnostic>) {
    if bytes.starts_with(&[0xff, 0xfe]) {
        return (decode_utf16(&bytes, true), None);
    }
    if bytes.starts_with(&[0xfe, 0xff]) {
        return (decode_utf16(&bytes, false), None);
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        bytes.drain(..3);
    }
    match String::from_utf8(bytes) {
        Ok(source) => (source, None),
        Err(error) => {
            let diagnostic = ProcessingDiagnostic {
                code: "malformed-utf8",
                severity: "warning",
                stage: "source-decoding",
                message: "Invalid UTF-8 bytes were replaced during source decoding.".to_owned(),
                path: relative.to_owned(),
            };
            (
                String::from_utf8_lossy(&error.into_bytes()).into_owned(),
                Some(diagnostic),
            )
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

fn rust_test_module(path: &Path) -> bool {
    let mut bytes = [0; 4096];
    let Ok(size) = File::open(path).and_then(|mut file| file.read(&mut bytes)) else {
        return false;
    };
    let header = String::from_utf8_lossy(&bytes[..size]);
    crate::languages::rust::test_scopes::has_inner_test_gate(&header)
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
        || JAVADOC_HEADER.is_match(header)
        || is_documentation_template(header)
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

fn is_documentation_template(header: &str) -> bool {
    let header = header.trim_start();
    if header.starts_with("<!doctype html>") {
        return header.contains("<script>var pathtoroot =")
            && header.contains("dokka-dark-mode")
            && header.contains("scripts/sourceset_dependencies.js");
    }
    // Classic Javadoc emits a separate, unlabelled method-table script.
    header.starts_with("function show(type)")
        && header.contains("methods[key] &")
        && header.contains("function updatetabs(type)")
        && header.contains("classname = activetabletab")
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

static BACKUP_FILE_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.backup\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$").unwrap());
static LUA_COMMAND_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:lua(?:5\.[1-4])?|luajit(?:2\.\d+)?|resty)$").unwrap());
static GENERATED_WEB_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.gen\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$").unwrap());
static HASHED_WEB_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-[0-9a-f]{8,}\.(?:js|css)$").unwrap());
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
static JAVADOC_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^\s*(?:<!doctype html[^>]*>\s*(?:<!-- newpage -->\s*)?",
        r"<html(?:\s[^>]*)?>\s*<head>\s*<!-- generated by javadoc",
        r"(?: \([^)\r\n]+\)(?: on [^>\r\n]+)?)? -->",
        r"|/\* javadoc style sheet \*/\s*/\*\s*overall document style\s*\*/)"
    ))
    .unwrap()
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
        RepositoryPolicy, SourceRole, classify_file_role, has_bundled_typescript_library_header,
        has_bundled_vendor_header, is_generated_header, language_from_shebang,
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
    fn distinguishes_documentation_templates_from_reused_widgets() {
        let page = r#"<!doctype html>
<html><head><script>var pathToRoot = "../";</script>
<script>const theme = localStorage.getItem("dokka-dark-mode");</script>
<script src="../scripts/sourceset_dependencies.js"></script>"#;
        let script = "function show(type) { return methods[key] &  type; }\nfunction updateTabs(type) { node.className = activeTableTab; }";
        for template in [page, script] {
            for source in [template.to_owned(), template.replace('\n', "\r\n")] {
                assert!(super::has_generated_header_bytes(source.as_bytes()));
                let embedded = format!("const text = `{source}`;");
                assert!(!super::has_generated_header_bytes(embedded.as_bytes()));
            }
        }
        assert!(!super::has_generated_header_bytes(
            page.replace("dokka-dark-mode", "theme").as_bytes()
        ));
        assert!(!super::has_generated_header_bytes(
            script.replace("activeTableTab", "active").as_bytes()
        ));
    }

    #[test]
    fn distinguishes_generated_javadoc_from_authored_pages() {
        use super::has_generated_header_bytes;
        for newline in ["\n", "\r\n"] {
            for marker in [
                "Generated by javadoc",
                "Generated by javadoc (21) on Monday",
            ] {
                let page = format!(
                    "<!DOCTYPE HTML>{newline}<html lang='en'>{newline}<head>{newline}<!-- {marker} -->"
                );
                assert!(has_generated_header_bytes(page.as_bytes()));
            }
            let css = format!(
                "/* Javadoc style sheet */{newline}/*{newline}Overall document style{newline}*/"
            );
            assert!(has_generated_header_bytes(css.as_bytes()));
        }
        for authored in [
            "<html><head></head><body><!-- Generated by javadoc --></body>",
            "<!DOCTYPE html>\n<html>\n<head>\n<!-- Generated by javadoc helper -->",
            "/* Javadoc style sheet */\n.custom { color: red }",
            "const example = '<!-- Generated by javadoc -->';",
        ] {
            assert!(!has_generated_header_bytes(authored.as_bytes()));
        }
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
    fn recognizes_bundled_library_headers() {
        assert!(has_bundled_vendor_header(
            b"/*!\n Highlight.js v11.11.1\n (c) Josh Goebel\n License: BSD-3-Clause\n */"
        ));
        assert!(!has_bundled_vendor_header(
            b"// Project syntax highlighting implementation"
        ));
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
        assert!(super::classification::excludes_source_role(
            SourceRole::Test,
            false,
            false,
            false,
            false
        ));
        assert!(!super::classification::excludes_source_role(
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
}
