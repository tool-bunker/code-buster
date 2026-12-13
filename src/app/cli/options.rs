use std::path::PathBuf;

use super::{ConfigOptions, InitOptions, ParsedArguments, RepositoryViewOptions, revisions};
use crate::options::{PreviewOptions, ReportFormat};

pub(super) fn repository(
    parsed: ParsedArguments,
    format: ReportFormat,
    cache_enabled: bool,
) -> Result<RepositoryViewOptions, String> {
    let root = PathBuf::from(parsed.root);
    let changed_base = if parsed.pr {
        Some(revisions::resolve_pull_request_base(&root)?)
    } else if parsed.changed {
        Some("HEAD".to_owned())
    } else {
        parsed.changed_base
    };
    let common = PreviewOptions {
        root,
        language: parsed.language,
        languages: parsed.languages,
        format,
        top: parsed.top.parse().unwrap_or(0),
        includes: parsed.include,
        excludes: parsed.exclude,
        changed_base,
        verbose: parsed.verbose,
        profile: parsed.profile,
        include_all: parsed.include_all,
        include_tests: parsed.include_tests,
        include_examples: parsed.include_examples,
        include_vendored: parsed.include_vendored,
        only: parsed.only.unwrap_or_default(),
        dry_run: parsed.dry_run,
        changed_lines: parsed.changed_lines,
        ci: parsed.ci,
        force: parsed.force,
        allow_empty: parsed.allow_empty,
        fail_on_issues: parsed.fail_on_issues || parsed.ci,
        include_advisory: parsed.advisory,
        all_findings: parsed.all_findings,
        inactive_rules: parsed.inactive,
        finding_group: parsed.group.unwrap_or_default(),
        baseline: parsed.baseline.map(PathBuf::from),
        output: parsed.output.map(PathBuf::from),
        cache_enabled,
        cache_directory: parsed.cache_dir.map(PathBuf::from),
        ingest_sarif: parsed.ingest_sarif,
    };
    Ok(RepositoryViewOptions {
        common,
        targets: parsed.targets,
    })
}

pub(super) fn init(
    root: PathBuf,
    targets: Vec<String>,
    force: bool,
) -> Result<InitOptions, String> {
    fn resolve(value: &str) -> Option<&'static str> {
        crate::config::canonical_starter_profile(value)
            .or_else(|| crate::languages::canonical_name(value))
    }

    let (profile, target) = match targets.as_slice() {
        [] => (None, None),
        [value] => match resolve(value) {
            Some(profile) => (Some(profile.to_owned()), None),
            None => (None, Some(PathBuf::from(value))),
        },
        [profile, target] => {
            let profile =
                resolve(profile).ok_or_else(|| "Usage: cb init [profile] [path]".to_owned())?;
            (Some(profile.to_owned()), Some(PathBuf::from(target)))
        }
        _ => return Err("Usage: cb init [profile] [path]".to_owned()),
    };
    Ok(InitOptions {
        root,
        target,
        profile,
        force,
    })
}

pub(super) fn config(options: RepositoryViewOptions) -> ConfigOptions {
    let RepositoryViewOptions { common, targets } = options;
    ConfigOptions {
        root: common.root,
        language: common.language,
        languages: common.languages,
        format: common.format,
        target: targets.into_iter().next(),
        only: common.only,
        dry_run: common.dry_run,
        changed_lines: common.changed_lines,
        include_all: common.include_all,
        include_tests: common.include_tests,
        include_examples: common.include_examples,
        include_vendored: common.include_vendored,
    }
}
