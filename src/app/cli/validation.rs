use super::{InspectView, ParsedArguments, QualityView, ReportCommand, ReviewView};
use crate::app::CliError;
use crate::options::{PreviewOptions, ReportFormat};

pub(super) fn report_options(
    command: &str,
    parsed: &ParsedArguments,
) -> Result<(ReportFormat, Option<ReportCommand>), String> {
    let quality = select_view(
        command,
        "quality",
        QualityView::Overview,
        &[
            ("--score", parsed.score, QualityView::Score),
            ("--complexity", parsed.complexity, QualityView::Complexity),
            ("--hotspots", parsed.hotspots, QualityView::Hotspots),
            ("--structure", parsed.structure, QualityView::Structure),
        ],
    )?;
    let inspect = select_view(
        command,
        "inspect",
        InspectView::Details,
        &[
            ("--related", parsed.related, InspectView::Related),
            ("--why", parsed.why, InspectView::Why),
            ("--path", parsed.path, InspectView::Path),
        ],
    )?;
    validate_scope(command, parsed)?;
    let (format, review) = command_report_format(command, &parsed.format)?;
    let report = match command {
        "quality" => Some(ReportCommand::Quality(quality)),
        "review" => Some(ReportCommand::Review(review)),
        "inspect" => Some(ReportCommand::Inspect(inspect)),
        "config" => parsed.files.then_some(ReportCommand::ConfigFiles),
        _ => default_report(command),
    };
    Ok((format, report))
}

fn default_report(command: &str) -> Option<ReportCommand> {
    match command {
        "summary" => Some(ReportCommand::Summary),
        "dead" => Some(ReportCommand::Dead),
        "graph" => Some(ReportCommand::Graph),
        "rules" => Some(ReportCommand::Rules),
        "duplication" => Some(ReportCommand::Duplication),
        "doctor" => Some(ReportCommand::Doctor),
        _ => None,
    }
}

fn select_view<T: Copy>(
    command: &str,
    owner: &str,
    default: T,
    flags: &[(&str, bool, T)],
) -> Result<T, String> {
    let mut selected = flags.iter().filter(|(_, enabled, _)| *enabled).peekable();
    let Some(&(option, _, view)) = selected.next() else {
        return Ok(default);
    };
    if selected.peek().is_some() {
        let names = std::iter::once(option)
            .chain(selected.map(|&(name, _, _)| name))
            .collect::<Vec<_>>();
        return Err(format!("{} are mutually exclusive", names.join(", ")));
    }
    if command != owner {
        return Err(format!("{option} is only supported by cb {owner}"));
    }
    Ok(view)
}

fn validate_scope(command: &str, parsed: &ParsedArguments) -> Result<(), String> {
    if parsed.files && command != "config" {
        return Err("--files is only supported by cb config".to_owned());
    }
    validate_changes(command, parsed)?;
    if parsed.files && !parsed.targets.is_empty() {
        return Err("cb config --files does not accept a config action".to_owned());
    }
    Ok(())
}

fn validate_changes(command: &str, parsed: &ParsedArguments) -> Result<(), String> {
    if parsed.pr && command != "review" {
        return Err("--pr is only supported by cb review".to_owned());
    }
    if parsed.pr && (parsed.changed || parsed.changed_base.is_some()) {
        return Err("--pr cannot be combined with --changed or --changed-base".to_owned());
    }
    if parsed.changed && parsed.changed_base.is_some() {
        return Err("--changed cannot be combined with --changed-base".to_owned());
    }
    Ok(())
}

fn command_report_format(command: &str, value: &str) -> Result<(ReportFormat, ReviewView), String> {
    match (command, value) {
        ("review", "plan") => Ok((ReportFormat::Text, ReviewView::Plan)),
        ("review", "actions") => Ok((ReportFormat::Json, ReviewView::Actions)),
        (_, "plan" | "actions") => Err(format!("--format {value} is only supported by cb review")),
        _ => Ok((report_format(value)?, ReviewView::Findings)),
    }
}

fn report_format(value: &str) -> Result<ReportFormat, String> {
    match value {
        "text" => Ok(ReportFormat::Text),
        "json" => Ok(ReportFormat::Json),
        "ndjson" => Ok(ReportFormat::Ndjson),
        "markdown" => Ok(ReportFormat::Markdown),
        "sarif" => Ok(ReportFormat::Sarif),
        "junit" => Ok(ReportFormat::Junit),
        "mermaid" => Ok(ReportFormat::Mermaid),
        _ => Err(format!("Unknown Code Buster report format: {value}")),
    }
}

pub(super) fn cache_enabled(parsed: &ParsedArguments) -> Result<bool, String> {
    if parsed.profile && parsed.cache {
        return Err("--profile cannot be combined with --cache".to_owned());
    }
    if parsed.profile && parsed.cache_dir.is_some() {
        return Err("--profile cannot be combined with --cache-dir".to_owned());
    }
    Ok(!parsed.no_cache && !parsed.profile)
}

pub(super) fn analysis_options(options: &PreviewOptions, command: &str) -> Result<(), CliError> {
    if !options.cache_enabled && options.cache_directory.is_some() {
        return Err(CliError::WithUsage(
            "--no-cache cannot be combined with --cache-dir".into(),
        ));
    }
    if options.profile && command != "summary" {
        return Err("--profile is only supported by cb summary".into());
    }
    if options.profile && !matches!(&options.format, ReportFormat::Text | ReportFormat::Json) {
        return Err("--profile requires --format text or --format json".into());
    }
    Ok(())
}
