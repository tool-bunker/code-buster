mod help;
mod options;
mod revisions;
mod validation;

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{ArgAction, Parser};

use super::CliError;
use crate::options::{PreviewOptions, ReportFormat};
pub(super) use help::{argument_usage, command_names, usage};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    Help,
    Version,
    Report(RepositoryViewOptions, ReportCommand),
    Update(PreviewOptions),
    Baseline(RepositoryViewOptions),
    Fix(PreviewOptions),
    Config(ConfigOptions),
    Completions(String),
    Init(InitOptions),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportCommand {
    Summary,
    Quality(QualityView),
    Review(ReviewView),
    ConfigFiles,
    Dead,
    Graph,
    Rules,
    Inspect(InspectView),
    Doctor,
    Duplication,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewView {
    Findings,
    Plan,
    Actions,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QualityView {
    Overview,
    Score,
    Complexity,
    Hotspots,
    Structure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InspectView {
    Details,
    Related,
    Why,
    Path,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitOptions {
    pub root: PathBuf,
    pub target: Option<PathBuf>,
    pub profile: Option<String>,
    pub force: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryViewOptions {
    pub common: PreviewOptions,
    pub targets: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigOptions {
    pub root: PathBuf,
    pub language: Option<String>,
    pub languages: Vec<String>,
    pub format: ReportFormat,
    pub target: Option<String>,
    pub only: String,
    pub dry_run: bool,
    pub changed_lines: bool,
    pub include_all: bool,
    pub include_tests: bool,
    pub include_examples: bool,
    pub include_vendored: bool,
}

#[derive(Debug, Parser)]
#[command(name = "cb", disable_help_flag = true, disable_version_flag = true)]
struct ParsedArguments {
    #[arg(short = 'r', long, default_value = ".")]
    root: String,
    #[arg(short = 'l', long = "lang", visible_alias = "language")]
    language: Option<String>,
    #[arg(long, value_delimiter = ',')]
    languages: Vec<String>,
    #[arg(
        short = 'n',
        long = "top",
        default_value = "0",
        allow_hyphen_values = true
    )]
    top: String,
    #[arg(long, default_value = "text")]
    format: String,
    #[arg(long)]
    include: Vec<String>,
    #[arg(long)]
    exclude: Vec<String>,
    #[arg(long)]
    only: Option<String>,
    #[arg(long)]
    baseline: Option<String>,
    #[arg(long, value_delimiter = ',')]
    ingest_sarif: Vec<String>,
    #[arg(long)]
    output: Option<String>,
    #[arg(long)]
    changed_base: Option<String>,
    #[arg(long)]
    changed: bool,
    #[arg(long)]
    pr: bool,
    #[arg(long)]
    changed_lines: bool,
    #[arg(long)]
    fail_on_issues: bool,
    #[arg(long)]
    verbose: bool,
    #[arg(long)]
    profile: bool,
    #[arg(long)]
    ci: bool,
    #[arg(long)]
    allow_empty: bool,
    #[arg(long = "cache", action = ArgAction::SetTrue)]
    cache: bool,
    #[arg(long = "no-cache", action = ArgAction::SetTrue)]
    no_cache: bool,
    #[arg(long)]
    cache_dir: Option<String>,
    #[arg(long = "all")]
    include_all: bool,
    #[arg(long)]
    advisory: bool,
    #[arg(long)]
    all_findings: bool,
    #[arg(long)]
    group: Option<String>,
    #[arg(long)]
    inactive: bool,
    #[arg(long)]
    include_tests: bool,
    #[arg(long)]
    include_examples: bool,
    #[arg(long)]
    include_vendored: bool,
    #[arg(long)]
    force: bool,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    score: bool,
    #[arg(long)]
    complexity: bool,
    #[arg(long)]
    hotspots: bool,
    #[arg(long)]
    structure: bool,
    #[arg(long)]
    related: bool,
    #[arg(long)]
    why: bool,
    #[arg(long)]
    path: bool,
    #[arg(long)]
    files: bool,
    #[arg(value_name = "COMMAND")]
    command: Option<String>,
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,
}

pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command, CliError> {
    let arguments = arguments.into_iter().collect::<Vec<_>>();
    if arguments
        .iter()
        .any(|argument| argument == "-h" || argument == "--help")
    {
        return Ok(Command::Help);
    }
    if arguments.iter().any(|argument| argument == "--version") {
        return Ok(Command::Version);
    }
    let mut parsed =
        ParsedArguments::try_parse_from(std::iter::once(OsString::from("cb")).chain(arguments))
            .map_err(|error| error.to_string().trim_end().to_owned())?;
    let command = parsed.command.take();
    let name = command.as_deref().unwrap_or("summary");
    // Keep diagnostic precedence stable. In particular, validate views and formats
    // before resolving a pull-request base, then check the resulting analysis options.
    let cache_enabled = validation::cache_enabled(&parsed)?;
    let (format, report) = validation::report_options(name, &parsed)?;
    let options = options::repository(parsed, format, cache_enabled)?;
    validation::analysis_options(&options.common, name)?;
    build_command(name, options, report)
}

fn build_command(
    name: &str,
    options: RepositoryViewOptions,
    report: Option<ReportCommand>,
) -> Result<Command, CliError> {
    if let Some(report) = report {
        return Ok(Command::Report(options, report));
    }
    Ok(match name {
        "version" => Command::Version,
        "update" => Command::Update(options.common),
        "baseline" => Command::Baseline(options),
        "fix" => Command::Fix(options.common),
        "completions" => Command::Completions(
            options
                .targets
                .into_iter()
                .next()
                .unwrap_or_else(|| "bash".to_owned()),
        ),
        "init" => Command::Init(options::init(
            options.common.root,
            options.targets,
            options.common.force,
        )?),
        "config" => Command::Config(options::config(options)),
        _ => {
            return Err(CliError::WithUsage(format!(
                "Unknown Code Buster command: {name}"
            )));
        }
    })
}
