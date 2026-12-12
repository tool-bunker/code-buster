//! Code Buster is a repository-aware static analyzer for AI-assisted development.
//!
//! Most users should install and run the `cb` command-line application:
//!
//! ```text
//! cargo install code-buster --locked
//! cb summary
//! ```
//!
//! See the [Code Buster documentation](https://toolbunker.dev/codebuster/docs/)
//! for installation, configuration, commands, and rule documentation.

#![warn(missing_docs)]

mod app;
mod engine;
mod graph;
mod languages;
mod model;
mod reporting;
mod rules;

use app::cli;
use app::commands::{
    baseline as baseline_command, completions as completions_command,
    complexity as complexity_command, config as config_command, dead as dead_command,
    doctor as doctor_command, duplication as duplication_command, explain as explain_command,
    fix as fix_command, graph as graph_command, hotspots as hotspots_command, init as init_command,
    preview, quality as quality_command, repository_view as repository_view_command,
    rules as rules_command, structure as structure_command, summary as summary_command,
    update as update_command, workflow as workflow_command,
};
use engine::{
    analysis_cache, analysis_engine, discovery, finding_controls, repository_defaults,
    semantic_diff, source_analysis_context,
};
use graph::{
    architecture as architecture_graph, dead_analysis, dependency as dependency_graph,
    export_analysis,
};
use languages::{
    cpp::rules as cpp_rules,
    csharp::rules as csharp_rules,
    css::rules as css_rules,
    dart::{
        analyzer_config as dart_analyzer_config, core as dart_core_rules,
        flutter_build as dart_flutter_build, lifecycle as dart_lifecycle,
        model_contracts as dart_model_contracts, model_duplication as dart_model_duplication,
        mvvm as dart_mvvm_rules, null_assertion as dart_null_assertion, oop as dart_oop_rules,
        package_cycle as dart_package_cycle, performance as dart_performance,
        reliability as dart_reliability, security as dart_security,
    },
    functions as function_sources,
    go::rules as go_rules,
    html::rules as html_rules,
    java::rules as java_rules,
    lua::rules as lua_rules,
    mojo::rules as mojo_rules,
    nim::rules as nim_rules,
    python::rules as python_rules,
    rust::rules as rust_rules,
    shell::rules as shell_rules,
    sql::rules as sql_rules,
    typescript::rules as typescript_rules,
    wren::rules as wren_rules,
};
use model::{config, findings, options};
use reporting::write_target;
use reporting::{report, sarif_ingestion};
use rules::{
    advanced_duplication, ai_security as ai_security_rules, cargo as cargo_rules,
    catalog as rule_catalog, clean_code as clean_code_rules, complexity, constant_arguments,
    diff_quality as diff_quality_rules, duplication, feature_flags,
    frameworks::{
        bevy as bevy_rules, fastapi as fastapi_rules, flutter as flutter_quality_rules,
        pixijs as pixijs_rules, react as react_rules, svelte as svelte_rules,
    },
    generated_code_risks, generic as generic_rules, github_actions as github_actions_rules,
    layout as layout_rules, object_soup as object_soup_rules, oop as oop_rules,
    pattern as pattern_rules, regex as regex_rules,
    repository_contracts as repository_contract_rules,
    repository_policy as repository_policy_rules, runtime_bootstrap as runtime_bootstrap_rule,
    sql_inline as sql_inline_rule, structure, trivial_wrappers, ui_consistency,
    yagni as yagni_rules, yagni_call_index, yagni_concentration,
};

use std::ffi::OsString;
use std::process::ExitCode;

/// Runs Code Buster with the supplied command-line arguments.
///
/// The arguments must not include the executable name. The returned exit code
/// is the status produced by the selected Code Buster command.
///
/// Most applications should invoke the installed `cb` executable instead of
/// using this library entry point directly.
pub fn run(arguments: impl IntoIterator<Item = OsString>) -> ExitCode {
    let command = match cli::parse(arguments) {
        Ok(command) => command,
        Err(error) => {
            if error.starts_with("Unknown Code Buster command:")
                || error == "--no-cache cannot be combined with --cache-dir"
            {
                eprintln!("{error}\n{}", cli::argument_usage());
            } else {
                eprintln!("{error}");
            }
            return ExitCode::from(2);
        }
    };
    execute_command(command).unwrap_or_else(error_exit)
}

fn execute_command(command: cli::Command) -> Result<ExitCode, String> {
    match command {
        cli::Command::Help => {
            println!("{}", cli::usage(reporting::terminal::colors_enabled()));
            Ok(ExitCode::SUCCESS)
        }
        cli::Command::Version => {
            println!("cb {}", env!("CARGO_PKG_VERSION"));
            println!("runtime: Rust");
            Ok(ExitCode::SUCCESS)
        }
        cli::Command::Report(options, report) => execute_report(&options, report),
        cli::Command::Baseline(options) => baseline_command::execute(&options).map(ExitCode::from),
        cli::Command::Fix(options) => fix_command::execute(&options).map(ExitCode::from),
        cli::Command::Update(options) => update_command::execute(&options).map(ExitCode::from),
        cli::Command::Config(options) => config_command::execute(&options).map(success),
        cli::Command::Completions(shell) => {
            completions_command::execute(&shell);
            Ok(ExitCode::SUCCESS)
        }
        cli::Command::Init(options) => init_command::execute(&options).map(ExitCode::from),
    }
}

fn execute_report(
    options: &cli::RepositoryViewOptions,
    report: cli::ReportCommand,
) -> Result<ExitCode, String> {
    let common = &options.common;
    match report {
        cli::ReportCommand::Summary => summary_command::execute(common).map(ExitCode::from),
        cli::ReportCommand::Quality(view) => quality_exit(common, view),
        cli::ReportCommand::Review(view) => review_exit(common, view),
        cli::ReportCommand::ConfigFiles => preview::execute(common).map(success),
        cli::ReportCommand::Dead => dead_command::execute(common).map(ExitCode::from),
        cli::ReportCommand::Graph => graph_command::execute(common).map(ExitCode::from),
        cli::ReportCommand::Rules => rules_exit(options),
        cli::ReportCommand::Inspect(view) => inspect_exit(options, view),
        cli::ReportCommand::Doctor => doctor_command::execute(common).map(success),
        cli::ReportCommand::Duplication => duplication_command::execute(common).map(ExitCode::from),
    }
}

fn rules_exit(options: &cli::RepositoryViewOptions) -> Result<ExitCode, String> {
    if options.targets.is_empty() {
        rules_command::execute(&options.common).map(success)
    } else {
        explain_command::execute(options).map(ExitCode::from)
    }
}

fn inspect_exit(
    options: &cli::RepositoryViewOptions,
    view: cli::InspectView,
) -> Result<ExitCode, String> {
    let result = match view {
        cli::InspectView::Details => repository_view_command::execute_inspect(options),
        cli::InspectView::Related => repository_view_command::execute_related(options),
        cli::InspectView::Why => repository_view_command::execute_why(options),
        cli::InspectView::Path => repository_view_command::execute_path(options),
    };
    result.map(ExitCode::from)
}

fn review_exit(
    options: &options::PreviewOptions,
    view: cli::ReviewView,
) -> Result<ExitCode, String> {
    match view {
        cli::ReviewView::Findings => {
            summary_command::execute_report(options, "review").map(ExitCode::from)
        }
        cli::ReviewView::Plan => workflow_command::execute_plan(options).map(success),
        cli::ReviewView::Actions => workflow_command::execute_actions(options).map(ExitCode::from),
    }
}

fn quality_exit(
    options: &options::PreviewOptions,
    view: cli::QualityView,
) -> Result<ExitCode, String> {
    match view {
        cli::QualityView::Overview => quality_command::execute_quality(options).map(ExitCode::from),
        cli::QualityView::Score => quality_command::execute_score(options).map(success),
        cli::QualityView::Complexity => complexity_command::execute(options).map(ExitCode::from),
        cli::QualityView::Hotspots => hotspots_command::execute(options).map(ExitCode::from),
        cli::QualityView::Structure => structure_command::execute(options).map(ExitCode::from),
    }
}

fn success((): ()) -> ExitCode {
    ExitCode::SUCCESS
}

fn error_exit(error: String) -> ExitCode {
    eprintln!("{error}");
    ExitCode::from(2)
}

impl From<baseline_command::BaselineOutcome> for ExitCode {
    fn from(outcome: baseline_command::BaselineOutcome) -> Self {
        match outcome {
            baseline_command::BaselineOutcome::Success => Self::SUCCESS,
            baseline_command::BaselineOutcome::Empty => Self::from(1),
        }
    }
}

impl From<fix_command::FixOutcome> for ExitCode {
    fn from(outcome: fix_command::FixOutcome) -> Self {
        match outcome {
            fix_command::FixOutcome::Success => Self::SUCCESS,
            fix_command::FixOutcome::Empty => Self::from(1),
        }
    }
}

impl From<update_command::UpdateOutcome> for ExitCode {
    fn from(outcome: update_command::UpdateOutcome) -> Self {
        match outcome {
            update_command::UpdateOutcome::Success => Self::SUCCESS,
            update_command::UpdateOutcome::Refused => Self::from(2),
            update_command::UpdateOutcome::Failed(code) => Self::from(code),
        }
    }
}

impl From<init_command::InitOutcome> for ExitCode {
    fn from(outcome: init_command::InitOutcome) -> Self {
        match outcome {
            init_command::InitOutcome::Created => Self::SUCCESS,
            init_command::InitOutcome::Exists => Self::from(1),
        }
    }
}

impl From<summary_command::SummaryOutcome> for ExitCode {
    fn from(outcome: summary_command::SummaryOutcome) -> Self {
        match outcome {
            summary_command::SummaryOutcome::Success => Self::SUCCESS,
            summary_command::SummaryOutcome::Empty => Self::from(1),
            summary_command::SummaryOutcome::Findings => Self::from(2),
        }
    }
}

impl From<dead_command::DeadOutcome> for ExitCode {
    fn from(outcome: dead_command::DeadOutcome) -> Self {
        match outcome {
            dead_command::DeadOutcome::Success => Self::SUCCESS,
            dead_command::DeadOutcome::Empty => Self::from(1),
            dead_command::DeadOutcome::Findings => Self::from(2),
        }
    }
}

impl From<graph_command::GraphOutcome> for ExitCode {
    fn from(outcome: graph_command::GraphOutcome) -> Self {
        match outcome {
            graph_command::GraphOutcome::Success => Self::SUCCESS,
            graph_command::GraphOutcome::Empty => Self::from(1),
        }
    }
}

impl From<duplication_command::DuplicationOutcome> for ExitCode {
    fn from(outcome: duplication_command::DuplicationOutcome) -> Self {
        match outcome {
            duplication_command::DuplicationOutcome::Success => Self::SUCCESS,
            duplication_command::DuplicationOutcome::Empty => Self::from(1),
            duplication_command::DuplicationOutcome::Findings => Self::from(2),
        }
    }
}

impl From<repository_view_command::RepositoryViewOutcome> for ExitCode {
    fn from(outcome: repository_view_command::RepositoryViewOutcome) -> Self {
        match outcome {
            repository_view_command::RepositoryViewOutcome::Success => Self::SUCCESS,
            repository_view_command::RepositoryViewOutcome::Findings => Self::from(2),
            repository_view_command::RepositoryViewOutcome::NotFound => Self::from(1),
            repository_view_command::RepositoryViewOutcome::Usage => Self::from(64),
        }
    }
}

impl From<workflow_command::WorkflowOutcome> for ExitCode {
    fn from(outcome: workflow_command::WorkflowOutcome) -> Self {
        match outcome {
            workflow_command::WorkflowOutcome::Success => Self::SUCCESS,
            workflow_command::WorkflowOutcome::Findings => Self::from(2),
        }
    }
}

impl From<quality_command::QualityOutcome> for ExitCode {
    fn from(outcome: quality_command::QualityOutcome) -> Self {
        match outcome {
            quality_command::QualityOutcome::Success => Self::SUCCESS,
            quality_command::QualityOutcome::Findings => Self::from(2),
        }
    }
}

impl From<complexity_command::ComplexityOutcome> for ExitCode {
    fn from(outcome: complexity_command::ComplexityOutcome) -> Self {
        match outcome {
            complexity_command::ComplexityOutcome::Success => Self::SUCCESS,
            complexity_command::ComplexityOutcome::Empty => Self::from(1),
            complexity_command::ComplexityOutcome::Findings => Self::from(2),
        }
    }
}

impl From<hotspots_command::HotspotsOutcome> for ExitCode {
    fn from(outcome: hotspots_command::HotspotsOutcome) -> Self {
        match outcome {
            hotspots_command::HotspotsOutcome::Success => Self::SUCCESS,
            hotspots_command::HotspotsOutcome::Empty => Self::from(1),
        }
    }
}

impl From<structure_command::StructureOutcome> for ExitCode {
    fn from(outcome: structure_command::StructureOutcome) -> Self {
        match outcome {
            structure_command::StructureOutcome::Success => Self::SUCCESS,
            structure_command::StructureOutcome::Empty => Self::from(1),
            structure_command::StructureOutcome::Findings => Self::from(2),
        }
    }
}
