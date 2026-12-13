use super::cli::{
    self, Command, InspectView, QualityView, ReportCommand, RepositoryViewOptions, ReviewView,
};
use super::commands::{
    baseline, completions, complexity, config, dead, doctor, duplication, explain, fix, graph,
    hotspots, init, preview, quality, repository_view, rules, structure, summary, update, workflow,
};
use super::{CommandResult, Outcome};
use crate::options::PreviewOptions;
use crate::reporting::terminal;

pub(super) fn execute(command: Command) -> CommandResult {
    match command {
        Command::Help => {
            println!("{}", cli::usage(terminal::colors_enabled()));
            Ok(Outcome::Success)
        }
        Command::Version => {
            println!("cb {}", env!("CARGO_PKG_VERSION"));
            println!("runtime: Rust");
            Ok(Outcome::Success)
        }
        Command::Completions(shell) => {
            completions::execute(&shell);
            Ok(Outcome::Success)
        }
        Command::Config(options) => config::execute(&options),
        Command::Update(options) => update::execute(&options),
        Command::Init(options) => init::execute(&options),
        Command::Baseline(options) => baseline::execute(&options),
        Command::Fix(options) => fix::execute(&options),
        Command::Report(options, report) => execute_report(&options, report),
    }
}

fn execute_report(options: &RepositoryViewOptions, report: ReportCommand) -> CommandResult {
    let common = &options.common;
    match report {
        ReportCommand::Summary => summary::execute(common),
        ReportCommand::Review(view) => execute_review(common, view),
        ReportCommand::Quality(view) => execute_quality(common, view),
        ReportCommand::Inspect(view) => execute_inspect(options, view),
        ReportCommand::Rules => execute_rules(options),
        ReportCommand::ConfigFiles => preview::execute(common),
        ReportCommand::Doctor => doctor::execute(common),
        ReportCommand::Dead => dead::execute(common),
        ReportCommand::Graph => graph::execute(common),
        ReportCommand::Duplication => duplication::execute(common),
    }
}

fn execute_review(options: &PreviewOptions, view: ReviewView) -> CommandResult {
    match view {
        ReviewView::Findings => summary::execute_review(options),
        ReviewView::Plan => workflow::execute_plan(options),
        ReviewView::Actions => workflow::execute_actions(options),
    }
}

fn execute_quality(options: &PreviewOptions, view: QualityView) -> CommandResult {
    match view {
        QualityView::Overview => quality::execute_quality(options),
        QualityView::Score => quality::execute_score(options),
        QualityView::Complexity => complexity::execute(options),
        QualityView::Hotspots => hotspots::execute(options),
        QualityView::Structure => structure::execute(options),
    }
}

fn execute_inspect(options: &RepositoryViewOptions, view: InspectView) -> CommandResult {
    match view {
        InspectView::Details => repository_view::execute_inspect(options),
        InspectView::Related => repository_view::execute_related(options),
        InspectView::Why => repository_view::execute_why(options),
        InspectView::Path => repository_view::execute_path(options),
    }
}

fn execute_rules(options: &RepositoryViewOptions) -> CommandResult {
    if options.targets.is_empty() {
        rules::execute(&options.common)
    } else {
        explain::execute(options)
    }
}
