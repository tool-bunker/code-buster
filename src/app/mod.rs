mod cli;
mod commands;
mod dispatch;

use std::ffi::OsString;
use std::process::ExitCode;

use crate::options::PreviewOptions;

pub(crate) fn run(arguments: impl IntoIterator<Item = OsString>) -> ExitCode {
    match cli::parse(arguments).and_then(dispatch::execute) {
        Ok(Outcome::Success) => ExitCode::SUCCESS,
        Ok(Outcome::Findings) => ExitCode::from(2),
        Err(error) => error.report(),
    }
}

type CommandResult = Result<Outcome, CliError>;

enum Outcome {
    Success,
    Findings,
}

impl Outcome {
    fn for_issues(options: &PreviewOptions, has_issues: bool) -> Self {
        if options.fail_on_issues && has_issues {
            Self::Findings
        } else {
            Self::Success
        }
    }
}

#[derive(Debug)]
enum CliError {
    Message(String),
    WithUsage(String),
    EmptySources,
    ConfigExists,
    NotFound(String),
    MissingTarget(&'static str),
    ChildExit(u8),
}

impl From<&str> for CliError {
    fn from(message: &str) -> Self {
        Self::Message(message.to_owned())
    }
}

impl From<String> for CliError {
    fn from(message: String) -> Self {
        Self::Message(message)
    }
}

impl CliError {
    fn report(self) -> ExitCode {
        let (code, message) = match self {
            Self::Message(message) => (2, message),
            Self::WithUsage(message) => (2, format!("{message}\n{}", cli::argument_usage())),
            Self::EmptySources => (
                1,
                "no source files found (use --allow-empty to allow this)".into(),
            ),
            Self::ConfigExists => (1, "config exists (use --force)".into()),
            Self::NotFound(message) => (1, message),
            Self::MissingTarget(message) => (64, message.to_owned()),
            // The updater already forwarded the child process's stdout and stderr.
            Self::ChildExit(code) => return ExitCode::from(code),
        };
        eprintln!("{message}");
        ExitCode::from(code)
    }
}
