use std::fs;

use crate::app::cli::InitOptions;
use crate::app::{CliError, CommandResult, Outcome};
use crate::config::starter_config;

pub fn execute(options: &InitOptions) -> CommandResult {
    let root = options.target.as_ref().unwrap_or(&options.root);
    let path = root.join("code-buster.toml");
    if path.exists() && !options.force {
        return Err(CliError::ConfigExists);
    }
    fs::write(&path, starter_config(options.profile.as_deref()))
        .map_err(|error| format!("failed to write {}: {error}", path.display()))?;
    println!("created {}", path.display());
    Ok(Outcome::Success)
}
