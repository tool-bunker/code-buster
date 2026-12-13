use crate::app::cli::RepositoryViewOptions;
use crate::app::{CliError, CommandResult, Outcome};
use crate::rule_catalog;

pub fn execute(options: &RepositoryViewOptions) -> CommandResult {
    let Some(code) = options.targets.first().filter(|code| !code.is_empty()) else {
        return Err(CliError::MissingTarget("rules requires a rule ID"));
    };
    let Some(rule) = rule_catalog::metadata(code) else {
        return Err(CliError::NotFound(format!(
            "unknown or unimplemented rule: {code}"
        )));
    };

    super::write_report(&options.common, |writer| {
        writeln!(writer, "{}", rule.id)?;
        writeln!(writer, "Version: {}", rule.version)?;
        writeln!(writer, "Semantic maturity: {}", rule.semantic_maturity)?;
        writeln!(writer, "Security kind: {}", rule.security_kind)?;
        writeln!(writer, "Taxonomy: {}", rule.taxonomy.join(", "))?;
        writeln!(writer, "Requirements: {}", rule.requirements.join(", "))?;
        if rule.languages.is_empty() {
            writeln!(writer, "Languages: descriptor-derived")?;
        } else {
            writeln!(writer, "Languages: {}", rule.languages.join(", "))?;
        }
        if !rule.frameworks.is_empty() {
            writeln!(writer, "Frameworks: {}", rule.frameworks.join(", "))?;
        }
        if !rule.language_versions.is_empty() {
            writeln!(
                writer,
                "Language versions: {}",
                rule.language_versions
                    .iter()
                    .map(|(language, version)| format!("{language} {version}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
        }
        if !rule.limitations.is_empty() {
            writeln!(writer, "Limitations: {}", rule.limitations.join("; "))?;
        }
        writeln!(writer)?;
        writeln!(writer, "What it means:")?;
        writeln!(writer, "  {}", rule.why)?;
        writeln!(writer)?;
        if rule.id == "feature-flag" {
            writeln!(
                writer,
                "Review note: Some project-specific flag containers may be false positives."
            )?;
            writeln!(writer)?;
        }
        writeln!(writer, "Suggested fixes:")?;
        writeln!(writer, "  {}", rule.suggestion)
    })?;
    Ok(Outcome::Success)
}
