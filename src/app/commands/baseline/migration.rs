use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;

use serde_json::{Value, json};

use super::{RepositoryViewOptions, WriteTarget, summary};
use crate::app::{CommandResult, Outcome};
use crate::findings::{Finding, active_ledger_identity, complexity_parts};
use crate::model::analysis::PreparedPreview;
use crate::rule_catalog;

pub(super) fn execute(options: &RepositoryViewOptions) -> CommandResult {
    let mut scan = options.common.clone();
    let (Some(input), Some(output)) = (scan.baseline.take(), scan.output.take()) else {
        return Err("baseline migrate requires --baseline <ledger> and --output <new-file>".into());
    };
    if options.targets.len() != 1 || !scan.ingest_sarif.is_empty() || scan.changed_base.is_some() {
        return Err("baseline migrate requires a repository scan without imported reports".into());
    }
    if !input.is_file() {
        return Err(format!("expected a baseline file at {}", input.display()).into());
    }
    let bytes = fs::read(&input).map_err(|e| format!("cannot read {}: {e}", input.display()))?;
    let mut ledger: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid ledger: {e}"))?;
    if ledger["schemaVersion"] != 2 || ledger["kind"] != "code-buster-triage-ledger" {
        return Err("baseline migrate requires a schema 2 triage ledger".into());
    }
    let entries = ledger
        .get_mut("entries")
        .and_then(Value::as_array_mut)
        .ok_or("missing ledger entries")?;
    let run = summary::analyze(&scan)?;
    if run.prepared.files.is_empty() || !run.prepared.diagnostics.is_empty() {
        return Err("baseline migration requires a complete, nonempty scan".into());
    }
    let changed = migrate(entries, &run);
    let encoded = serde_json::to_vec_pretty(&ledger).map_err(|e| e.to_string())?;
    WriteTarget::new(&output, None)
        .and_then(|target| target.publish_new(|file| file.write_all(&encoded)))
        .map_err(|e| format!("cannot create {}: {e}", output.display()))?;
    println!(
        "migrated {changed} entries for review in {}",
        output.display()
    );
    Ok(Outcome::Success)
}

fn compatible(finding: &Finding, version: u64, old: &str, project: &PreparedPreview) -> bool {
    let code = finding.code.as_str();
    let current = finding.message.as_str();
    match (code, version) {
        ("large-file", 2) => project.sources.get(&finding.path).is_some_and(|source| {
            source.ends_with('\n')
                && old
                    == format!(
                        "{} lines > {}",
                        source.lines().count() + 1,
                        project.config.max_file_lines
                    )
        }),
        ("long-function", 1) => legacy_function_length(finding, old, project),
        ("complex-function", 15) => {
            let (Some((before, _, _)), Some((after, _, _))) =
                (complexity_parts(old), complexity_parts(current))
            else {
                return false;
            };
            before == after && before != "<anonymous>"
        }
        ("ts-inner-html", 7) => {
            old == "raw HTML injection sink used"
                && current == "JSX dangerouslySetInnerHTML injects HTML without proven sanitization"
        }
        _ => false,
    }
}

// Only transfer the old extra-line decision when the extracted function
// really ends in a newline. A shorter body alone is insufficient evidence.
fn legacy_function_length(finding: &Finding, old: &str, project: &PreparedPreview) -> bool {
    let Some(source) = project.sources.get(&finding.path) else {
        return false;
    };
    let sources = BTreeMap::from([(finding.path.clone(), source.clone())]);
    crate::function_sources::extract(&sources)
        .iter()
        .any(|function| {
            function.line == finding.line
                && function.name != "<anonymous>"
                && function.source.ends_with('\n')
                && old
                    == format!(
                        "{} has {} lines (threshold {})",
                        function.name,
                        function.source.lines().count() + 1,
                        project.config.max_function_lines
                    )
        })
}

// A fingerprint can cover multiple lines. Never transfer an old decision
// onto a second occurrence or a finding already represented in the ledger.
#[derive(Default)]
struct Candidates<'a> {
    locations: BTreeMap<(&'a str, &'a str, usize), Option<&'a Finding>>,
    current: BTreeSet<String>,
    prior: BTreeSet<String>,
    ambiguous: BTreeSet<String>,
}

impl<'a> Candidates<'a> {
    fn new(entries: &[Value], findings: &'a [Finding]) -> Self {
        let mut index = Self::default();
        for finding in findings {
            if !matches!(
                finding.code.as_str(),
                "complex-function" | "ts-inner-html" | "large-file" | "long-function"
            ) {
                continue;
            }
            let key = (finding.code.as_str(), finding.path.as_str(), finding.line);
            index
                .locations
                .entry(key)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(finding));
            let id = finding.fingerprint();
            if !index.current.insert(id.clone()) {
                index.ambiguous.insert(id);
            }
        }
        index.exclude_conflicts(entries);
        index
    }

    fn exclude_conflicts(&mut self, entries: &[Value]) {
        let mut seen = BTreeSet::new();
        for row in entries {
            if let Some(id) = row["fingerprint"].as_str()
                && !self.prior.insert(id.to_owned())
            {
                self.ambiguous.insert(id.to_owned());
            }
            if let (Some(code), Some(path), Some(line)) = (
                row["code"].as_str(),
                row["path"].as_str(),
                row["line"].as_u64(),
            ) && let Ok(line) = usize::try_from(line)
                && !seen.insert((code, path, line))
                && let Some(Some(finding)) = self.locations.get(&(code, path, line))
            {
                self.ambiguous.insert(finding.fingerprint());
            }
        }
    }

    fn replacement(&self, entry: &Value, project: &PreparedPreview) -> Option<&'a Finding> {
        entry["status"].as_str()?;
        let (code, path, message) = active_ledger_identity(entry)?;
        let line = usize::try_from(entry["line"].as_u64()?).ok()?;
        let finding = (*self.locations.get(&(code, path, line))?)?;
        let version = entry["rule_version"].as_u64()?;
        let old = entry["fingerprint"].as_str()?;
        let new = finding.fingerprint();
        if self.current.contains(old)
            || self.ambiguous.contains(old)
            || self.ambiguous.contains(&new)
            || self.prior.contains(&new)
        {
            return None;
        }
        compatible(finding, version, message, project).then_some(finding)
    }
}

fn migrate(entries: &mut [Value], run: &summary::AnalysisRun) -> usize {
    let mut index = Candidates::new(entries, &run.findings);
    let mut changed = 0;
    for entry in entries {
        let Some(finding) = index.replacement(entry, &run.prepared) else {
            continue;
        };
        let Some(metadata) = rule_catalog::metadata(&finding.code) else {
            continue;
        };
        let event = json!({
            "from": entry["status"], "to": entry["status"],
            "reason": "baseline identity migration",
            "previous_fingerprint": entry["fingerprint"],
            "previous_message": entry["message"],
            "previous_rule_version": entry["rule_version"],
        });
        let Some(history) = entry.get_mut("history").and_then(Value::as_array_mut) else {
            continue;
        };
        history.push(event);
        let new = finding.fingerprint();
        entry["message"] = json!(finding.message);
        if finding.code == "long-function" {
            entry["end_line"] = json!(finding.end_line);
        }
        entry["fingerprint"] = json!(new);
        entry["rule_version"] = json!(metadata.version);
        index.prior.insert(new);
        changed += 1;
    }
    changed
}
