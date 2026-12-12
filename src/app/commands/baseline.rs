use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::cli::RepositoryViewOptions;
use crate::findings::{Finding, baseline_counts, read_baseline};
use crate::rule_catalog;
use crate::summary_command;
use crate::write_target::WriteTarget;

mod migration;

pub enum BaselineOutcome {
    Success,
    Empty,
}

pub fn execute(options: &RepositoryViewOptions) -> Result<BaselineOutcome, String> {
    let target = options.targets.first().map(String::as_str);
    if target == Some("migrate") {
        return migration::execute(options);
    }
    snapshot(options, target)
}

fn snapshot(
    options: &RepositoryViewOptions,
    target: Option<&str>,
) -> Result<BaselineOutcome, String> {
    let default_root = (target != Some("stats") && options.common.output.is_none())
        .then(|| options.common.root.canonicalize());
    let run = summary_command::analyze(&options.common)?;
    if run.prepared.files.is_empty() && !options.common.allow_empty {
        eprintln!("no source files found (use --allow-empty to allow this)");
        return Ok(BaselineOutcome::Empty);
    }
    let default_output;
    let output = if let Some(output) = &options.common.output {
        output.as_path()
    } else {
        default_output = PathBuf::from(&run.prepared.root).join(".code-buster-baseline");
        &default_output
    };
    let mut findings = run.findings;
    match target {
        Some("stats") => {
            let current = finding_keys(&findings);
            let (entries, matched) = baseline_counts(output, &current)?;
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "version": 1,
                    "command": "baseline stats",
                    "entries": entries,
                    "matched": matched,
                    "stale": entries - matched,
                    "current_findings": findings.len(),
                }))
                .map_err(|error| format!("failed to encode baseline statistics: {error}"))?
            );
        }
        target => {
            let write_error =
                |error| format!("failed to write baseline {}: {error}", output.display());
            let default_root = default_root.transpose().map_err(write_error)?;
            let destination =
                WriteTarget::new(output, default_root.as_deref()).map_err(write_error)?;
            if target == Some("prune") {
                let existing = read_baseline(Some(destination.path()))?;
                findings.retain(|finding| {
                    existing.contains(&finding.key()) || existing.contains(&finding.fingerprint())
                });
            }
            write_baseline(output, destination, &findings)?;
            let action = match target {
                Some("prune") => "pruned baseline",
                Some("update") => "updated baseline",
                _ => "wrote baseline",
            };
            println!("{action} {}", output.display());
        }
    }
    Ok(BaselineOutcome::Success)
}

fn finding_keys(findings: &[Finding]) -> BTreeSet<String> {
    findings
        .iter()
        .flat_map(|finding| [finding.key(), finding.fingerprint()])
        .collect()
}

fn write_baseline(
    path: &Path,
    destination: WriteTarget<'_>,
    findings: &[Finding],
) -> Result<(), String> {
    let existing = baseline_metadata(destination.path(), path)?;
    let entries = findings
        .iter()
        .map(|finding| {
            let fingerprint = finding.fingerprint();
            let mut entry = Map::new();
            entry.insert("status".to_owned(), json!("accepted"));
            entry.insert("reason".to_owned(), json!("baseline snapshot"));
            entry.insert("owner".to_owned(), json!(""));
            entry.insert("expiry".to_owned(), json!(""));
            entry.insert(
                "rule_version".to_owned(),
                json!(rule_catalog::metadata(&finding.code).map_or(1, |metadata| metadata.version)),
            );
            entry.insert("source_fingerprint".to_owned(), json!(fingerprint));
            entry.insert(
                "history".to_owned(),
                json!([{
                    "from": Value::Null,
                    "to": "accepted",
                    "reason": "baseline snapshot",
                }]),
            );
            if let Some(metadata) = existing.get(&fingerprint) {
                entry.extend(metadata.clone());
            }
            entry.insert("fingerprint".to_owned(), json!(fingerprint));
            if let Value::Object(mut current) = finding.to_json() {
                current.remove("security_kind");
                entry.extend(current);
            }
            Value::Object(entry)
        })
        .collect::<Vec<_>>();
    let encoded = serde_json::to_string_pretty(&json!({
        "schemaVersion": 2,
        "kind": "code-buster-triage-ledger",
        "entries": entries,
    }))
    .map_err(|error| format!("failed to encode baseline {}: {error}", path.display()))?;
    destination
        .publish(|file| file.write_all(encoded.as_bytes()))
        .map_err(|error| format!("failed to write baseline {}: {error}", path.display()))
}

fn baseline_metadata(
    path: &Path,
    displayed_path: &Path,
) -> Result<BTreeMap<String, Map<String, Value>>, String> {
    let source = match fs::read_to_string(path) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => {
            return Err(format!(
                "failed to read baseline {}: {error}",
                displayed_path.display()
            ));
        }
    };
    let Ok(decoded) = serde_json::from_str::<Value>(&source) else {
        return Ok(BTreeMap::new());
    };
    let entries = decoded
        .as_object()
        .and_then(|object| object.get("entries"))
        .unwrap_or(&decoded);
    let mut metadata = BTreeMap::new();
    for raw in entries.as_array().into_iter().flatten() {
        let Some(entry) = raw.as_object() else {
            continue;
        };
        let Some(fingerprint) = entry
            .get("fingerprint")
            .and_then(Value::as_str)
            .filter(|fingerprint| !fingerprint.is_empty())
        else {
            continue;
        };
        metadata.insert(fingerprint.to_owned(), entry.clone());
    }
    Ok(metadata)
}
