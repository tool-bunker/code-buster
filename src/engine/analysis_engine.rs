use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::dependency_graph::DependencyGraph;
use crate::finding_controls;
use crate::findings::Finding;
use crate::function_sources::{self, FunctionSource};
use crate::languages::dart::index::DartSourceIndex;
use crate::model::analysis::{AnalysisProfile, PreparedPreview, RulePackTiming};
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;
use crate::yagni_call_index::YagniCallIndex;

use super::execution_plan::ExecutionPlan;
use super::finding_order::order_findings;
use super::rule_packs::{RulePack, RulePackContext, RulePackOutput};

pub struct AnalysisOutput {
    pub findings: Vec<Finding>,
    pub family_durations_milliseconds: BTreeMap<String, u128>,
    pub profile: AnalysisProfile,
    collect_timings: bool,
}

struct AnalysisResources<'source> {
    functions: Vec<FunctionSource>,
    dart_index: Option<DartSourceIndex<'source>>,
}

pub fn analyze<'source>(
    prepared: &PreparedPreview,
    context: &'source SourceAnalysisContext<'source>,
    graph: &DependencyGraph,
    plan: &ExecutionPlan<'_>,
    collect_timings: bool,
) -> Result<AnalysisOutput, String> {
    validate_duplication_mode(prepared)?;

    let sources = context.sources();
    let mut output = AnalysisOutput {
        findings: Vec::new(),
        family_durations_milliseconds: BTreeMap::new(),
        profile: AnalysisProfile::default(),
        collect_timings,
    };
    let resources = prepare_analysis_resources(context, plan, &mut output);
    let yagni_call_index = prepare_yagni_call_index(plan, &resources.functions, &mut output);

    run_rule_pack_schedule(
        prepared,
        context,
        graph,
        plan,
        &resources,
        yagni_call_index.as_ref(),
        &mut output,
    )?;
    post_process_findings(prepared, context, sources, &mut output)?;
    Ok(output)
}

fn validate_duplication_mode(prepared: &PreparedPreview) -> Result<(), String> {
    let duplication_mode = prepared.config.duplication_mode.as_str();
    if matches!(duplication_mode, "exact" | "normalized" | "semantic") {
        Ok(())
    } else {
        Err(format!("unsupported duplication mode: {duplication_mode}"))
    }
}

fn prepare_analysis_resources<'source>(
    context: &'source SourceAnalysisContext<'source>,
    plan: &ExecutionPlan<'_>,
    output: &mut AnalysisOutput,
) -> AnalysisResources<'source> {
    let collect_timings = output.collect_timings;
    let functions = if plan.needs_functions {
        let started = collect_timings.then(Instant::now);
        let functions = function_sources::extract_in_context(context);
        if let Some(started) = started {
            record_shared_duration(output, "function-extraction", started.elapsed());
        }
        functions
    } else {
        Vec::new()
    };
    let dart_index = plan.needs_dart_index.then(|| {
        let started = collect_timings.then(Instant::now);
        let index = DartSourceIndex::new(context);
        if let Some(started) = started {
            record_shared_duration(output, "dart-index", started.elapsed());
        }
        index
    });
    AnalysisResources {
        functions,
        dart_index,
    }
}

fn prepare_yagni_call_index<'functions>(
    plan: &ExecutionPlan<'_>,
    functions: &'functions [FunctionSource],
    output: &mut AnalysisOutput,
) -> Option<YagniCallIndex<'functions>> {
    let collect_timings = output.collect_timings;
    plan.needs_yagni_index.then(|| {
        let started = collect_timings.then(Instant::now);
        let index = YagniCallIndex::new(functions);
        if let Some(started) = started {
            record_shared_duration(output, "yagni-index", started.elapsed());
        }
        index
    })
}

fn run_rule_pack_schedule<'source, 'functions>(
    prepared: &PreparedPreview,
    context: &'source SourceAnalysisContext<'source>,
    graph: &DependencyGraph,
    plan: &ExecutionPlan<'_>,
    resources: &'functions AnalysisResources<'source>,
    yagni_call_index: Option<&YagniCallIndex<'functions>>,
    output: &mut AnalysisOutput,
) -> Result<(), String> {
    let collect_timings = output.collect_timings;
    for pack in plan.packs() {
        let started = collect_timings.then(Instant::now);
        let RulePackOutput {
            findings: pack_findings,
            shared_durations_microseconds,
            rule_durations_microseconds,
        } = (pack.analyze)(&RulePackContext {
            prepared,
            source_context: context,
            graph,
            functions: &resources.functions,
            dart_index: resources.dart_index.as_ref(),
            yagni_index: yagni_call_index,
            prior_findings: &output.findings,
            selected_rule: plan.selected_rule(),
            collect_timings,
        })?;
        if let Some(started) = started {
            record_pack_duration(output, pack, started.elapsed());
            merge_detail_durations(
                &mut output.family_durations_milliseconds,
                &mut output.profile.shared_durations_microseconds,
                shared_durations_microseconds,
            );
            merge_detail_durations(
                &mut output.family_durations_milliseconds,
                &mut output.profile.rule_durations_microseconds,
                rule_durations_microseconds,
            );
        }
        output.findings.extend(pack_findings);
    }
    Ok(())
}

fn post_process_findings(
    prepared: &PreparedPreview,
    context: &SourceAnalysisContext<'_>,
    sources: &BTreeMap<String, String>,
    output: &mut AnalysisOutput,
) -> Result<(), String> {
    let started = output.collect_timings.then(Instant::now);
    let flutter = project_uses_flutter(context, sources);
    output
        .findings
        .retain(|finding| finding_is_enabled(finding, prepared, flutter));
    order_findings(&mut output.findings)?;
    if let Some(started) = started {
        record_shared_duration(output, "post-processing", started.elapsed());
    }
    Ok(())
}

fn project_uses_flutter(
    context: &SourceAnalysisContext<'_>,
    sources: &BTreeMap<String, String>,
) -> bool {
    context.auxiliary_files().iter().any(|(path, source)| {
        path.ends_with("pubspec.yaml")
            && source
                .lines()
                .any(|line| line.trim_start().starts_with("flutter:"))
    }) || sources
        .values()
        .any(|source| source.contains("package:flutter/"))
}

fn finding_is_enabled(finding: &Finding, prepared: &PreparedPreview, flutter: bool) -> bool {
    let group =
        rule_catalog::descriptor(&finding.code).map_or("security", |descriptor| descriptor.group);
    !prepared.config.disabled_rules.contains(&finding.code)
        && finding_controls::mode_for_code(&finding.code, &prepared.config, group) != "off"
        && rule_catalog::metadata(&finding.code).is_none_or(|metadata| {
            metadata.frameworks.is_empty()
                || metadata.frameworks.iter().all(|framework| {
                    prepared.config.frameworks.contains(*framework)
                        || *framework == "flutter" && flutter
                })
        })
}

fn record_pack_duration(output: &mut AnalysisOutput, pack: &RulePack, elapsed: Duration) {
    record_family_duration(
        &mut output.family_durations_milliseconds,
        pack.family,
        elapsed,
    );
    output.profile.rule_packs.push(RulePackTiming {
        id: pack.id.to_owned(),
        family: pack.family.to_owned(),
        duration_microseconds: elapsed.as_micros(),
    });
}

fn record_shared_duration(output: &mut AnalysisOutput, name: &str, elapsed: Duration) {
    record_family_duration(&mut output.family_durations_milliseconds, name, elapsed);
    *output
        .profile
        .shared_durations_microseconds
        .entry(name.to_owned())
        .or_default() += elapsed.as_micros();
}

fn record_family_duration(durations: &mut BTreeMap<String, u128>, name: &str, elapsed: Duration) {
    *durations.entry(name.to_owned()).or_default() += elapsed.as_millis();
}

fn merge_detail_durations(
    family_durations: &mut BTreeMap<String, u128>,
    profile_durations: &mut BTreeMap<String, u128>,
    details: BTreeMap<String, u128>,
) {
    for (name, duration_microseconds) in details {
        *family_durations.entry(name.clone()).or_default() += duration_microseconds / 1_000;
        *profile_durations.entry(name).or_default() += duration_microseconds;
    }
}
