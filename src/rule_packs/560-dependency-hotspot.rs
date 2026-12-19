use super::*;

pub(super) const PACK: RulePack = RulePack::after_main(
    "dependency-hotspot",
    "dependency-hotspot",
    false,
    false,
    analyze,
);

const MIN_IMPORTERS: usize = 5;
const MIN_DEPENDENCIES: usize = 8;

struct Candidate<'a> {
    function: &'a Finding,
    dependencies: usize,
    examples: Vec<&'a str>,
    importers: BTreeSet<&'a str>,
}

fn analyze(context: &RulePackContext<'_, '_, '_>) -> Result<RulePackOutput, String> {
    let graph = context.graph;
    // Reuse measured complexity, including its language-specific exclusions.
    let mut functions = BTreeMap::new();
    for finding in context
        .prior_findings
        .iter()
        .filter(|f| f.code == "complex-function")
    {
        functions.entry(finding.path.as_str()).or_insert(finding);
    }
    let mut candidates = functions
        .into_iter()
        .filter_map(|(path, function)| {
            candidate(graph, function).map(|candidate| (path, candidate))
        })
        .collect::<BTreeMap<_, _>>();
    if candidates.is_empty() {
        return Ok(RulePackOutput::default());
    }
    for source in graph.nodes() {
        for target in graph.dependencies(source) {
            if let Some(candidate) = candidates.get_mut(target) {
                candidate.importers.insert(unit(source));
            }
        }
    }
    let findings = candidates
        .into_values()
        .filter(|candidate| candidate.importers.len() >= MIN_IMPORTERS)
        .map(hotspot)
        .collect();
    Ok(RulePackOutput::findings(findings))
}

// Go imports resolve to every file in a package. Count directories on both
// sides so splitting one package across files cannot create a hotspot.
fn unit(path: &str) -> &str {
    if path.ends_with(".go") {
        path.rsplit_once('/').map_or(".", |(dir, _)| dir)
    } else {
        path
    }
}

fn candidate<'a>(graph: &'a DependencyGraph, function: &'a Finding) -> Option<Candidate<'a>> {
    let mut seen = BTreeSet::new();
    let mut examples = Vec::new();
    for target in graph.dependencies(&function.path) {
        if seen.insert(unit(target)) && examples.len() < MIN_DEPENDENCIES {
            examples.push(target);
        }
    }
    (seen.len() >= MIN_DEPENDENCIES).then_some(Candidate {
        function,
        dependencies: seen.len(),
        examples,
        importers: BTreeSet::new(),
    })
}

fn hotspot(candidate: Candidate<'_>) -> Finding {
    let metadata = crate::rule_catalog::metadata("dependency-hotspot").expect("hotspot metadata");
    let function = candidate.function;
    let importers = candidate.importers.len();
    let dependencies = candidate.dependencies;
    let connectivity = if function.path.ends_with(".go") {
        format!(
            "{importers} packages import this package and this file imports {dependencies} local packages"
        )
    } else {
        format!(
            "{importers} files depend on this file and it depends on {dependencies} local files"
        )
    };
    Finding {
        code: metadata.id.to_owned(),
        severity: crate::findings::Severity::Info,
        path: function.path.clone(),
        line: function.line,
        end_line: function.end_line,
        message: format!("{connectivity} ({})", function.message),
        confidence: "medium".to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: candidate.examples.into_iter().map(str::to_owned).collect(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}
