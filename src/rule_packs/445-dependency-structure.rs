use super::*;

pub(super) const PACK: RulePack = RulePack::main(
    "dependency-structure",
    "dependency-structure",
    &[],
    None,
    false,
    false,
    analyze,
);

#[derive(Default)]
struct Links<'a> {
    incoming: usize,
    outgoing: Vec<&'a str>,
}

impl Links<'_> {
    fn interior(&self) -> bool {
        self.incoming == 1 && self.outgoing.len() == 1
    }
}

type Network<'a> = BTreeMap<&'a str, Links<'a>>;

fn analyze(context: &RulePackContext<'_, '_, '_>) -> Result<RulePackOutput, String> {
    let graph = context.graph;
    let links = import_links(graph, context.source_context);
    let mut findings = Vec::new();
    for (&source, node) in &links {
        if !node.interior() {
            findings.extend(
                node.outgoing
                    .iter()
                    .filter_map(|first| linear_chain(graph, &links, source, first)),
            );
        }
        if node.incoming >= 5 && node.outgoing.len() <= 2 {
            findings.extend(unstable_dependency(graph, &links, source, node));
        }
    }
    Ok(RulePackOutput::findings(findings))
}

fn import_links<'a>(
    graph: &'a DependencyGraph,
    context: &SourceAnalysisContext<'_>,
) -> Network<'a> {
    let mut links = Network::new();
    // Go package imports expand to many files. Rust mod declarations
    // represent ownership, even when the parent never imports the child.
    for (path, edges) in graph.cycle_edges() {
        let source = path.as_ref();
        if source.ends_with(".go") || !graph.contains(source) {
            continue;
        }
        let imports = source
            .ends_with(".rs")
            .then(|| crate::dependency_graph::rust_import_lines(&context.rust_facts(source).0));
        for (target, line) in edges {
            if imports.as_ref().is_some_and(|lines| !lines.contains(line)) {
                continue;
            }
            links.entry(target.as_ref()).or_default().incoming += 1;
            links
                .entry(source)
                .or_default()
                .outgoing
                .push(target.as_ref());
        }
    }
    links
}

fn unstable_dependency(
    graph: &DependencyGraph,
    links: &Network<'_>,
    source: &str,
    node: &Links<'_>,
) -> Option<Finding> {
    let importers = node.incoming;
    let targets = node
        .outgoing
        .iter()
        .copied()
        .filter(|target| {
            let dependency = &links[target];
            dependency.incoming == 1
                && dependency.outgoing.len() >= 8
                && !dependency.outgoing.contains(&source)
        })
        .collect::<Vec<_>>();
    if targets.is_empty() {
        return None;
    }
    let message = format!(
        "{importers} files depend on this module, the sole importer of {} (8 or more local dependencies each)",
        targets.join(", ")
    );
    Some(finding(
        graph,
        "unstable-dependency",
        source,
        message,
        targets,
    ))
}

// A linear interior has just one predecessor. Starting only at a
// non-interior node skips closed cycles and visits each segment once.
fn linear_chain<'a>(
    graph: &DependencyGraph,
    links: &Network<'a>,
    source: &str,
    first: &'a str,
) -> Option<Finding> {
    let mut next = first;
    let mut chain = Vec::new();
    while links[next].interior() {
        chain.push(next);
        next = links[next].outgoing[0];
    }
    if next == source || chain.len() < 7 {
        return None;
    }
    chain.push(next);
    let message = format!(
        "{} consecutive local dependency edges starting with {first}",
        chain.len()
    );
    Some(finding(
        graph,
        "long-dependency-chain",
        source,
        message,
        chain,
    ))
}

fn finding(
    graph: &DependencyGraph,
    code: &str,
    source: &str,
    message: String,
    targets: Vec<&str>,
) -> Finding {
    let metadata = crate::rule_catalog::metadata(code).expect("dependency rule metadata");
    let line = graph.cycle_edges()[source][targets[0]];
    Finding {
        code: code.to_owned(),
        severity: crate::findings::Severity::Info,
        path: source.to_owned(),
        line,
        end_line: line,
        message,
        confidence: "medium".to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: targets.into_iter().map(str::to_owned).collect(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}
