use super::{
    Class, Project, TYPE_CALL, base_type, direct_body, excluded_analysis_class, finding,
    mask_strings,
};
use crate::findings::Finding;
use crate::languages::line_at;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

static DART_LOCATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(?:\b([A-Za-z_$][\w$]*)\s*<)|(?:\b([A-Za-z_$][\w$]*)\s*\.\s*get\s*<))\s*([A-Za-z_$][\w$]*(?:<[^>]+>)?)\s*>\s*\(").unwrap()
});
const IGNORED_TYPES: &[&str] = &[
    "bool", "double", "dynamic", "int", "num", "Object", "String",
];

fn is_locator_name(name: &str) -> bool {
    matches!(
        name.replace('_', "").to_ascii_lowercase().as_str(),
        "getit" | "locator" | "servicelocator"
    )
}

fn identifier_pattern(identifier: &str) -> Regex {
    Regex::new(&format!(r"\b{}\b", regex::escape(identifier))).unwrap()
}

type ServiceLocatorGroups<'a> = BTreeMap<String, Vec<(&'a Class, BTreeSet<String>)>>;

struct QualifiedServiceLocator<'a> {
    locator: String,
    first: &'a Class,
    service_count: usize,
    class_count: usize,
    paths: BTreeSet<String>,
}

pub(super) fn service_locators(project: &Project) -> Vec<Finding> {
    collect_service_locator_groups(project)
        .into_iter()
        .filter_map(|(locator, uses)| qualify_service_locator(locator, uses))
        .map(service_locator_finding)
        .collect()
}

fn collect_service_locator_groups(project: &Project) -> ServiceLocatorGroups<'_> {
    let mut groups = ServiceLocatorGroups::new();
    for class in project
        .classes
        .iter()
        .filter(|class| !excluded_analysis_class(class))
    {
        for (locator, services) in class_service_locator_uses(class) {
            groups.entry(locator).or_default().push((class, services));
        }
    }
    groups
}

fn class_service_locator_uses(class: &Class) -> BTreeMap<String, BTreeSet<String>> {
    let mut services = BTreeMap::<String, BTreeSet<String>>::new();
    for method in &class.methods {
        let body = direct_body(&method.body);
        for capture in DART_LOCATOR.captures_iter(&body) {
            let Some(locator) = capture.get(1).or_else(|| capture.get(2)) else {
                continue;
            };
            let Some(service) = capture.get(3) else {
                continue;
            };
            if is_locator_name(locator.as_str()) {
                services
                    .entry(locator.as_str().to_owned())
                    .or_default()
                    .insert(service.as_str().to_owned());
            }
        }
    }
    services
}

fn qualify_service_locator<'a>(
    locator: String,
    mut uses: Vec<(&'a Class, BTreeSet<String>)>,
) -> Option<QualifiedServiceLocator<'a>> {
    let classes = uses
        .iter()
        .map(|(class, _)| format!("{}:{}", class.path, class.name))
        .collect::<BTreeSet<_>>();
    let paths = uses
        .iter()
        .map(|(class, _)| class.path.clone())
        .collect::<BTreeSet<_>>();
    let services = uses
        .iter()
        .flat_map(|(_, services)| services.iter().cloned())
        .collect::<BTreeSet<_>>();
    if classes.len() < 3 || paths.len() < 2 || services.len() < 3 {
        return None;
    }
    uses.sort_by(|left, right| {
        left.0
            .path
            .cmp(&right.0.path)
            .then_with(|| left.0.line.cmp(&right.0.line))
    });
    let first = uses.first().map(|(class, _)| *class)?;
    Some(QualifiedServiceLocator {
        locator,
        first,
        service_count: services.len(),
        class_count: classes.len(),
        paths,
    })
}

fn service_locator_finding(usage: QualifiedServiceLocator<'_>) -> Finding {
    finding(
        "oop-service-locator-dependency",
        &usage.first.path,
        usage.first.line,
        format!(
            "{} resolves {} service types from {} classes across {} files",
            usage.locator,
            usage.service_count,
            usage.class_count,
            usage.paths.len()
        ),
        "high",
        usage
            .paths
            .into_iter()
            .filter(|path| path != &usage.first.path)
            .collect(),
    )
}

#[derive(Clone, Copy)]
struct BoundaryPolicy {
    role: &'static str,
    suffix: &'static str,
    rule: &'static str,
    minimum_covered: usize,
    minimum_direct: usize,
}

const BOUNDARY_POLICIES: [BoundaryPolicy; 4] = [
    BoundaryPolicy {
        role: "factory",
        suffix: "Factory",
        rule: "oop-factory-bypass",
        minimum_covered: 1,
        minimum_direct: 1,
    },
    BoundaryPolicy {
        role: "facade",
        suffix: "Facade",
        rule: "oop-facade-bypass",
        minimum_covered: 3,
        minimum_direct: 2,
    },
    BoundaryPolicy {
        role: "repository",
        suffix: "Repository",
        rule: "oop-repository-bypass",
        minimum_covered: 1,
        minimum_direct: 1,
    },
    BoundaryPolicy {
        role: "proxy",
        suffix: "Proxy",
        rule: "oop-proxy-bypass",
        minimum_covered: 1,
        minimum_direct: 1,
    },
];

struct BoundaryCandidate<'a> {
    abstraction: &'a Class,
    policy: BoundaryPolicy,
    covered: BTreeSet<String>,
}

struct BoundaryBypass {
    path: String,
    offset: usize,
    direct_types: Vec<String>,
}

struct BoundaryUsage {
    use_count: usize,
    bypasses: Vec<BoundaryBypass>,
}

pub(super) fn boundary_bypasses(project: &Project) -> Vec<Finding> {
    let candidates = collect_boundary_candidates(project);
    if candidates.is_empty() {
        return Vec::new();
    }
    let masked_sources = project
        .sources
        .iter()
        .map(|(path, source)| (path.as_str(), mask_strings(source)))
        .collect::<Vec<_>>();
    let mut findings = Vec::new();
    for candidate in candidates {
        let Some(usage) =
            aggregate_boundary_usage(&candidate, &masked_sources).and_then(qualify_boundary_usage)
        else {
            continue;
        };
        findings.extend(boundary_bypass_findings(project, &candidate, usage));
    }
    findings
}

fn collect_boundary_candidates(project: &Project) -> Vec<BoundaryCandidate<'_>> {
    let mut candidates = Vec::new();
    for policy in BOUNDARY_POLICIES {
        for abstraction in project
            .classes
            .iter()
            .filter(|class| class.name.ends_with(policy.suffix))
        {
            let covered = covered_types(abstraction, policy.role);
            if covered.len() >= policy.minimum_covered {
                candidates.push(BoundaryCandidate {
                    abstraction,
                    policy,
                    covered,
                });
            }
        }
    }
    candidates
}

fn aggregate_boundary_usage(
    candidate: &BoundaryCandidate<'_>,
    sources: &[(&str, String)],
) -> Option<BoundaryUsage> {
    let boundary_pattern = identifier_pattern(&candidate.abstraction.name);
    let direct_patterns = candidate
        .covered
        .iter()
        .map(|type_name| {
            boundary_direct_pattern(type_name, candidate.policy.role)
                .map(|pattern| (type_name, pattern))
        })
        .collect::<Option<Vec<_>>>()?;
    let mut use_count = 0;
    let mut bypasses = Vec::new();
    for (path, code) in sources {
        if *path == candidate.abstraction.path {
            continue;
        }
        use_count += usize::from(boundary_pattern.is_match(code));
        let direct = collect_direct_boundary_accesses(code, &direct_patterns);
        if direct.len() >= candidate.policy.minimum_direct {
            bypasses.push(BoundaryBypass {
                path: (*path).to_owned(),
                offset: direct[0].1,
                direct_types: direct
                    .into_iter()
                    .map(|(type_name, _)| type_name.to_owned())
                    .collect(),
            });
        }
    }
    Some(BoundaryUsage {
        use_count,
        bypasses,
    })
}

fn boundary_direct_pattern(type_name: &str, role: &str) -> Option<Regex> {
    if role == "factory" {
        Regex::new(&format!(r"\b{}\s*\(", regex::escape(type_name))).ok()
    } else {
        Some(identifier_pattern(type_name))
    }
}

fn collect_direct_boundary_accesses<'a>(
    source: &str,
    patterns: &[(&'a String, Regex)],
) -> Vec<(&'a str, usize)> {
    let mut direct = patterns
        .iter()
        .filter_map(|(type_name, pattern)| {
            pattern
                .find(source)
                .map(|matched| (type_name.as_str(), matched.start()))
        })
        .collect::<Vec<_>>();
    direct.sort_by_key(|(_, offset)| *offset);
    direct
}

fn qualify_boundary_usage(usage: BoundaryUsage) -> Option<BoundaryUsage> {
    (usage.use_count >= 3 && usage.use_count > usage.bypasses.len()).then_some(usage)
}

fn boundary_bypass_findings(
    project: &Project,
    candidate: &BoundaryCandidate<'_>,
    usage: BoundaryUsage,
) -> Vec<Finding> {
    let use_count = usage.use_count;
    usage
        .bypasses
        .into_iter()
        .map(|mut bypass| {
            bypass.direct_types.sort();
            let line = project
                .sources
                .get(&bypass.path)
                .map_or(1, |source| line_at(source, bypass.offset));
            finding(
                candidate.policy.rule,
                &bypass.path,
                line,
                format!(
                    "{} accesses {} directly although {} is used by {} external files and is the dominant {} boundary",
                    bypass.path,
                    bypass.direct_types.join(", "),
                    candidate.abstraction.name,
                    use_count,
                    candidate.policy.role
                ),
                "high",
                Vec::new(),
            )
        })
        .collect()
}

fn covered_types(class: &Class, role: &str) -> BTreeSet<String> {
    if role == "factory" {
        let mut types = BTreeSet::new();
        for method in &class.methods {
            let body = direct_body(&method.body);
            types.extend(
                TYPE_CALL
                    .captures_iter(&body)
                    .map(|capture| base_type(&capture[1]))
                    .filter(|type_name| type_name != &class.name)
                    .filter(|type_name| {
                        !type_name.ends_with("Error") && !type_name.ends_with("Exception")
                    }),
            );
        }
        return types;
    }
    class
        .fields
        .iter()
        .filter(|field| !field.is_static)
        .map(|field| base_type(&field.type_name))
        .filter(|type_name| !IGNORED_TYPES.contains(&type_name.as_str()))
        .filter(|type_name| {
            role != "repository"
                || ["Client", "Dao", "Database", "DataSource", "Store"]
                    .iter()
                    .any(|suffix| type_name.ends_with(suffix))
        })
        .collect()
}
