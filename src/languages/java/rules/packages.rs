use super::finding;
use crate::findings::Finding;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn package_cycles(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let packages = index_packages(sources);
    let edges = build_package_graph(sources, &packages);
    emit_package_cycles(&edges)
}

struct PackageIndex<'a> {
    owners: BTreeMap<&'a str, (String, String)>,
    nodes_by_package: BTreeMap<String, BTreeSet<String>>,
}

fn index_packages<'a>(sources: &BTreeMap<&'a str, &str>) -> PackageIndex<'a> {
    let mut owners = BTreeMap::new();
    let mut nodes_by_package = BTreeMap::<String, BTreeSet<String>>::new();
    for (&path, source) in sources {
        let Some(package) = PACKAGE
            .captures(source)
            .map(|capture| capture[1].to_owned())
        else {
            continue;
        };
        let module = module_for(path).to_owned();
        let node = package_node(&module, &package);
        owners.insert(path, (module, package.clone()));
        nodes_by_package.entry(package).or_default().insert(node);
    }
    PackageIndex {
        owners,
        nodes_by_package,
    }
}

fn build_package_graph(
    sources: &BTreeMap<&str, &str>,
    packages: &PackageIndex<'_>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut edges = packages
        .nodes_by_package
        .values()
        .flatten()
        .map(|node| (node.clone(), BTreeSet::new()))
        .collect::<BTreeMap<_, _>>();
    for (path, source) in sources {
        let Some((owner_module, owner_package)) = packages.owners.get(path) else {
            continue;
        };
        let owner_node = package_node(owner_module, owner_package);
        for import in IMPORT.captures_iter(source) {
            add_import_dependency(
                &mut edges,
                packages,
                owner_module,
                owner_package,
                &owner_node,
                &import[1],
            );
        }
    }
    edges
}

fn add_import_dependency(
    edges: &mut BTreeMap<String, BTreeSet<String>>,
    packages: &PackageIndex<'_>,
    owner_module: &str,
    owner_package: &str,
    owner_node: &str,
    imported: &str,
) {
    let Some(target) = resolve_import_target(packages, owner_module, owner_package, imported)
    else {
        return;
    };
    if target == owner_node {
        return;
    }
    let Some(owner_edges) = edges.get_mut(owner_node) else {
        return;
    };
    owner_edges.insert(target);
}

fn resolve_import_target(
    packages: &PackageIndex<'_>,
    owner_module: &str,
    owner_package: &str,
    imported: &str,
) -> Option<String> {
    let package = imported_package(&packages.nodes_by_package, imported)?;
    if package == owner_package {
        return None;
    }
    let candidates = &packages.nodes_by_package[package];
    let same_module = package_node(owner_module, package);
    if candidates.contains(&same_module) {
        Some(same_module)
    } else if candidates.len() == 1 {
        candidates.first().cloned()
    } else {
        None
    }
}

fn imported_package<'a>(
    nodes_by_package: &'a BTreeMap<String, BTreeSet<String>>,
    imported: &str,
) -> Option<&'a str> {
    // Check the longest package first, then strip class or member suffixes.
    let mut prefix = imported;
    loop {
        if let Some((name, _)) = nodes_by_package.get_key_value(prefix) {
            return Some(name);
        }
        prefix = prefix.rsplit_once('.')?.0;
    }
}

fn emit_package_cycles(edges: &BTreeMap<String, BTreeSet<String>>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for component in
        crate::graph::cycles::cyclic_components(edges.keys().map(String::as_str), |node| {
            edges[node].iter().map(String::as_str)
        })
    {
        if let Some(finding) = package_cycle_finding(edges, &component) {
            findings.push(finding);
        }
    }
    findings
}

fn package_cycle_finding(
    edges: &BTreeMap<String, BTreeSet<String>>,
    component: &BTreeSet<&str>,
) -> Option<Finding> {
    if component.len() < 2 {
        return None;
    }
    let cycle = representative_cycle(edges, component)?;
    let cycle_start = cycle.first()?;
    let represented = cycle.iter().copied().collect::<BTreeSet<_>>();
    let related = component
        .difference(&represented)
        .take(20)
        .map(|node| display_package_node(node))
        .collect::<Vec<_>>();
    let description = cycle.join(" -> ");
    let size_detail = if component.len() > represented.len() {
        format!(
            " ({} modules in strongly connected component)",
            component.len()
        )
    } else {
        String::new()
    };
    Some(finding(
        "java-package-cycle",
        &display_package_node(cycle_start),
        1,
        &format!("package cycle: {description}{size_detail}"),
        "high",
        related,
    ))
}

// Java package cycles must return to the first package, even when an
// earlier back edge would close a shorter cycle elsewhere in the component.
fn representative_cycle<'a>(
    edges: &'a BTreeMap<String, BTreeSet<String>>,
    component: &BTreeSet<&'a str>,
) -> Option<Vec<&'a str>> {
    let start = *component.first()?;
    let mut visited = BTreeSet::from([start]);
    let mut path = vec![(start, edges[start].iter())];
    while let Some((_, targets)) = path.last_mut() {
        let Some(next) = targets.next().map(String::as_str) else {
            path.pop();
            continue;
        };
        if next == start {
            let mut cycle = path.into_iter().map(|(node, _)| node).collect::<Vec<_>>();
            cycle.push(start);
            return Some(cycle);
        }
        if component.contains(next) && visited.insert(next) {
            path.push((next, edges[next].iter()));
        }
    }
    None
}

fn module_for(path: &str) -> &str {
    const STANDARD_MARKER: &str = "/src/main/java/";
    if let Some(index) = path.find(STANDARD_MARKER) {
        return &path[..index];
    }
    if let Some(rest) = path.strip_prefix("src/")
        && let Some(module_end) = rest.find('/')
        && rest[module_end + 1..].contains("/classes/")
    {
        return &path[..4 + module_end];
    }
    "."
}

fn package_node(module: &str, package: &str) -> String {
    if module == "." {
        package.to_owned()
    } else {
        format!("{module}::{package}")
    }
}

fn display_package_node(node: &str) -> String {
    if let Some((module, package)) = node.split_once("::") {
        let source_root = if module.starts_with("src/") {
            format!("{module}/share/classes")
        } else {
            format!("{module}/src/main/java")
        };
        format!("{source_root}/{}", package.replace('.', "/"))
    } else {
        node.replace('.', "/")
    }
}

static PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*package\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*;").unwrap()
});

static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*import\s+(?:static\s+)?([A-Za-z_]\w*(?:\.[A-Za-z_*]\w*)*)\s*;").unwrap()
});
