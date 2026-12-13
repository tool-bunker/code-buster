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
    nodes_by_package
        .keys()
        .filter(|candidate| {
            imported == candidate.as_str() || imported.starts_with(&format!("{candidate}."))
        })
        .max_by_key(|candidate| candidate.len())
        .map(String::as_str)
}

fn emit_package_cycles(edges: &BTreeMap<String, BTreeSet<String>>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for component in strongly_connected_components(edges) {
        if let Some(finding) = package_cycle_finding(edges, &component) {
            findings.push(finding);
        }
    }
    findings
}

fn package_cycle_finding(
    edges: &BTreeMap<String, BTreeSet<String>>,
    component: &BTreeSet<String>,
) -> Option<Finding> {
    if component.len() < 2 {
        return None;
    }
    let cycle = representative_cycle(edges, component)?;
    let cycle_start = cycle.first()?;
    let represented = cycle.iter().cloned().collect::<BTreeSet<_>>();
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

struct Tarjan<'a> {
    edges: &'a BTreeMap<String, BTreeSet<String>>,
    next_index: usize,
    indices: BTreeMap<String, usize>,
    low_links: BTreeMap<String, usize>,
    stack: Vec<String>,
    on_stack: BTreeSet<String>,
    components: Vec<BTreeSet<String>>,
}

impl<'a> Tarjan<'a> {
    fn new(edges: &'a BTreeMap<String, BTreeSet<String>>) -> Self {
        Self {
            edges,
            next_index: 0,
            indices: BTreeMap::new(),
            low_links: BTreeMap::new(),
            stack: Vec::new(),
            on_stack: BTreeSet::new(),
            components: Vec::new(),
        }
    }

    fn collect_components(mut self) -> Vec<BTreeSet<String>> {
        for node in self.edges.keys() {
            if !self.indices.contains_key(node) {
                self.visit(node);
            }
        }
        self.components
    }

    fn visit(&mut self, node: &str) {
        let Some(dependencies) = self.edges.get(node) else {
            return;
        };
        self.begin_visit(node);
        for dependency in dependencies {
            self.follow_dependency(node, dependency);
        }
        self.finalize_component(node);
    }

    fn begin_visit(&mut self, node: &str) {
        let index = self.next_index;
        self.next_index += 1;
        self.indices.insert(node.to_owned(), index);
        self.low_links.insert(node.to_owned(), index);
        self.stack.push(node.to_owned());
        self.on_stack.insert(node.to_owned());
    }

    fn follow_dependency(&mut self, node: &str, dependency: &str) {
        if !self.edges.contains_key(dependency) {
            return;
        }
        if !self.indices.contains_key(dependency) {
            self.visit(dependency);
            self.apply_child_low_link(node, dependency);
        } else if self.on_stack.contains(dependency) {
            self.apply_back_edge(node, dependency);
        }
    }

    fn apply_child_low_link(&mut self, node: &str, dependency: &str) {
        let low = self.low_links[node].min(self.low_links[dependency]);
        self.low_links.insert(node.to_owned(), low);
    }

    fn apply_back_edge(&mut self, node: &str, dependency: &str) {
        let low = self.low_links[node].min(self.indices[dependency]);
        self.low_links.insert(node.to_owned(), low);
    }

    fn finalize_component(&mut self, node: &str) {
        if self.low_links[node] != self.indices[node] {
            return;
        }
        let mut component = BTreeSet::new();
        loop {
            let Some(member) = self.stack.pop() else {
                return;
            };
            let is_root = member == node;
            self.on_stack.remove(&member);
            component.insert(member);
            if is_root {
                break;
            }
        }
        self.components.push(component);
    }
}

fn strongly_connected_components(
    edges: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<BTreeSet<String>> {
    Tarjan::new(edges).collect_components()
}

fn representative_cycle(
    edges: &BTreeMap<String, BTreeSet<String>>,
    component: &BTreeSet<String>,
) -> Option<Vec<String>> {
    fn search(
        current: &str,
        start: &str,
        edges: &BTreeMap<String, BTreeSet<String>>,
        component: &BTreeSet<String>,
        path: &mut Vec<String>,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        path.push(current.to_owned());
        visited.insert(current.to_owned());
        let Some(dependencies) = edges.get(current) else {
            path.pop();
            return false;
        };
        for next in dependencies {
            if !component.contains(next) {
                continue;
            }
            if next == start {
                path.push(start.to_owned());
                return true;
            }
            if !visited.contains(next) && search(next, start, edges, component, path, visited) {
                return true;
            }
        }
        path.pop();
        false
    }
    let start = component.first()?;
    let mut path = Vec::new();
    let mut visited = BTreeSet::new();
    search(start, start, edges, component, &mut path, &mut visited).then_some(path)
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
