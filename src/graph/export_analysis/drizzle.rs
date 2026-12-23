use crate::dependency_graph::javascript_binding_imports;
use regex::Regex;
use std::sync::LazyLock;

// Only a runtime import with the original local name establishes the API.
fn imported(source: &str, masked: &str, name: &str) -> bool {
    javascript_binding_imports(source, masked).any(|range| {
        let statement = &source[range.clone()];
        let Some((_, module)) = statement.rsplit_once("from") else {
            return false;
        };
        let module = module.trim().trim_matches(['\'', '"']);
        let matches_module = match name {
            "drizzle" => module.starts_with("drizzle-orm/"),
            "relations" => module == "drizzle-orm",
            "pgTable" => module == "drizzle-orm/pg-core",
            "mysqlTable" => module == "drizzle-orm/mysql-core",
            "sqliteTable" => module == "drizzle-orm/sqlite-core",
            _ => false,
        };
        let Some((prefix, bindings)) = masked[range].split_once('{') else {
            return false;
        };
        matches_module
            && prefix.trim() == "import"
            && bindings
                .split_once('}')
                .is_some_and(|(items, _)| items.split(',').any(|item| item.trim() == name))
    })
}

// A namespace passed as the schema option registers all its table and
// relation objects, including objects forwarded through export-star modules.
pub(super) fn schemas<'a>(source: &str, masked: &'a str) -> Vec<&'a str> {
    static CALL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\bdrizzle\s*\(\s*(?:[\w$.]+\s*,\s*)?\{([^{}]*)\}").unwrap());
    if !masked.contains("drizzle") || !imported(source, masked, "drizzle") {
        return Vec::new();
    }
    CALL.captures_iter(masked)
        .filter_map(|call| {
            if masked[..call.get(0)?.start()].trim_end().ends_with('.') {
                return None;
            }
            call.get(1)?.as_str().split(',').find_map(|field| {
                let field = field.trim();
                if field == "schema" {
                    return Some(field);
                }
                let (key, value) = field.split_once(':')?;
                (key.trim() == "schema").then(|| value.trim())
            })
        })
        .collect()
}

pub(super) fn registered<'a>(source: &str, masked: &'a str) -> impl Iterator<Item = &'a str> {
    static FACTORY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^[ \t]*export\s+const\s+([\w$]+)\s*=\s*(relations|pgTable|mysqlTable|sqliteTable)\s*\(").unwrap()
    });
    let mut factories = std::collections::BTreeMap::new();
    FACTORY
        .captures_iter(masked)
        .filter_map(move |declaration| {
            let factory = declaration.get(2)?.as_str();
            let bound = factories
                .entry(factory)
                .or_insert_with(|| imported(source, masked, factory));
            bound.then(|| declaration.get(1).unwrap().as_str())
        })
}
