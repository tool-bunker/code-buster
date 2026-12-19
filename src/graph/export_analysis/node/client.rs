use super::{Sources, declared, package_path};
use crate::dead_analysis::reachable_from;
use crate::dependency_graph::{
    javascript_binding_imports, javascript_package_imports, resolve_javascript_import,
};
use crate::function_sources::{
    ambient_declaration_module, mask_javascript_strings_and_comments_with_interpolations,
};
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::LazyLock;

impl super::BuildContext<'_> {
    pub(super) fn client_modules(
        &self,
        root: &str,
        package: &Value,
        sources: &Sources<'_>,
    ) -> BTreeSet<String> {
        if !vite_build(package) || !self.client_config(root) {
            return BTreeSet::new();
        }
        let prefix = package_path(root, "src/");
        let kit = declared(package, "@sveltejs/kit");
        let mut client = if kit {
            if !declared(package, "@sveltejs/adapter-static") || !self.static_kit(root, sources) {
                return BTreeSet::new();
            }
            kit_modules(sources, &prefix)
        } else {
            self.browser_graph(root, sources, declared(package, "vue"))
        };
        client.retain(|path| path.strip_prefix(&prefix).is_some_and(browser_path));
        client
    }

    fn client_config(&self, root: &str) -> bool {
        static CUSTOM: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"\b(?:ssr|external|lib|rollupOptions|rolldownOptions|input)["']?\s*:"#)
                .unwrap()
        });
        self.config(root, "vite").is_some_and(|(source, code)| {
            !CUSTOM
                .find_iter(source)
                .any(|key| code.as_bytes()[key.end() - 1] == b':')
                && !CUSTOM.is_match(code)
        })
    }

    pub(super) fn config(&self, root: &str, name: &str) -> Option<(&str, &str)> {
        let mut configs = ["js", "mjs", "cjs", "ts", "mts", "cts"]
            .into_iter()
            .filter_map(|ext| {
                let path = package_path(root, &format!("{name}.config.{ext}"));
                Some((
                    self.prepared.sources.get(&path)?.as_str(),
                    self.masked.get(path.as_str())?.as_str(),
                ))
            });
        let config = configs.next()?;
        configs.next().is_none().then_some(config)
    }

    fn static_kit(&self, root: &str, sources: &Sources<'_>) -> bool {
        static BROWSER: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?m)\bexport\s+const\s+ssr\s*=\s*false\s*(?:;|$)").unwrap()
        });
        let Some((source, code)) = self.config(root, "svelte") else {
            return false;
        };
        static SSR: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\bexport\s+const\s+ssr\b").unwrap());
        let routes = package_path(root, "src/routes/");
        let mut browser = false;
        for path in sources.keys() {
            let Some(route) = path.strip_prefix(&routes) else {
                continue;
            };
            let Some(mask) = self.masked.get(path.as_str()) else {
                continue;
            };
            if SSR.is_match(mask) {
                if !BROWSER.is_match(mask) {
                    return false;
                }
                browser |= matches!(route, "+layout.js" | "+layout.ts");
            }
        }
        browser && static_adapter(source, code)
    }

    pub(super) fn browser_graph(
        &self,
        root: &str,
        sources: &Sources<'_>,
        vue: bool,
    ) -> BTreeSet<String> {
        let Some(html) = self.prepared.sources.get(&package_path(root, "index.html")) else {
            return BTreeSet::new();
        };
        let entries: BTreeSet<_> = crate::html_rules::module_scripts(html)
            .into_iter()
            .filter(|file| !file.starts_with("//"))
            .map(|file| package_path(root, file.trim_start_matches('/')))
            .filter(|path| sources.contains_key(path))
            .collect();
        let mut browser = reachable_from(self.graph, &entries);
        if vue && !browser.is_empty() {
            let components = self.vue_components(root, sources, &browser);
            let mut helpers = BTreeSet::new();
            for component in components {
                component_imports(
                    &component,
                    &self.manifests[&component],
                    sources,
                    &mut helpers,
                );
            }
            browser.extend(reachable_from(self.graph, &helpers));
        }
        browser
    }

    // Vue components are auxiliary evidence, outside the JS module graph.
    fn vue_components(
        &self,
        root: &str,
        sources: &Sources<'_>,
        browser: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let prefix = package_path(root, "src/");
        let available: Sources<'_> = self
            .manifests
            .range(prefix.clone()..)
            .take_while(|(path, _)| path.starts_with(&prefix))
            .filter(|(path, _)| path.ends_with(".vue") && browser_path(&path[prefix.len()..]))
            .map(|(path, text)| (path.clone(), text.as_str()))
            .collect();
        let mut selected = BTreeSet::new();
        for path in browser {
            let Some(source) = sources.get(path) else {
                continue;
            };
            if !source.contains(".vue") {
                continue;
            }
            let dir = path.rsplit_once('/').map_or(".", |(dir, _)| dir);
            let Some(mask) = self.masked.get(path.as_str()) else {
                continue;
            };
            javascript_package_imports(source, mask, |spec, _| {
                if spec.ends_with(".vue")
                    && let Some(file) = resolve_javascript_import(&available, dir, spec)
                {
                    selected.insert(file.to_owned());
                }
            });
        }
        selected
    }

    pub(super) fn server_libraries(
        &self,
        prefix: &str,
        sources: &Sources<'_>,
        client: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut shared = BTreeSet::new();
        let lib = format!("{prefix}lib");
        for (path, source) in sources {
            if client.contains(path)
                || ambient_declaration_module(path)
                || self.prepared.selected_test_files.contains(path)
                || !source.contains("$lib/")
            {
                continue;
            }
            let Some(mask) = self.masked.get(path.as_str()) else {
                continue;
            };
            javascript_package_imports(source, mask, |spec, _| {
                if let Some(name) = spec.strip_prefix("$lib/")
                    && let Some(file) =
                        resolve_javascript_import(sources, &lib, &format!("./{name}"))
                {
                    shared.insert(file.to_owned());
                }
            });
        }
        shared
    }
}

fn component_imports(
    path: &str,
    source: &str,
    sources: &Sources<'_>,
    entries: &mut BTreeSet<String>,
) {
    let Some((dir, _)) = path.rsplit_once('/') else {
        return;
    };
    for script in crate::html_rules::component_scripts(source) {
        let mask = mask_javascript_strings_and_comments_with_interpolations(script);
        javascript_package_imports(script, &mask, |specifier, _| {
            if let Some(target) = resolve_javascript_import(sources, dir, specifier) {
                entries.insert(target.to_owned());
            }
        });
    }
}

fn kit_modules(sources: &Sources<'_>, prefix: &str) -> BTreeSet<String> {
    sources
        .keys()
        .filter(|path| {
            path.strip_prefix(prefix)
                .is_some_and(|p| p.starts_with("lib/") || p.starts_with("routes/"))
        })
        .cloned()
        .collect()
}

pub(super) fn browser_path(path: &str) -> bool {
    !path.starts_with("server.")
        && !path.split('/').any(|part| {
            matches!(part, "server" | "api-server" | "bin")
                || part.starts_with("+server.")
                || part.starts_with("entry-server.")
                || part.contains(".server.")
        })
}

fn vite_build(package: &Value) -> bool {
    if !declared(package, "vite")
        || ["main", "module", "bin", "exports"]
            .iter()
            .any(|key| package.get(key).is_some())
    {
        return false;
    }
    let Some(scripts) = package["scripts"].as_object() else {
        return false;
    };
    if scripts.iter().any(|(name, cmd)| {
        matches!(name.as_str(), "start" | "build:ssr" | "build:server")
            || cmd.as_str().is_some_and(|s| s.contains("--ssr"))
    }) {
        return false;
    }
    let Some(build) = scripts.get("build").and_then(Value::as_str) else {
        return false;
    };
    let command = build
        .rsplit("&&")
        .next()
        .unwrap_or(build)
        .split_whitespace()
        .collect::<Vec<_>>();
    match command.as_slice() {
        ["vite", "build"] => true,
        ["node", flags @ .., "node_modules/vite/bin/vite.js", "build"] => flags
            .iter()
            .all(|arg| arg.starts_with("--max-old-space-size=")),
        ["run-p" | "run-s", tasks @ ..] => tasks
            .iter()
            .any(|task| scripts.get(*task).and_then(Value::as_str) == Some("vite build")),
        _ => false,
    }
}

fn static_adapter(source: &str, code: &str) -> bool {
    static ADAPTER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\badapter\s*:\s*([\w$]+)\s*\(").unwrap());
    static KIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bkit\s*:\s*\{").unwrap());
    let Some(block) = KIT.find(code) else {
        return false;
    };
    let Some(end) = crate::trivial_wrappers::matching_delimiter(code, block.end() - 1, b'{', b'}')
    else {
        return false;
    };
    let Some(call) = ADAPTER.captures(&code[block.end()..end]) else {
        return false;
    };
    javascript_binding_imports(source, code).any(|span| {
        let mut words = source[span].split_whitespace();
        words.next() == Some("import")
            && words.next() == Some(&call[1])
            && words.next() == Some("from")
            && matches!(
                words.next(),
                Some("'@sveltejs/adapter-static'" | "\"@sveltejs/adapter-static\"")
            )
    })
}
