use super::{NodePackagePrivacy, PackagePrivacy};
use regex::Regex;
use std::sync::LazyLock;

pub(super) struct Conventions {
    next: bool,
    mdx: bool,
    kit: bool,
    tanstack: bool,
    tanstack_start: bool,
    react_router: bool,
}

impl Conventions {
    pub(super) fn new(package: &NodePackagePrivacy) -> Self {
        Self {
            next: package.depends_on("next"),
            mdx: package.depends_on("@next/mdx"),
            kit: package.depends_on("@sveltejs/kit"),
            tanstack_start: package.depends_on("@tanstack/react-start"),
            tanstack: package.depends_on("@tanstack/react-router"),
            react_router: package.depends_on("@react-router/dev"),
        }
    }
}

pub(super) fn consumed(path: &str, name: &str, privacy: &PackagePrivacy, masked: &str) -> bool {
    let Some((root, _)) = privacy.node_owner(path) else {
        return false;
    };
    let Some(framework) = privacy.routes.get(root) else {
        return false;
    };
    let relative = path[root.len()..].trim_start_matches('/');
    let Some((module, ext)) = relative.rsplit_once('.') else {
        return false;
    };
    if framework.kit && module.starts_with("src/routes/") {
        let file = module.rsplit('/').next().unwrap_or(module);
        if kit_export(file, name) {
            return true;
        }
    }
    if !matches!(ext, "ts" | "tsx" | "js" | "jsx") {
        return false;
    }
    framework.entry_point(module, name, masked)
}

impl Conventions {
    fn entry_point(&self, module: &str, name: &str, masked: &str) -> bool {
        (self.tanstack_start && start_router(module, name, masked))
            || (self.next && next_export(module, name, self.mdx))
            || (self.react_router && react_router_export(module, name))
            || (self.tanstack && tanstack_export(module, name, masked))
    }
}

fn start_router(module: &str, name: &str, masked: &str) -> bool {
    module == "src/router" && name == "getRouter" && masked.contains("createRouter(")
}

fn next_export(module: &str, name: &str, mdx: bool) -> bool {
    let module = module.strip_prefix("src/").unwrap_or(module);
    match module {
        "middleware" | "proxy" => name == module || name == "config",
        "instrumentation" => matches!(name, "register" | "onRequestError"),
        "mdx-components" => mdx && name == "useMDXComponents",
        _ if module.starts_with("pages/") && !module.starts_with("pages/api/") => matches!(
            name,
            "getStaticProps" | "getStaticPaths" | "getServerSideProps"
        ),
        _ => module
            .strip_prefix("app/")
            .is_some_and(|route| next_app_export(route, name)),
    }
}

fn next_app_export(route: &str, name: &str) -> bool {
    let file = route.rsplit('/').next().unwrap_or(route);
    match file {
        "page" | "layout" => {
            segment_option(name)
                || matches!(
                    name,
                    "generateStaticParams"
                        | "metadata"
                        | "generateMetadata"
                        | "viewport"
                        | "generateViewport"
                )
        }
        "route" => {
            segment_option(name)
                || matches!(
                    name,
                    "generateStaticParams"
                        | "GET"
                        | "HEAD"
                        | "POST"
                        | "PUT"
                        | "PATCH"
                        | "DELETE"
                        | "OPTIONS"
                )
        }
        "sitemap" => segment_option(name) || name == "generateSitemaps",
        _ => matches!(route, "robots" | "manifest") && segment_option(name),
    }
}

fn segment_option(name: &str) -> bool {
    matches!(
        name,
        "dynamic"
            | "dynamicParams"
            | "revalidate"
            | "fetchCache"
            | "runtime"
            | "preferredRegion"
            | "maxDuration"
    )
}

fn react_router_export(module: &str, name: &str) -> bool {
    match module {
        "app/entry.server" => matches!(name, "handleDataRequest" | "handleError" | "streamTimeout"),
        "app/root" => matches!(
            name,
            "Layout"
                | "links"
                | "meta"
                | "headers"
                | "loader"
                | "action"
                | "ErrorBoundary"
                | "HydrateFallback"
                | "shouldRevalidate"
        ),
        _ => false,
    }
}

// Generated route trees are usually outside the production source selection.
// Require a file-route declaration, not just an export with a common name.
fn tanstack_export(module: &str, name: &str, masked: &str) -> bool {
    static ROUTE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r"(?m)^[ \t]*export\s+const\s+Route\s*=\s*create(?:LazyFileRoute|FileRoute|RootRoute(?:WithContext)?)\s*[(<]"
    ).unwrap()
    });
    name == "Route"
        && module.starts_with("src/routes/")
        && !module.split('/').any(|part| part.starts_with('-'))
        && ROUTE.is_match(masked)
}

fn kit_export(module: &str, name: &str) -> bool {
    match module {
        "+page" | "+layout" | "+page.server" | "+layout.server" => {
            matches!(
                name,
                "load" | "ssr" | "csr" | "prerender" | "trailingSlash" | "config"
            ) || module == "+page.server" && name == "actions"
                || module.starts_with("+page") && name == "entries"
        }
        "+server" => matches!(
            name,
            "GET"
                | "HEAD"
                | "POST"
                | "PUT"
                | "PATCH"
                | "DELETE"
                | "OPTIONS"
                | "fallback"
                | "prerender"
                | "trailingSlash"
                | "config"
                | "entries"
        ),
        _ => false,
    }
}
