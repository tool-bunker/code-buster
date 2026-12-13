use super::masking::code_positions;
use super::{basename, dirname, normalize, normalize_join};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn lua_graph(
    sources: Option<&super::LanguageSources<'_>>,
    sites: &mut super::ImportSites<'_>,
) -> (
    BTreeMap<String, BTreeSet<String>>,
    BTreeMap<String, BTreeSet<String>>,
) {
    let Some(sources) = sources else {
        return (BTreeMap::new(), BTreeMap::new());
    };
    let mut edges = BTreeMap::new();
    let mut cycle_edges = BTreeMap::new();
    for (path, source) in sources {
        let dependencies = parse_lua_dependencies(path, source, sources, sites);
        edges.insert(path.clone(), dependencies.all);
        cycle_edges.insert(path.clone(), dependencies.load_time);
    }
    (edges, cycle_edges)
}

struct LuaDependencies<'a, 'sites> {
    sites: &'a mut super::ImportSites<'sites>,
    path: &'a str,
    code: String,
    all: BTreeSet<String>,
    load_time: BTreeSet<String>,
}

impl<'a, 'sites> LuaDependencies<'a, 'sites> {
    fn new(
        path: &'a str,
        source: &str,
        positions: &[bool],
        sites: &'a mut super::ImportSites<'sites>,
    ) -> Self {
        Self {
            path,
            sites,
            code: mask_comments_and_strings(source, positions),
            all: BTreeSet::new(),
            load_time: BTreeSet::new(),
        }
    }

    fn insert(&mut self, target: Option<String>, offset: usize) {
        let Some(target) = target else {
            return;
        };
        if target == self.path {
            return;
        }
        if lua_load_time(&self.code, offset) {
            self.load_time.insert(target.clone());
        }
        self.sites.record(self.path, &target, offset);
        self.all.insert(target);
    }
}

fn parse_lua_dependencies<'a, 'sites>(
    path: &'a str,
    source: &str,
    known: &super::LanguageSources<'_>,
    sites: &'a mut super::ImportSites<'sites>,
) -> LuaDependencies<'a, 'sites> {
    let positions = code_positions(source);
    let aliases = discover_lua_aliases(path, source, &positions);
    let mut dependencies = LuaDependencies::new(path, source, &positions, sites);
    parse_lua_requires(source, &positions, known, &mut dependencies);
    parse_lua_roblox_requires(source, &positions, known, &aliases, &mut dependencies);
    parse_lua_dofiles(source, &positions, known, &mut dependencies);
    dependencies
}

fn discover_lua_aliases(path: &str, source: &str, positions: &[bool]) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    for capture in LUA_ROBLOX_ALIAS.captures_iter(source) {
        if !positions[capture.get(0).unwrap().start()] {
            continue;
        }
        if let Some(base) =
            roblox_expression_base(path, capture.get(2).unwrap().as_str(), &BTreeMap::new())
        {
            aliases.insert(capture.get(1).unwrap().as_str().to_owned(), base);
        }
    }
    aliases
}

fn parse_lua_requires(
    source: &str,
    positions: &[bool],
    known: &super::LanguageSources<'_>,
    dependencies: &mut LuaDependencies<'_, '_>,
) {
    for capture in LUA_REQUIRE.captures_iter(source) {
        let offset = capture.get(0).unwrap().start();
        if positions[offset] {
            let target = resolve_lua(dependencies.path, capture.get(1).unwrap().as_str(), known);
            dependencies.insert(target, offset);
        }
    }
}

fn parse_lua_roblox_requires(
    source: &str,
    positions: &[bool],
    known: &super::LanguageSources<'_>,
    aliases: &BTreeMap<String, String>,
    dependencies: &mut LuaDependencies<'_, '_>,
) {
    for capture in LUA_ROBLOX_REQUIRE.captures_iter(source) {
        let offset = capture.get(0).unwrap().start();
        if positions[offset] {
            let target = roblox_expression_base(
                dependencies.path,
                capture.get(1).unwrap().as_str(),
                aliases,
            )
            .and_then(|base| lua_candidates(&base).find(|value| known.contains_key(value)));
            dependencies.insert(target, offset);
        }
    }
}

fn parse_lua_dofiles(
    source: &str,
    positions: &[bool],
    known: &super::LanguageSources<'_>,
    dependencies: &mut LuaDependencies<'_, '_>,
) {
    for capture in LUA_DOFILE.captures_iter(source) {
        let offset = capture.get(0).unwrap().start();
        if positions[offset] {
            let target =
                normalize_join(dirname(dependencies.path), capture.get(1).unwrap().as_str());
            dependencies.insert(known.contains_key(&target).then_some(target), offset);
        }
    }
}

fn lua_load_time(code: &str, call_offset: usize) -> bool {
    let mut blocks = Vec::new();
    let mut function_depth = 0usize;
    let mut pending_loop_do = 0usize;
    for capture in LUA_BLOCK_KEYWORD.captures_iter(&code[..call_offset]) {
        match capture.get(1).unwrap().as_str() {
            "function" => {
                blocks.push(true);
                function_depth += 1;
            }
            "if" | "repeat" => blocks.push(false),
            "for" | "while" => {
                blocks.push(false);
                pending_loop_do += 1;
            }
            "do" => {
                if pending_loop_do > 0 {
                    pending_loop_do -= 1;
                } else {
                    blocks.push(false);
                }
            }
            "end" | "until" => {
                if blocks.pop().unwrap_or(false) {
                    function_depth -= 1;
                }
            }
            _ => unreachable!(),
        }
    }
    function_depth == 0
}

fn resolve_lua(path: &str, module: &str, known: &super::LanguageSources<'_>) -> Option<String> {
    let bases = if module.starts_with('.') {
        vec![normalize_join(dirname(path), module)]
    } else {
        let module = module.replace('.', "/");
        vec![module.clone(), format!("lua/{module}")]
    };
    for base in bases {
        if let Some(candidate) = lua_candidates(&base).find(|value| known.contains_key(value)) {
            return Some(candidate);
        }
    }
    None
}

fn lua_candidates(base: &str) -> impl Iterator<Item = String> {
    [
        base.to_owned(),
        format!("{base}.lua"),
        format!("{base}.luau"),
        format!("{base}/init.lua"),
        format!("{base}/init.luau"),
    ]
    .into_iter()
}

fn roblox_expression_base(
    source_path: &str,
    expression: &str,
    aliases: &BTreeMap<String, String>,
) -> Option<String> {
    let mut segments = expression.split('.').map(str::trim);
    let first = segments.next()?;
    let mut base = if first == "script" {
        roblox_script_base(source_path)
    } else {
        aliases.get(first)?.clone()
    };
    for segment in segments {
        base = if segment == "Parent" {
            dirname(&base).to_owned()
        } else {
            normalize_join(&base, segment)
        };
    }
    Some(normalize(base))
}

fn roblox_script_base(source_path: &str) -> String {
    let directory = dirname(source_path);
    let file = basename(source_path);
    let mut script = file
        .strip_suffix(".luau")
        .or_else(|| file.strip_suffix(".lua"))
        .unwrap_or(file);
    script = script
        .strip_suffix(".server")
        .or_else(|| script.strip_suffix(".client"))
        .unwrap_or(script);
    if script == "init" {
        directory.to_owned()
    } else {
        normalize_join(directory, script)
    }
}

fn mask_comments_and_strings(source: &str, positions: &[bool]) -> String {
    // Lua calls are located in the original source using byte offsets.
    let mut masked = String::with_capacity(source.len());
    for (index, character) in source.char_indices() {
        if positions[index] || character == '\n' {
            masked.push(character);
        } else {
            masked.extend(std::iter::repeat_n(' ', character.len_utf8()));
        }
    }
    masked
}

static LUA_REQUIRE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\brequire\s*(?:\(\s*)?["']([^"']+)["']\s*\)?"#).unwrap());

static LUA_ROBLOX_REQUIRE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\brequire\s*(?:\(\s*)?((?:script|[A-Za-z_][A-Za-z0-9_]*)(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)+)\s*\)?").unwrap()
});

static LUA_ROBLOX_ALIAS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\blocal\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(script(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)",
    )
    .unwrap()
});

static LUA_BLOCK_KEYWORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(function|if|for|while|repeat|do|end|until)\b").unwrap());

static LUA_DOFILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"paths\.dofile\s*\(\s*["']([^"']+)["']\s*\)"#).unwrap());
