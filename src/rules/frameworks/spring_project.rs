use std::collections::{BTreeMap, BTreeSet};

use crate::discovery::is_builtin_production_path;

/// Static, production Maven/Gradle evidence only; no build scripts are executed.
pub(crate) fn manifest_uses_spring(path: &str, source: &str) -> bool {
    let Some(path) = manifest_path(path) else {
        return false;
    };
    if path.ends_with("pom.xml") {
        MavenManifest::parse(source).is_some_and(|manifest| manifest.spring)
    } else {
        gradle_uses_spring(source)
    }
}

pub(crate) struct SpringProjects {
    modules: Vec<(String, bool)>,
}

impl SpringProjects {
    pub(crate) fn new(auxiliary: &BTreeMap<String, String>) -> Self {
        let manifests = auxiliary
            .iter()
            .filter_map(|(path, source)| manifest_path(path).map(|path| (path, source)))
            .collect::<BTreeMap<_, _>>();
        let maven = manifests
            .iter()
            .filter(|(path, _)| path.ends_with("pom.xml"))
            .filter_map(|(path, source)| {
                MavenManifest::parse(source).map(|value| (path.as_str(), value))
            })
            .collect::<BTreeMap<_, _>>();
        let mut modules = BTreeMap::new();
        for (path, source) in &manifests {
            let spring = if path.ends_with("pom.xml") {
                inherits_spring(path, &maven, &mut BTreeSet::new())
            } else {
                gradle_uses_spring(source)
            };
            let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
            *modules.entry(directory.to_owned()).or_insert(false) |= spring;
        }
        let mut modules = modules.into_iter().collect::<Vec<_>>();
        modules.sort_by(|left, right| right.0.len().cmp(&left.0.len()).then(left.0.cmp(&right.0)));
        Self { modules }
    }

    pub(crate) fn module_for(&self, path: &str) -> Option<&str> {
        let path = normalize_path(path)?;
        // A malformed or non-Spring nearest manifest still owns its sources.
        let (directory, spring) = self.modules.iter().find(|(directory, _)| {
            directory.is_empty()
                || path
                    .strip_prefix(directory.as_str())
                    .is_some_and(|suffix| suffix.starts_with('/'))
        })?;
        spring.then_some(directory.as_str())
    }
}

fn manifest_path(path: &str) -> Option<String> {
    if !matches!(
        path.rsplit(['/', '\\']).next(),
        Some("pom.xml" | "build.gradle" | "build.gradle.kts")
    ) {
        return None;
    }
    let path = normalize_path(path)?;
    let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
    if !directory.is_empty() && !is_builtin_production_path(directory) {
        return None;
    }
    Some(path)
}

fn normalize_path(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    if normalized.starts_with('/') || normalized.contains(':') {
        return None;
    }
    let mut parts = Vec::new();
    for part in normalized.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            value => parts.push(value),
        }
    }
    Some(parts.join("/"))
}

struct MavenManifest<'a> {
    group: &'a str,
    artifact: &'a str,
    version: &'a str,
    parent: Option<MavenParent<'a>>,
    spring: bool,
}

struct MavenParent<'a> {
    group: &'a str,
    artifact: &'a str,
    version: &'a str,
    relative: &'a str,
}

impl<'a> MavenParent<'a> {
    fn parse(xml: &Xml<'a>) -> Option<Self> {
        let node = xml.child(0, "parent")?;
        Some(Self {
            group: xml.text(node, "groupId")?,
            artifact: xml.text(node, "artifactId")?,
            version: xml.text(node, "version")?,
            relative: xml.text(node, "relativePath").unwrap_or("../pom.xml"),
        })
    }
}

impl<'a> MavenManifest<'a> {
    fn parse(source: &'a str) -> Option<Self> {
        let xml = Xml::parse(source)?;
        if xml.nodes.first()?.name != "project" {
            return None;
        }
        let parent = MavenParent::parse(&xml);
        let spring = parent
            .as_ref()
            .is_some_and(|parent| spring_coordinate(parent.group, parent.artifact))
            || maven_spring_dependency(&xml);
        Some(Self {
            group: xml
                .text(0, "groupId")
                .or_else(|| parent.as_ref().map(|parent| parent.group))
                .unwrap_or(""),
            artifact: xml.text(0, "artifactId").unwrap_or(""),
            version: xml
                .text(0, "version")
                .or_else(|| parent.as_ref().map(|parent| parent.version))
                .unwrap_or(""),
            parent,
            spring,
        })
    }
}

fn maven_spring_dependency(xml: &Xml<'_>) -> bool {
    let Some(dependencies) = xml.child(0, "dependencies") else {
        return false;
    };
    xml.children(dependencies).any(|index| {
        xml.nodes[index].name == "dependency"
            && xml.text(index, "scope") != Some("test")
            && xml
                .text(index, "groupId")
                .zip(xml.text(index, "artifactId"))
                .is_some_and(|(group, artifact)| spring_coordinate(group, artifact))
    })
}

fn inherits_spring<'a>(
    path: &'a str,
    manifests: &BTreeMap<&'a str, MavenManifest<'_>>,
    visited: &mut BTreeSet<&'a str>,
) -> bool {
    if !visited.insert(path) {
        return false;
    }
    let Some(manifest) = manifests.get(path) else {
        return false;
    };
    if manifest.spring {
        return true;
    }
    let Some(parent) = &manifest.parent else {
        return false;
    };
    if parent.relative.is_empty() || parent.relative.contains('$') {
        return false;
    }
    let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
    let relative = if parent.relative.ends_with(".xml") {
        parent.relative.to_owned()
    } else {
        format!("{}/pom.xml", parent.relative.trim_end_matches('/'))
    };
    let joined = if directory.is_empty() {
        relative
    } else {
        format!("{directory}/{relative}")
    };
    let Some(parent_path) = normalize_path(&joined) else {
        return false;
    };
    let Some((key, candidate)) = manifests.get_key_value(parent_path.as_str()) else {
        return false;
    };
    if [
        (candidate.group, parent.group),
        (candidate.artifact, parent.artifact),
        (candidate.version, parent.version),
    ]
    .into_iter()
    .any(|(actual, declared)| actual != declared || declared.is_empty() || declared.contains('$'))
    {
        return false;
    }
    inherits_spring(key, manifests, visited)
}

fn spring_coordinate(group: &str, artifact: &str) -> bool {
    (group == "org.springframework" || group.starts_with("org.springframework."))
        && artifact.starts_with("spring-")
        && !artifact.contains(['$', ' ', '<', '&'])
}

// A bounded XML tree keeps parent/child relationships, never matching comments,
// descriptions, dependencyManagement, or profile-only declarations as dependencies.
struct XmlNode<'a> {
    name: &'a str,
    next: usize,
    start: usize,
    end: usize,
}

impl XmlNode<'_> {
    fn close(&mut self, name: &str, end: usize, next: usize) -> Option<()> {
        if self.name != name {
            return None;
        }
        self.end = end;
        self.next = next;
        Some(())
    }
}

struct Xml<'a> {
    source: &'a str,
    nodes: Vec<XmlNode<'a>>,
}

// Tokens borrow the manifest; the tree builder alone owns element nesting.
enum XmlToken<'a> {
    Ignored,
    Text(&'a str),
    Start {
        name: &'a str,
        content_start: usize,
        empty: bool,
    },
    End {
        name: &'a str,
        tag_start: usize,
    },
}

impl XmlToken<'_> {
    fn allowed_at_document_level(&self, before_root: bool) -> bool {
        match self {
            Self::Start { .. } => before_root,
            Self::Text(text) => text.trim().is_empty(),
            Self::Ignored => true,
            Self::End { .. } => false,
        }
    }
}

impl<'a> Xml<'a> {
    fn parse(source: &'a str) -> Option<Self> {
        let mut nodes: Vec<XmlNode<'a>> = Vec::new();
        let mut stack: Vec<usize> = Vec::new();
        let mut offset = 0;
        while offset < source.len() {
            let token = xml_token(source, &mut offset)?;
            if stack.is_empty() && !token.allowed_at_document_level(nodes.is_empty()) {
                return None;
            }
            match token {
                XmlToken::Start {
                    name,
                    content_start,
                    empty,
                } => {
                    let index = nodes.len();
                    nodes.push(XmlNode {
                        name,
                        next: index + 1,
                        start: content_start,
                        end: content_start,
                    });
                    if !empty {
                        stack.push(index);
                    }
                }
                XmlToken::End { name, tag_start } => {
                    let index = stack.pop()?;
                    let next = nodes.len();
                    nodes[index].close(name, tag_start, next)?;
                }
                XmlToken::Text(_) | XmlToken::Ignored => {}
            }
        }
        match (stack.as_slice(), nodes.as_slice()) {
            ([], [_, ..]) => Some(Self { source, nodes }),
            _ => None,
        }
    }

    fn children(&self, parent: usize) -> impl Iterator<Item = usize> + '_ {
        // Nodes are in preorder. Jump over whole subtrees when looking for
        // direct children; nested declarations cannot contribute evidence.
        let mut next = parent + 1;
        std::iter::from_fn(move || {
            if next == self.nodes[parent].next {
                return None;
            }
            let child = next;
            next = self.nodes[child].next;
            Some(child)
        })
    }

    fn child(&self, parent: usize, name: &str) -> Option<usize> {
        let mut matches = self
            .children(parent)
            .filter(|&index| self.nodes[index].name == name);
        let index = matches.next()?;
        matches.next().is_none().then_some(index)
    }

    fn text(&self, parent: usize, name: &str) -> Option<&'a str> {
        let node = &self.nodes[self.child(parent, name)?];
        let value = self.source[node.start..node.end].trim();
        (!value.contains(['<', '&'])).then_some(value)
    }
}

// Called only before EOF. None rejects the whole manifest, never partial evidence.
fn xml_token<'a>(source: &'a str, offset: &mut usize) -> Option<XmlToken<'a>> {
    let start = *offset;
    let rest = &source[start..];
    if rest.starts_with("<!--") {
        *offset += rest.find("-->")? + 3;
        return Some(XmlToken::Ignored);
    }
    if rest.starts_with("<?") {
        *offset += rest.find("?>")? + 2;
        return Some(XmlToken::Ignored);
    }
    if !rest.starts_with('<') {
        *offset = rest.find('<').map_or(source.len(), |end| start + end);
        return Some(XmlToken::Text(&source[start..*offset]));
    }
    if rest.starts_with("<!") {
        return None;
    }
    let end = xml_tag_end(source, start)?;
    let tag = source[start + 1..end].trim();
    *offset = end + 1;
    if let Some(name) = tag.strip_prefix('/') {
        return Some(XmlToken::End {
            name: name.trim(),
            tag_start: start,
        });
    }
    let name = tag
        .split(|value: char| value.is_whitespace() || value == '/')
        .next()?;
    if !xml_name_valid(name) || !xml_attributes_valid(&tag[name.len()..]) {
        return None;
    }
    Some(XmlToken::Start {
        name,
        content_start: *offset,
        empty: tag.ends_with('/'),
    })
}

fn xml_tag_end(source: &str, start: usize) -> Option<usize> {
    let mut quote = None;
    for (index, byte) in source.bytes().enumerate().skip(start + 1) {
        match (quote, byte) {
            (Some(delimiter), byte) if delimiter == byte => quote = None,
            (None, b'\'' | b'"') => quote = Some(byte),
            (None, b'>') => return Some(index),
            (None, b'<') => return None,
            _ => {}
        }
    }
    None
}

fn xml_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
}

fn xml_attributes_valid(attributes: &str) -> bool {
    let mut remaining = attributes.trim();
    while !remaining.is_empty() && remaining != "/" {
        let name_end = remaining
            .find(|character: char| character.is_whitespace() || character == '=')
            .unwrap_or(remaining.len());
        let name = &remaining[..name_end];
        if !xml_name_valid(name) {
            return false;
        }
        let Some(value) = remaining[name_end..].trim_start().strip_prefix('=') else {
            return false;
        };
        let value = value.trim_start();
        let Some(quote @ (b'\'' | b'"')) = value.as_bytes().first().copied() else {
            return false;
        };
        let Some(end) = value[1..].find(char::from(quote)) else {
            return false;
        };
        if value[1..end + 1].contains('<') {
            return false;
        }
        remaining = value[end + 2..].trim_start();
    }
    true
}

#[derive(Clone, Copy, PartialEq)]
enum GradleToken<'a> {
    Word(&'a str),
    Literal(&'a str),
    Symbol(u8),
    Newline,
}

fn gradle_tokens(source: &str) -> Option<Vec<GradleToken<'_>>> {
    let mut tokens = Vec::new();
    let mut offset = 0;
    let mut delimiters = Vec::new();
    while offset < source.len() {
        let (token, end) = gradle_lexeme(source, offset, tokens.last())?;
        offset = end;
        let Some(token) = token else {
            continue;
        };
        match token {
            GradleToken::Symbol(b'{') => delimiters.push(b'}'),
            GradleToken::Symbol(b'(') => delimiters.push(b')'),
            GradleToken::Symbol(b'[') => delimiters.push(b']'),
            GradleToken::Symbol(byte @ (b'}' | b')' | b']')) if delimiters.pop() != Some(byte) => {
                return None;
            }
            _ => {}
        }
        tokens.push(token);
    }
    delimiters.is_empty().then_some(tokens)
}

// Structure validation above sees only actual delimiter tokens and must
// succeed before any evidence is used.
fn gradle_lexeme<'a>(
    source: &'a str,
    start: usize,
    previous: Option<&GradleToken<'_>>,
) -> Option<(Option<GradleToken<'a>>, usize)> {
    let bytes = source.as_bytes();
    let rest = &bytes[start..];
    let (token, end) = match rest {
        [b'/', ..] => return gradle_slash(source, start, previous),
        [b'$', b'/', ..] => (
            GradleToken::Literal(""),
            start + 4 + source[start + 2..].find("/$")?,
        ),
        [b'\'' | b'"', ..] => gradle_literal(source, start)?,
        [b'\n', ..] => (GradleToken::Newline, start + 1),
        [byte, ..] if byte.is_ascii_whitespace() => return Some((None, start + 1)),
        [b'a'..=b'z' | b'A'..=b'Z' | b'_', tail @ ..] => {
            let length = tail
                .iter()
                .take_while(|&&byte| gradle_word_byte(byte))
                .count();
            let end = start + 1 + length;
            (GradleToken::Word(&source[start..end]), end)
        }
        [byte, ..] => (GradleToken::Symbol(*byte), start + 1),
        [] => return None,
    };
    Some((Some(token), end))
}

fn gradle_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn gradle_slash<'a>(
    source: &'a str,
    start: usize,
    previous: Option<&GradleToken<'_>>,
) -> Option<(Option<GradleToken<'a>>, usize)> {
    let bytes = source.as_bytes();
    match &bytes[start..] {
        [b'/', b'/', ..] => {
            let end = source[start..]
                .find('\n')
                .map_or(bytes.len(), |i| start + i);
            Some((None, end))
        }
        [b'/', b'*', ..] => Some((None, start + 4 + source[start + 2..].find("*/")?)),
        _ if previous.is_none_or(|token| {
            matches!(token, GradleToken::Symbol(b'=' | b':' | b'(' | b',' | b'['))
        }) =>
        {
            Some((
                Some(GradleToken::Literal("")),
                escaped_literal_end(bytes, start + 1, b'/')? + 1,
            ))
        }
        _ => Some((Some(GradleToken::Symbol(b'/')), start + 1)),
    }
}

fn escaped_literal_end(bytes: &[u8], mut index: usize, delimiter: u8) -> Option<usize> {
    while index < bytes.len() {
        match bytes[index] {
            byte if byte == delimiter => return Some(index),
            b'\\' => index += 2,
            _ => index += 1,
        }
    }
    None
}

fn gradle_literal(source: &str, start: usize) -> Option<(GradleToken<'_>, usize)> {
    let bytes = source.as_bytes();
    let quote = bytes[start];
    if bytes
        .get(start..start + 3)
        .is_some_and(|value| value == [quote, quote, quote])
    {
        let marker = &source[start..start + 3];
        let end = start + 3 + source[start + 3..].find(marker)? + 3;
        return Some((GradleToken::Literal(""), end));
    }
    let end = escaped_literal_end(bytes, start + 1, quote)?;
    let literal = &source[start + 1..end];
    let value = if literal.contains(['$', '\\']) {
        ""
    } else {
        literal
    };
    Some((GradleToken::Literal(value), end + 1))
}

fn gradle_uses_spring(source: &str) -> bool {
    let Some(tokens) = gradle_tokens(source) else {
        return false;
    };
    let mut depth = 0;
    let mut block: Option<GradleBlock> = None;
    let mut statement_start = true;
    for (index, token) in tokens.iter().enumerate() {
        match token {
            GradleToken::Symbol(b'{') => {
                depth += 1;
                statement_start = true;
            }
            GradleToken::Symbol(b'}') => {
                depth -= 1;
                if depth == 0 {
                    block = None;
                }
                statement_start = true;
            }
            GradleToken::Newline | GradleToken::Symbol(b';') => statement_start = true,
            GradleToken::Word(name) if statement_start => {
                if gradle_statement_uses_spring(depth, &mut block, name, &tokens[index + 1..]) {
                    return true;
                }
                statement_start = false;
            }
            _ => statement_start = false,
        }
    }
    false
}

fn gradle_statement_uses_spring(
    depth: usize,
    block: &mut Option<GradleBlock>,
    name: &str,
    tail: &[GradleToken<'_>],
) -> bool {
    match depth {
        0 => {
            *block = GradleBlock::opening(name, tail);
            name == "apply" && applies_boot_plugin(tail)
        }
        1 => block.is_some_and(|block| block.uses_spring(name, tail)),
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum GradleBlock {
    Dependencies,
    Plugins,
}

impl GradleBlock {
    fn opening(name: &str, tail: &[GradleToken<'_>]) -> Option<Self> {
        let block = match name {
            "dependencies" => Self::Dependencies,
            "plugins" => Self::Plugins,
            _ => return None,
        };
        (tail.iter().find(|token| **token != GradleToken::Newline)
            == Some(&GradleToken::Symbol(b'{')))
        .then_some(block)
    }

    fn uses_spring(self, name: &str, tail: &[GradleToken<'_>]) -> bool {
        match self {
            Self::Dependencies => production_configuration(name) && gradle_dependency(tail),
            Self::Plugins => name == "id" && enabled_boot_plugin(tail),
        }
    }
}

fn enabled_boot_plugin(tail: &[GradleToken<'_>]) -> bool {
    first_literal(gradle_call_arguments(tail)) == Some("org.springframework.boot")
        && !tail
            .windows(2)
            .take_while(|pair| {
                !matches!(
                    pair[0],
                    GradleToken::Newline | GradleToken::Symbol(b';' | b'}')
                )
            })
            .any(|pair| pair == [GradleToken::Word("apply"), GradleToken::Word("false")])
}

fn applies_boot_plugin(tail: &[GradleToken<'_>]) -> bool {
    matches!(
        tail,
        [
            GradleToken::Word("plugin"),
            GradleToken::Symbol(b':'),
            GradleToken::Literal("org.springframework.boot"),
            ..
        ] | [
            GradleToken::Symbol(b'('),
            GradleToken::Word("plugin"),
            GradleToken::Symbol(b'='),
            GradleToken::Literal("org.springframework.boot"),
            ..
        ]
    )
}

fn production_configuration(name: &str) -> bool {
    matches!(
        name,
        "implementation"
            | "api"
            | "compile"
            | "compileOnly"
            | "runtime"
            | "runtimeOnly"
            | "annotationProcessor"
            | "compileOnlyApi"
    )
}

fn gradle_call_arguments<'tokens, 'source>(
    tokens: &'tokens [GradleToken<'source>],
) -> &'tokens [GradleToken<'source>] {
    tokens
        .strip_prefix(&[GradleToken::Symbol(b'(')])
        .unwrap_or(tokens)
}

fn first_literal<'a>(tokens: &[GradleToken<'a>]) -> Option<&'a str> {
    let token = tokens
        .iter()
        .find(|token| **token != GradleToken::Newline)?;
    match token {
        GradleToken::Literal(value) => Some(value),
        _ => None,
    }
}

fn gradle_dependency(tokens: &[GradleToken<'_>]) -> bool {
    let tokens = gradle_call_arguments(tokens);
    if let Some(value) = first_literal(tokens) {
        let mut parts = value.split(':');
        return parts
            .next()
            .zip(parts.next())
            .is_some_and(|(group, artifact)| spring_coordinate(group, artifact));
    }
    let mut group = None;
    let mut artifact = None;
    let mut index = 0;
    while index + 2 < tokens.len() {
        match (&tokens[index], &tokens[index + 1], &tokens[index + 2]) {
            (
                GradleToken::Word(name),
                GradleToken::Symbol(b':' | b'='),
                GradleToken::Literal(value),
            ) => {
                match *name {
                    "group" => group = Some(*value),
                    "name" => artifact = Some(*value),
                    _ => {}
                }
                index += 3;
                if tokens.get(index) == Some(&GradleToken::Symbol(b',')) {
                    index += 1;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    group
        .zip(artifact)
        .is_some_and(|(group, artifact)| spring_coordinate(group, artifact))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPRING: &str = "<project><groupId>example</groupId><artifactId>parent</artifactId><version>1</version><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-context</artifactId></dependency></dependencies></project>";

    #[test]
    fn recognizes_real_maven_dependencies_and_boot_parent() {
        assert!(manifest_uses_spring("pom.xml", SPRING));
        assert!(manifest_uses_spring(
            "app/pom.xml",
            "<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3</version></parent></project>"
        ));
        for source in [
            "<project><!-- <dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-context</artifactId></dependency></dependencies> --></project>",
            "<project><description>org.springframework:spring-context</description></project>",
            "<project><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-test</artifactId><scope>test</scope></dependency></dependencies></project>",
            "<project><dependencyManagement><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-context</artifactId></dependency></dependencies></dependencyManagement></project>",
            "<project><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-context</artifactId></dependency></dependencies>",
            "<project malformed><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-context</artifactId></dependency></dependencies></project>",
        ] {
            assert!(!manifest_uses_spring("pom.xml", source), "{source}");
        }
        for path in [
            "tests/pom.xml",
            "build/generated/pom.xml",
            "vendor/pom.xml",
            "fixtures/build.gradle",
        ] {
            assert!(!manifest_uses_spring(path, SPRING), "{path}");
        }
    }

    #[test]
    fn preserves_maven_evidence_across_xml_lexical_boundaries() {
        for source in [
            format!("<?xml version='1.0'?>\n<!-- μ > <fake/> -->\n{SPRING}\n<?cb complete?>"),
            SPRING.replacen(
                "<project>",
                r#"<project note="a 'quote' > b" other='μ > ν' xmlns="urn:maven">"#,
                1,
            ),
            SPRING.replacen(
                "<dependencies>",
                "<description>Ångström &amp; text</description><properties/>\n<dependencies>",
                1,
            ),
            SPRING.replace("><", ">\n<"),
        ] {
            for ending in ["\n", "\r\n"] {
                let source = source.replace('\n', ending);
                assert!(manifest_uses_spring("app/pom.xml", &source), "{source}");
            }
        }
    }

    #[test]
    fn rejects_incomplete_or_expanding_xml_without_partial_spring_evidence() {
        for source in [
            format!("{SPRING}<second/>"),
            format!("α{SPRING}"),
            format!("{SPRING}α"),
            format!("{SPRING}<!-- unfinished"),
            format!("{SPRING}<?unfinished"),
            format!("{SPRING}<"),
            format!("</project>{SPRING}"),
            format!("<!DOCTYPE project SYSTEM 'file:///untrusted.dtd'>{SPRING}"),
            format!("<!DOCTYPE project [<!ENTITY group 'org.springframework'>]>{SPRING}"),
            SPRING.replacen("<project>", "<project><![CDATA[ignored]]>", 1),
            SPRING.replacen("<project>", "<project note='unfinished>", 1),
            SPRING.replacen("<project>", "<project note='<fake>'>", 1),
            SPRING.replace("</project>", "</dependencies>"),
            SPRING.replace("</dependencies>", "</dependencies unexpected>"),
            SPRING.replacen("<dependencies>", "<dependencies/><dependencies>", 1),
            SPRING.replace("org.springframework", "org&#46;springframework"),
            SPRING.replace("org.springframework", "org.<!-- split -->springframework"),
        ] {
            for ending in ["\n", "\r\n"] {
                let source = source.replace('\n', ending);
                assert!(!manifest_uses_spring("pom.xml", &source), "{source}");
            }
        }
    }

    #[test]
    fn malformed_maven_modules_keep_their_own_framework_boundary() {
        for suffix in ["<!-- unfinished", "<?unfinished", "<", "<second/>", "α"] {
            for ending in ["\n", "\r\n"] {
                let broken = format!("{SPRING}\n{suffix}").replace('\n', ending);
                let projects = SpringProjects::new(&BTreeMap::from([
                    ("pom.xml".to_owned(), SPRING.to_owned()),
                    ("broken/pom.xml".to_owned(), broken),
                ]));
                assert_eq!(
                    projects.module_for("broken/src/Service.java"),
                    None,
                    "{suffix}"
                );
                assert_eq!(projects.module_for("other/src/Service.java"), Some(""));
            }
        }
    }

    #[test]
    fn recognizes_groovy_and_kotlin_declarations_not_descriptive_literals() {
        for source in [
            "dependencies { implementation 'org.springframework:spring-context:6' }",
            "dependencies {\n implementation(\n \"org.springframework.boot:spring-boot-starter:3\"\n )\n}",
            "dependencies { implementation(group = \"org.springframework\", name = \"spring-context\", version = \"6\") }",
            "plugins { id(\"org.springframework.boot\") version \"3\" }",
            "apply plugin: 'org.springframework.boot'",
        ] {
            for path in ["build.gradle", "build.gradle.kts"] {
                assert!(manifest_uses_spring(path, source), "{source}");
            }
        }
        for source in [
            "// plugins { id 'org.springframework.boot' }",
            "/* dependencies { implementation 'org.springframework:spring-context:6' } */",
            "description = \"org.springframework:spring-context:6\"",
            "val sample = \"dependencies { implementation 'org.springframework:spring-context:6' }\"",
            "dependencies { testImplementation('org.springframework:spring-test:6') }",
            "task sample { dependencies { implementation 'org.springframework:spring-context:6' } }",
            "dependencies { implementation 'org.springframework:spring-context:6'",
            "plugins { id('other') // org.springframework.boot\n }",
            "plugins { id('org.springframework.boot') version '3' apply false }",
            "val fake = dependencies { implementation 'org.springframework:spring-context:6' }",
            "description = '''\ndependencies { implementation 'org.springframework:spring-context:6' }\n'''",
            "description = /\ndependencies { implementation 'org.springframework:spring-context:6' }\n/",
            "description = $/\ndependencies { implementation 'org.springframework:spring-context:6' }\n/$",
        ] {
            assert!(!manifest_uses_spring("build.gradle", source), "{source}");
        }
    }

    #[test]
    fn scopes_to_nearest_module_even_when_nested_manifest_is_malformed() {
        let projects = SpringProjects::new(&BTreeMap::from([
            ("pom.xml".to_owned(), SPRING.to_owned()),
            ("utility/pom.xml".to_owned(), "<project/>".to_owned()),
            (
                "broken/build.gradle.kts".to_owned(),
                "dependencies {".to_owned(),
            ),
        ]));
        assert_eq!(projects.module_for("src/main/java/Service.java"), Some(""));
        assert_eq!(projects.module_for("utility/src/Service.java"), None);
        assert_eq!(projects.module_for("broken/src/Service.java"), None);
        assert_eq!(projects.module_for("utility-extra/Service.java"), Some(""));
    }

    #[test]
    fn inherits_only_coordinate_matched_local_maven_parents() {
        let child = |relative: &str, artifact: &str| {
            format!(
                "<project><parent><groupId>example</groupId><artifactId>{artifact}</artifactId><version>1</version><relativePath>{relative}</relativePath></parent><artifactId>child</artifactId></project>"
            )
        };
        let projects = SpringProjects::new(&BTreeMap::from([
            ("parent/pom.xml".to_owned(), SPRING.to_owned()),
            (
                "child/pom.xml".to_owned(),
                child("../parent/pom.xml", "parent"),
            ),
            (
                "unrelated/pom.xml".to_owned(),
                child("../parent/pom.xml", "other"),
            ),
            ("remote/pom.xml".to_owned(), child("", "parent")),
            ("parent/plain/pom.xml".to_owned(), "<project/>".to_owned()),
        ]));
        assert_eq!(projects.module_for("child/src/Main.java"), Some("child"));
        assert_eq!(projects.module_for("unrelated/src/Main.java"), None);
        assert_eq!(projects.module_for("remote/src/Main.java"), None);
        assert_eq!(projects.module_for("parent/plain/src/Main.java"), None);
    }

    #[test]
    fn scopes_gradle_siblings_and_normalized_paths_without_leaking_to_plain_java() {
        let projects = SpringProjects::new(&BTreeMap::from([
            (
                "groovy/build.gradle".to_owned(),
                "dependencies { implementation 'org.springframework:spring-context:6' }".to_owned(),
            ),
            (
                "kotlin/build.gradle.kts".to_owned(),
                "plugins { id(\"org.springframework.boot\") }".to_owned(),
            ),
            (
                "plain/build.gradle".to_owned(),
                "plugins { id 'java' }".to_owned(),
            ),
        ]));
        assert_eq!(projects.module_for("groovy/src/Main.java"), Some("groovy"));
        assert_eq!(
            projects.module_for(".\\kotlin\\src\\Main.java"),
            Some("kotlin")
        );
        assert_eq!(projects.module_for("plain/src/Main.java"), None);
        assert_eq!(projects.module_for("src/Main.java"), None);
    }

    #[test]
    fn gradle_evidence_requires_the_direct_block_and_a_complete_manifest() {
        let production = r#"implementation("org.springframework:spring-context:6")"#;
        // After the nested block closes, direct statements are again owned by dependencies.
        let source = format!(
            "dependencies\n/* outer */ {{\n constraints {{ implementation('example:plain:1') }}\n{production}\n}}"
        );
        assert!(manifest_uses_spring("build.gradle.kts", &source));
        for nested in [
            format!("dependencies {{ constraints {{ {production} }} }}"),
            format!("allprojects {{ dependencies {{ {production} }} }}"),
            format!("{source}\nplugins {{ id(\"java\") ] }}"),
            format!("{source}\n/* unfinished"),
        ] {
            assert!(
                !manifest_uses_spring("build.gradle.kts", &nested),
                "{nested}"
            );
        }
    }
}
