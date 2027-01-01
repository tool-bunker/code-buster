mod xml_field;

use super::syntax::{is_java_identifier, java_source_without_comments, matching_delimiter};
use super::{JAVA_VARIABLE_DECLARATION, finding};
use crate::findings::Finding;
use crate::trivial_wrappers::mask_comments_and_strings;
use regex::Regex;
use std::sync::LazyLock;

pub(super) struct JavaSecurityLine {
    pub(super) command_execution: bool,
    pub(super) masked: String,
}

pub(super) fn security_boundary_findings(
    path: &str,
    source: &str,
    lines: &[JavaSecurityLine],
    findings: &mut Vec<Finding>,
) {
    for (index, line) in lines.iter().enumerate() {
        let line_number = index + 1;
        if line.command_execution {
            findings.push(finding(
                "java-command-execution",
                path,
                line_number,
                "shell or dynamic command execution invoked",
                "high",
                Vec::new(),
            ));
        }
        if JAVA_PERMISSIVE_HOSTNAME_VERIFIER.is_match(&line.masked)
            || has_empty_check_server_trusted(lines, index)
        {
            findings.push(finding(
                "java-insecure-tls",
                path,
                line_number,
                "TLS peer or hostname verification is bypassed",
                "high",
                Vec::new(),
            ));
        }
    }
    if source.contains("Factory") {
        push_xml_factory_findings(path, source, findings);
    }
}

pub(super) fn has_java_command_execution(uncommented: &str, masked: &str) -> bool {
    (JAVA_RUNTIME_EXEC.is_match(masked) && !JAVA_RUNTIME_EXEC_STATIC.is_match(uncommented))
        || JAVA_PROCESS_BUILDER_SHELL.is_match(uncommented)
}

fn has_empty_check_server_trusted(lines: &[JavaSecurityLine], index: usize) -> bool {
    let line = &lines[index].masked;
    if !line.contains("checkServerTrusted") {
        return false;
    }
    let window_lines = &lines[index..(index + 4).min(lines.len())];
    let capacity = window_lines
        .iter()
        .map(|line| line.masked.len())
        .sum::<usize>()
        + window_lines.len()
        - 1;
    let mut window = String::with_capacity(capacity);
    window.push_str(line);
    for next in &window_lines[1..] {
        window.push(' ');
        window.push_str(&next.masked);
    }
    JAVA_EMPTY_CHECK_SERVER_TRUSTED.is_match(&window)
}

fn push_xml_factory_findings(path: &str, source: &str, findings: &mut Vec<Finding>) {
    let code = mask_comments_and_strings(source);
    let (mut line, mut previous, mut reported_line) = (1, 0, 0);
    for creation in JAVA_XML_FACTORY_CREATION.captures_iter(&code) {
        let call = creation.get(0).unwrap();
        let factory = creation.get(1).unwrap();
        line += code[previous..factory.start()].matches('\n').count();
        previous = factory.start();
        if line != reported_line
            && xml_factory_is_hardened(source, &code, call, factory.as_str()) != Some(true)
        {
            findings.push(finding(
                "java-xxe",
                path,
                line,
                "XML parser factory created without disabling external entities or DOCTYPE",
                "medium",
                Vec::new(),
            ));
            reported_line = line;
        }
    }
}

fn xml_factory_is_hardened(
    source: &str,
    code: &str,
    creation: regex::Match<'_>,
    factory: &str,
) -> Option<bool> {
    let declaration = code[..creation.start()]
        .rsplit([';', '{', '}'])
        .next()?
        .trim();
    let candidate = declaration.strip_prefix("private ").unwrap_or(declaration);
    let binding = xml_local_declaration(candidate)?;
    let after_call = matching_delimiter(code, creation.end() - 1, '(', ')')? + 1;
    let after_init = code[after_call..].trim_start().strip_prefix(';')?;
    let start = code.len() - after_init.len();
    if candidate.starts_with("final ")
        && let Some(result) = xml_field::hardened(source, code, start, binding, factory)
    {
        return Some(result);
    }
    if candidate != declaration {
        return None;
    }
    Some(xml_settings_before_use(
        &source[start..],
        after_init,
        binding,
        factory,
    ))
}

fn xml_local_declaration(prefix: &str) -> Option<&str> {
    let local = JAVA_VARIABLE_DECLARATION.captures(prefix)?;
    let declaration = local.get(0)?;
    if declaration.end() != prefix.len()
        || !matches!(prefix[..declaration.start()].trim(), "" | "final")
    {
        return None;
    }
    Some(local.get(2)?.as_str())
}

struct XmlFactoryPolicy {
    setter: &'static str,
    keys: &'static [&'static str],
    safe_value: &'static str,
    creators: &'static [&'static str],
}

impl XmlFactoryPolicy {
    // None means the call may be followed by more configuration; a result
    // ends the scan at a creation site or an unsupported use.
    fn apply_call(
        &self,
        call: XmlFactoryCall<'_>,
        source: &str,
        code: &str,
        enabled: &mut [bool],
    ) -> Option<bool> {
        let XmlFactoryCall {
            prefix,
            name,
            arguments,
        } = call;
        match (prefix, name) {
            ("", name) if name == self.setter => update_xml_settings(
                &source[arguments.clone()],
                &code[arguments],
                self.keys,
                self.safe_value,
                enabled,
            ),
            ("", "setNamespaceAware") => {}
            ("", name) if name.starts_with("set") => enabled.fill(false),
            (prefix, "isNamespaceAware" | "getFeature" | "getProperty" | "getAttribute")
                if xml_direct_call_prefix(prefix) => {}
            (prefix, name) => {
                return Some(
                    self.creators.contains(&name)
                        && xml_direct_call_prefix(prefix)
                        && enabled.iter().all(|value| *value),
                );
            }
        }
        None
    }
}

fn xml_factory_policy(factory: &str) -> Option<XmlFactoryPolicy> {
    let (setter, keys, safe_value, creators): (_, &[&str], _, &[&str]) = match factory {
        "DocumentBuilderFactory" => (
            "setFeature",
            &["disallow-doctype-decl"],
            "true",
            &["newDocumentBuilder"],
        ),
        "SAXParserFactory" => (
            "setFeature",
            &["disallow-doctype-decl"],
            "true",
            &["newSAXParser"],
        ),
        "XMLInputFactory" => (
            "setProperty",
            &["SUPPORT_DTD", "IS_SUPPORTING_EXTERNAL_ENTITIES"],
            "false",
            &["createXMLEventReader", "createXMLStreamReader"],
        ),
        "TransformerFactory" => (
            "setAttribute",
            &["ACCESS_EXTERNAL_DTD", "ACCESS_EXTERNAL_STYLESHEET"],
            "\"\"",
            &["newTransformer", "newTemplates"],
        ),
        "SchemaFactory" => (
            "setProperty",
            &["ACCESS_EXTERNAL_DTD", "ACCESS_EXTERNAL_SCHEMA"],
            "\"\"",
            &["newSchema"],
        ),
        _ => return None,
    };
    Some(XmlFactoryPolicy {
        setter,
        keys,
        safe_value,
        creators,
    })
}

fn xml_settings_before_use(source: &str, code: &str, binding: &str, factory: &str) -> bool {
    let Some(policy) = xml_factory_policy(factory) else {
        return false;
    };
    let mut enabled = [false; 2];
    let enabled = &mut enabled[..policy.keys.len()];
    let window_end = code
        .match_indices('\n')
        .nth(15)
        .map_or(code.len(), |(end, _)| end);
    let mut start = 0;
    for (end, boundary) in xml_statement_boundaries(&code[..window_end]) {
        if boundary == "{" {
            // A nested scope may conditionally use or reconfigure the local.
            return false;
        }
        let statement_start = start;
        start = end + 1;
        let statement = &code[statement_start..end];
        match (boundary, xml_factory_use(statement, binding)) {
            ("}", Some(XmlFactoryUse::Unmentioned)) | (";", Some(XmlFactoryUse::Returned)) => {
                return enabled.iter().all(|value| *value);
            }
            (_, Some(XmlFactoryUse::Unmentioned)) => {}
            (";", Some(XmlFactoryUse::Call(call))) => {
                if let Some(result) =
                    policy.apply_call(call, &source[statement_start..end], statement, enabled)
                {
                    return result;
                }
            }
            _ => return false,
        }
    }
    false
}

enum XmlFactoryUse<'a> {
    Unmentioned,
    Returned,
    Call(XmlFactoryCall<'a>),
}

struct XmlFactoryCall<'a> {
    prefix: &'a str,
    name: &'a str,
    arguments: std::ops::Range<usize>,
}

fn xml_factory_use<'a>(statement: &'a str, binding: &str) -> Option<XmlFactoryUse<'a>> {
    let mut receivers = xml_local_references(statement, binding);
    let Some(receiver) = receivers.next() else {
        return Some(XmlFactoryUse::Unmentioned);
    };
    if receivers.next().is_some() {
        return None;
    }
    let prefix = statement[..receiver].trim();
    let tail_start = receiver + binding.len();
    let tail = &statement[tail_start..];
    if tail.trim().is_empty() {
        return (prefix == "return").then_some(XmlFactoryUse::Returned);
    }
    let call = JAVA_XML_FACTORY_CALL.captures(tail)?;
    let arguments_start = call.get(0)?.end();
    let arguments_end = matching_delimiter(tail, arguments_start - 1, '(', ')')?;
    tail[arguments_end + 1..]
        .trim()
        .is_empty()
        .then_some(XmlFactoryUse::Call(XmlFactoryCall {
            prefix,
            name: call.get(1)?.as_str(),
            arguments: tail_start + arguments_start..tail_start + arguments_end,
        }))
}

fn xml_direct_call_prefix(prefix: &str) -> bool {
    matches!(prefix, "" | "return")
        || prefix.strip_suffix('=').is_some_and(|target| {
            is_java_identifier(target.trim()) || xml_local_declaration(prefix).is_some()
        })
}

fn xml_statement_boundaries(code: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut parens = 0usize;
    code.match_indices(['(', ')', ';', '{', '}'])
        .filter(move |(_, token)| match *token {
            "(" => {
                parens += 1;
                false
            }
            ")" => {
                parens = parens.saturating_sub(1);
                false
            }
            ";" => parens == 0,
            _ => true,
        })
}

fn xml_local_references<'a>(
    statement: &'a str,
    binding: &'a str,
) -> impl Iterator<Item = usize> + 'a {
    let identifier = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    statement
        .match_indices(binding)
        .filter_map(move |(offset, name)| {
            let before = &statement[..offset];
            let after = &statement[offset + name.len()..];
            (!before.ends_with(identifier)
                && !before.trim_end().ends_with('.')
                && !after.starts_with(identifier))
            .then_some(offset)
        })
}

fn update_xml_settings(
    source: &str,
    code: &str,
    keys: &[&str],
    safe_value: &str,
    enabled: &mut [bool],
) {
    let Some(comma) = code.find(',') else {
        enabled.fill(false);
        return;
    };
    let args = java_source_without_comments(source);
    let Some(key) = xml_restriction_key(args[..comma].trim()) else {
        enabled.fill(false);
        return;
    };
    if let Some(index) = keys.iter().position(|known| *known == key) {
        let value = match args[comma + 1..].trim() {
            "Boolean.FALSE" | "java.lang.Boolean.FALSE" => "false",
            "Boolean.TRUE" | "java.lang.Boolean.TRUE" => "true",
            value => value,
        };
        enabled[index] = value == safe_value;
    }
}

fn xml_restriction_key(key: &str) -> Option<&str> {
    match key {
        r#""http://apache.org/xml/features/disallow-doctype-decl""# => {
            Some("disallow-doctype-decl")
        }
        r#""javax.xml.stream.supportDTD""# => Some("SUPPORT_DTD"),
        r#""javax.xml.stream.isSupportingExternalEntities""# => {
            Some("IS_SUPPORTING_EXTERNAL_ENTITIES")
        }
        r#""http://javax.xml.XMLConstants/property/accessExternalDTD""# => {
            Some("ACCESS_EXTERNAL_DTD")
        }
        r#""http://javax.xml.XMLConstants/property/accessExternalSchema""# => {
            Some("ACCESS_EXTERNAL_SCHEMA")
        }
        r#""http://javax.xml.XMLConstants/property/accessExternalStylesheet""# => {
            Some("ACCESS_EXTERNAL_STYLESHEET")
        }
        _ => {
            if key
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .is_some_and(|value| !value.contains(['\\', '"']))
            {
                // A known literal for another property leaves settings intact.
                return Some(key);
            }
            let (owner, name) = key.rsplit_once('.')?;
            let name = name.trim();
            match (owner.trim(), name) {
                (
                    "XMLInputFactory" | "javax.xml.stream.XMLInputFactory",
                    "SUPPORT_DTD" | "IS_SUPPORTING_EXTERNAL_ENTITIES",
                )
                | (
                    "XMLConstants" | "javax.xml.XMLConstants",
                    "ACCESS_EXTERNAL_DTD"
                    | "ACCESS_EXTERNAL_SCHEMA"
                    | "ACCESS_EXTERNAL_STYLESHEET"
                    | "FEATURE_SECURE_PROCESSING",
                ) => Some(name),
                _ => None,
            }
        }
    }
}

static JAVA_RUNTIME_EXEC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(").unwrap()
});

static JAVA_RUNTIME_EXEC_STATIC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*(?:new\s+String\s*\[\s*\]\s*\{\s*"(?:\\.|[^"\\])*"(?:\s*,\s*"(?:\\.|[^"\\])*")*\s*\}|"(?:\\.|[^"\\])*")\s*\)"#,
    )
    .unwrap()
});

static JAVA_PROCESS_BUILDER_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\bnew\s+ProcessBuilder\s*\(\s*"(?:(?:/bin/|/usr/bin/)?(?:ba|z|da|k)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)"\s*,"#,
    )
    .unwrap()
});

static JAVA_PERMISSIVE_HOSTNAME_VERIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:HostnameVerifier\s+[A-Za-z_$][\w$]*\s*=\s*|setHostnameVerifier\s*\(\s*)(?:\(\s*[A-Za-z_$][\w$]*\s*,\s*[A-Za-z_$][\w$]*\s*\)|\(\s*_\s*,\s*_\s*\))\s*->\s*true\b",
    )
    .unwrap()
});

static JAVA_EMPTY_CHECK_SERVER_TRUSTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bvoid\s+checkServerTrusted\s*\([^)]*\)(?:\s*throws\s+[^{]+)?\s*\{\s*\}").unwrap()
});

static JAVA_XML_FACTORY_CREATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:javax\s*\.\s*xml\s*\.\s*(?:parsers|stream|transform|validation)\s*\.\s*)?(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\s*\.\s*new(?:Default)?(?:Instance|NSInstance|Factory)\s*\(",
    )
    .unwrap()
});

static JAVA_XML_FACTORY_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\.\s*([A-Za-z_$][\w$]*)\s*\(").unwrap());
