use std::sync::LazyLock;

use regex::Regex;

use super::interval_cleanup::{self, Lifecycle};
use super::mask_javascript;
use crate::findings::{Finding, Severity};
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;

pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in context
        .sources()
        .iter()
        .filter(|(path, _)| is_react_source(path))
    {
        let react = ReactSource::new(path, source);
        async_effect_callbacks(&react, &mut findings);
        intervals(&react, &mut findings);
        conditional_or_loop_hooks(&react, &mut findings);
        missing_mapped_keys(&react, &mut findings);
    }
    findings
}

fn is_react_source(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".jsx", ".tsx", ".js", ".ts", ".mjs", ".mts"]
        .iter()
        .any(|extension| lower.ends_with(extension))
}

struct ReactSource<'a> {
    path: &'a str,
    source: &'a str,
    comment_masked: String,
    masked: String,
}

impl<'a> ReactSource<'a> {
    fn new(path: &'a str, source: &'a str) -> Self {
        Self {
            path,
            source,
            comment_masked: mask_javascript(source, false, false),
            masked: mask_javascript(source, true, false),
        }
    }

    fn line_at(&self, offset: usize) -> usize {
        self.source.as_bytes()[..offset]
            .iter()
            .filter(|byte| **byte == b'\n')
            .count()
            + 1
    }
}

fn async_effect_callbacks(source: &ReactSource<'_>, findings: &mut Vec<Finding>) {
    for matched in ASYNC_USE_EFFECT.find_iter(&source.masked) {
        findings.push(finding(
            "react-async-useeffect",
            source,
            matched.start(),
            "useEffect receives an async callback directly instead of returning a synchronous cleanup or void",
            "high",
        ));
    }
}

fn intervals(source: &ReactSource<'_>, findings: &mut Vec<Finding>) {
    for offset in interval_cleanup::missing_cleanup(source.source, Lifecycle::React) {
        findings.push(finding(
            "react-interval-without-cleanup",
            source,
            offset,
            "React effect starts an interval without clearing its handle",
            "high",
        ));
    }
}

fn conditional_or_loop_hooks(source: &ReactSource<'_>, findings: &mut Vec<Finding>) {
    let mut scopes = Vec::<bool>::new();
    let mut pending_control = false;
    let mut byte_offset = 0usize;

    for line in source.masked.split('\n') {
        let trimmed = line.trim();
        let in_control = scopes.iter().copied().any(std::convert::identity) || pending_control;
        if in_control {
            report_conditional_hook(source, line, byte_offset, findings);
        }
        update_react_control_scopes(line, trimmed, &mut scopes, &mut pending_control);
        byte_offset += line.len() + 1;
    }
}

fn report_conditional_hook(
    source: &ReactSource<'_>,
    line: &str,
    byte_offset: usize,
    findings: &mut Vec<Finding>,
) {
    if let Some(hook) = REACT_HOOK_CALL.captures(line)
        && let Some(hook_name) = hook.get(1)
        && is_canonical_react_hook(hook_name.as_str())
    {
        findings.push(finding(
            "react-hook-in-condition-or-loop",
            source,
            byte_offset + hook_name.start(),
            &format!(
                "React hook `{}` is called inside conditional or loop control flow",
                hook_name.as_str()
            ),
            "high",
        ));
    }
}

fn update_react_control_scopes(
    line: &str,
    trimmed: &str,
    scopes: &mut Vec<bool>,
    pending_control: &mut bool,
) {
    let starts_control = CONTROL_HEADER.is_match(trimmed);
    let opens = line.bytes().filter(|byte| *byte == b'{').count();
    let closes = line.bytes().filter(|byte| *byte == b'}').count();
    scopes.truncate(scopes.len().saturating_sub(closes));
    if opens > 0 {
        scopes.push(starts_control || *pending_control);
        scopes.extend(std::iter::repeat_n(false, opens - 1));
        *pending_control = false;
    } else {
        *pending_control = starts_control && !trimmed.ends_with(';');
    }
}

fn is_canonical_react_hook(name: &str) -> bool {
    matches!(
        name,
        "useState"
            | "useEffect"
            | "useLayoutEffect"
            | "useInsertionEffect"
            | "useMemo"
            | "useCallback"
            | "useRef"
            | "useContext"
            | "useReducer"
            | "useImperativeHandle"
            | "useTransition"
            | "useDeferredValue"
            | "useSyncExternalStore"
            | "useActionState"
            | "useOptimistic"
    ) || (name.starts_with("use")
        && name.as_bytes().get(3).is_some_and(u8::is_ascii_uppercase)
        && !matches!(name, "useStrict" | "use client" | "use server"))
}

fn missing_mapped_keys(source: &ReactSource<'_>, findings: &mut Vec<Finding>) {
    let lower = source.path.to_ascii_lowercase();
    if !lower.ends_with(".jsx") && !lower.ends_with(".tsx") {
        return;
    }
    for captures in MAPPED_JSX_ELEMENT.captures_iter(&source.comment_masked) {
        let Some(tag_attrs) = captures.get(2) else {
            continue;
        };
        let attrs = tag_attrs.as_str();
        if KEY_PROP.is_match(attrs) || SPREAD_PROP.is_match(attrs) {
            continue;
        }
        let tag_name = captures
            .get(1)
            .map_or("element", |matched| matched.as_str());
        let whole = captures.get(0).expect("mapped JSX element match exists");
        findings.push(finding(
            "react-missing-key-in-list",
            source,
            whole.start(),
            &format!("mapped JSX `<{tag_name}>` element has no explicit `key` prop"),
            "high",
        ));
    }
}

fn finding(
    code: &str,
    source: &ReactSource<'_>,
    offset: usize,
    message: &str,
    confidence: &str,
) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("React rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: source.path.to_owned(),
        line: source.line_at(offset),
        end_line: 0,
        message: message.to_owned(),
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static ASYNC_USE_EFFECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:React\.)?use(?:Layout|Insertion)?Effect\s*\(\s*async\b").unwrap()
});
static CONTROL_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:if|else\s+if|for|while|switch)\s*(?:\(|[^{;]*\{)").unwrap());
static REACT_HOOK_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[^.\w$])(?:React\.)?(use[A-Z][A-Za-z0-9_]*)\s*\(").unwrap());
static MAPPED_JSX_ELEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\.map\s*\(\s*(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?:\(\s*|\{\s*return\s+\(?\s*)?<([A-Za-z][A-Za-z0-9.]*)((?:\s+[^<>]*?)?)\s*/?>",
    )
    .unwrap()
});
static KEY_PROP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bkey\s*=").unwrap());
static SPREAD_PROP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\s*\.\.\.").unwrap());

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::analyze;
    use crate::source_analysis_context::SourceAnalysisContext;

    #[test]
    fn reports_complete_react_rule_family() {
        let source = r#"import { useEffect, useState } from 'react';

export function Dashboard({ items, ready }: Props) {
  if (ready) {
    const [count, setCount] = useState(0);
  }
  useEffect(async () => {
    await fetch('/api/items');
  }, []);
  return (
    <div>
      <ul>
        {items.map((item) => (
          <li className="row">{item.label}</li>
        ))}
      </ul>
    </div>
  );
}
"#;
        let sources = BTreeMap::from([("src/Dashboard.tsx".to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let findings = analyze(&context);
        let codes = findings
            .iter()
            .map(|finding| finding.code.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            codes,
            BTreeSet::from([
                "react-async-useeffect",
                "react-hook-in-condition-or-loop",
                "react-missing-key-in-list",
            ])
        );
    }

    #[test]
    fn accepts_keyed_lists_inner_async_functions_and_comments() {
        let source = r#"import { useEffect, useState } from 'react';

export function SafeDashboard({ items }: Props) {
  const [count] = useState(0);
  // if (ready) { useState(1); }
  useEffect(() => {
    async function load() {
      await fetch('/api/items');
    }
    void load();
  }, [count]);
  return (
    <div>
      <ul>
        {items.map((item) => (
          <li key={item.id}>{item.label}</li>
        ))}
      </ul>
    </div>
  );
}
"#;
        let sources = BTreeMap::from([("src/SafeDashboard.tsx".to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);
        assert!(analyze(&context).is_empty());
    }
}
