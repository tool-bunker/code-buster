use super::{
    Class, Project, direct_body, excluded_analysis_class, finding, matching_delimiter,
    next_non_whitespace,
};
use crate::findings::Finding;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

static CALL_WITH_TARGET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\(").unwrap());

struct ObserverNotificationCandidate<'a> {
    class: &'a Class,
    field: String,
}

struct ObserverNotificationUsage<'a> {
    candidate: ObserverNotificationCandidate<'a>,
    callbacks: BTreeMap<String, BTreeSet<String>>,
}

pub(super) fn observer_notifications(project: &Project) -> Vec<Finding> {
    let mut findings = Vec::new();
    for candidate in
        observer_notification_candidates(project).filter(observer_registration_complete)
    {
        emit_observer_notifications(
            aggregate_observer_notification_usage(candidate),
            &mut findings,
        );
    }
    findings
}

fn observer_notification_candidates(
    project: &Project,
) -> impl Iterator<Item = ObserverNotificationCandidate<'_>> {
    project
        .classes
        .iter()
        .filter(|class| !excluded_analysis_class(class))
        .flat_map(|class| {
            observer_fields(class)
                .into_iter()
                .map(move |field| ObserverNotificationCandidate { class, field })
        })
}

fn observer_fields(class: &Class) -> BTreeSet<String> {
    class
        .fields
        .iter()
        .filter(|field| {
            (field.type_name.starts_with("List<") || field.type_name.starts_with("Set<"))
                && matches!(
                    field.name.replace('_', "").to_ascii_lowercase().as_str(),
                    "listeners" | "observers"
                )
        })
        .map(|field| field.name.clone())
        .collect()
}

fn observer_registration_complete(candidate: &ObserverNotificationCandidate<'_>) -> bool {
    let Ok(add) = Regex::new(&format!(
        r"\b{}\s*\.\s*add\s*\(",
        regex::escape(&candidate.field)
    )) else {
        return false;
    };
    let Ok(remove) = Regex::new(&format!(
        r"\b{}\s*\.\s*remove\s*\(",
        regex::escape(&candidate.field)
    )) else {
        return false;
    };
    candidate
        .class
        .methods
        .iter()
        .any(|method| add.is_match(&direct_body(&method.body)))
        && candidate
            .class
            .methods
            .iter()
            .any(|method| remove.is_match(&direct_body(&method.body)))
}

fn aggregate_observer_notification_usage<'a>(
    candidate: ObserverNotificationCandidate<'a>,
) -> ObserverNotificationUsage<'a> {
    let mut callbacks = BTreeMap::<String, BTreeSet<String>>::new();
    for method in &candidate.class.methods {
        for callback in notification_callbacks(&direct_body(&method.body), &candidate.field) {
            callbacks
                .entry(callback)
                .or_default()
                .insert(method.name.clone());
        }
    }
    ObserverNotificationUsage {
        candidate,
        callbacks,
    }
}

fn qualified_observer_callbacks(
    callbacks: BTreeMap<String, BTreeSet<String>>,
) -> impl Iterator<Item = (String, BTreeSet<String>)> {
    callbacks
        .into_iter()
        .filter(|(_, methods)| methods.len() >= 3)
}

fn emit_observer_notifications(usage: ObserverNotificationUsage<'_>, findings: &mut Vec<Finding>) {
    for (callback, methods) in qualified_observer_callbacks(usage.callbacks) {
        findings.push(finding(
            "oop-repeated-observer-notification",
            &usage.candidate.class.path,
            usage.candidate.class.line,
            format!(
                "{} repeats {} traversal calling {} from {} methods",
                usage.candidate.class.name,
                usage.candidate.field,
                callback,
                methods.len()
            ),
            "high",
            Vec::new(),
        ));
    }
}

fn notification_callbacks(body: &str, field: &str) -> Vec<String> {
    let pattern = Regex::new(&format!(
        r"\bfor\s*\(\s*(?:final|var|[A-Za-z_$][\w$<>?]*)\s+([A-Za-z_$][\w$]*)\s+in\s+{}\s*\)",
        regex::escape(field)
    ))
    .unwrap();
    let mut callbacks = Vec::new();
    for capture in pattern.captures_iter(body) {
        let whole = capture.get(0).unwrap();
        let after = next_non_whitespace(body, whole.end());
        let loop_body = if body.as_bytes().get(after) == Some(&b'{') {
            matching_delimiter(body, after, b'{', b'}')
                .map(|close| &body[after + 1..close])
                .unwrap_or("")
        } else {
            let end = body[after..]
                .find(';')
                .map_or(body.len(), |offset| after + offset + 1);
            &body[after..end]
        };
        let calls = CALL_WITH_TARGET
            .captures_iter(loop_body)
            .collect::<Vec<_>>();
        if calls.len() == 1 && calls[0][1] == capture[1] {
            callbacks.push(calls[0][2].to_owned());
        }
    }
    callbacks
}
