use super::CaptureAccess;
use regex_syntax::hir::{Hir, HirKind};
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct CaptureContract {
    numbers: BTreeSet<u32>,
    names: BTreeSet<String>,
    hir: Option<Hir>,
}

impl CaptureContract {
    pub(super) fn from_pattern(pattern: &str) -> Option<Self> {
        let hir = regex_syntax::Parser::new().parse(pattern).ok()?;
        let mut contract = guaranteed_captures(&hir);
        // A successful `captures`/`captures_iter` value always contains the
        // full match, independently of the pattern's explicit groups.
        contract.numbers.insert(0);
        contract.hir = Some(hir);
        Some(contract)
    }

    pub(super) fn group_zero() -> Self {
        Self {
            numbers: BTreeSet::from([0]),
            names: BTreeSet::new(),
            hir: None,
        }
    }

    pub(super) fn guarantees(&self, access: &CaptureAccess) -> bool {
        match access {
            CaptureAccess::Number(number) => self.numbers.contains(number),
            CaptureAccess::Name(name) => self.names.contains(name),
        }
    }

    pub(super) fn guarantees_any(&self, accesses: &[CaptureAccess]) -> bool {
        accesses.iter().any(|access| self.guarantees(access))
            || self
                .hir
                .as_ref()
                .is_some_and(|hir| hir_guarantees_any_capture(hir, accesses))
    }
}

fn guaranteed_captures(hir: &Hir) -> CaptureContract {
    match hir.kind() {
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) | HirKind::Look(_) => {
            CaptureContract::default()
        }
        HirKind::Repetition(repetition) => {
            if repetition.min == 0 {
                CaptureContract::default()
            } else {
                guaranteed_captures(&repetition.sub)
            }
        }
        HirKind::Capture(capture) => {
            let mut contract = guaranteed_captures(&capture.sub);
            contract.numbers.insert(capture.index);
            if let Some(name) = &capture.name {
                contract.names.insert(name.to_string());
            }
            contract
        }
        HirKind::Concat(parts) => {
            let mut contract = CaptureContract::default();
            for part in parts {
                let child = guaranteed_captures(part);
                contract.numbers.extend(child.numbers);
                contract.names.extend(child.names);
            }
            contract
        }
        HirKind::Alternation(branches) => {
            let Some((first, rest)) = branches.split_first() else {
                return CaptureContract::default();
            };
            let mut contract = guaranteed_captures(first);
            for branch in rest {
                let child = guaranteed_captures(branch);
                contract
                    .numbers
                    .retain(|number| child.numbers.contains(number));
                contract.names.retain(|name| child.names.contains(name));
            }
            contract
        }
    }
}

/// Returns true only when every successful path through `hir` participates in
/// at least one of the requested capture groups.
fn hir_guarantees_any_capture(hir: &Hir, accesses: &[CaptureAccess]) -> bool {
    match hir.kind() {
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) | HirKind::Look(_) => false,
        HirKind::Repetition(repetition) => {
            repetition.min > 0 && hir_guarantees_any_capture(&repetition.sub, accesses)
        }
        HirKind::Capture(capture) => {
            accesses.iter().any(|access| match access {
                CaptureAccess::Number(number) => *number == capture.index,
                CaptureAccess::Name(name) => capture.name.as_deref() == Some(name.as_str()),
            }) || hir_guarantees_any_capture(&capture.sub, accesses)
        }
        HirKind::Concat(parts) => parts
            .iter()
            .any(|part| hir_guarantees_any_capture(part, accesses)),
        HirKind::Alternation(branches) => {
            !branches.is_empty()
                && branches
                    .iter()
                    .all(|branch| hir_guarantees_any_capture(branch, accesses))
        }
    }
}
