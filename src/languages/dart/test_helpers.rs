use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::BTreeMap;

pub(super) struct Fixture {
    sources: BTreeMap<String, String>,
}

impl Fixture {
    pub(super) fn new<const N: usize>(sources: [(&str, &str); N]) -> Self {
        Self {
            sources: sources
                .into_iter()
                .map(|(path, source)| (path.to_owned(), source.to_owned()))
                .collect(),
        }
    }

    pub(super) fn context(&self) -> SourceAnalysisContext<'_> {
        SourceAnalysisContext::unchanged(&self.sources)
    }
}
