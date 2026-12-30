mod model_output;
mod prompt_injection;
mod untrusted_prompt;

use super::{SourceAnalysisContext, analyze};
use std::collections::BTreeMap;

struct Fixture {
    sources: BTreeMap<String, String>,
}

impl Fixture {
    fn new<const N: usize>(sources: [(&str, &str); N]) -> Self {
        Self {
            sources: sources
                .into_iter()
                .map(|(path, source)| (path.to_owned(), source.to_owned()))
                .collect(),
        }
    }

    fn context(&self) -> SourceAnalysisContext<'_> {
        SourceAnalysisContext::unchanged(&self.sources)
    }
}
