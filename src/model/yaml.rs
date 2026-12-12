use saphyr::{MarkedYaml, YamlLoader};
use saphyr_parser::{Event, Parser, SpannedEventReceiver};

pub(crate) fn load(source: &str) -> Result<Vec<MarkedYaml<'_>>, (usize, &'static str)> {
    let mut loader = YamlLoader::default();
    loader.alias_limit(4096);
    let mut depth = 0;
    for event in Parser::new_from_str(source) {
        let (event, span) = event.map_err(|error| (error.marker().line(), "is not valid YAML"))?;
        match event {
            Event::MappingStart(..) | Event::SequenceStart(..) => depth += 1,
            Event::MappingEnd | Event::SequenceEnd => depth -= 1,
            _ => {}
        }
        if depth > 64 {
            return Err((span.start.line(), "is nested more than 64 levels"));
        }
        loader.on_event(event, span);
        if let Some(error) = loader.error() {
            return Err((error.marker().line(), "is invalid or too complex"));
        }
    }
    Ok(loader.into_documents())
}

pub(crate) fn load_one(source: &str) -> Option<MarkedYaml<'_>> {
    let [document] = load(source).ok()?.try_into().ok()?;
    Some(document)
}
