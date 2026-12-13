use super::slice_line;
use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

pub(super) fn without_lua_long_comments<'a>(
    mut result: Cow<'a, str>,
    state: &mut Option<String>,
) -> Cow<'a, str> {
    let mut search_from = 0;
    if let Some(end_marker) = state.as_ref() {
        let Some(end) = result.find(end_marker) else {
            return Cow::Borrowed("");
        };
        let length = result.len();
        result = slice_line(result, end + end_marker.len(), length);
        *state = None;
    }
    loop {
        let Some(captures) = LUA_LONG_COMMENT.captures(&result[search_from..]) else {
            return result;
        };
        let matched = captures.get(0).expect("Lua comment match must exist");
        let start_index = search_from + matched.start();
        if inside_lua_string(&result, start_index) {
            search_from += matched.end();
            continue;
        }
        let equals = captures.get(1).map_or("", |value| value.as_str());
        let end_marker = format!("]{equals}]");
        let content_start = search_from + matched.end();
        if let Some(relative_end) = result[content_start..].find(&end_marker) {
            let end_index = content_start + relative_end;
            result
                .to_mut()
                .replace_range(start_index..end_index + end_marker.len(), "");
            search_from = start_index;
        } else {
            result = slice_line(result, 0, start_index);
            *state = Some(end_marker);
            return result;
        }
    }
}

#[derive(Clone, Copy)]
enum LuaLexicalState {
    Code,
    Quoted(u8),
    LongString(usize),
}

fn inside_lua_string(line: &str, end: usize) -> bool {
    let bytes = line.as_bytes();
    let mut state = LuaLexicalState::Code;
    let mut index = 0;
    while index < end {
        (state, index) = lua_lexical_transition(bytes, state, index, end);
    }
    !matches!(state, LuaLexicalState::Code)
}

fn lua_lexical_transition(
    bytes: &[u8],
    state: LuaLexicalState,
    index: usize,
    end: usize,
) -> (LuaLexicalState, usize) {
    match state {
        LuaLexicalState::Code => lua_code_transition(bytes, index, end),
        LuaLexicalState::Quoted(quote) => lua_quoted_transition(bytes, index, quote),
        LuaLexicalState::LongString(equals) => lua_long_string_transition(bytes, index, equals),
    }
}

fn lua_code_transition(bytes: &[u8], index: usize, end: usize) -> (LuaLexicalState, usize) {
    let character = bytes[index];
    if b"\"'`".contains(&character) {
        return (LuaLexicalState::Quoted(character), index + 1);
    }
    if let Some(equals) = lua_long_string_opener(bytes, index, end) {
        return (LuaLexicalState::LongString(equals), index + equals + 2);
    }
    (LuaLexicalState::Code, index + 1)
}

fn lua_quoted_transition(bytes: &[u8], index: usize, quote: u8) -> (LuaLexicalState, usize) {
    match bytes[index] {
        b'\\' => (LuaLexicalState::Quoted(quote), index + 2),
        character if character == quote => (LuaLexicalState::Code, index + 1),
        _ => (LuaLexicalState::Quoted(quote), index + 1),
    }
}

fn lua_long_string_transition(
    bytes: &[u8],
    index: usize,
    equals: usize,
) -> (LuaLexicalState, usize) {
    if lua_long_string_closes(bytes, index, equals) {
        (LuaLexicalState::Code, index + equals + 2)
    } else {
        (LuaLexicalState::LongString(equals), index + 1)
    }
}

fn lua_long_string_opener(bytes: &[u8], index: usize, end: usize) -> Option<usize> {
    if bytes[index] != b'[' {
        return None;
    }
    let mut delimiter_end = index + 1;
    while delimiter_end < end && bytes[delimiter_end] == b'=' {
        delimiter_end += 1;
    }
    (delimiter_end < end && bytes[delimiter_end] == b'[').then_some(delimiter_end - index - 1)
}

fn lua_long_string_closes(bytes: &[u8], index: usize, equals: usize) -> bool {
    bytes.get(index) == Some(&b']')
        && bytes.get(index + equals + 1) == Some(&b']')
        && bytes[index + 1..index + equals + 1]
            .iter()
            .all(|character| *character == b'=')
}

static LUA_LONG_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"--\[(=*)\[").expect("Lua long comment regex must compile"));
