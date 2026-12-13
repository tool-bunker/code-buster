use super::{ParsedSource, RECEIVER_METHODS, Scope, Token, TokenKind};

impl<'a> ParsedSource<'a> {
    pub(super) fn new(source: &'a str, masked: &'a str) -> Self {
        let tokens = tokenize(masked);
        let pairs = delimiter_pairs(&tokens);
        let (scopes, brace_scope) = lexical_scopes(source.len(), &tokens, &pairs);
        let receiver_calls = receiver_method_calls(&tokens, &pairs);
        Self {
            source,
            tokens,
            pairs,
            scopes,
            brace_scope,
            receiver_calls,
        }
    }

    pub(super) fn matching(&self, token: usize) -> Option<usize> {
        self.pairs.get(token).copied().flatten()
    }

    pub(super) fn scope_at(&self, offset: usize) -> usize {
        // Scopes are ordered by opening offset. Skip closed siblings via their parent.
        let mut id = self.scopes.partition_point(|scope| scope.open <= offset) - 1;
        while id != 0 && self.scopes[id].close <= offset {
            id = self.scopes[id].parent;
        }
        id
    }
}

fn receiver_method_calls(
    tokens: &[Token],
    pairs: &[Option<usize>],
) -> Vec<[usize; RECEIVER_METHODS.len()]> {
    let missing = [tokens.len(); RECEIVER_METHODS.len()];
    let mut calls = vec![missing; tokens.len() + 1];
    for index in (0..tokens.len()).rev() {
        if let Some(next) = receiver_continuation(tokens, pairs, index) {
            calls[index] = calls[next];
        }
        if tokens[index].is_symbol(b'.')
            && tokens
                .get(index + 2)
                .is_some_and(|token| token.is_symbol(b'('))
            && let Some(method) = tokens.get(index + 1).and_then(Token::identifier)
            && let Some(column) = RECEIVER_METHODS
                .iter()
                .position(|candidate| *candidate == method)
        {
            calls[index][column] = index;
        }
    }
    calls
}

pub(super) fn receiver_continuation(
    tokens: &[Token],
    pairs: &[Option<usize>],
    index: usize,
) -> Option<usize> {
    let token = tokens.get(index)?;
    match token.symbol() {
        Some(b'(' | b'[') => pairs.get(index).copied().flatten().map(|close| close + 1),
        Some(b'=' | b';' | b'{' | b'}' | b',') => None,
        _ if token.is_ident("else") => None,
        _ => Some(index + 1),
    }
}

fn tokenize(masked: &str) -> Vec<Token<'_>> {
    let bytes = masked.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        let word = bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_';
        let end = if word {
            word_end(bytes, index)
        } else {
            index + 1
        };
        let kind = if word {
            TokenKind::Identifier(&masked[index..end])
        } else {
            TokenKind::Symbol(bytes[index])
        };
        tokens.push(Token {
            kind,
            start: index,
            end,
        });
        index = end;
    }
    tokens
}

fn word_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start + 1;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    end
}

fn delimiter_pairs(tokens: &[Token]) -> Vec<Option<usize>> {
    let mut pairs = vec![None; tokens.len()];
    let mut stack = Vec::<(u8, usize)>::new();
    for (index, token) in tokens.iter().enumerate() {
        match token.symbol() {
            Some(b'(') => stack.push((b')', index)),
            Some(b'[') => stack.push((b']', index)),
            Some(b'{') => stack.push((b'}', index)),
            Some(closing @ (b')' | b']' | b'}')) => {
                if let Some(&(expected, open)) = stack.last()
                    && expected == closing
                {
                    stack.pop();
                    pairs[open] = Some(index);
                    pairs[index] = Some(open);
                }
            }
            _ => {}
        }
    }
    pairs
}

fn lexical_scopes(
    source_len: usize,
    tokens: &[Token],
    pairs: &[Option<usize>],
) -> (Vec<Scope>, Vec<Option<usize>>) {
    let mut scopes = vec![Scope {
        parent: 0,
        open: 0,
        close: source_len,
        depth: 0,
    }];
    let mut brace_scope = vec![None; tokens.len()];
    let mut stack = Vec::<(usize, usize)>::new();
    for (open, token) in tokens.iter().enumerate() {
        while stack.last().is_some_and(|(close, _)| *close < open) {
            stack.pop();
        }
        if !token.is_symbol(b'{') {
            continue;
        }
        let Some(close) = pairs[open] else {
            continue;
        };
        let parent = stack.last().map_or(0, |(_, scope)| *scope);
        let scope_id = scopes.len();
        scopes.push(Scope {
            parent,
            open: token.end,
            close: tokens[close].start,
            depth: scopes[parent].depth + 1,
        });
        brace_scope[open] = Some(scope_id);
        stack.push((close, scope_id));
    }
    (scopes, brace_scope)
}
