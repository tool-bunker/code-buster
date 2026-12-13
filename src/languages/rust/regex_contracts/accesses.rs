use super::literals::parse_static_string;
use super::{Analyzer, BindingValue, CaptureAccess};
use std::collections::BTreeSet;

impl Analyzer<'_> {
    fn direct_capture_access_offset(&self, start: usize) -> Option<usize> {
        if !self.is_expression_start(start) {
            return None;
        }
        let (receiver_end, capture_open) = self.receiver_method_call(start, "captures")?;
        let capture_close = self.parsed.matching(capture_open)?;
        let captures_end = self.result_extraction_end(capture_close + 1)?;
        let tokens = &self.parsed.tokens;
        if !tokens
            .get(captures_end)
            .is_some_and(|token| token.is_symbol(b'.'))
            || !tokens
                .get(captures_end + 1)
                .is_some_and(|token| token.is_ident("get"))
            || !tokens
                .get(captures_end + 2)
                .is_some_and(|token| token.is_symbol(b'('))
        {
            return None;
        }
        let argument_open = captures_end + 2;
        let argument_close = self.parsed.matching(argument_open)?;
        let access = self.capture_access("get", argument_open, argument_close)?;
        let offset = self.panic_call_offset(argument_close + 1)?;
        let contract = self.capture_contract_for_receiver(start, receiver_end)?;
        contract.guarantees(&access).then_some(offset)
    }

    fn result_extraction_end(&self, dot: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        if !tokens.get(dot).is_some_and(|token| token.is_symbol(b'.'))
            || !tokens
                .get(dot + 1)
                .is_some_and(|token| matches!(token.identifier(), Some("unwrap" | "expect")))
            || !tokens
                .get(dot + 2)
                .is_some_and(|token| token.is_symbol(b'('))
        {
            return None;
        }
        self.parsed.matching(dot + 2).map(|close| close + 1)
    }

    fn is_expression_start(&self, index: usize) -> bool {
        let tokens = &self.parsed.tokens;
        if index == 0 {
            return true;
        }
        !(tokens[index - 1].is_symbol(b'.')
            || index >= 2 && tokens[index - 1].is_symbol(b':') && tokens[index - 2].is_symbol(b':'))
    }

    pub(super) fn collect_invariant_accesses(&self) -> BTreeSet<usize> {
        (0..self.parsed.tokens.len())
            .filter_map(|receiver| {
                self.invariant_access_offset(receiver)
                    .or_else(|| self.direct_capture_access_offset(receiver))
            })
            .collect()
    }

    fn invariant_access_offset(&self, receiver: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        let name = tokens[receiver].identifier()?;
        if !self.is_bare_identifier(receiver)
            || !tokens
                .get(receiver + 1)
                .is_some_and(|token| token.is_symbol(b'.'))
        {
            return None;
        }
        let method = tokens.get(receiver + 2)?.identifier()?;
        let argument_open = receiver + 3;
        if !matches!(method, "get" | "name")
            || !tokens
                .get(argument_open)
                .is_some_and(|token| token.is_symbol(b'('))
        {
            return None;
        }
        let argument_close = self.parsed.matching(argument_open)?;
        let access = self.capture_access(method, argument_open, argument_close)?;
        let BindingValue::Captures(contract) = self.resolve(name, tokens[receiver].start)? else {
            return None;
        };
        let after_access = argument_close + 1;
        if let Some(offset) = self.panic_call_offset(after_access) {
            return contract.guarantees(&access).then_some(offset);
        }
        let (accesses, after_fallbacks) =
            self.collect_capture_fallbacks(name, after_access, access)?;
        if !contract.guarantees_any(&accesses) {
            return None;
        }
        self.panic_call_offset(after_fallbacks)
    }

    fn collect_capture_fallbacks(
        &self,
        receiver_name: &str,
        mut dot: usize,
        first_access: CaptureAccess,
    ) -> Option<(Vec<CaptureAccess>, usize)> {
        if !self.is_capture_fallback_start(dot) {
            return None;
        }
        // Keep the proof tied to the same capture object and to the exact
        // lazy `Option` fallback shape.
        let mut accesses = Vec::with_capacity(2);
        accesses.push(first_access);
        while self.is_capture_fallback_start(dot) {
            let (access, after_fallback) = self.capture_fallback_access(receiver_name, dot)?;
            accesses.push(access);
            dot = after_fallback;
        }
        Some((accesses, dot))
    }

    fn is_capture_fallback_start(&self, dot: usize) -> bool {
        let tokens = &self.parsed.tokens;
        tokens.get(dot).is_some_and(|token| token.is_symbol(b'.'))
            && tokens
                .get(dot + 1)
                .is_some_and(|token| token.is_ident("or_else"))
    }

    fn capture_fallback_access(
        &self,
        receiver_name: &str,
        dot: usize,
    ) -> Option<(CaptureAccess, usize)> {
        let tokens = &self.parsed.tokens;
        let open = dot + 2;
        if !tokens.get(open).is_some_and(|token| token.is_symbol(b'(')) {
            return None;
        }
        let close = self.parsed.matching(open)?;
        let receiver = self.capture_fallback_receiver(open, receiver_name)?;
        let method = tokens.get(receiver + 2)?.identifier()?;
        let argument_open = receiver + 3;
        if !matches!(method, "get" | "name")
            || !tokens
                .get(argument_open)
                .is_some_and(|token| token.is_symbol(b'('))
        {
            return None;
        }
        let argument_close = self.parsed.matching(argument_open)?;
        if argument_close + 1 != close {
            return None;
        }
        let access = self.capture_access(method, argument_open, argument_close)?;
        Some((access, close + 1))
    }

    fn capture_fallback_receiver(&self, open: usize, receiver_name: &str) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        let receiver = open + 3;
        (tokens
            .get(open + 1)
            .is_some_and(|token| token.is_symbol(b'|'))
            && tokens
                .get(open + 2)
                .is_some_and(|token| token.is_symbol(b'|'))
            && tokens
                .get(receiver)
                .is_some_and(|token| token.is_ident(receiver_name))
            && tokens
                .get(receiver + 1)
                .is_some_and(|token| token.is_symbol(b'.')))
        .then_some(receiver)
    }

    fn panic_call_offset(&self, dot: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        let method = tokens.get(dot + 1)?.identifier()?;
        if !tokens.get(dot).is_some_and(|token| token.is_symbol(b'.'))
            || !matches!(method, "unwrap" | "expect")
            || !tokens
                .get(dot + 2)
                .is_some_and(|token| token.is_symbol(b'('))
        {
            return None;
        }
        Some(tokens[dot].start)
    }

    fn capture_access(
        &self,
        method: &str,
        argument_open: usize,
        argument_close: usize,
    ) -> Option<CaptureAccess> {
        let tokens = &self.parsed.tokens;
        let argument = self
            .parsed
            .source
            .get(tokens[argument_open].end..tokens[argument_close].start)?;
        match method {
            "get" => parse_capture_number(argument).map(CaptureAccess::Number),
            "name" => parse_static_string(
                self.parsed.source,
                tokens[argument_open].end,
                tokens[argument_close].start,
            )
            .map(CaptureAccess::Name),
            _ => None,
        }
    }
}

fn parse_capture_number(argument: &str) -> Option<u32> {
    let compact = argument.trim();
    let digits = compact.strip_suffix("usize").unwrap_or(compact);
    let mut value = 0u32;
    let mut saw_digit = false;
    for byte in digits.bytes() {
        if byte == b'_' {
            continue;
        }
        if !byte.is_ascii_digit() {
            return None;
        }
        saw_digit = true;
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
    }
    saw_digit.then_some(value)
}
