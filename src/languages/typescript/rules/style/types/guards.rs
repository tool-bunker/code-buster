mod membership;

use regex::Regex;
use std::sync::LazyLock;

// Only consider the first direct read. In particular, do not cross a
// callback, another argument, a property access or a prior call.
static READ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:(?:const|let|var)\s+[\w$]+\s*=\s*|return\s+)?(?:[\w$]+\(\s*)*(?<value>(?<name>[\w$]+)(?:\[(?<index>[\w$]+)\])?)$"
    ).unwrap()
});
static ASSIGNMENT_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:const|let|var)\s+[\w$]+\s*=\s*$").unwrap());
static BRANCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^if\s*\(\s*([\w$]+(?:\[[\w$]+\])?)(?:\s*!=\s*null)?\s*\)\s*\{$").unwrap()
});
static EXIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^if\s*\(\s*(?:!\s*([\w$]+(?:\[[\w$]+\])?)|([\w$]+(?:\[[\w$]+\])?)\s*==\s*null)\s*\)\s*$",
    )
    .unwrap()
});
static OUTER_CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:(?:else\s+)?(?:if|for|while)\s*\(.*\)|else|do)$").unwrap());
static RETURN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^return(?:\s+(?:null|true|false|[0-9]+|[\w$]+\(\)))?\s*;?$").unwrap()
});

pub(super) fn checked_read(expression: &str, previous: &[&str]) -> bool {
    if expression.ends_with(')') {
        return membership::checked_lookup(expression, previous);
    }
    let Some(read) = READ.captures(expression) else {
        return false;
    };
    let mut prior = previous
        .iter()
        .rev()
        .map(|line| line.trim())
        .filter(|s| !s.is_empty());
    let Some(mut guard) = prior.next() else {
        return false;
    };
    if ASSIGNMENT_START.is_match(guard) {
        guard = prior.next().unwrap_or_default();
    }
    if BRANCH
        .captures(guard)
        .is_some_and(|c| c[1] == read["value"])
    {
        return true;
    }
    if let Some(index) = read.name("index")
        && within_bounds(guard, &read["name"], index.as_str())
    {
        return string_parameter(&read["name"], prior);
    }
    after_exit(guard, &read["value"], prior)
}

fn after_exit<'a>(guard: &'a str, value: &str, mut prior: impl Iterator<Item = &'a str>) -> bool {
    let condition = if guard == "}" {
        if !prior.next().is_some_and(|s| RETURN.is_match(s)) {
            return false;
        }
        prior.next().and_then(|s| s.strip_suffix('{'))
    } else {
        guard.split_once(')').and_then(|(test, body)| {
            RETURN
                .is_match(body.trim())
                .then_some(&guard[..=test.len()])
        })
    };
    let Some(test) = condition.and_then(|s| EXIT.captures(s)) else {
        return false;
    };
    // A nested unbraced exit does not dominate the following statement.
    if prior.next().is_some_and(|s| OUTER_CONTROL.is_match(s)) {
        return false;
    }
    test.get(1)
        .or_else(|| test.get(2))
        .is_some_and(|id| id.as_str() == value)
}

static LENGTH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^if\s*\(\s*([\w$]+)\.length\s*(>|>=|===)\s*([0-9]+)\s*\)\s*\{$").unwrap()
});
static LOOP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^for\s*\(\s*let\s+([\w$]+)\s*=\s*0\s*;\s*([\w$]+)\s*<\s*([\w$]+)\.length\s*;\s*([\w$]+)\s*(?:\+\+|\+=\s*1)\s*\)\s*\{$"
    ).unwrap()
});

fn within_bounds(guard: &str, name: &str, index: &str) -> bool {
    if let Some(c) = LENGTH.captures(guard) {
        let (Ok(i), Ok(n)) = (index.parse::<u32>(), c[3].parse::<u32>()) else {
            return false;
        };
        return &c[1] == name && (i < n || (i == n && &c[2] == ">"));
    }
    LOOP.captures(guard)
        .is_some_and(|c| &c[3] == name && [&c[1], &c[2], &c[4]].iter().all(|v| *v == index))
}

// A valid array index can still point to a hole or a nullable element.
// Only follow a string parameter past nearby simple local declarations.
static STRING_PARAMETER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:export\s+)?function\s+[\w$]+\(\s*([\w$]+)\s*:\s*string\s*\)\s*(?::\s*[\w$\[\]]+\s*)?\{$"
    ).unwrap()
});
static LOCAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:let|const)\s+([\w$]+)\s*(?::[\w\s\[\]|]+)?=\s*(?:\[\]|null|true|false|[0-9]+)?\s*;?$",
    )
    .unwrap()
});

fn string_parameter<'a>(name: &str, prior: impl Iterator<Item = &'a str>) -> bool {
    for line in prior.take(8) {
        if let Some(parameter) = STRING_PARAMETER.captures(line) {
            return &parameter[1] == name;
        }
        if LOCAL.captures(line).is_none_or(|local| &local[1] == name) {
            break;
        }
    }
    false
}
