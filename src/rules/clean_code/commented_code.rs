use super::{extension, finding, is_production_source};
use crate::findings::Finding;
use crate::source_analysis_context::SourceAnalysisContext;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn commented_out_code(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in context
        .sources()
        .iter()
        .filter(|(path, _)| is_production_source(path))
    {
        let lines = source.split('\n').collect::<Vec<_>>();
        let supports_hash = matches!(extension(path).as_str(), ".mojo" | ".nim" | ".php" | ".py");
        let mut candidates = comment_candidates(&lines, supports_hash)
            .filter(|candidate| is_commented_code_candidate(&lines, candidate))
            .peekable();
        if candidates.peek().is_none() {
            continue;
        }
        let facts = context
            .comment_cache(path)
            .get_or_init(|| crate::generated_code_risks::scan_lines(path, source));
        if let Some(candidate) = candidates.find(|candidate| {
            let fact = &facts[candidate.line_index];
            !(fact.documentation
                || path.ends_with(".rs") && FOREIGN_RUST_DECLARATION.is_match(candidate.body))
                && fact.comment.trim() == candidate.body
        }) {
            findings.push(commented_code_finding(path, candidate.line_index + 1));
        }
    }
    findings
}

struct CommentCandidate<'a> {
    line_index: usize,
    body: &'a str,
}

fn comment_candidates<'a>(
    lines: &'a [&'a str],
    supports_hash: bool,
) -> impl Iterator<Item = CommentCandidate<'a>> + 'a {
    lines
        .iter()
        .enumerate()
        .filter_map(move |(line_index, line)| {
            if !(line.contains("//") || supports_hash && line.contains('#')) {
                return None;
            }
            let comment = if supports_hash {
                HASH_OR_SLASH_COMMENT.captures(line)
            } else {
                SLASH_COMMENT.captures(line)
            };
            comment
                .and_then(|captures| captures.name("body"))
                .map(|body| CommentCandidate {
                    line_index,
                    body: body.as_str().trim(),
                })
        })
}

fn is_commented_code_candidate(lines: &[&str], candidate: &CommentCandidate<'_>) -> bool {
    candidate.body.len() >= 8
        && COMMENTED_CODE.is_match(candidate.body)
        && !MEMBER_ACCESS_PROSE.is_match(candidate.body)
        && !COMMENT_ANNOTATION_PROSE.is_match(candidate.body)
        && !DIRECTIVE.is_match(candidate.body)
        && !DOCUMENTATION_PLACEHOLDER.is_match(candidate.body)
        && !LATEX_MATH.is_match(candidate.body)
        && !is_documented_example(lines, candidate.line_index)
        && !is_inline_syntax_example(lines, candidate)
}

fn comment_context_start(lines: &[&str], line_index: usize) -> usize {
    (0..line_index)
        .rev()
        .take_while(|index| HASH_OR_SLASH_COMMENT.is_match(lines[*index]))
        .last()
        .unwrap_or(line_index)
}

fn commented_code_finding(path: &str, line: usize) -> Finding {
    finding(
        "commented-out-code",
        path,
        line,
        "comment contains disabled source code".to_owned(),
        "high",
        Vec::new(),
    )
}

fn is_documented_example(lines: &[&str], line_index: usize) -> bool {
    let start = comment_context_start(lines, line_index);
    let mut fenced = false;
    for line in &lines[start..=line_index] {
        let Some(comment) = HASH_OR_SLASH_COMMENT.captures(line) else {
            return false;
        };
        let body = comment.name("body").unwrap().as_str();
        if body.trim_start().starts_with("```") {
            fenced = !fenced;
        }
        if DOCUMENTATION_EXAMPLE.is_match(body)
            || DOCUMENTED_ALTERNATIVE.is_match(body)
            || body.contains("::=")
        {
            return true;
        }
    }
    if fenced {
        return true;
    }
    false
}

fn is_inline_syntax_example(lines: &[&str], candidate: &CommentCandidate<'_>) -> bool {
    if MULTIPLE_EXAMPLE_STATEMENTS.is_match(candidate.body) {
        return true;
    }
    COMMENTED_DECLARATION.is_match(candidate.body)
        && lines[candidate.line_index + 1..]
            .iter()
            .map(|line| line.trim())
            .find(|line| !line.is_empty() && !HASH_OR_SLASH_COMMENT.is_match(line))
            .is_some_and(|line| OBJECT_PROPERTY.is_match(line))
}

static FOREIGN_RUST_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:public|private|protected|internal|final|var|def|class|interface|throw)\b")
        .unwrap()
});

static HASH_OR_SLASH_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?://|#)\s?(?P<body>.*)$").unwrap());

static SLASH_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*//\s?(?P<body>.*)$").unwrap());

static COMMENTED_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\s*(?:(?:public|private|protected|internal|static|final|const|var|let|def|class|interface|return|throw)\b|(?:if|for|while)\s*\(|[A-Za-z_$]\w*(?:\.[A-Za-z_$]\w*)*\s*(?:\(|\[|=|\+\+|--)).*(?:[;{}]|=>)\s*)$").unwrap()
});

static MEMBER_ACCESS_PROSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_$]\w*(?:\.[A-Za-z_$]\w*)+\s+[A-Za-z]").unwrap());

static COMMENT_ANNOTATION_PROSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*\([^)]*\):\s+\S").unwrap());

static DOCUMENTED_ALTERNATIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:line|curve|plane|equation|formula)\s+(?:is\s+)?defined\s+by\b|\b(?:could|can|would)\s+be\s+(?:simplified|rewritten|expressed)\s+(?:to|as)\s*:").unwrap()
});

static DOCUMENTATION_EXAMPLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:examples?|e\.?g\.?|i\.?e\.?|snippets?|expands?\s+to|ends?\s+up\s+like|code\s+(?:like|such\s+as)|calls?\s+this\s+like|following\s+(?:code|situation)|same\s+semantics\s+as|target\s+API|when\s+the\s+user|so\s+destructuring\s+works|(?:may|would)\s+look\s+like|looks?\s+like(?:\s+this)?|roughly\s+equivalent)\b").unwrap()
});

static DOCUMENTATION_PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[[a-z][a-z0-9]*(?:_[a-z0-9]+)+\]").unwrap());

static DIRECTIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:include|define|pragma|region|ifn?def)\b").unwrap());

static LATEX_MATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\\(?:approx|cdot|frac|geq|infty|leq|prod|sqrt|sum|times)\b|[_^]\{").unwrap()
});

static MULTIPLE_EXAMPLE_STATEMENTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r";\s*(?:new\s+|(?:const|let|return|throw|var)\s+|[A-Za-z_$]\w*\s*[.(])").unwrap()
});

static COMMENTED_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:const|let|var)\b.*;?\s*$").unwrap());

static OBJECT_PROPERTY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_$]\w*\s*:").unwrap());
