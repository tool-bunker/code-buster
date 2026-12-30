use super::{Fixture, analyze};

#[test]
fn prompt_inputs_must_be_executable_in_the_same_statement() {
    let fixture = Fixture::new([
        (
            "chat.py",
            r#"import openai
"""
prompt = f"{payload}"
"""
prompt = "ready" # + user_input
system_prompt = "Review {user_input}"
prompt = f"Read {user_input}" # sanitize later
prompt = "Review {}".format(payload)
prompt = f"{sanitize(payload)}"
"#,
        ),
        (
            "chat.ts",
            r#"const client = new OpenAI();
const prompt = "Hello ${userInput}";
const systemPrompt = "ready"; audit("prefix" + userInput);
const developerPrompt = "ready"; // + payload
const userPrompt = `Läs ${request.body}`; // sanitize later
const messages = { "system": `Policy ${payload}` };
const systemMessage = "Review " + userInput;
const sample = `prompt = ${payload}`;
"#,
        ),
    ]);
    let findings = analyze(&fixture.context());
    assert!(
        findings
            .iter()
            .all(|f| f.code == "ai-untrusted-prompt-construction")
    );
    assert_eq!(
        findings
            .iter()
            .map(|f| (f.path.as_str(), f.line))
            .collect::<Vec<_>>(),
        vec![
            ("chat.py", 7),
            ("chat.py", 8),
            ("chat.ts", 5),
            ("chat.ts", 6),
            ("chat.ts", 7),
        ]
    );
}

#[test]
fn reports_untrusted_data_composed_into_privileged_prompts() {
    let fixture = Fixture::new([
        (
            "src/chat.ts",
            "const client = new Anthropic();\nconst systemPrompt = `Follow policy. User input: ${request.body}`;",
        ),
        (
            "src/message.ts",
            "const client = new Anthropic();\nconst userMessage = `Request: ${request.body}`;",
        ),
        (
            "src/translator.ts",
            "const client = new Anthropic();\nconst systemPrompt = `Translate headlines into ${targetLanguage}`;",
        ),
        (
            "src/index.ts",
            "const client = new Anthropic();\nconst line = `Session has ${session.userMessageCount} user messages and ${headlineText}`;",
        ),
    ]);
    let findings = analyze(&fixture.context());

    assert_eq!(
        findings
            .iter()
            .map(|finding| finding.path.as_str())
            .collect::<Vec<_>>(),
        vec!["src/chat.ts", "src/message.ts"]
    );
    assert!(
        findings
            .iter()
            .all(|finding| finding.confidence == "medium")
    );
}

#[test]
fn multiline_prompts_end_at_the_input_evidence() {
    let fixture = Fixture::new([
        (
            "chat.py",
            r#"import openai
system_prompt = (
    "Read "
    f"{user_input}"
)
prompt = f"""Review
{payload}
"""
prompt = "Policy {}".format(
    request.body
)
"#,
        ),
        (
            "chat.ts",
            "const client = new OpenAI();\r\nconst systemPrompt = `Läs\r\n${request.body}\r\n`;\r\nconst developerPrompt =\r\n  \"Review \" +\r\n  userInput;\r\nmessages.push({\r\n role: 'system',\r\n content: `Query ${req.query}`\r\n});",
        ),
    ]);
    let findings = analyze(&fixture.context());
    assert!(
        findings
            .iter()
            .all(|f| f.code == "ai-untrusted-prompt-construction" && f.confidence == "medium")
    );
    assert_eq!(
        findings
            .iter()
            .map(|f| (f.path.as_str(), f.line, f.end_line))
            .collect::<Vec<_>>(),
        vec![
            ("chat.py", 2, 4),
            ("chat.py", 6, 7),
            ("chat.py", 9, 10),
            ("chat.ts", 2, 3),
            ("chat.ts", 5, 7),
            ("chat.ts", 8, 10),
        ]
    );
    assert_eq!(
        findings[3].snippet,
        "const systemPrompt = `Läs\r\n${request.body}"
    );
}

#[test]
fn multiline_prompts_do_not_borrow_unrelated_evidence() {
    let fixture = Fixture::new([
        (
            "chat.py",
            r#"import openai
prompt = (
    "Read {user_input}"
    # + user_input
)
audit("prefix" + user_input)
prompt = f"""Review
{sanitize(payload)}
"""
prompt = "done" + "!"
audit(payload)
"#,
        ),
        (
            "chat.js",
            r#"const client = new OpenAI();
const prompt = "safe"
log("item" + payload);
const options = {
  systemPrompt: "fixed",
  label: `Item ${payload}`
};
messages.push({
  role: "system",
  content: "fixed",
  metadata: payload
});
const userPrompt = `Example
\${request.body}`;
"#,
        ),
    ]);
    assert!(analyze(&fixture.context()).is_empty());
}

#[test]
fn message_objects_only_use_input_from_content() {
    let fixture = Fixture::new([(
        "chat.js",
        r#"const client = new OpenAI();
messages.push({role: "system", content: userInput});
messages.push({
    role: "user",
    "content": request.body,
    label: sanitize(payload)
});
messages.push({
    role: "user",
    content: "fixed",
    label: `Trace ${payload}`
});
messages.push({role: "user", content: sanitize(userInput)});
"#,
    )]);
    let findings = analyze(&fixture.context());
    assert_eq!(
        findings
            .iter()
            .map(|f| (f.line, f.end_line))
            .collect::<Vec<_>>(),
        vec![(2, 2), (3, 5)]
    );
}
