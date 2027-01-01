use super::{Fixture, analyze};
use crate::findings::Severity;

#[test]
fn reports_model_output_reaching_execution_with_code_flow() {
    let fixture = Fixture::new([(
        "tool/agent.py",
        "client = OpenAI()\nmodel_response = client.chat.completions.create(messages)\nprint(\"running generated action\")\nsubprocess.run(model_response, shell=True)",
    )]);
    let findings = analyze(&fixture.context());

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Error);
    assert_eq!(findings[0].line, 2);
    assert_eq!(findings[0].end_line, 4);
    assert_eq!(findings[0].code_flow.len(), 2);
}

#[test]
fn ignores_helper_names_ending_in_exec() {
    let fixture = Fixture::new([
        (
            "tool/cache.py",
            "client = OpenAI()\nresponse = client.chat.completions.create(messages)\nawait thread_pool_exec(set_llm_cache, response)",
        ),
        (
            "tool/runner.py",
            "client = OpenAI()\nresponse = client.chat.completions.create(messages)\nexec(response)",
        ),
    ]);
    let findings = analyze(&fixture.context());

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "tool/runner.py");
}

#[test]
fn ignores_non_executable_and_unrelated_model_output_references() {
    let fixture = Fixture::new([
        (
            "agent.py",
            r#"client = OpenAI()
response = client.generate()
# subprocess.run(response)
example = "exec(response)"
subprocess.run(["echo", "response"])
log(response); os.system("status")
subprocess.run(action) # response
"#,
        ),
        (
            "agent.ts",
            r#"const client = new OpenAI();
const response = client.generate();
/* exec(response); */
log(response); child_process.exec("status");
spawn("echo", ["response"]);
exec("ready"); log(response);
"#,
        ),
        (
            "example.py",
            "client = OpenAI()\n# response = client.generate()\nexec(response)",
        ),
        (
            "compare.js",
            "const llm = create();\nif (response === null) return;\nexec(response);",
        ),
    ]);
    assert!(analyze(&fixture.context()).is_empty());
}

#[test]
fn keeps_interpolated_and_multiline_execution_arguments_and_original_evidence() {
    let fixture = Fixture::new([
        (
            "agent.py",
            "client = OpenAI()\r\nresponse = client.generate('é')\r\nsubprocess.run(\r\n    f'run {response}',\r\n    shell=True,\r\n)",
        ),
        (
            "agent.ts",
            "const llm = create();\nconst response = llm.generate();\nlog(response); exec('ready'); spawnSync(\n  `run ${response.trim()}`\n);",
        ),
        (
            "nested.js",
            "const llm = create();\nconst response = llm.generate();\nexec(build(')', response));",
        ),
    ]);
    let findings = analyze(&fixture.context());
    assert_eq!(findings.len(), 3);
    assert_eq!(findings[0].snippet, "response = client.generate('é')");
    for finding in findings {
        assert_eq!(finding.code, "ai-model-output-to-execution");
        assert_eq!((finding.line, finding.end_line), (2, 3));
        assert_eq!(finding.code_flow[1].line, 3);
    }
}

#[test]
fn distinguishes_command_arguments_from_literals_across_runners() {
    let fixture = Fixture::new([
        (
            "agent.dart",
            "final llm = OpenAI();\nfinal response = llm.generate();\nProcess.run('echo', ['response']);\nProcess.run('echo', ['${response}']);",
        ),
        (
            "Agent.java",
            "OpenAI client;\nString response = client.generate();\nRuntime.getRuntime().exec(\"response\");\nRuntime.getRuntime().exec(response);",
        ),
        (
            "agent.js",
            "const llm = create();\nconst response = llm.generate();\nchild_process.execFile('response');\nchild_process.execFile(response);",
        ),
    ]);
    let findings = analyze(&fixture.context());
    assert_eq!(findings.len(), 3);
    for finding in findings {
        assert_eq!(finding.code, "ai-model-output-to-execution");
        assert_eq!((finding.line, finding.end_line), (2, 4));
    }
}

#[test]
fn fixed_replacements_stop_straight_line_model_flows() {
    let fixture = Fixture::new([
        (
            "chat.py",
            "client = OpenAI()\r\nresponse = client.generate()\r\nresponse = 'résumé' # fixed\r\nsubprocess.run(response)",
        ),
        (
            "chat.ts",
            "const llm = create();\nlet response = llm.generate();\nresponse = 'status'; exec(response);",
        ),
        (
            "chat.dart",
            "final llm = OpenAI();\nvar response = llm.generate();\nresponse = 'status';\nProcess.run(response, []);",
        ),
        (
            "Chat.java",
            "OpenAI client;\nString response = client.generate();\nresponse = \"status\";\nRuntime.getRuntime().exec(response);",
        ),
        (
            "fixed.js",
            "const llm = create();\nconst response = 'status';\nexec(response);",
        ),
    ]);
    assert!(analyze(&fixture.context()).is_empty());
}

#[test]
fn latest_direct_write_owns_the_execution_evidence() {
    let fixture = Fixture::new([
        (
            "chat.ts",
            "const llm = create();\nlet response = llm.generate();\nresponse = llm.retry();\nexec(response);",
        ),
        (
            "chat.py",
            "client = OpenAI()\nresponse = 'status'\nresponse = client.generate()\nsubprocess.run(response)",
        ),
        (
            "chat.js",
            "const llm = create();\nlet response = llm.generate();\nresponse = `run ${response}`;\nexec(response);",
        ),
    ]);
    let findings = analyze(&fixture.context());
    assert_eq!(findings.len(), 3);
    for finding in findings {
        assert_eq!((finding.line, finding.end_line), (3, 4));
        assert_eq!(finding.code_flow[0].line, 3);
        assert_eq!(finding.code_flow[1].line, 4);
    }
}

#[test]
fn possible_writes_do_not_erase_reachable_model_output() {
    let fixture = Fixture::new([
        (
            "branch.js",
            "const llm = create();\nlet response = llm.generate();\nif (fallback) {\n  response = 'safe';\n}\nexec(response);",
        ),
        (
            "branch.py",
            "client = OpenAI()\nresponse = client.generate()\nif fallback:\n    response = 'safe'\nexec(response)",
        ),
        (
            "compare.ts",
            "const llm = create();\nlet response = llm.generate();\nresponse === 'safe';\n// response = 'safe';\nexec(response);",
        ),
        (
            "other.py",
            "client = OpenAI()\nresponse = client.generate()\nstate.response = 'safe'\nresponse_text = 'safe'\nexec(response)",
        ),
        (
            "order.js",
            "const llm = create();\nlet response = llm.generate();\nexec(response); response = 'safe';",
        ),
        (
            "inline.ts",
            "const llm = create();\nlet response = 'safe'; response = llm.generate();\nexec(response);",
        ),
        (
            "nested.py",
            "client = OpenAI()\nresponse = client.generate()\nresponse = (\n    exec(response)\n)",
        ),
        (
            "rhs.py",
            "client = OpenAI()\nresponse = client.generate()\nresponse = exec(response)",
        ),
    ]);
    let findings = analyze(&fixture.context());
    assert_eq!(findings.len(), 8);
    assert!(findings.iter().all(|finding| finding.line == 2));
}

#[test]
fn multiline_writes_complete_before_the_command() {
    let fixture = Fixture::new([
        (
            "chat.ts",
            "const llm = create();\nlet response = llm.generate(\n   input\n);\nresponse = 'status';\nexec(response);",
        ),
        (
            "chat.py",
            "client = OpenAI()\nresponse = client.generate()\nresponse = client.retry(\n    response\n)\nexec(response)",
        ),
    ]);
    let findings = analyze(&fixture.context());
    assert_eq!(findings.len(), 1);
    assert_eq!((findings[0].line, findings[0].end_line), (3, 6));
    assert_eq!(findings[0].path, "chat.py");
}

#[test]
fn direct_model_output_copies_include_the_alias_step() {
    let fixture = Fixture::new([
        (
            "chat.py",
            "client = OpenAI()\r\nresponse = client.generate()\r\ncommand = response # copy\r\nresponse = 'reset'\r\nsubprocess.run(command)",
        ),
        (
            "chat.ts",
            "const llm = create();\nconst response = llm.generate();\nconst command: string = response;\nlog(command);\nlog(exec(\n command\n));",
        ),
        (
            "chat.js",
            "const llm = create();\nconst response = llm.generate();\nlet command = response;\n// command = 'status';\nexec(`run ${command}`);",
        ),
        (
            "chat.dart",
            "final llm = OpenAI();\nfinal response = llm.generate();\nfinal command = response;\nlog(command);\nProcess.run(command, []);",
        ),
        (
            "Chat.java",
            "OpenAI client;\nString response = client.generate();\nfinal String command = response;\nlog(command);\nRuntime.getRuntime().exec(command);",
        ),
    ]);
    let findings = analyze(&fixture.context());
    assert_eq!(findings.len(), 5);
    for f in findings {
        assert_eq!(f.code, "ai-model-output-to-execution");
        assert_eq!(f.confidence, "high");
        assert_eq!((f.line, f.end_line), (2, 5));
        assert_eq!(
            f.code_flow.iter().map(|s| s.line).collect::<Vec<_>>(),
            vec![2, 3, 5]
        );
        assert!(f.code_flow[1].message.contains("command"));
        assert!(f.code_flow.iter().all(|s| s.path == f.path));
    }
}

#[test]
fn aliases_require_a_live_direct_copy_and_an_executable_reference() {
    let fixture = Fixture::new([
        (
            "reset.py",
            "client = OpenAI()\nresponse = client.generate()\nresponse = 'status'\ncmd = response\nexec(cmd)",
        ),
        (
            "overwrite.js",
            "const llm = create();\nconst response = llm.generate();\nlet cmd = response;\ncmd = 'status';\nexec(cmd);",
        ),
        (
            "field.js",
            "const llm = create();\nconst response = llm.generate();\nconst cmd = response;\nexec(other.cmd);",
        ),
        (
            "static.py",
            "client = OpenAI()\nresponse = client.generate()\ncmd = 'response'\nexec(cmd)",
        ),
        (
            "example.ts",
            "const llm = create();\nconst response = llm.generate();\n/*\nconst cmd = response;\n*/\nexec(cmd);",
        ),
        (
            "transform.py",
            "client = OpenAI()\nresponse = client.generate()\ncmd = validate(response)\nexec(cmd)",
        ),
        (
            "branch.py",
            "client = OpenAI()\nresponse = client.generate()\nif condition:\n    cmd = response\nexec(cmd)",
        ),
        (
            "later.py",
            "client = OpenAI()\nresponse = client.generate()\nexec(cmd)\ncmd = response",
        ),
        (
            "far.py",
            "client = OpenAI()\nresponse = client.generate()\ncmd = response\n\n\n\n\n\n\n\n\n\n\n\nexec(cmd)",
        ),
    ]);
    assert!(analyze(&fixture.context()).is_empty());
}

#[test]
fn alias_names_do_not_leak_between_functions() {
    let fixture = Fixture::new([
        (
            "chat.py",
            "client = OpenAI()\ndef generate():\n    response = client.generate()\n    cmd = response\ndef run(cmd):\n    exec(cmd)",
        ),
        (
            "chat.js",
            "const llm = create();\nfunction generate() {\n  const response = llm.generate();\n  const cmd = response;\n}\nfunction run(cmd) {\n  exec(cmd);\n}",
        ),
        (
            "shadow.py",
            "client = OpenAI()\nresponse = client.generate()\ncmd = response\ndef run(cmd):\n    exec(cmd)",
        ),
        (
            "division.py",
            "client = OpenAI()\nresponse = client.generate()\ncmd = response // count\nexec(cmd)",
        ),
    ]);
    assert!(analyze(&fixture.context()).is_empty());
}

#[test]
fn one_source_with_multiple_references_reports_once() {
    let fixture = Fixture::new([(
        "chat.js",
        "const llm = create();\nconst response = llm.generate();\nconst cmd = response;\nexec(cmd, response);\nexec(cmd);",
    )]);
    let findings = analyze(&fixture.context());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].end_line, 4);
    assert_eq!(findings[0].code_flow.len(), 2);
}

#[test]
fn follows_imported_model_returns_to_callers_without_ai_keywords() {
    let fixture = Fixture::new([
        (
            "app/provider.py",
            "def generate():\n    response = llm.generate()\n    return response",
        ),
        (
            "app/run.py",
            "from .provider import generate as make\ncommand = make()\ncopy = command\nos.system(copy)",
        ),
        (
            "src/provider.ts",
            "export async function plan() {\n const response = await llm.generate();\n return response;\n}",
        ),
        (
            "src/view.js",
            "import { plan as make } from './provider';\nexec(await make());",
        ),
    ]);
    let findings = analyze(&fixture.context());
    assert_eq!(findings.len(), 2, "{findings:?}");
    let locations = |index: usize| {
        findings[index]
            .code_flow
            .iter()
            .map(|step| (step.path.as_str(), step.line))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        locations(0),
        [
            ("app/provider.py", 2),
            ("app/provider.py", 3),
            ("app/run.py", 2),
            ("app/run.py", 3),
            ("app/run.py", 4)
        ]
    );
    assert_eq!(
        locations(1),
        [
            ("src/provider.ts", 2),
            ("src/provider.ts", 3),
            ("src/view.js", 2)
        ]
    );
}

#[test]
fn imported_outputs_require_a_live_unambiguous_binding() {
    for caller in [
        "make = other\nexec(make())",
        "def run(make):\n    exec(make())",
        "command = make()\ncommand = 'fixed'\nexec(command)",
        "command = make()\nexec(other.command)",
        "exec(other.make())",
        "exec(validate(make()))",
        "exec('make()')",
        "exec(make() or fallback)",
        "command = make()\nexec(options.command)",
    ] {
        let source = format!("from provider import make\n{caller}");
        let fixture = Fixture::new([
            (
                "provider.py",
                "def make():\n    response = llm.generate()\n    return response",
            ),
            ("run.py", &source),
        ]);
        assert!(analyze(&fixture.context()).is_empty(), "{caller}");
    }
}

#[test]
fn skips_unrelated_and_changed_provider_values() {
    for body in [
        "const response = 'llm'; return response;",
        "const response = llm.generate(); return validate(response);",
        "const response = llm.generate(); return response || fallback;",
        "let response = llm.generate(); response = safe; return response;",
        "const response = http.get(); return response;",
    ] {
        let provider = format!("import llm from 'ai';\nexport function make() {{ {body} }}");
        let fixture = Fixture::new([
            ("provider.js", &provider),
            (
                "call.ts",
                "import { make } from './provider';\nexec(make());",
            ),
        ]);
        assert!(analyze(&fixture.context()).is_empty(), "{body}");
    }
}

#[test]
fn script_returns_require_runtime_imports_and_awaited_async_calls() {
    let provider = "export async function make() { return await llm.generate(); }";
    for (caller, count) in [
        (
            "import { make } from './provider';\nconst command = await make();\nexec(command);",
            1,
        ),
        ("import { make } from './provider';\nexec(make());", 0),
        (
            "import type { make } from './provider';\nexec(await make());",
            0,
        ),
        (
            "import { type make } from './provider';\nexec(await make());",
            0,
        ),
        (
            "import { make } from '../provider';\nexec(await make());",
            0,
        ),
        (
            "// import { make } from './provider';\nexec(await make());",
            0,
        ),
        (
            "import { make } from './provider';\nconst command = await make();\nexec(options.command);",
            0,
        ),
    ] {
        let fixture = Fixture::new([("provider.js", provider), ("run.ts", caller)]);
        assert_eq!(analyze(&fixture.context()).len(), count, "{caller}");
    }
}

#[test]
fn ignores_replaced_provider_functions_and_duplicate_local_flows() {
    let caller = "from provider import make\ncommand = make()\nexec(command)";
    for replacement in ["make = safe", "def make():\n    return 'status'"] {
        let provider = format!("def make():\n    return llm.generate()\n{replacement}");
        let fixture = Fixture::new([("provider.py", &provider), ("run.py", caller)]);
        assert!(analyze(&fixture.context()).is_empty());
    }
    let fixture = Fixture::new([
        ("provider.py", "def make():\n    return llm.generate()"),
        (
            "run.py",
            "from provider import make\nllm_output = make()\nexec(llm_output)",
        ),
    ]);
    assert_eq!(analyze(&fixture.context()).len(), 1);
}
