use super::super::analyze;
use super::is_added_python_rule;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn reports_only_literal_secret_assignments_and_map_entries() {
    let sources = BTreeMap::from([(
        "secrets.py".to_owned(),
        r#"API_KEY = "actual-static-api-key"
client = Client(api_key="responseFieldName")
other_client = Client(
    api_key="anotherResponseField",
)
token = f"{secrets.token_urlsafe(16)}.{extension}"
password = "*"
labels = {"password": "[%key:common::password%]"}
credentials = {"token": "actual-static-token"}
connection_form = {
    "relabeling": {"password": "Client Secret"},
    "placeholders": {
        "password": "secret",
    },
}
metadata = {"secret": "secrets backend"}
examples = {"example": '{"password": "password_for_server"}'}
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "py-hardcoded-secret")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![1, 9]
    );
}

#[test]
fn accepts_environment_references_and_autofill_tokens_but_keeps_credentials() {
    let sources = BTreeMap::from([(
        "credentials.py".to_owned(),
        r#"config = {"api_key": "AUXILIARY_VISION_API_KEY"}
delivery = {"access_token": "SERVICE_ACCESS_TOKEN"}
field = {"token": "current-password"}
otp = {"token": "one-time-code"}
new_field = {"token": "new-password"}
api_key = "no-key-required"
api_key = "no-api-key-needed"
api_key = "abc123_API_KEY_value"
password = "current-password"
credentials = {"token": "actual-static-token"}
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "py-hardcoded-secret")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![8, 9, 10]
    );
}

#[test]
fn accepts_explicit_ruamel_roundtrip_but_keeps_unsafe_and_dynamic_loaders() {
    let sources = BTreeMap::from([(
        "config.py".to_owned(),
        r#"from ruamel.yaml import YAML
yaml = YAML(typ="rt")
yaml.preserve_quotes = True
document = yaml.load(payload)
yaml = YAML(typ="unsafe")
document = yaml.load(payload)
yaml = YAML(typ=loader_type)
document = yaml.load(payload)
yaml = YAML(typ="rt")
yaml = unknown_loader()
document = yaml.load(payload)
yaml = YAML(typ="rt")
yaml.Constructor = CustomConstructor
document = yaml.load(payload)
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "py-yaml-load")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![6, 8, 11, 14]
    );
}

#[test]
fn reports_python_security_database_and_subprocess_rules_without_duplicates() {
    let sources = BTreeMap::from([(
        "boundaries.py".to_owned(),
        r#"import random
import subprocess
import tarfile
import zipfile

def unpack_tar(path, destination):
    archive = tarfile.open(path)
    archive.extractall(destination)  # filter="data"

def unpack_zip(path, destination):
    with zipfile.ZipFile(path) as archive:
        archive.extract(destination)

reset_token = random.choice(characters)
logger.info("issued token %s", reset_token)
audit_logger.warning(f"credential={access_token}")

async def load(items):
    for item in items:
        result = await session.execute(item)
    checked = subprocess.run(
        ["worker"],
        check=True,
    )
    subprocess.run(["formatter"])
    commented = subprocess.run(["worker"], check=True)  # timeout=10
    unbounded = subprocess.run(["worker"], check=True, timeout=None)
"#
        .to_owned(),
    )]);

    let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
    assert!(
        findings
            .iter()
            .filter(|finding| {
                is_added_python_rule(&finding.code) || finding.code == "py-subprocess-run-unchecked"
            })
            .all(|finding| {
                finding.path == "boundaries.py"
                    && finding.end_line == finding.line
                    && finding.confidence == "medium"
            })
    );
    let mut selected = findings
        .into_iter()
        .filter(|finding| {
            is_added_python_rule(&finding.code) || finding.code == "py-subprocess-run-unchecked"
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    selected.sort();

    assert_eq!(
        selected,
        vec![
            ("py-insecure-random-token".to_owned(), 14),
            ("py-query-in-loop".to_owned(), 20),
            ("py-sensitive-data-logging".to_owned(), 15),
            ("py-sensitive-data-logging".to_owned(), 16),
            ("py-subprocess-no-timeout".to_owned(), 21),
            ("py-subprocess-run-unchecked".to_owned(), 25),
            ("py-unsafe-archive-extract".to_owned(), 8),
            ("py-unsafe-archive-extract".to_owned(), 12),
        ]
    );
}

#[test]
fn accepts_python_3_14_tar_data_filter_default() {
    let sources = BTreeMap::from([(
        "archive.py".to_owned(),
        r#"def unpack(path, destination):
    archive = tarfile.open(path)
    archive.extractall(destination)
"#
        .to_owned(),
    )]);
    let base = BTreeMap::new();
    let changed = BTreeSet::new();
    let python_314 = BTreeMap::from([(
        "pyproject.toml".to_owned(),
        "[project]\nrequires-python = \">=3.14\"\n".to_owned(),
    )]);
    let python_313 = BTreeMap::from([(
        "pyproject.toml".to_owned(),
        "[project]\nrequires-python = \">=3.13\"\n".to_owned(),
    )]);

    let supported =
        SourceAnalysisContext::with_auxiliary(&sources, &base, &changed, false, &python_314);
    assert!(
        analyze(&supported)
            .iter()
            .all(|finding| finding.code != "py-unsafe-archive-extract")
    );

    let legacy =
        SourceAnalysisContext::with_auxiliary(&sources, &base, &changed, false, &python_313);
    assert_eq!(
        analyze(&legacy)
            .iter()
            .filter(|finding| finding.code == "py-unsafe-archive-extract")
            .count(),
        1
    );
}

#[test]
fn preserves_security_detection_with_spaced_calls_and_quoted_inputs() {
    let sources = BTreeMap::from([(
        "security_views.py".to_owned(),
        r#"import tarfile
import random as RANDOM
archive = tarfile.open(path)
archive . extractall (destination)
safe = tarfile.open(path)
safe.extractall(destination, filter="data")
message = "archive.extractall(destination)"
query = "SELECT name FROM users WHERE id = {}".format(user_id)
parameterized = "SELECT name FROM users WHERE id = ?"
reset_token = RANDOM.choice(characters)
audit_logger.INFO(f"credential={access_token}")
request_id = RANDOM.choice(characters)
logger.info("items %s", amount)
request.info(password)
"#
        .replace('\n', "\r\n"),
    )]);
    assert_eq!(
        analyze(&SourceAnalysisContext::unchanged(&sources))
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "py-unsafe-archive-extract"
                        | "py-sql-string-build"
                        | "py-insecure-random-token"
                        | "py-sensitive-data-logging"
                )
            })
            .map(|finding| (finding.code, finding.path, finding.line))
            .collect::<Vec<_>>(),
        vec![
            (
                "py-unsafe-archive-extract".to_owned(),
                "security_views.py".to_owned(),
                4
            ),
            (
                "py-sql-string-build".to_owned(),
                "security_views.py".to_owned(),
                8
            ),
            (
                "py-insecure-random-token".to_owned(),
                "security_views.py".to_owned(),
                10
            ),
            (
                "py-sensitive-data-logging".to_owned(),
                "security_views.py".to_owned(),
                11
            ),
        ]
    );
}

#[test]
fn distinguishes_requests_from_mapping_names() {
    let sources = BTreeMap::from([(
        "client.py".to_owned(),
        "cache_requests.get(key, verify=False)\nself.requests.get(key)\n# requests.get(url)\ntext = 'requests.get(url)'\nrequests.get(\n    url, verify=False\n)\n".to_owned(),
    )]);
    let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
    for rule in ["py-requests-timeout", "py-insecure-tls"] {
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.code == rule)
                .map(|f| f.line)
                .collect::<Vec<_>>(),
            [5]
        );
    }
}
