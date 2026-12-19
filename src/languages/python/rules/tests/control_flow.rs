use super::super::analyze;
use super::is_added_python_rule;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::BTreeMap;

#[test]
fn reports_structured_python_correctness_and_reliability_rules() {
    let sources = BTreeMap::from([(
        "structured.py".to_owned(),
        r#"async def save():
    return 1

async def run():
    save()
    await save()
    return save()

def leak():
    handle = open("data.txt", encoding="utf-8")
    consume(handle)

def swallowed():
    try:
        perform()
    except Exception:
        pass

def cleanup():
    try:
        return work()
    finally:
        return fallback()

def retry():
    while True:
        try:
            connect()
            break
        except OSError:
            record_failure()
            continue

def rereraise():
    try:
        parse()
    except ValueError as error:
        raise error
"#
        .to_owned(),
    )]);

    let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
    assert!(
        findings
            .iter()
            .filter(|finding| is_added_python_rule(&finding.code))
            .all(|finding| {
                finding.path == "structured.py"
                    && finding.end_line == finding.line
                    && finding.confidence == "medium"
            })
    );
    let mut selected = findings
        .into_iter()
        .filter(|finding| is_added_python_rule(&finding.code))
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    selected.sort();

    assert_eq!(
        selected,
        vec![
            ("py-coroutine-not-awaited".to_owned(), 5),
            ("py-exception-swallowed".to_owned(), 16),
            ("py-finally-control-flow".to_owned(), 23),
            ("py-raise-destroys-traceback".to_owned(), 38),
            ("py-resource-not-closed".to_owned(), 10),
            ("py-unbounded-retry-loop".to_owned(), 26),
        ]
    );
}

#[test]
fn distinguishes_interactive_validation_from_autonomous_retry() {
    let sources = BTreeMap::from(
        [
            (
                "interactive.py",
                r#"def choose():
    while True:
        if interactive:
            value = input()
            try:
                selected = parse_selector(value) if value else None
            except SyntaxError:
                continue
        break

def choose_number():
    while True:
        value = input("Number: ")
        try:
            selected = int(
                value,
            )
        except ValueError:
            continue
        return selected
"#,
            ),
            (
                "network.py",
                r#"def connect_forever():
    while True:
        value = input()
        try:
            return connect(value)
        except ValueError:
            continue
"#,
            ),
            (
                "mixed.py",
                r#"def choose_and_send():
    while True:
        value = input()
        try:
            selected = parse_selector(value)
            send_request(selected)
        except SyntaxError:
            continue
"#,
            ),
            (
                "future.py",
                r#"def wait(future):
    while True:
        try:
            return future.result(0.1)
        except TimeoutError:
            continue
"#,
            ),
            (
                "success.py",
                r#"def retry():
    while True:
        try:
            return connect()
        except OSError:
            continue
"#,
            ),
            (
                "other_handler.py",
                r#"def choose():
    while True:
        value = input()
        try:
            selected = parse_selector(value)
        except SyntaxError:
            continue
        except Exception:
            continue
        return selected
"#,
            ),
            (
                "unrelated.py",
                r#"def run():
    while True:
        value = input()
        try:
            selected = parse_selector(cached)
        except SyntaxError:
            continue
"#,
            ),
        ]
        .map(|(path, source)| (path.to_owned(), source.to_owned())),
    );
    let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.code == "py-unbounded-retry-loop")
            .map(|finding| finding.path.as_str())
            .collect::<Vec<_>>(),
        [
            "future.py",
            "mixed.py",
            "network.py",
            "other_handler.py",
            "success.py",
            "unrelated.py",
        ]
    );
}

#[test]
fn accepts_safe_variants_of_added_python_rules() {
    let sources = BTreeMap::from([(
        "safe.py".to_owned(),
        r#"from device_api import Session

async def save():
    return 1

async def run():
    await save()
    returned = save()
    task = asyncio.create_task(save())
    return returned, task

async def collision():
    return 1

def collision():
    return 2

def call_sync_collision():
    collision()

def close_resource():
    handle = open("data.txt", encoding="utf-8")
    with handle:
        consume(handle)

def transfer_resource(self):
    client = httpx.Client()
    self.client = client
    return client

def cleanup():
    try:
        run_work()
    finally:
        def deferred():
            return "nested control flow"
        for item in pending:
            break
        finish_cleanup()

def bounded_retry():
    while True:
        try:
            connect()
        except OSError:
            record_failure()
            break

def limited_retry():
    attempts = 0
    while True:
        attempts += 1
        if attempts >= MAX_ATTEMPTS:
            raise TimeoutError
        try:
            connect()
        except OSError:
            continue

def stoppable_retry():
    while True:
        if self._shutdown:
            return
        try:
            connect()
        except OSError:
            continue

def event_loop():
    while True:
        try:
            receive_event()
        except OSError:
            pass

def terminating_retry():
    while True:
        try:
            connect()
        except ConnectionError:
            return unavailable()

def rereraise():
    try:
        parse()
    except ValueError:
        raise

def translate():
    try:
        parse()
    except TypeError as error:
        raise DomainError() from error

with tarfile.open(path) as archive:
    archive.extractall(destination, filter="data")
    archive.extract(member, filter="data")

token = secrets.choice(characters)
sample = random.choice(characters)
logger.info("request headers: %s", request.headers)
logger.info("processed item %s", item)
logger.info("created session %s", session_id)
session.execute(statement)
for label in labels:
    labels_by_name.get(label)
completed = subprocess.run(["worker"], check=True, timeout = 10)
returned = subprocess.run(["worker"], timeout=10)

def use_domain_session():
    session = Session()
    session.refresh()

def chained_session():
    response = requests.Session().send(request)
    return response

example = "subprocess.run(command); logger.info(token); archive.extractall(path)"
# token = random.choice(characters)
# while True: subprocess.run(command)
"#
        .to_owned(),
    )]);

    let selected = analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|finding| is_added_python_rule(&finding.code))
        .collect::<Vec<_>>();

    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}

#[test]
fn accepts_consumed_multiline_coroutines_and_specific_exception_sentinels() {
    let sources = BTreeMap::from([(
        "safe_boundaries.py".to_owned(),
        r#"async def save():
    return 1

async def run():
    await asyncio.gather(
        save()
    )

def optional_attribute(value):
    try:
        return value.name
    except AttributeError:
        pass
    return None
"#
        .to_owned(),
    )]);

    let selected = analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "py-coroutine-not-awaited" | "py-exception-swallowed"
            )
        })
        .collect::<Vec<_>>();

    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}

#[test]
fn recognizes_only_invoked_close_aliases() {
    let sources = BTreeMap::from([(
        "reader.py".into(),
        r#"def read(path):
    if path:
        stream = open(path)
        finish = stream.close
    if finish is not None:
        finish()

def unused(path):
    stream = open(path)
    finish = stream.close
    # finish()
    log("finish()")

def rebound(path):
    stream = open(path)
    finish = stream.close
    finish = other
    finish()
"#
        .into(),
    )]);
    let findings = analyze(&SourceAnalysisContext::unchanged(&sources));
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.code == "py-resource-not-closed")
            .map(|f| f.line)
            .collect::<Vec<_>>(),
        [9, 15]
    );
}

#[test]
fn accepts_same_class_identity_transfer_only() {
    let source = r#"class Owner:
    def connect(self):
        channel = socket.socket()
        self.channel = self.configure(channel, active=True)

    def configure(self, connection, active=False):
        if active:
            connection.prepare()
        return connection
"#;
    let check = |text: String| {
        let sources = BTreeMap::from([("owner.py".into(), text)]);
        analyze(&SourceAnalysisContext::unchanged(&sources))
            .into_iter()
            .filter(|f| f.code == "py-resource-not-closed")
            .map(|f| f.line)
            .collect::<Vec<_>>()
    };
    for newline in ["\n", "\r\n"] {
        assert!(check(source.replace('\n', newline)).is_empty());
    }
    for change in [
        source.replace("return connection", "return other"),
        source.replace(
            "return connection",
            "connection = other\n        return connection",
        ),
        source.replace("connection.prepare()", "return other"),
        source.replace("def configure", "@wrap\n    def configure"),
        source.replace("self.configure(channel", "other.configure(channel"),
        source.replace("def configure", "class Other:\n        def configure"),
        source.replace("self.channel = ", ""),
        source.replace("self.channel =", "channel = other\n        self.channel ="),
        source.replace(
            "return connection",
            "log('return connection') # return connection",
        ),
    ] {
        assert_eq!(check(change.clone()), [3], "{change}");
    }
}
