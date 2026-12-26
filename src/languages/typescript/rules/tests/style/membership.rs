use super::type_style_lines;

#[test]
fn recognizes_immediate_membership_for_typed_maps() {
    let source = r#"type Entry = {
  field: string | null;
};
const totals = new Map<string, Entry>();
for (const key of keys) {
  if (totals.has(key)) {
    // The value itself is present even if a field can be null.
    const entry = totals.get(key)!;
  }
}
const counts: Map<string, number> = new Map();
if (!counts.has(key)) return;
return counts.get(key)!;
const groups = new Map<string, [string, Item][]>();
if (!groups.has(id)) groups.set(id, []);
groups.get(id)!.push(entry);
const codes = new Map<string, string>();
for (const k of codes.keys()) {
  use(codes.get(k)!);
}
const flags = new Map<string, boolean>();
if (flags.has(k)) {
  use(flags.get(k)!, other!);
}
function getCode(table: ReadonlyMap<string, string>, name: string) {
  if (!table.has(name)) {
    return null;
  }
  return table.get(name)!;
}
"#;
    assert_eq!(type_style_lines(source, "ts-non-null-assertion"), [23]);
}

#[test]
fn membership_does_not_prove_nullable_stale_or_unrelated_reads() {
    let cases = [
        (
            "new Map<string, string | undefined>()",
            "if (m.has(k)) {",
            "m.get(k)!",
        ),
        (
            "new Map<string, number | null>()",
            "if (m.has(k)) {",
            "m.get(k)!",
        ),
        ("new Map<string, unknown>()", "if (m.has(k)) {", "m.get(k)!"),
        ("new Map<string, T>()", "if (m.has(k)) {", "m.get(k)!"),
        ("new Map<string, Entry>()", "if (m.has(k)) {", "m.get(k)!"),
        ("new Map()", "if (m.has(k)) {", "m.get(k)!"),
        (
            "new CustomMap<string, string>()",
            "if (m.has(k)) {",
            "m.get(k)!",
        ),
        (
            "new Map<string, string>()",
            "if (m.has(k)) {",
            "m.get(other)!",
        ),
        (
            "new Map<string, string>()",
            "if (other.has(k)) {",
            "m.get(k)!",
        ),
        (
            "new Map<string, string>()",
            "if (m.has('a')) {",
            "m.get('b')!",
        ),
        (
            "new Map<string, string>()",
            "if (m.has(k)) {",
            "defer(() => m.get(k)!)",
        ),
        (
            "new Map<string, string>()",
            "if (m.has(k)) {",
            "m.delete(k); m.get(k)!",
        ),
        (
            "new Map<string, string>()",
            "if (m.has(k)) {",
            "m.get(k)!.field!",
        ),
        (
            "new Map<string, string>()",
            "if (m.has(k)) {",
            "other.m.get(k)!",
        ),
        (
            "new Map<string, string>()",
            "if (m.has(k)) {",
            "use(m.get(k)!, other!)",
        ),
        ("new Map<string, string>()", "if (!m.has(k)) {", "m.get(k)!"),
        (
            "new Map<string, string>()",
            "if (!m.has(k)) m.set(other, []);",
            "m.get(k)!",
        ),
        (
            "new Map<string, string>()",
            "// if (m.has(k)) {",
            "m.get(k)!",
        ),
        (
            "new Map<string, string>()",
            "const s = 'if (m.has(k)) {'",
            "m.get(k)!",
        ),
    ];
    for (init, guard, read) in cases {
        let source = format!(
            "type Entry = {{ value: number }} | null;\nconst m = {init};\n{guard}\n{read};"
        );
        assert_eq!(
            type_style_lines(&source, "ts-non-null-assertion"),
            [4],
            "{source}"
        );
    }
}

#[test]
fn membership_stops_at_rebinding_scope_exit_and_mutation() {
    let source = r#"const counts = new Map<string, number>();
function render(counts: Map<string, number | null>) {
  if (counts.has(k)) {
    return counts.get(k)!;
  }
}
{
  const cache = new Map<string, string>();
}
if (cache.has(k)) {
  return cache.get(k)!;
}
const entries = new Map<string, string>();
if (entries.has(k)) {
  entries.delete(k);
  use(entries.get(k)!);
}
const flags = new Map<string, boolean>();
if (ready)
  if (!flags.has(k)) return;
use(flags.get(k)!);
type Entry = { id: string };
function load<Entry>(key: string) {
  const values = new Map<string, Entry>();
  if (values.has(key)) {
    return values.get(key)!;
  }
}
"#;
    assert_eq!(
        type_style_lines(source, "ts-non-null-assertion"),
        [4, 11, 16, 21, 26]
    );
}
