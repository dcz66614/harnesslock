from harnesslock.canonical import canonical_json, canonical_markdown, canonical_toml, sha256_hex
from harnesslock.jsonc import loads


def test_json_key_order_does_not_change_hash():
    first = canonical_json({"z": [{"b": 2, "a": "é"}], "a": 1})
    second = canonical_json({"a": 1, "z": [{"a": "é", "b": 2}]})
    assert first == '{"a":1,"z":[{"a":"é","b":2}]}'.encode("utf-8")
    assert sha256_hex(first) == sha256_hex(second)


def test_jsonc_comments_do_not_change_hash():
    first = canonical_json(loads('{"count": 1, /* comment */}'))
    second = canonical_json(loads('{"count": 1}'))
    assert sha256_hex(first) == sha256_hex(second)


def test_toml_key_order_does_not_change_hash():
    first = canonical_toml('name = "demo"\n[item]\nz = 2\na = [3, 1]\n')
    second = canonical_toml('# comment\nname = "demo"\n[item]\na = [3, 1]\nz = 2\n')
    assert first == b'{"item":{"a":[3,1],"z":2},"name":"demo"}'
    assert sha256_hex(first) == sha256_hex(second)


def test_toml_temporal_values_are_deterministic_and_distinct_from_strings():
    first = canonical_toml('value = [2026-12-08, 12:30:00, 2026-12-08T12:30:00Z]')
    second = canonical_toml('value = [2026-12-08, 12:30:00, 2026-12-08 12:30:00+00:00]')
    strings = canonical_toml('value = ["2026-12-08", "12:30:00", "2026-12-08T12:30:00+00:00"]')
    escaped_marker = canonical_toml(r'value = ["\u00002026-12-08", 12:30:00, 2026-12-08T12:30:00Z]')
    assert first == second
    assert first != strings
    assert first != escaped_marker


def test_markdown_normalizes_line_endings_and_trailing_whitespace():
    expected = b"# Demo\n\n  indented text\n"
    assert canonical_markdown("# Demo \t\r\n\t\r\n  indented text \t\r\n \r\n") == expected
    assert canonical_markdown("# Demo\n\n  indented text") == expected
    assert canonical_markdown(expected.decode("utf-8")) == expected


def test_empty_markdown_has_one_trailing_newline():
    assert canonical_markdown("") == b"\n"
    assert canonical_markdown(" \r\n\t\n\n") == b"\n"


def test_sha256_hex():
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
