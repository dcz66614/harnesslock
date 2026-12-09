import json

from harnesslock.errors import ParseError
from harnesslock.jsonc import loads, strip_jsonc


def test_comments_preserve_markers_and_escapes_in_strings():
    expected = {
        "url": "https://example.invalid/demo//data",
        "literal": 'escaped quote: " /* literal */',
        "backslash": "\\",
    }
    source = json.dumps(expected) + " // comment after the object"
    assert loads(source) == expected


def test_nested_block_comments():
    source = '{"value": /* outer /* inner /* deepest */ */ outer */ 5}'
    assert loads(source) == {"value": 5}


def test_trailing_commas_with_intervening_comments():
    source = '{"items": [1, 2, /* end of array */], // end of object\r\n}'
    stripped = strip_jsonc(source)
    assert stripped == strip_jsonc(source)
    assert json.loads(stripped) == {"items": [1, 2]}


def test_line_comment_ends_at_carriage_return():
    assert loads('[1, // comment\r2]') == [1, 2]


def test_invalid_jsonc_stays_invalid():
    for source in ("[1/* separator */2]", "[, ]", "[1,,]", '{"key": ,}', "{} /* unclosed"):
        try:
            loads(source)
        except ParseError:
            continue
        raise AssertionError(f"Unexpectedly parsed {source!r}")
