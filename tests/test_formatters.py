"""Formatter tests: human / json / csv."""

from __future__ import annotations

import json

from hashid.classifier import classify
from hashid.formatters import format_csv, format_human, format_json, format_results

MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"


def test_format_human_contains_input_and_candidates():
    a = classify(MD5)
    out = format_human([a])
    assert MD5 in out
    assert "MD5" in out
    assert "NTLM" in out
    assert "hashcat=" in out


def test_format_human_verbose_shows_class():
    a = classify(MD5)
    out = format_human([a], verbose=True)
    assert "class:" in out
    assert "hex" in out


def test_format_human_empty_candidates_message():
    a = classify("nope")
    out = format_human([a])
    assert "no candidates" in out


def test_format_json_is_valid_json():
    a = classify(MD5)
    out = format_json([a])
    data = json.loads(out)
    assert data[0]["input"] == MD5
    assert data[0]["length"] == 32
    assert len(data[0]["candidates"]) >= 2


def test_format_json_verbose_adds_character_class():
    a = classify(MD5)
    data = json.loads(format_json([a], verbose=True))
    assert "character_class" in data[0]
    assert data[0]["character_class"]["hex"] is True


def test_format_csv_has_header_and_rows():
    a = classify(MD5)
    out = format_csv([a])
    lines = out.splitlines()
    assert lines[0].startswith("input,rank,score")
    # >= 1 row of candidates
    assert len(lines) >= 2
    assert "MD5" in out


def test_format_csv_empty_candidates_row():
    a = classify("nothing")
    out = format_csv([a])
    assert "(no candidates)" in out


def test_format_results_dispatches():
    a = classify(MD5)
    assert "MD5" in format_results([a], "human")
    assert "MD5" in format_results([a], "json")
    assert "MD5" in format_results([a], "csv")


def test_format_results_unknown_raises():
    a = classify(MD5)
    try:
        format_results([a], "xml")
    except ValueError as e:
        assert "unknown format" in str(e)
    else:
        raise AssertionError("expected ValueError")
