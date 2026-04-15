"""End-to-end CLI tests."""

from __future__ import annotations

import io
import json
import os
import tempfile
from contextlib import redirect_stderr, redirect_stdout

from hashid.cli import main

MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"
BCRYPT = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"


def _run(argv, stdin_text: str | None = None) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    old_stdin = None
    if stdin_text is not None:
        import sys

        old_stdin = sys.stdin
        sys.stdin = io.StringIO(stdin_text)
    try:
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(argv)
    finally:
        if stdin_text is not None:
            import sys

            sys.stdin = old_stdin
    return rc, out.getvalue(), err.getvalue()


def test_cli_md5_exit_ok():
    rc, out, _ = _run([MD5])
    assert rc == 0
    assert "MD5" in out
    assert "NTLM" in out


def test_cli_bcrypt_exit_ok():
    rc, out, _ = _run([BCRYPT])
    assert rc == 0
    assert "bcrypt" in out


def test_cli_unknown_exit_1():
    rc, _, _ = _run(["notahash"])
    assert rc == 1


def test_cli_no_args_exit_2():
    rc, _, _ = _run([])
    assert rc == 2


def test_cli_conflicting_sources_exit_2():
    rc, _, err = _run([MD5, "--stdin"], stdin_text=MD5)
    assert rc == 2
    assert "exactly one" in err


def test_cli_format_json_parseable():
    rc, out, _ = _run([MD5, "--format", "json"])
    assert rc == 0
    data = json.loads(out)
    assert data[0]["input"] == MD5


def test_cli_format_csv_has_header():
    rc, out, _ = _run([MD5, "--format", "csv"])
    assert rc == 0
    assert out.splitlines()[0].startswith("input,rank,score")


def test_cli_only_filter():
    rc, out, _ = _run([MD5, "--only", "ntlm", "--format", "json"])
    data = json.loads(out)
    names = [c["name"] for c in data[0]["candidates"]]
    assert names == ["NTLM"]
    assert rc == 0


def test_cli_crackable_filter_includes_mode():
    rc, out, _ = _run([MD5, "--crackable"])
    assert rc == 0
    assert "hashcat=-m0" in out  # MD5 is hashcat mode 0


def test_cli_verbose_shows_class():
    rc, out, _ = _run([MD5, "--verbose"])
    assert rc == 0
    assert "class:" in out


def test_cli_stdin_multi():
    rc, out, _ = _run(["--stdin"], stdin_text=f"{MD5}\n{BCRYPT}\n")
    assert rc == 0
    assert "MD5" in out
    assert "bcrypt" in out


def test_cli_file_input():
    with tempfile.NamedTemporaryFile(
        "w", suffix=".txt", delete=False, encoding="utf-8"
    ) as fh:
        fh.write(f"{MD5}\n{BCRYPT}\n")
        path = fh.name
    try:
        rc, out, _ = _run(["--file", path])
        assert rc == 0
        assert "MD5" in out
        assert "bcrypt" in out
    finally:
        os.unlink(path)


def test_cli_file_missing_exit_2():
    rc, _, err = _run(["--file", "/nonexistent/path/hopefully.txt"])
    assert rc == 2
    assert "cannot read" in err


def test_cli_only_no_match_exit_1():
    rc, _, _ = _run([MD5, "--only", "blake2"])
    assert rc == 1
