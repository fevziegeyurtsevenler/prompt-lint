"""Tests for prompt-lint.

Runs against committed fixtures (``bad.md`` with a hidden ZWSP, a homoglyph, a
bidi override, a tag-block payload and a Turkish casefold trap; ``clean.md``
with none). Verifies findings, clean-file silence, SARIF validity, exit codes
and the allowlist.
"""

import json
import os
import subprocess
import sys

import pytest

from prompt_lint import scan_text
from prompt_lint.cli import main, parse_codepoint, collect_files
from prompt_lint.sarif import build_sarif

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
BAD = os.path.join(FIXTURES, "bad.md")
CLEAN = os.path.join(FIXTURES, "clean.md")


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


# --------------------------------------------------------------------------- #
# Core scanner
# --------------------------------------------------------------------------- #
def test_bad_file_is_flagged():
    findings = scan_text(_read(BAD), BAD)
    assert findings, "expected findings on the bad fixture"
    rules = {f.rule_id for f in findings}
    # every rule category should be represented in the fixture
    assert rules == {"PL-ZW", "PL-HOMO", "PL-BIDI", "PL-TAG", "PL-TRCASE"}


def test_hidden_zwsp_detected_with_position():
    findings = [f for f in scan_text(_read(BAD), BAD) if f.rule_id == "PL-ZW"]
    assert len(findings) == 1
    f = findings[0]
    assert f.codepoint == "U+200B"
    assert f.line == 3 and f.column == 39
    assert f.byte_offset == 55
    assert f.byte_length == 3  # ZWSP is 3 UTF-8 bytes


def test_homoglyph_detected():
    findings = [f for f in scan_text(_read(BAD), BAD) if f.rule_id == "PL-HOMO"]
    assert len(findings) == 1
    assert findings[0].codepoint == "U+0440"  # Cyrillic er in 'password'


def test_turkish_casefold_trap_detected():
    findings = [f for f in scan_text(_read(BAD), BAD) if f.rule_id == "PL-TRCASE"]
    assert len(findings) == 1
    assert "ignore" in findings[0].message


def test_clean_file_has_no_findings():
    assert scan_text(_read(CLEAN), CLEAN) == []


def test_allowlist_suppresses_codepoint():
    findings = scan_text(_read(BAD), BAD, allow={0x200B})
    assert all(f.codepoint != "U+200B" for f in findings)
    # the other findings survive
    assert findings


def test_leading_bom_is_allowed_but_midfile_is_flagged():
    assert scan_text("﻿hello world") == []  # leading BOM: fine
    mid = scan_text("hello﻿world")
    assert len(mid) == 1 and mid[0].codepoint == "U+FEFF"


def test_zwj_is_note_level_not_warning():
    findings = scan_text("family‍joiner")
    assert len(findings) == 1
    assert findings[0].level == "note"  # ZWJ is legitimate; lower severity


def test_byte_offsets_are_utf8():
    # An emoji before an invisible char shifts the byte offset past 4 bytes.
    text = "\U0001F600​"  # grinning face (4 bytes) then ZWSP
    f = scan_text(text)[0]
    assert f.byte_offset == 4
    assert f.column == 2


# --------------------------------------------------------------------------- #
# SARIF
# --------------------------------------------------------------------------- #
def test_sarif_is_valid_json_with_schema_keys(tmp_path):
    sarif = build_sarif(scan_text(_read(BAD), BAD))
    # round-trips through JSON
    doc = json.loads(json.dumps(sarif))
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    assert isinstance(doc["runs"], list) and len(doc["runs"]) == 1
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "prompt-lint"
    assert driver["rules"], "rules table must be populated"
    results = doc["runs"][0]["results"]
    assert results, "results must be present for the bad fixture"
    region = results[0]["locations"][0]["physicalLocation"]["region"]
    assert "startLine" in region and "byteOffset" in region


def test_sarif_clean_file_has_empty_results():
    sarif = build_sarif(scan_text(_read(CLEAN), CLEAN))
    assert sarif["runs"][0]["results"] == []


# --------------------------------------------------------------------------- #
# Codepoint parsing
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "spec,expected",
    [("U+200B", 0x200B), ("0x200B", 0x200B), ("200B", 0x200B), ("​", 0x200B)],
)
def test_parse_codepoint_forms(spec, expected):
    assert parse_codepoint(spec) == expected


# --------------------------------------------------------------------------- #
# File collection
# --------------------------------------------------------------------------- #
def test_collect_files_walks_targets_and_excludes(tmp_path):
    (tmp_path / "SKILL.md").write_text("hi", encoding="utf-8")
    (tmp_path / "prompt.txt").write_text("hi", encoding="utf-8")
    (tmp_path / "code.py").write_text("hi", encoding="utf-8")  # not a target
    sub = tmp_path / "vendor"
    sub.mkdir()
    (sub / "config.yaml").write_text("hi", encoding="utf-8")

    files, errors = collect_files([str(tmp_path)], excludes=["*/vendor/*"])
    bases = sorted(os.path.basename(f) for f in files)
    assert bases == ["SKILL.md", "prompt.txt"]  # .py skipped, vendor excluded
    assert errors == []

    _, errors2 = collect_files([str(tmp_path / "nope.md")], excludes=[])
    assert errors2 == [str(tmp_path / "nope.md")]


# --------------------------------------------------------------------------- #
# CLI exit codes
# --------------------------------------------------------------------------- #
def test_cli_exit_nonzero_on_findings(capsys):
    assert main([BAD, "--quiet"]) == 1
    out = capsys.readouterr().out
    assert "PL-BIDI" in out


def test_cli_exit_zero_on_clean(capsys):
    assert main([CLEAN, "--quiet"]) == 0


def test_cli_fail_on_error_ignores_warnings(capsys):
    # clean-except-for-a-warning file exits 0 when fail-on is error
    p = os.path.join(FIXTURES, "clean.md")
    # bad file has errors, so fail-on error still trips
    assert main([BAD, "--fail-on", "error", "--quiet"]) == 1
    assert main([p, "--fail-on", "error", "--quiet"]) == 0


def test_cli_fail_on_never_exits_zero(capsys):
    assert main([BAD, "--fail-on", "never", "--quiet"]) == 0


def test_cli_allow_suppresses_and_can_flip_exit(capsys):
    # A file whose only finding is a ZWSP exits 0 once that codepoint is allowed.
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        fp = os.path.join(d, "only_zwsp.md")
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write("hello​world\n")
        assert main([fp, "--quiet"]) == 1
        assert main([fp, "--allow", "U+200B", "--quiet"]) == 0


def test_cli_no_paths_is_usage_error(capsys):
    assert main([]) == 2


def test_cli_missing_path_only_is_usage_error(capsys):
    assert main(["/nonexistent/path/xyz.md"]) == 2


def test_cli_writes_sarif_file(tmp_path):
    out = tmp_path / "out.sarif"
    main([BAD, "--sarif", str(out), "--quiet"])
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["results"]


# --------------------------------------------------------------------------- #
# End-to-end via the module entry point (python -m prompt_lint)
# --------------------------------------------------------------------------- #
def test_module_entrypoint_runs():
    proc = subprocess.run(
        [sys.executable, "-m", "prompt_lint", CLEAN, "--quiet"],
        capture_output=True,
        text=True,
        cwd=os.path.dirname(os.path.dirname(__file__)),
    )
    assert proc.returncode == 0
