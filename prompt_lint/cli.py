"""Command-line interface for prompt-lint.

Usage
-----
    prompt-lint <paths...> [--sarif out.sarif] [--fail-on LEVEL]
                           [--allow CODEPOINT] [--exclude GLOB] ...

Scan one or more files or directories. When a directory is given, prompt-lint
walks it and scans files whose name is ``SKILL.md`` or whose extension is one
of the prompt/agent formats (``.md``, ``.markdown``, ``.txt``, ``.json``,
``.yaml``, ``.yml``). Explicit file arguments are always scanned regardless of
extension.

Exit codes
----------
    0  no findings at or above the ``--fail-on`` threshold
    1  at least one finding at or above the threshold
    2  usage error (no readable input paths)
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
from typing import List, Optional, Set

from . import __version__
from .rules import Finding, LEVELS, level_at_least, scan_text
from .sarif import build_sarif

TARGET_EXTENSIONS = frozenset(
    {".md", ".markdown", ".txt", ".json", ".yaml", ".yml"}
)
TARGET_NAMES = frozenset({"SKILL.md"})


# --------------------------------------------------------------------------- #
# Codepoint / path helpers
# --------------------------------------------------------------------------- #
def parse_codepoint(spec: str) -> int:
    """Parse a codepoint given as ``U+200B``, ``0x200B``, ``200B`` or a single
    literal character. Raises ``argparse.ArgumentTypeError`` on failure."""
    s = spec.strip()
    if len(s) == 1:
        return ord(s)
    up = s.upper()
    if up.startswith("U+"):
        up = up[2:]
    elif up.startswith("0X"):
        up = up[2:]
    try:
        return int(up, 16)
    except ValueError as exc:  # pragma: no cover - argparse formats the message
        raise argparse.ArgumentTypeError(
            "invalid codepoint %r (use U+200B, 0x200B, 200B or a single char)"
            % spec
        ) from exc


def _is_target_file(path: str) -> bool:
    base = os.path.basename(path)
    if base in TARGET_NAMES:
        return True
    return os.path.splitext(base)[1].lower() in TARGET_EXTENSIONS


def _excluded(path: str, patterns: List[str]) -> bool:
    norm = path.replace(os.sep, "/")
    for pat in patterns:
        if fnmatch.fnmatch(norm, pat) or pat in norm:
            return True
    return False


def collect_files(
    paths: List[str], excludes: List[str]
) -> "tuple[List[str], List[str]]":
    """Expand ``paths`` into a de-duplicated list of files to scan.

    Returns ``(files, errors)``. Explicit files are always included; directories
    are walked for target files. ``errors`` holds paths that do not exist.
    """
    files: List[str] = []
    errors: List[str] = []
    seen: Set[str] = set()

    def add(fp: str) -> None:
        key = os.path.normpath(fp)
        if key not in seen and not _excluded(fp, excludes):
            seen.add(key)
            files.append(fp)

    for p in paths:
        if os.path.isfile(p):
            if not _excluded(p, excludes):
                add(p)
        elif os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                # prune excluded directories in place for efficiency
                dirs[:] = [
                    d
                    for d in dirs
                    if not _excluded(os.path.join(root, d), excludes)
                ]
                for name in names:
                    fp = os.path.join(root, name)
                    if _is_target_file(fp):
                        add(fp)
        else:
            errors.append(p)

    return files, errors


def _read_text(path: str) -> "tuple[Optional[str], Optional[str]]":
    try:
        with open(path, "r", encoding="utf-8", errors="surrogatepass") as fh:
            return fh.read(), None
    except (OSError, UnicodeError) as exc:
        return None, str(exc)


# --------------------------------------------------------------------------- #
# Output formatting
# --------------------------------------------------------------------------- #
def format_text(findings: List[Finding]) -> str:
    lines: List[str] = []
    for f in findings:
        lines.append(
            "%s:%d:%d: %s [%s] %s (byte %d, %s)"
            % (
                f.path,
                f.line,
                f.column,
                f.level,
                f.rule_id,
                f.message,
                f.byte_offset,
                f.codepoint,
            )
        )
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-lint",
        description=(
            "Scan prompt/agent files (SKILL.md, MCP config JSON/YAML, "
            "system-prompt .md/.txt) for hidden invisible-Unicode, bidi "
            "overrides, homoglyphs, and Turkish casefold traps. "
            "Findings are suspicions for review, not proof of an attack."
        ),
    )
    parser.add_argument(
        "paths", nargs="*", help="files or directories to scan"
    )
    parser.add_argument(
        "--sarif",
        metavar="FILE",
        help="also write a SARIF 2.1.0 report to FILE (for code scanning)",
    )
    parser.add_argument(
        "--fail-on",
        choices=sorted(LEVELS, key=lambda k: LEVELS[k]) + ["never"],
        default="warning",
        help="minimum severity that causes a non-zero exit (default: warning; "
        "'never' always exits 0)",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        type=parse_codepoint,
        metavar="CODEPOINT",
        help="suppress findings for this codepoint (U+200D, 0x200D, 200D or a "
        "single char); repeatable",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip paths matching this glob/substring; repeatable",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="stdout format for findings (default: text)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="suppress the summary line on stderr",
    )
    parser.add_argument(
        "--version", action="version", version="prompt-lint %s" % __version__
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.paths:
        parser.print_usage(sys.stderr)
        print("prompt-lint: error: no paths given", file=sys.stderr)
        return 2

    files, missing = collect_files(args.paths, args.exclude)
    if missing:
        for m in missing:
            print("prompt-lint: error: no such path: %s" % m, file=sys.stderr)
        if not files:
            return 2

    allow: Set[int] = set(args.allow)
    all_findings: List[Finding] = []
    read_errors: List[str] = []

    for fp in files:
        text, err = _read_text(fp)
        if err is not None:
            read_errors.append("%s: %s" % (fp, err))
            continue
        all_findings.extend(scan_text(text, path=fp, allow=allow))

    for e in read_errors:
        print("prompt-lint: warning: could not read %s" % e, file=sys.stderr)

    # stdout: findings
    if args.format == "json":
        print(json.dumps([f.as_dict() for f in all_findings], indent=2))
    else:
        out = format_text(all_findings)
        if out:
            print(out)

    # optional SARIF file
    if args.sarif:
        try:
            with open(args.sarif, "w", encoding="utf-8") as fh:
                json.dump(build_sarif(all_findings), fh, indent=2)
                fh.write("\n")
        except OSError as exc:
            print(
                "prompt-lint: error: could not write SARIF to %s: %s"
                % (args.sarif, exc),
                file=sys.stderr,
            )
            return 2

    # decide exit code
    if args.fail_on == "never":
        failing = []
    else:
        failing = [
            f for f in all_findings if level_at_least(f.level, args.fail_on)
        ]

    if not args.quiet:
        print(
            "prompt-lint: scanned %d file(s), %d finding(s), %d at/above '%s'"
            % (len(files), len(all_findings), len(failing), args.fail_on),
            file=sys.stderr,
        )

    return 1 if failing else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
