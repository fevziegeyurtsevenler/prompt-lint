"""prompt-lint — a security linter for prompt and agent files.

prompt-lint scans ``SKILL.md`` files, MCP config JSON/YAML, and system-prompt
``.md``/``.txt`` files for hidden invisible-Unicode, bidirectional overrides,
Unicode tag-block smuggling, cross-script homoglyphs, and Turkish casefold
traps, then reports findings as human-readable text and as SARIF for GitHub
code scanning.

It is a *scanner that fails CI* — a complement to ``prompt-canon`` (a library
that *normalizes* text at runtime) and to ``lethal-trifecta-lint`` (which
analyzes tool-capability data flow, not encoding).
"""

from __future__ import annotations

__version__ = "0.1.0"

from .rules import Finding, scan_text  # noqa: E402

__all__ = ["Finding", "scan_text", "__version__"]
