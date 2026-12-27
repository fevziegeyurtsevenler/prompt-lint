> **Archived.** This project is no longer maintained. See [uncloak](https://github.com/fevziegeyurtsevenler/uncloak).
>
> **Arşivlendi.** Bu proje artık güncellenmiyor.

# prompt-lint - a skill.md & MCP config security linter for hidden Unicode prompt injection

**prompt-lint is a `skill.md` security linter and MCP config linter** that scans
your prompt and agent files for **hidden invisible-Unicode**, bidirectional
overrides, Unicode tag-block smuggling, cross-script **homoglyphs**, and
Turkish **casefold traps** - then fails your build and emits **SARIF for the
GitHub code-scanning tab**. Use it as a CLI, a **pre-commit hook**, or a GitHub
Action.

Keywords: **skill.md security linter**, **mcp config linter**, **pre-commit
hook prompt injection**, **SARIF prompt injection**, invisible unicode scanner,
homoglyph detector, zero-width character check, OWASP LLM Top 10, MITRE ATLAS.

- **Zero runtime dependencies** - only `re` and `unicodedata` from the standard
  library.
- **Python 3.8+**, deterministic, offline. No model, no network, no telemetry.
- **Transparent**: every finding carries the file, line, column, byte offset,
  codepoint, rule id, and severity.
- **Low false positives by default** with an **allowlist** escape hatch.

> **Findings are suspicions, not proof.** A flagged character means "a human
> should look at this line", not "this is definitely an attack". Zero-width
> joiners are legitimate in emoji and Persian/Arabic/Indic text; a Cyrillic
> letter is legitimate in Russian. prompt-lint is tuned to surface the
> *adversarial* uses (a hidden character inside an English instruction, a
> look-alike inside a Latin word) while staying quiet on ordinary text.

---

## Why this exists

Agent ecosystems now ship behavior as text files: agent **`SKILL.md`**
skill manifests, **MCP server config** (JSON/YAML), and system prompts. Those
files are trusted by the model but are rarely reviewed byte-for-byte by a
human. That makes them a natural home for **encoding-level prompt injection**:

- A **zero-width space** (U+200B) hidden inside the word `ignore` so a keyword
  filter never matches it, but the model still reads it.
- A **bidirectional override** (U+202E) that makes a line render one way in code
  review and parse another way - the "Trojan Source" class, CVE-2021-42574.
- The **Unicode tag block** (U+E0000..U+E007F): an entire instruction encoded as
  invisible "ASCII smuggling" characters.
- A **cross-script homoglyph**: a Cyrillic or Greek letter that looks exactly
  like an ASCII letter, disguising `password`, `sudo`, or `system`.
- A **Turkish casefold trap**: `IGNORE` spelled with the Turkish dotted capital
  I (U+0130). Locale-independent `str.casefold()` does **not** collapse it to
  ASCII `i`, so a naive ASCII keyword filter misses it.

prompt-lint checks these files in CI the same way a code linter checks source.

---

## How prompt-lint differs from its siblings

prompt-lint is one piece of a small, deliberately separated toolchain. Reaching
for the right one matters:

| Tool | What it operates on | What it does |
| --- | --- | --- |
| **prompt-lint** (this repo) | prompt/agent **files** on disk | **Scans** for encoding tricks and **fails CI**; emits SARIF. |
| [**prompt-canon**](https://pypi.org/project/prompt-canon/) | a **string** at runtime | **Normalizes** text (strips invisibles, maps homoglyphs, folds case) *before* your guardrail sees it. A library, not a CI gate. |
| [**lethal-trifecta-lint**](https://github.com/fevziegeyurtsevenler/lethal-trifecta-lint) | a tool **manifest** | Analyzes capability **data flow** (private data + untrusted input + external comms). Nothing to do with encoding. |

In short: **prompt-lint scans files and blocks the merge; prompt-canon
normalizes strings at runtime; lethal-trifecta-lint reasons about tool
permissions.** They compose - lint the files in CI, canonicalize the inputs in
production, and audit the tool graph separately.

If you want to *see* what a hidden character looks like interactively, the
**unicode-threat-reveal** Hugging Face Space is a visual lens over the same
threat classes:
<https://huggingface.co/spaces/fevziegeyurtsevenler/unicode-threat-reveal>.

---

## Install

```bash
pip install git+https://github.com/fevziegeyurtsevenler/prompt-lint
```

Or from source:

```bash
git clone https://github.com/fevziegeyurtsevenler/prompt-lint
cd prompt-lint
pip install -e ".[test]"
```

## Quickstart (CLI)

```bash
# Scan specific files
prompt-lint SKILL.md mcp.json system_prompt.txt

# Scan a whole tree (walks for SKILL.md and .md/.markdown/.txt/.json/.yaml/.yml)
prompt-lint .

# Write a SARIF report for GitHub code scanning
prompt-lint . --sarif prompt-lint.sarif

# Only fail on the high-severity (bidi / tag-smuggling) findings
prompt-lint . --fail-on error

# Suppress a codepoint you have vetted (repeatable)
prompt-lint . --allow U+200D --allow U+FEFF
```

Example output:

```
SKILL.md:12:8: warning [PL-ZW] invisible character U+200B (ZERO WIDTH SPACE) (byte 231, U+200B)
SKILL.md:14:1: error   [PL-BIDI] bidirectional control U+202E (RIGHT-TO-LEFT OVERRIDE): text may render differently than it is parsed (byte 260, U+202E)
mcp.json:3:15: warning [PL-HOMO] homoglyph U+0440 (CYRILLIC SMALL LETTER ER) resembles ASCII 'p' inside mixed-script token 'password' (byte 42, U+0440)
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | no findings at or above `--fail-on` |
| `1` | at least one finding at or above `--fail-on` |
| `2` | usage error (no readable input paths) |

`--fail-on` accepts `note`, `warning` (default), `error`, or `never`.

## Use as a pre-commit hook

Add to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/fevziegeyurtsevenler/prompt-lint
    rev: v0.1.0
    hooks:
      - id: prompt-lint
        # optional: only block on high-severity findings
        # args: ["--fail-on", "error"]
```

## Use as a GitHub Action (with code scanning)

```yaml
name: prompt-lint
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # required to upload SARIF
jobs:
  prompt-lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: fevziegeyurtsevenler/prompt-lint@v0.1.0
        with:
          paths: "."
          fail-on: "warning"
          exclude: "*/fixtures/*"
          sarif-file: "prompt-lint.sarif"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: prompt-lint.sarif
          category: prompt-lint
```

The action also uploads the SARIF itself, so findings appear as annotations in
the **Security > Code scanning** tab and inline on the pull request.

## Use as a library

```python
from prompt_lint import scan_text

findings = scan_text(open("SKILL.md", encoding="utf-8").read(), path="SKILL.md")
for f in findings:
    print(f.rule_id, f.level, f.line, f.column, f.byte_offset, f.codepoint)
```

---

## Rules

Every rule maps to a documented threat class. Levels are SARIF levels
(`note` < `warning` < `error`) and are configurable via `--fail-on`.

| Rule ID | Detects | Default | Maps to |
| --- | --- | --- | --- |
| **PL-ZW** | Zero-width / invisible chars: U+200B..U+200F, U+2060..U+2064, and non-leading U+FEFF. ZWJ/ZWNJ report at `note` (legitimate in emoji and Persian/Arabic/Indic). | warning | OWASP **LLM01** Prompt Injection |
| **PL-BIDI** | Bidirectional overrides/isolates: U+202A..U+202E, U+2066..U+2069 (Trojan Source). | error | CVE-2021-42574 |
| **PL-TAG** | Unicode tag block U+E0000..U+E007F (invisible ASCII smuggling). | error | OWASP **LLM01** |
| **PL-HOMO** | Cross-script homoglyphs (a curated Cyrillic/Greek/full-width/Latin-Extended set) inside a Latin-looking word. | warning | MITRE ATLAS **AML.T0051** (LLM Prompt Injection) |
| **PL-TRCASE** | A token using the Turkish dotted/dotless I (U+0130 / U+0131) that folds to a security-relevant keyword. | warning | OWASP **LLM01** |

### False-positive discipline

- **Homoglyphs** are flagged inside a **mixed-script token** (an ASCII letter
  next to a look-alike), or in a token made **entirely** of look-alike letters
  that renders as a Latin word. A foreign-script word containing at least one
  letter **outside** the curated confusables table is left alone. The limit is
  inherent: a short word spelled with only ASCII-look-alike letters (for
  example a two-letter Cyrillic or Greek word whose every letter has an ASCII
  twin) is indistinguishable from a Latin word disguised the same way, so it
  **is** flagged — that ambiguity is the attack surface. Suppress a legitimate
  one with `--allow`.
- **ZWJ / ZWNJ** are reported at `note`, never `warning`, because they are
  valid in emoji sequences and several scripts.
- A **leading U+FEFF** byte-order mark is allowed; only a mid-file U+FEFF is
  flagged.
- **Turkish traps** fire only when the token actually **folds to a keyword** on
  a curated list - not on every occurrence of a Turkish letter.
- The **`--allow CODEPOINT`** flag suppresses any codepoint you have reviewed.

The homoglyph table is a small, hand-reviewed subset - not the full Unicode
confusables database. It will miss look-alikes it does not know about. See
`prompt_lint/rules.py` for the exact set.

---

## Prior art and credits

prompt-lint **operationalizes known threat classes** as a CI check; it does not
claim to have discovered any of them. Credit is due to:

- The **Unicode Consortium** for UTS #39 (Security Mechanisms / confusables) and
  the tag-character and bidi definitions.
- **Nicholas Boucher and Ross Anderson** for the *Trojan Source* research
  (CVE-2021-42574) on bidi reordering attacks.
- Skill and agent security auditing guidance from **SlowMist** and **Trail of
  Bits**, whose skill/plugin audit work is **complementary**: they review the
  *behavior and permissions* of a skill; prompt-lint mechanically checks the
  *bytes* of the files. Run both.
- **OWASP Top 10 for LLM Applications** and **MITRE ATLAS** for the threat
  taxonomy this tool maps onto.

---

## Responsible use

prompt-lint is a **defensive testing** tool. It is meant to be run on files you
own or are reviewing, in CI or pre-commit, to catch hidden-encoding tricks
before they reach a model. It reports the presence and location of suspicious
characters; it does **not** generate attacks, deobfuscate to a working payload,
or bypass any control. A finding is a prompt to review, not a verdict. Treat the
output as one signal among many in a broader agent-security review (tool
permissions, data-flow, and runtime input normalization all matter too).

## Development

```bash
pip install -e ".[test]"
python -m pytest -q
# dogfood the linter on this repo (fixtures are deliberately malicious):
prompt-lint . --exclude "*/tests/fixtures/*" --fail-on warning
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
