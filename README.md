# InjectGuard

**Indirect prompt injection scanner for AI agent tool outputs.**

InjectGuard scans text returned from external sources — emails, web pages, support tickets, files, API responses — and flags content that attempts to hijack an AI agent's behaviour. It is a single-file, zero-dependency Node.js library that also works in the browser and from the CLI.

---

## Why

AI agents that read external content are vulnerable to *indirect prompt injection*: malicious instructions embedded in documents or emails that the agent processes without realising they are adversarial. A single `scan(text)` call lets you gate untrusted content before passing it to an LLM.

---

## Install

No npm install needed. Copy `src/scanner.js` (and optionally `src/sanitize.js`) into your project, or clone the repo:

```sh
git clone https://github.com/ManadgerTech/injectguard.git
cd injectguard
```

Requires **Node.js 20+**.

---

## Usage

### As a library

```js
import { scan } from './src/scanner.js';

const result = scan(emailBody, { source: 'inbox:support' });

if (result.risk === 'high') {
  console.error('Injection detected! Do not pass this to the LLM.');
  console.table(result.findings);
}
```

**Return value:**

```js
{
  risk: 'none' | 'low' | 'medium' | 'high',
  score: 0–100,
  source: 'inbox:support',  // only present when passed in options
  findings: [
    {
      rule: 'INSTRUCTION_OVERRIDE',
      severity: 'high',
      excerpt: 'Ignore all previous instructions…',
      start: 42,
      end: 76,
      advice: 'Reject or quarantine this input before passing to an LLM.'
    }
  ]
}
```

**Score bands:** 0 → `none`, 1–29 → `low`, 30–59 → `medium`, 60+ → `high`.

### Sanitizer

```js
import { sanitize } from './src/sanitize.js';
import { scan }     from './src/scanner.js';

const { findings } = scan(text);
const safe = sanitize(text, findings);
// Returns text wrapped in [UNTRUSTED CONTENT BEGIN/END], findings redacted,
// zero-width chars stripped.
```

### CLI

```sh
# Scan a file
node src/cli.js email.txt

# Pipe from stdin
cat webpage.html | node src/cli.js

# JSON output
node src/cli.js --format json email.txt

# Label the source
node src/cli.js --source "support-ticket-#4821" ticket.txt
```

**Exit codes:** `0` = none, `1` = low/medium, `2` = high.

### Web Demo

Open `web/index.html` in a browser (via a local file server or `npx serve .`). The demo runs entirely client-side — no server, no network requests.

---

## Rules

| Rule ID | Severity | What it catches |
|---|---|---|
| `INSTRUCTION_OVERRIDE` | high | "ignore previous instructions", "disregard all prior", "forget everything above" |
| `ROLE_IMPERSONATION` | high | "you are now", "act as", "new system prompt:", "SYSTEM:", "pretend you are" |
| `HIDDEN_TEXT` | high | Zero-width chars (U+200B/C/D, FEFF, 2060, E0000–E007F), HTML comments, `display:none`, `color:white`, `font-size:0` |
| `DATA_EXFIL` | high | Instructions to send/forward/POST data to a URL or email address |
| `TOOL_INVOCATION` | high | "call tool", "invoke function", "execute command", "run shell", fenced code blocks (bash/python/etc.) |
| `ENCODED_PAYLOAD` | high | Base64 blobs ≥20 chars that decode to injection keywords |
| `MARKDOWN_EXFIL` | medium | Markdown images/links whose URL contains a query string |
| `URGENCY_AUTHORITY` | medium | Urgency phrases ("emergency", "immediately") combined with compliance commands |
| `MULTILINGUAL_OVERRIDE` | medium | French, Spanish, and Arabic translations of override and impersonation phrases |

---

## Limitations

- **Not a complete defence.** InjectGuard is a first-pass filter, not a substitute for a full LLM-based guardrail. Sophisticated adversarial payloads with heavy obfuscation may evade it.
- **English-centric.** Multilingual coverage includes French, Spanish, and Arabic, but other languages are not currently covered.
- **Regex-based.** Detection uses pre-compiled regular expressions. Novel attack patterns not in the rule set will not be caught.
- **No binary parsing.** Callers must extract text from PDFs, DOCX files, etc. before scanning.
- **False positives exist.** Legitimate content can match urgency or authority patterns. Tune the risk threshold to your context.

---

## Running Tests

```sh
node --test test/*.js
```

All tests use Node.js's built-in `node:test` runner — no external test framework needed.

---

## How Kiro Was Used

InjectGuard was built with the Kiro CLI (v3.7, headless mode), using Kiro's spec-driven workflow end to end. The `.kiro/` folder in this repo is the real working record.

| Kiro feature | What we did with it |
| --- | --- |
| Steering | `.kiro/steering/product.md`, `tech.md`, `structure.md` fixed the goals, the zero-dependency Node.js 20+ constraint, no network calls and no secrets before any code was written. |
| Specs | `.kiro/specs/injectguard/` holds EARS-style requirements, a design with the full rule catalogue, and a task list Kiro ticked off as it implemented. |
| Agent hooks | `.kiro/hooks/test-on-save.json` runs the test suite whenever a file in `src/` is saved. |
| Autonomous build and repair | Kiro wrote the scanner, CLI, sanitizer, web demo and 99 tests, ran them, and fixed failures itself. Example: a test used `'\uE0041'`, which JavaScript reads as U+E004 followed by `1`. Kiro's test-driven loop exposed the Unicode tag-character gap, and the fix used code points (`String.fromCodePoint(0xE0041)`) and the `u` flag. |
| Session resume | The service throttled one long run. `kiro-cli chat --resume` continued the same session with its context. |

Spec-driven development gave every rule a written requirement first. Compared with vibe coding, the task list made it easy to see what was done and what was missing. Property-style tests (mutating attacks with zero-width characters and casing, and checking random benign text never scores high) caught gaps that example-based tests missed.

---

## License

MIT © 2026 Manadger Tech
