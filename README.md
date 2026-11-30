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
git clone https://github.com/manadger-tech/injectguard.git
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

InjectGuard was built entirely using [Kiro](https://kiro.dev), an AI-assisted development environment.

The workflow followed Kiro's **spec-driven development** approach:

1. **Steering docs** (`.kiro/steering/`) were written first to lock in product goals, technology constraints (zero-dependency Node.js 20+ ESM, no network calls, no secrets), and project conventions.

2. **Spec docs** (`.kiro/specs/injectguard/`) captured EARS-style requirements, an architecture design with a full rule catalogue, and a phased task checklist — all before any implementation code was written.

3. **Hooks** (`.kiro/hooks/test-on-save.json`) configured Kiro to run the test suite automatically whenever a file in `src/` was saved, keeping feedback immediate.

4. Kiro's AI agent then implemented all source files (`scanner.js`, `cli.js`, `sanitize.js`, `web/app.js`) and the full test suite (`test/*.js`) against the spec, iterating until all tests passed green.

The spec-driven approach meant every implementation decision was grounded in a written requirement, making the agent's output auditable and the codebase's intent clear from the first commit.

---

## License

MIT © 2026 Manadger Tech
