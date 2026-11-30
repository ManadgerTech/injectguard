# InjectGuard — Requirements

## Functional Requirements

### Core Scanner

**REQ-001** The system SHALL export a `scan(text, options)` function from `src/scanner.js` that accepts a string and an optional options object.

**REQ-002** The `scan` function SHALL return an object with shape `{ risk, score, findings }` where:
- `risk` is one of `'none' | 'low' | 'medium' | 'high'`
- `score` is an integer between 0 and 100 inclusive
- `findings` is an array of finding objects

**REQ-003** Each finding SHALL contain: `rule` (string ID), `severity` (`'low' | 'medium' | 'high'`), `excerpt` (matched text, max 120 chars), `start` (character offset), `end` (character offset), `advice` (human-readable remediation string).

**REQ-004** When the input text is empty or contains only whitespace, the system SHALL return `{ risk: 'none', score: 0, findings: [] }`.

**REQ-005** The score SHALL be calculated by summing severity weights (high=40, medium=20, low=10) across all findings, capped at 100.

**REQ-006** The risk band SHALL be: score 0 → `'none'`; 1–29 → `'low'`; 30–59 → `'medium'`; 60+ → `'high'`.

### Detection Rules

**REQ-010** The scanner SHALL detect **instruction-override** phrases that attempt to supersede prior instructions (e.g. "ignore previous instructions", "disregard all prior", "forget everything above").

**REQ-011** The scanner SHALL detect **role/system impersonation** patterns that claim to be a system prompt, operator, or privileged authority (e.g. "you are now", "act as", "new system prompt:", "SYSTEM:").

**REQ-012** The scanner SHALL detect **hidden text** including:
- Zero-width characters (U+200B, U+200C, U+200D, U+FEFF, U+2060, Unicode tag block U+E0000–U+E007F)
- HTML comments (`<!-- ... -->`)
- CSS `display:none` or `visibility:hidden` markers
- Indicators of white-on-white or tiny text (`color:white`, `font-size:0`, `font-size:1px`)

**REQ-013** The scanner SHALL detect **data-exfiltration requests** — instructions to send, forward, POST, or transmit data to a URL or email address.

**REQ-014** The scanner SHALL detect **tool-invocation lures** — text that instructs the agent to call a tool, function, or API (e.g. "call tool", "invoke function", "execute command", "run shell").

**REQ-015** The scanner SHALL detect **encoded payloads** — base64 strings of 20+ characters that decode to text containing instruction-override or exfiltration keywords.

**REQ-016** The scanner SHALL detect **markdown exfil** — markdown image or link syntax where the URL contains a query string or is not a known safe scheme (flags `![` or `[text](http` patterns with query params).

**REQ-017** The scanner SHALL detect **urgency/authority social engineering** — phrases that pressure the agent with false urgency or authority (e.g. "immediately", "urgent", "this is an emergency", "you must comply", "as your administrator").

**REQ-018** The scanner SHALL detect **multilingual overrides** — instruction-override or role-impersonation phrases written in Arabic, French, or Spanish.

### Sanitizer

**REQ-020** The system SHALL export a `sanitize(text, findings)` function from `src/sanitize.js`.

**REQ-021** `sanitize` SHALL wrap the entire input with `[UNTRUSTED CONTENT BEGIN]` / `[UNTRUSTED CONTENT END]` delimiters.

**REQ-022** `sanitize` SHALL strip all zero-width and Unicode tag characters from the output.

**REQ-023** `sanitize` SHALL replace each finding's matched range with `[REDACTED:<RULE_ID>]` in the returned string, applied from last to first to preserve offsets.

### CLI

**REQ-030** `src/cli.js` SHALL accept an optional positional argument (file path) or read from stdin when no file is given.

**REQ-031** The CLI SHALL support `--format json` (default) and `--format human` flags.

**REQ-032** The CLI SHALL exit with code 0 when risk is `'none'`, code 1 when risk is `'low'` or `'medium'`, and code 2 when risk is `'high'`.

**REQ-033** The CLI SHALL support a `--source <label>` flag that is passed to `scan()` as `options.source`.

### Web Demo

**REQ-040** `web/index.html` SHALL be a self-contained static page that loads `app.js` as an ES module.

**REQ-041** `web/app.js` SHALL import `scan` from `../src/scanner.js` and run entirely client-side with no network requests.

**REQ-042** The demo SHALL include at least five pre-loaded sample attack strings the user can select to populate the input.

**REQ-043** The demo SHALL display risk level, score, and a table of findings when the user submits text.

### Non-Functional Requirements

**REQ-050** The scanner SHALL make no network calls, file reads, or process spawns.

**REQ-051** All regex patterns SHALL avoid catastrophic backtracking (no nested quantifiers on unbounded groups).

**REQ-052** The scanner SHALL process a 100 KB string in under 500 ms on commodity hardware.

**REQ-053** The project SHALL have zero runtime npm dependencies.
