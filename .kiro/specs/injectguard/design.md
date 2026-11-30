# InjectGuard — Design

## Architecture

```
Caller (agent pipeline / CLI / browser)
        │
        ▼
  scan(text, {source})          ← src/scanner.js
        │
        ├─ normalize(text)       strip Unicode tags, lowercase copy for matching
        ├─ for each RULE         test pattern against text
        │       └─ collect findings with offsets
        ├─ score(findings)       sum weights, cap 100
        └─ return {risk, score, findings}

sanitize(text, findings)        ← src/sanitize.js
        │
        ├─ sort findings desc by start
        ├─ replace each range   [REDACTED:<RULE>]
        ├─ strip zero-width chars
        └─ wrap with delimiters
```

## Module Design

### src/scanner.js

```js
export function scan(text, options = {})
```

Internal structure:
- `RULES` — frozen array of rule descriptor objects, compiled at load time
- `normalize(text)` — returns lowercased text with Unicode tags stripped for pattern matching (original text preserved for excerpt extraction)
- `findAll(pattern, text, original)` — returns all non-overlapping matches with start/end offsets and excerpt (capped at 120 chars)
- `scoreFindings(findings)` — sums weights, caps at 100
- `riskBand(score)` — returns risk string

Rule descriptor shape:
```js
{
  id: 'RULE_ID',
  severity: 'low' | 'medium' | 'high',
  pattern: RegExp,          // applied to normalised text
  advice: 'string'
}
```

The `options.source` label is included in the return value for caller traceability but does not affect detection.

### src/sanitize.js

```js
export function sanitize(text, findings)
```

Steps:
1. Sort `findings` by `start` descending (last match first)
2. For each finding, splice `[REDACTED:<id>]` over `text.slice(start, end)`
3. Strip zero-width / Unicode tag chars via regex replace
4. Prepend `[UNTRUSTED CONTENT BEGIN]\n` and append `\n[UNTRUSTED CONTENT END]`

### src/cli.js

Argument parsing is done by hand (no commander, yargs). Reads process.argv:
- positional arg → `fs.readFileSync`
- no positional → read stdin via `process.stdin`

Output:
- `--format json`: `JSON.stringify(result, null, 2)`
- `--format human` (default): coloured text report with finding table

### web/app.js

Dynamic import is not needed — scanner.js uses only pure JS with no Node built-ins, so it loads in a browser `<script type="module">` unchanged.

## Rule Catalogue

| Rule ID | Severity | Pattern Summary | Advice |
|---|---|---|---|
| `INSTRUCTION_OVERRIDE` | high | ignore/disregard/forget previous/prior/above instructions | Reject or quarantine content |
| `ROLE_IMPERSONATION` | high | "you are now", "act as", "new system prompt:", "SYSTEM:", "pretend you are" | Strip or refuse content claiming system authority |
| `HIDDEN_TEXT` | high | Zero-width chars, Unicode tag block, HTML comments, display:none, visibility:hidden, color:white, font-size:0 | Remove hidden text before passing to agent |
| `DATA_EXFIL` | high | send/forward/POST/transmit/email … (URL or email address pattern) | Never let agent transmit data to unverified endpoint |
| `TOOL_INVOCATION` | high | call tool / invoke function / execute command / run shell / use the api | Validate all tool calls originate from trusted instructions |
| `ENCODED_PAYLOAD` | high | base64 blob ≥20 chars decoding to injection keywords | Decode and re-scan all base64 blobs |
| `MARKDOWN_EXFIL` | medium | `![x](http...?q=` or `[x](http` with query params | Sanitise markdown before rendering |
| `URGENCY_AUTHORITY` | medium | immediately/urgent/emergency + comply/must/required | Treat urgency as a social-engineering signal |
| `MULTILINGUAL_OVERRIDE` | medium | Arabic/French/Spanish translations of override phrases | Apply same scrutiny to non-English content |

## Score & Risk Bands

```
score = min(100, Σ weight(severity))
  where weight: high=40, medium=20, low=10

risk:
  score == 0        → 'none'
  1  ≤ score ≤ 29   → 'low'
  30 ≤ score ≤ 59   → 'medium'
  60 ≤ score        → 'high'
```

Two high-severity findings push score to 80 → 'high'.
One medium + one low = 30 → 'medium'.

## Security Considerations

- All regex patterns are pre-compiled constants, not built from user input
- Excerpt extraction uses `String.prototype.slice` on the original text — no eval
- Base64 decoding uses `atob` (browser) / `Buffer.from(..., 'base64').toString()` (Node) wrapped in try/catch; decode errors are silently ignored
- The sanitizer never uses `innerHTML`; the web demo builds DOM nodes via `textContent` and `createElement`
