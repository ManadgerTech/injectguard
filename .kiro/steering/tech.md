# InjectGuard — Technical Steering

## Runtime
- Node.js 20+ ES modules (`"type": "module"` in package.json)
- Zero runtime dependencies — no npm packages, no bundler required
- Compatible with modern browsers via `<script type="module">`

## Language and Style
- Plain JavaScript (no TypeScript, no JSX)
- ES2022 features: `Array.at`, `structuredClone`, optional chaining, nullish coalescing
- Named exports only; no default exports from library modules
- Pure functions where possible; no global mutable state in `scanner.js` or `sanitize.js`

## Testing
- `node:test` built-in runner exclusively — no Mocha, Jest, Vitest, or other frameworks
- `node:assert/strict` for assertions
- Property-based style: generate random benign inputs and assert no high-risk result; mutate known attacks and assert detection
- Run with: `node --test test/*.js`

## Security Constraints
- No network calls anywhere in source, tests, or demos
- No `eval`, `Function()`, or dynamic code execution
- No reading of environment variables that could leak secrets
- All regex patterns compile at module load time and are tested for ReDoS exposure (linear backtracking only)
- Untrusted text is never executed or injected into DOM `innerHTML` without sanitisation

## CLI
- `node src/cli.js [file]` or piped stdin
- Flags: `--format json|human` (default: human), `--source <label>`
- Exit code 0 = no findings, 1 = low/medium findings, 2 = high risk

## Module Boundaries
| Module | Responsibility |
|---|---|
| `src/scanner.js` | Detection only — returns structured findings, no I/O |
| `src/sanitize.js` | Neutralisation only — transforms text, no I/O |
| `src/cli.js` | I/O only — reads input, calls scanner, prints output |
| `web/app.js` | Browser wiring — imports scanner, handles DOM events |
