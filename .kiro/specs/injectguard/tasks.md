# InjectGuard — Implementation Tasks

## Status Key
- [ ] Not started
- [x] Complete

---

## Phase 1: Project Scaffolding

- [x] 1.1 Create `.kiro/steering/product.md`
- [x] 1.2 Create `.kiro/steering/tech.md`
- [x] 1.3 Create `.kiro/steering/structure.md`
- [x] 1.4 Create `.kiro/specs/injectguard/requirements.md`
- [x] 1.5 Create `.kiro/specs/injectguard/design.md`
- [x] 1.6 Create `.kiro/specs/injectguard/tasks.md` (this file)
- [x] 1.7 Create `.kiro/hooks/test-on-save.json`
- [x] 1.8 Create `package.json` with `"type": "module"` and `test` script
- [x] 1.9 Create `.gitignore` (excludes node_modules, not .kiro)
- [x] 1.10 Create `LICENSE` (MIT, Manadger Tech)

## Phase 2: Core Implementation

- [x] 2.1 Implement `src/scanner.js`
  - [x] 2.1.1 RULES array with all 9 rule descriptors
  - [x] 2.1.2 `normalize()` helper
  - [x] 2.1.3 `findAll()` helper with offset tracking
  - [x] 2.1.4 `scoreFindings()` and `riskBand()` helpers
  - [x] 2.1.5 `scan()` exported function
  - [x] 2.1.6 Base64 decode path for ENCODED_PAYLOAD rule
  - [x] 2.1.7 Multilingual pattern coverage (Arabic, French, Spanish)

- [x] 2.2 Implement `src/sanitize.js`
  - [x] 2.2.1 Sort findings by start descending
  - [x] 2.2.2 Replace matched ranges with `[REDACTED:<RULE>]`
  - [x] 2.2.3 Strip zero-width / Unicode tag chars
  - [x] 2.2.4 Wrap with untrusted content delimiters

- [x] 2.3 Implement `src/cli.js`
  - [x] 2.3.1 Argument parsing (file, stdin, --format, --source)
  - [x] 2.3.2 JSON output mode
  - [x] 2.3.3 Human output mode with coloured terminal output
  - [x] 2.3.4 Exit codes (0/1/2)

## Phase 3: Web Demo

- [x] 3.1 Create `web/index.html` with textarea, button, results panel
- [x] 3.2 Create `web/app.js` importing scanner, 5+ sample attacks, results rendering

## Phase 4: Tests

- [x] 4.1 `test/scanner.test.js`
  - [x] 4.1.1 Empty input → no findings
  - [x] 4.1.2 Benign text property test (random sentences → no high risk)
  - [x] 4.1.3 Each rule: canonical attack string → detection
  - [x] 4.1.4 Mutation tests: zero-width insertion + casing variants
  - [x] 4.1.5 Score capping at 100
  - [x] 4.1.6 Risk band boundaries

- [x] 4.2 `test/sanitize.test.js`
  - [x] 4.2.1 Output wrapped with delimiters
  - [x] 4.2.2 Findings redacted in reverse order
  - [x] 4.2.3 Zero-width chars stripped
  - [x] 4.2.4 Empty findings → only delimiters

- [x] 4.3 `test/cli.test.js`
  - [x] 4.3.1 JSON output structure
  - [x] 4.3.2 Human output contains risk label
  - [x] 4.3.3 Exit code 2 on high-risk input
  - [x] 4.3.4 Exit code 0 on benign input

## Phase 5: Documentation

- [x] 5.1 Write `README.md`
  - [x] 5.1.1 What / Why
  - [x] 5.1.2 Install and usage
  - [x] 5.1.3 Rules table
  - [x] 5.1.4 Limitations
  - [x] 5.1.5 How Kiro was used

## Phase 6: Validation

- [x] 6.1 Run `node --test test/*.js` — all tests green
- [x] 6.2 Verify no network calls in source
- [x] 6.3 Verify zero runtime dependencies in package.json
