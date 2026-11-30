# InjectGuard — Project Structure

```
injectguard/
├── .kiro/
│   ├── steering/
│   │   ├── product.md       # What the product is and why it exists
│   │   ├── tech.md          # Technology choices and constraints
│   │   └── structure.md     # This file — layout and conventions
│   ├── specs/
│   │   └── injectguard/
│   │       ├── requirements.md   # EARS-style functional requirements
│   │       ├── design.md         # Architecture and rule catalogue
│   │       └── tasks.md          # Implementation task checklist
│   └── hooks/
│       └── test-on-save.json     # Run tests when src/ files change
├── src/
│   ├── scanner.js           # scan(text, options) — core detection engine
│   ├── sanitize.js          # sanitize(text, findings) — neutralisation
│   └── cli.js               # CLI entry point
├── web/
│   ├── index.html           # Static demo page
│   └── app.js               # Browser-side wiring (imports scanner.js)
├── test/
│   ├── scanner.test.js      # Unit + property-based scanner tests
│   ├── sanitize.test.js     # Sanitizer tests
│   └── cli.test.js          # CLI integration tests
├── README.md
├── LICENSE                  # MIT, Manadger Tech
├── package.json
└── .gitignore
```

## Conventions

### Naming
- Files: lowercase kebab-case (`scanner.js`, `cli.js`)
- Exported functions: camelCase (`scan`, `sanitize`)
- Rule IDs: SCREAMING_SNAKE_CASE (`INSTRUCTION_OVERRIDE`, `HIDDEN_TEXT`)
- Severity levels: `'low' | 'medium' | 'high'`

### scan() Return Shape
```js
{
  risk: 'none' | 'low' | 'medium' | 'high',
  score: 0–100,
  findings: [
    {
      rule: 'RULE_ID',
      severity: 'low' | 'medium' | 'high',
      excerpt: '<matched text, max 120 chars>',
      start: <char offset>,
      end: <char offset>,
      advice: '<human-readable remediation>'
    }
  ]
}
```

### Score Calculation
- Each finding contributes its severity weight (high=40, medium=20, low=10)
- Score is capped at 100
- Risk band: 0=none, 1–29=low, 30–59=medium, 60+=high

### Adding a Rule
1. Add an entry to `RULES` array in `scanner.js` with `id`, `severity`, `pattern` (RegExp), and `advice`
2. Add a test case in `test/scanner.test.js`
3. Add a row to the rules table in `README.md`
