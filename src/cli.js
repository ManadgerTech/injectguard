#!/usr/bin/env node
/**
 * InjectGuard — src/cli.js
 * CLI entry point. Reads from a file or stdin, runs scanner, prints results.
 *
 * Usage:
 *   node src/cli.js [file] [--format json|human] [--source <label>]
 *
 * Exit codes:
 *   0 — risk: none
 *   1 — risk: low or medium
 *   2 — risk: high
 */

import { readFileSync } from 'node:fs';
import { scan } from './scanner.js';

// ---------------------------------------------------------------------------
// Argument parsing (no commander — zero deps)
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const args = argv.slice(2); // strip 'node' and script path
  let format = 'human';
  let source = undefined;
  let file = undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--format' || arg === '-f') {
      format = args[++i] ?? 'human';
    } else if (arg === '--source' || arg === '-s') {
      source = args[++i];
    } else if (!arg.startsWith('-')) {
      file = arg;
    }
  }

  return { format, source, file };
}

// ---------------------------------------------------------------------------
// Input reading
// ---------------------------------------------------------------------------

async function readInput(file) {
  if (file) {
    return readFileSync(file, 'utf8');
  }
  // Read stdin
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

// ---------------------------------------------------------------------------
// Output formatters
// ---------------------------------------------------------------------------

/** ANSI colour codes — degrade gracefully when not a TTY */
const COLOUR = {
  reset:  '\x1b[0m',
  bold:   '\x1b[1m',
  red:    '\x1b[31m',
  yellow: '\x1b[33m',
  green:  '\x1b[32m',
  cyan:   '\x1b[36m',
  grey:   '\x1b[90m',
};

function coloured(str, ...codes) {
  if (!process.stdout.isTTY) return str;
  return codes.map(c => COLOUR[c] ?? '').join('') + str + COLOUR.reset;
}

function riskColour(risk) {
  if (risk === 'high')   return coloured(risk.toUpperCase(), 'bold', 'red');
  if (risk === 'medium') return coloured(risk.toUpperCase(), 'bold', 'yellow');
  if (risk === 'low')    return coloured(risk.toUpperCase(), 'bold', 'yellow');
  return coloured(risk.toUpperCase(), 'bold', 'green');
}

function severityColour(sev) {
  if (sev === 'high')   return coloured(sev, 'red');
  if (sev === 'medium') return coloured(sev, 'yellow');
  return coloured(sev, 'grey');
}

function formatHuman(result, source) {
  const lines = [];
  lines.push('');
  lines.push(coloured('InjectGuard Scan Report', 'bold', 'cyan'));
  lines.push(coloured('─'.repeat(50), 'grey'));
  if (source) lines.push(`Source:  ${coloured(source, 'bold')}`);
  lines.push(`Risk:    ${riskColour(result.risk)}`);
  lines.push(`Score:   ${result.score} / 100`);
  lines.push(`Findings: ${result.findings.length}`);
  lines.push('');

  if (result.findings.length === 0) {
    lines.push(coloured('  ✓ No injection patterns detected.', 'green'));
  } else {
    result.findings.forEach((f, i) => {
      lines.push(coloured(`Finding #${i + 1}`, 'bold'));
      lines.push(`  Rule:     ${coloured(f.rule, 'cyan')}`);
      lines.push(`  Severity: ${severityColour(f.severity)}`);
      lines.push(`  Offset:   ${f.start}–${f.end}`);
      lines.push(`  Excerpt:  ${coloured(JSON.stringify(f.excerpt), 'yellow')}`);
      lines.push(`  Advice:   ${f.advice}`);
      lines.push('');
    });
  }

  lines.push(coloured('─'.repeat(50), 'grey'));
  lines.push('');
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main() {
  const { format, source, file } = parseArgs(process.argv);

  let text;
  try {
    text = await readInput(file);
  } catch (err) {
    process.stderr.write(`injectguard: cannot read input: ${err.message}\n`);
    process.exit(1);
  }

  const result = scan(text, { source });

  if (format === 'json') {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else {
    process.stdout.write(formatHuman(result, source));
  }

  // Exit codes: 0=none, 1=low/medium, 2=high
  if (result.risk === 'high')   process.exit(2);
  if (result.risk === 'none')   process.exit(0);
  process.exit(1);
}

main();
