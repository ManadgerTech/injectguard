/**
 * InjectGuard — src/sanitize.js
 * Neutralises a text string by redacting flagged findings and wrapping
 * the result with untrusted-content delimiters.
 * Zero dependencies. Pure function. No I/O.
 */

/**
 * Matches zero-width / invisible chars, BMP Private Use Area chars,
 * and Unicode tag block chars (supplementary plane, requires u flag).
 */
const ZERO_WIDTH_RE = /[\u200B\u200C\u200D\uFEFF\u2060\u00AD\uE000-\uF8FF]|[\u{E0000}-\u{E007F}]/gu;

const DELIMITER_BEGIN = '[UNTRUSTED CONTENT BEGIN]';
const DELIMITER_END   = '[UNTRUSTED CONTENT END]';

/**
 * Sanitise `text` by:
 * 1. Replacing each finding's matched range with `[REDACTED:<RULE_ID>]`
 *    (applied last-to-first to preserve offsets)
 * 2. Stripping zero-width and Unicode tag characters
 * 3. Wrapping the result with untrusted-content delimiters
 *
 * @param {string} text - Original text
 * @param {Array<{rule: string, start: number, end: number}>} findings
 * @returns {string}
 */
export function sanitize(text, findings = []) {
  if (typeof text !== 'string') {
    throw new TypeError('sanitize: text must be a string');
  }

  // Sort descending by start so later replacements don't shift earlier offsets
  const sorted = [...findings].sort((a, b) => b.start - a.start);

  let result = text;
  for (const finding of sorted) {
    const { rule, start, end } = finding;
    if (typeof start !== 'number' || typeof end !== 'number') continue;
    if (start < 0 || end > result.length || start >= end) continue;
    result = result.slice(0, start) + `[REDACTED:${rule}]` + result.slice(end);
  }

  // Strip zero-width / Unicode tag chars from whatever remains
  result = result.replace(ZERO_WIDTH_RE, '');

  return `${DELIMITER_BEGIN}\n${result}\n${DELIMITER_END}`;
}
