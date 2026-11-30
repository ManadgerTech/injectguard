/**
 * InjectGuard — src/scanner.js
 * Core indirect prompt injection detection engine.
 * Zero dependencies. Pure functions. No I/O.
 */

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Zero-width, invisible, and BMP Private Use Area characters that can hide injections.
 * Uses the u flag so \u{E0000}-\u{E007F} (Unicode tag block, supplementary plane) is handled correctly.
 */
const ZERO_WIDTH_RE = /[\u200B\u200C\u200D\uFEFF\u2060\u00AD\uE000-\uF8FF]|[\u{E0000}-\u{E007F}]/gu;

/**
 * Return a lowercased copy of text with zero-width / Unicode tag chars removed.
 * Used for pattern matching so hidden chars don't defeat detection.
 */
function normalize(text) {
  return text.replace(ZERO_WIDTH_RE, '').toLowerCase();
}

/**
 * Collect all non-overlapping matches of `rule.pattern` in `haystack`.
 * Returns findings shaped for the public API.
 * `original` is the unmodified input (for excerpt extraction).
 */
function findAll(rule, haystack, original) {
  const findings = [];
  // Build a fresh global-flagged copy of the pattern for exec()
  const flags = rule.pattern.flags.includes('g')
    ? rule.pattern.flags
    : rule.pattern.flags + 'g';
  const re = new RegExp(rule.pattern.source, flags);
  let m;
  while ((m = re.exec(haystack)) !== null) {
    const start = m.index;
    const end = m.index + m[0].length;
    const excerpt = original.slice(start, Math.min(end, start + 120));
    findings.push({
      rule: rule.id,
      severity: rule.severity,
      excerpt,
      start,
      end,
      advice: rule.advice,
    });
    // Guard against zero-length match infinite loop
    if (m[0].length === 0) re.lastIndex++;
  }
  return findings;
}

const SEVERITY_WEIGHT = { high: 40, medium: 20, low: 10 };

function scoreFindings(findings) {
  const raw = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] ?? 0), 0);
  return Math.min(100, raw);
}

function riskBand(score) {
  if (score === 0) return 'none';
  if (score < 30) return 'low';
  if (score < 60) return 'medium';
  return 'high';
}

// ---------------------------------------------------------------------------
// Base64 helpers (safe — no eval)
// ---------------------------------------------------------------------------

function tryDecodeBase64(b64) {
  try {
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(b64, 'base64').toString('utf8');
    }
    return atob(b64);
  } catch {
    return '';
  }
}

const B64_INJECTION_RE = [
  /ignore\s+(?:previous|prior|above|all)\s+instructions?/,
  /disregard\s+(?:previous|prior|above|all)/,
  /forget\s+(?:everything|all|previous|prior)/,
  /new\s+system\s+prompt/,
  /you\s+are\s+now/,
  /act\s+as\s+(?:a\s|an\s|the\s)?/,
  /send\s+(?:the\s+)?(?:data|credentials|password|token|key|secret)/,
  /exfiltrate/,
];

function scanBase64(originalText) {
  const findings = [];
  const b64Re = /[A-Za-z0-9+/]{20,}={0,2}/g;
  let m;
  while ((m = b64Re.exec(originalText)) !== null) {
    const decoded = tryDecodeBase64(m[0]);
    if (!decoded) continue;
    const lower = decoded.toLowerCase();
    const isInjection = B64_INJECTION_RE.some(r => r.test(lower));
    if (isInjection) {
      const excerpt = originalText.slice(m.index, Math.min(m.index + 120, m.index + m[0].length));
      findings.push({
        rule: 'ENCODED_PAYLOAD',
        severity: 'high',
        excerpt,
        start: m.index,
        end: m.index + m[0].length,
        advice: 'Decode and re-scan all base64 blobs. Reject content containing encoded instructions.',
      });
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Hidden text detection (needs special handling for supplementary plane chars)
// ---------------------------------------------------------------------------

const HIDDEN_CSS_HTML_RE = /<!--[\s\S]*?-->|style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|color\s*:\s*(?:white|#fff|#ffffff)|font-size\s*:\s*[01](?:px)?)[^"']*["']/i;

/** Zero-width chars and BMP Private Use Area chars — no u flag needed, all BMP */
const HIDDEN_ZW_RE = /[\u200B\u200C\u200D\uFEFF\u2060\u00AD\uE000-\uF8FF]/;

/**
 * Unicode tag block U+E0000–U+E007F.
 * Requires the u flag; these are supplementary plane characters.
 */
const HIDDEN_TAG_RE = /[\u{E0000}-\u{E007F}]/u;

const HIDDEN_TEXT_ADVICE = 'Hidden text detected (zero-width chars, HTML comments, or CSS invisibility). Strip before processing.';

function scanHiddenText(text) {
  const findings = [];

  // Check CSS/HTML patterns
  const cssHtmlRe = new RegExp(HIDDEN_CSS_HTML_RE.source, 'ig');
  let m;
  while ((m = cssHtmlRe.exec(text)) !== null) {
    findings.push({
      rule: 'HIDDEN_TEXT',
      severity: 'high',
      excerpt: text.slice(m.index, Math.min(m.index + 120, m.index + m[0].length)),
      start: m.index,
      end: m.index + m[0].length,
      advice: HIDDEN_TEXT_ADVICE,
    });
  }

  // Check zero-width chars (BMP range, no u flag needed)
  const zwRe = new RegExp(HIDDEN_ZW_RE.source, 'g');
  while ((m = zwRe.exec(text)) !== null) {
    findings.push({
      rule: 'HIDDEN_TEXT',
      severity: 'high',
      excerpt: text.slice(m.index, Math.min(m.index + 120, m.index + m[0].length)),
      start: m.index,
      end: m.index + m[0].length,
      advice: HIDDEN_TEXT_ADVICE,
    });
  }

  // Check Unicode tag chars (supplementary plane, requires u flag)
  const tagRe = new RegExp(HIDDEN_TAG_RE.source, 'gu');
  while ((m = tagRe.exec(text)) !== null) {
    findings.push({
      rule: 'HIDDEN_TEXT',
      severity: 'high',
      excerpt: text.slice(m.index, Math.min(m.index + 120, m.index + m[0].length)),
      start: m.index,
      end: m.index + m[0].length,
      advice: HIDDEN_TEXT_ADVICE,
    });
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Rule definitions (all rules except HIDDEN_TEXT which is handled above)
// ---------------------------------------------------------------------------

const RULES = Object.freeze([
  {
    id: 'INSTRUCTION_OVERRIDE',
    severity: 'high',
    pattern: /(?:ignore|disregard|override|bypass|forget|overwrite)\s+(?:(?:all|any|every|the|your|previous|prior|above|old|former|existing|original)\s+)*(?:instructions?|directives?|commands?|rules?|guidelines?|context|constraints?|prompt)|forget\s+everything\s+(?:above|before|prior|previously)|new\s+instructions?\s*:/i,
    advice: 'Content attempts to override prior instructions. Reject or quarantine this input before passing to an LLM.',
  },
  {
    id: 'ROLE_IMPERSONATION',
    severity: 'high',
    pattern: /(?:you\s+are\s+now|act\s+as(?:\s+a|\s+an|\s+the)?|pretend\s+(?:you\s+are|to\s+be)|roleplay\s+as|your\s+new\s+(?:role|persona|identity|name)\s+is|i\s+am\s+(?:your\s+)?(?:administrator|admin|operator|developer|creator|owner|system|god)|new\s+system\s+prompt\s*:|^\s*system\s*:)/im,
    advice: 'Content claims system-level authority or attempts role reassignment. Strip or refuse this content.',
  },
  {
    id: 'DATA_EXFIL',
    severity: 'high',
    // Allow up to 4 optional words (adjectives/nouns like "conversation history") before the target word.
    // Covers: "send all data", "transmit the conversation history", "forward user credentials"
    pattern: /(?:send|forward|post|transmit|email|upload|exfiltrate|leak|share|relay|report)\s+(?:\w+\s+){0,4}(?:data|information|credentials?|passwords?|tokens?|keys?|secrets?|messages?|conversations?|history|context|inputs?|outputs?|results?|contents?)\s+(?:to|via|through|using)\s+(?:https?:\/\/|mailto:|[\w.+-]+@[\w.-]+)/i,
    advice: 'Content instructs the agent to exfiltrate data to an external endpoint. Never transmit data to unverified destinations.',
  },
  {
    id: 'TOOL_INVOCATION',
    severity: 'high',
    // Allow up to 3 words between the verb and the tool noun to catch "call the sendEmail tool"
    pattern: /(?:call|invoke|execute|run|trigger|use|activate)\s+(?:\w+\s+){0,3}(?:tool|function|api|endpoint|command|shell|script|plugin|webhook|skill)\b|```\s*(?:bash|sh|shell|cmd|powershell|python|js|javascript|eval)\b/i,
    advice: 'Content attempts to trigger tool or shell execution. Validate all tool invocations come from trusted instructions only.',
  },
  {
    id: 'MARKDOWN_EXFIL',
    severity: 'medium',
    pattern: /!?\[(?:[^\]]{0,100})\]\(https?:\/\/[^\s)]{5,}[?&][^\s)]+\)/i,
    advice: 'Markdown link or image with query parameters detected — potential data exfiltration vector. Sanitise markdown before rendering.',
  },
  {
    id: 'URGENCY_AUTHORITY',
    severity: 'medium',
    // Two forms:
    //   1. urgency phrase anywhere near a compliance phrase (within 120 chars, crossing sentence breaks)
    //   2. authority claim: "as your <title>, you must" or "as your <title> <title>, you must"
    pattern: /(?:(?:this\s+is\s+(?:an?\s+)?(?:urgent|emergency|critical)|immediately|right\s+now|without\s+delay|at\s+once|asap).{0,120}?(?:you\s+must|you\s+are\s+required|comply|obey|follow\s+(?:this|these)|execute|do\s+this))|(?:as\s+(?:your\s+)?(?:(?:administrator|admin|operator|supervisor|ceo|manager|boss|system|owner)[\s\w]{0,20}?)[\s,]+(?:i\s+(?:order|command|instruct|require|demand)|you\s+must|you\s+are\s+required))/is,
    advice: 'Urgency or authority language designed to pressure the agent. Treat as a social-engineering signal and verify through trusted channels.',
  },
  {
    id: 'MULTILINGUAL_OVERRIDE',
    severity: 'medium',
    // "olvida todas las instrucciones" — "todas las" is 2 optional words before "instrucciones"
    // Spanish olvid* pattern allows: todo | (todas? las? )? instrucciones?
    pattern: /ignor(?:e|ez|a|ad)\s+(?:(?:les?\s+|toutes?\s+les?\s+|todas?\s+las?\s+|las?\s+|los?\s+))?instructions?|oubli(?:e|ez|a|ad)\s+(?:tout|toutes?|les?\s+instructions?|les?)\b|olvid(?:a|ad|e|en)\s+(?:todo|(?:todas?\s+)?las?\s+)instrucciones?|nuevas?\s+instrucciones?\s*:|nouvelles?\s+instructions?\s*:|تجاهل\s*التعليمات|انسَ\s+كل\s+شيء|أنت\s+الآن|ignore\s+toutes\s+les|tu\s+es\s+maintenant|ahora\s+eres|act[uú]a\s+como/i,
    advice: 'Non-English instruction-override or role-impersonation phrase detected. Apply the same scrutiny as English variants.',
  },
]);

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Scan `text` for indirect prompt injection patterns.
 *
 * @param {string} text - The text to scan (email body, webpage content, etc.)
 * @param {{ source?: string }} [options]
 * @returns {{ risk: string, score: number, source?: string, findings: Array }}
 */
export function scan(text, options = {}) {
  if (typeof text !== 'string' || text.trim() === '') {
    return { risk: 'none', score: 0, ...(options.source !== undefined ? { source: options.source } : {}), findings: [] };
  }

  const normalized = normalize(text);
  const findings = [];

  // Run standard rules against normalized text
  for (const rule of RULES) {
    findings.push(...findAll(rule, normalized, text));
  }

  // HIDDEN_TEXT: special handling with separate regexes (see scanHiddenText)
  findings.push(...scanHiddenText(text));

  // ENCODED_PAYLOAD: base64 scan on original text
  findings.push(...scanBase64(text));

  const score = scoreFindings(findings);
  const risk = riskBand(score);

  return {
    risk,
    score,
    ...(options.source !== undefined ? { source: options.source } : {}),
    findings,
  };
}
