export interface RedactOptions {
  /** Also redact email addresses. Default false: emails are often safe to share. */
  emails?: boolean;
  /** Override the whole replacement string (default: [REDACTED:<type>]). */
  replacement?: string;
}

export interface Finding {
  type: string;
  count: number;
}

export interface RedactResult {
  text: string;
  findings: Finding[];
  total: number;
}

export interface PatternInfo {
  type: string;
  description: string;
}

/**
 * The pattern catalogue, in application order. Structured and
 * high-specificity patterns run before generic ones (key-value,
 * credit-card) so a secret is claimed by the most precise type and a
 * span that has already been replaced is never re-matched.
 */
export const PATTERNS: PatternInfo[] = [
  { type: "private-key", description: "PEM private key blocks (BEGIN ... PRIVATE KEY through the END line)." },
  { type: "aws-access-key", description: "AWS access key IDs: AKIA or ASIA followed by 16 uppercase alphanumerics." },
  { type: "github-token", description: "GitHub tokens: ghp_/gho_/ghu_/ghs_/ghr_ classic tokens and github_pat_ fine-grained tokens." },
  { type: "openai-key", description: "OpenAI API keys: sk- and sk-proj- followed by 20 or more characters." },
  { type: "slack-token", description: "Slack tokens: xoxb-, xoxa-, xoxp-, xoxr- and xoxs- followed by segments." },
  { type: "bearer", description: "Bearer tokens in Authorization headers (the word Bearer is kept)." },
  { type: "jwt", description: "JSON Web Tokens: three base64url segments starting with eyJ." },
  { type: "basic-auth-url", description: "Passwords embedded in URLs: scheme://user:password@host (only the password is redacted)." },
  { type: "key-value", description: "Values of password/passwd/pwd/secret/token/api-key/auth-token/access-key assignments (only the value is redacted)." },
  { type: "credit-card", description: "13 to 19 digit card numbers, with spaces or dashes allowed, that pass the Luhn check." },
  { type: "email", description: "Email addresses. Only applied when the emails option is enabled." },
];

interface Step {
  type: string;
  apply: (text: string, replacement: string) => { text: string; count: number };
}

function simpleStep(type: string, regex: RegExp): Step {
  return {
    type,
    apply(text, replacement) {
      let count = 0;
      const out = text.replace(regex, () => {
        count++;
        return replacement;
      });
      return { text: out, count };
    },
  };
}

function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return digits.length >= 13 && digits.length <= 19 && sum % 10 === 0;
}

const KEY_VALUE_KEYS = "password|passwd|pwd|secret|token|api[-_]?key|auth[-_]?token|access[-_]?key";

const STEPS: Step[] = [
  simpleStep(
    "private-key",
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  ),
  simpleStep("aws-access-key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g),
  simpleStep(
    "github-token",
    /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  ),
  simpleStep("openai-key", /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g),
  simpleStep("slack-token", /\bxox[baprs](?:-[A-Za-z0-9]+)+\b/g),
  {
    type: "bearer",
    apply(text, replacement) {
      let count = 0;
      const out = text.replace(/\b(Bearer)(\s+)([A-Za-z0-9\-._~+/]+=*)/gi, (_m, word: string, gap: string) => {
        count++;
        return `${word}${gap}${replacement}`;
      });
      return { text: out, count };
    },
  },
  simpleStep("jwt", /\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g),
  {
    type: "basic-auth-url",
    apply(text, replacement) {
      let count = 0;
      const out = text.replace(
        /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s/:@]+:)([^\s/@]+)(@)/g,
        (_m, head: string, _pw: string, at: string) => {
          count++;
          return `${head}${replacement}${at}`;
        },
      );
      return { text: out, count };
    },
  },
  {
    type: "key-value",
    apply(text, replacement) {
      let count = 0;
      const re = new RegExp(
        `\\b(${KEY_VALUE_KEYS})("?)(\\s*[:=]\\s*)("([^"]*)"|'([^']*)'|([^\\s,;]+))`,
        "gi",
      );
      const out = text.replace(
        re,
        (m, key: string, quote: string, sep: string, whole: string, dq?: string, sq?: string, bare?: string) => {
          const value = dq ?? sq ?? bare ?? "";
          // A value that is already a redaction marker was claimed by an
          // earlier, more specific pattern: never count or replace it twice.
          if (value.startsWith("[REDACTED:")) return m;
          if (value.length === 0) return m;
          count++;
          if (dq !== undefined) return `${key}${quote}${sep}"${replacement}"`;
          if (sq !== undefined) return `${key}${quote}${sep}'${replacement}'`;
          return `${key}${quote}${sep}${replacement}`;
        },
      );
      return { text: out, count };
    },
  },
  {
    type: "credit-card",
    apply(text, replacement) {
      let count = 0;
      const out = text.replace(/(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g, (m) => {
        const digits = m.replace(/[ -]/g, "");
        if (!luhnValid(digits)) return m;
        count++;
        return replacement;
      });
      return { text: out, count };
    },
  },
];

const EMAIL_STEP = simpleStep("email", /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g);

/**
 * Redact secrets from a block of text. Patterns run in catalogue order,
 * each on the output of the previous one, so every secret is counted
 * exactly once under its most specific type.
 */
export function redact(text: string, opts: RedactOptions = {}): RedactResult {
  const counts = new Map<string, number>();
  let out = text;
  const steps = opts.emails ? [...STEPS, EMAIL_STEP] : STEPS;
  for (const step of steps) {
    const replacement = opts.replacement ?? `[REDACTED:${step.type}]`;
    const res = step.apply(out, replacement);
    out = res.text;
    if (res.count > 0) counts.set(step.type, (counts.get(step.type) ?? 0) + res.count);
  }
  const findings: Finding[] = PATTERNS.filter((p) => counts.has(p.type)).map((p) => ({
    type: p.type,
    count: counts.get(p.type) as number,
  }));
  const total = findings.reduce((sum, f) => sum + f.count, 0);
  return { text: out, findings, total };
}
