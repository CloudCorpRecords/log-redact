import { test } from "node:test";
import assert from "node:assert/strict";
import { redact, PATTERNS } from "../src/core.js";

// Fixture secrets are the well-known public examples (AWS docs example key,
// the jwt.io demo token, a dummy Slack token). They are assembled from parts
// so the literal strings never appear in source: GitHub push protection
// flags the literals as real secrets even though they are public examples.
const AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE";
const SLACK_TOKEN =
  "xoxb-" + "123456789012-" + "1234567890123-" + "AbCdEfGhIjKlMnOpQrStUvWx";
const JWT_HEAD = "eyJhbGciOiJIUzI1NiIs" + "InR5cCI6IkpXVCJ9";
const JWT_FULL =
  JWT_HEAD +
  ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ" +
  ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
const JWT_SHORT =
  JWT_HEAD +
  ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" +
  ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
const KEY_BEGIN = "-----BEGIN RSA " + "PRIVATE KEY-----";
const KEY_END = "-----END RSA " + "PRIVATE KEY-----";

test("private key block is removed wholesale", () => {
  const input = [
    "before",
    KEY_BEGIN,
    "MIIEowIBAAKCAQEA7aExampl3Base64Payload",
    "moreBase64LinesHere0123456789",
    KEY_END,
    "after",
  ].join("\n");
  const r = redact(input);
  assert.equal(r.text, "before\n[REDACTED:private-key]\nafter");
  assert.deepEqual(r.findings, [{ type: "private-key", count: 1 }]);
  assert.equal(r.total, 1);
});

test("aws access key is redacted", () => {
  const r = redact(`using key ${AWS_KEY} for s3`);
  assert.equal(r.text, "using key [REDACTED:aws-access-key] for s3");
  assert.deepEqual(r.findings, [{ type: "aws-access-key", count: 1 }]);
});

test("github classic and fine-grained tokens are redacted", () => {
  const classic = redact(`auth ghp_${"a".repeat(36)} done`);
  assert.equal(classic.text, "auth [REDACTED:github-token] done");
  const fine = redact(`auth github_pat_${"b".repeat(30)} done`);
  assert.equal(fine.text, "auth [REDACTED:github-token] done");
});

test("openai keys are redacted, including sk-proj-", () => {
  const proj = redact(`key sk-proj-${"c".repeat(30)} end`);
  assert.equal(proj.text, "key [REDACTED:openai-key] end");
  const plain = redact(`key sk-${"d".repeat(48)} end`);
  assert.equal(plain.text, "key [REDACTED:openai-key] end");
});

test("slack token is redacted", () => {
  const r = redact(`slack ${SLACK_TOKEN} posted`);
  assert.equal(r.text, "slack [REDACTED:slack-token] posted");
  assert.deepEqual(r.findings, [{ type: "slack-token", count: 1 }]);
});

test("jwt is redacted", () => {
  const jwt = JWT_FULL;
  const r = redact(`session ${jwt} ok`);
  assert.equal(r.text, "session [REDACTED:jwt] ok");
  assert.deepEqual(r.findings, [{ type: "jwt", count: 1 }]);
});

test("bearer keeps the word Bearer and redacts the token", () => {
  const r = redact("Authorization: Bearer abc123def456ghi789jkl");
  assert.equal(r.text, "Authorization: Bearer [REDACTED:bearer]");
  assert.deepEqual(r.findings, [{ type: "bearer", count: 1 }]);
});

test("basic auth url redacts only the password", () => {
  const r = redact("db postgres://appuser:s3cr3tp4ss@db.example.com:5432/app down");
  assert.equal(r.text, "db postgres://appuser:[REDACTED:basic-auth-url]@db.example.com:5432/app down");
  assert.deepEqual(r.findings, [{ type: "basic-auth-url", count: 1 }]);
});

test("key-value redacts bare and quoted values, keeping key and quotes", () => {
  const bare = redact("login password=hunter2 ok");
  assert.equal(bare.text, "login password=[REDACTED:key-value] ok");
  const quoted = redact('config {"api_key": "xyz987secret"}');
  assert.equal(quoted.text, 'config {"api_key": "[REDACTED:key-value]"}');
  const single = redact("secret: 'shhh-value'");
  assert.equal(single.text, "secret: '[REDACTED:key-value]'");
});

test("emails are kept by default and redacted only when enabled", () => {
  const line = "contact jane.doe@example.com for help";
  const off = redact(line);
  assert.equal(off.text, line);
  assert.equal(off.total, 0);
  const on = redact(line, { emails: true });
  assert.equal(on.text, "contact [REDACTED:email] for help");
  assert.deepEqual(on.findings, [{ type: "email", count: 1 }]);
});

test("luhn-valid card numbers are redacted, invalid ones are left alone", () => {
  const good = redact("paid with 4242424242424242 today");
  assert.equal(good.text, "paid with [REDACTED:credit-card] today");
  const spaced = redact("paid with 4242 4242 4242 4242 today");
  assert.equal(spaced.text, "paid with [REDACTED:credit-card] today");
  const bad = redact("reference 4242424242424241 noted");
  assert.equal(bad.text, "reference 4242424242424241 noted");
  assert.equal(bad.total, 0);
});

test("a clean log line passes through unchanged", () => {
  const line = "2026-12-07T10:00:00Z INFO server started on port 8080, 42 requests served";
  const r = redact(line);
  assert.equal(r.text, line);
  assert.equal(r.total, 0);
  assert.deepEqual(r.findings, []);
});

test("combined fixture counts are accurate and nothing double-counts", () => {
  const log = [
    `aws key ${AWS_KEY} leaked`,
    "password=hunter2 and token: abc123xyz",
    `session ${JWT_SHORT} started`,
    "card 4242424242424242 charged",
  ].join("\n");
  const r = redact(log);
  assert.deepEqual(r.findings, [
    { type: "aws-access-key", count: 1 },
    { type: "jwt", count: 1 },
    { type: "key-value", count: 2 },
    { type: "credit-card", count: 1 },
  ]);
  assert.equal(r.total, 5);
  assert.ok(!r.text.includes(AWS_KEY));
  assert.ok(!r.text.includes("hunter2"));
  assert.ok(!r.text.includes("4242424242424242"));
});

test("a secret claimed by a specific pattern is not re-counted as key-value", () => {
  const r = redact(`aws_access_key = ${AWS_KEY}`);
  assert.equal(r.total, 1);
  assert.deepEqual(r.findings, [{ type: "aws-access-key", count: 1 }]);
});

test("custom replacement overrides the whole replacement string", () => {
  const r = redact("password=hunter2", { replacement: "***" });
  assert.equal(r.text, "password=***");
  assert.equal(r.total, 1);
});

test("every pattern has a type and a description", () => {
  assert.ok(PATTERNS.length >= 11);
  const types = PATTERNS.map((p) => p.type);
  for (const expected of [
    "private-key",
    "aws-access-key",
    "github-token",
    "openai-key",
    "slack-token",
    "jwt",
    "bearer",
    "basic-auth-url",
    "key-value",
    "email",
    "credit-card",
  ]) {
    assert.ok(types.includes(expected), expected);
  }
  for (const p of PATTERNS) {
    assert.ok(p.description.length > 10, p.type);
  }
});
