# log-redact

**Your logs are full of secrets you are about to paste into a ticket, a chat, or an AI tool.** log-redact strips them out first: API keys, access tokens, passwords, JWTs, private keys and payment card numbers, replaced with a clear `[REDACTED:<type>]` marker so the log stays readable and the secret stays secret.

Zero dependencies. Runs fully offline: your logs never leave the machine.

```bash
cat app.log | npx -y @reneturcios/log-redact
```

## Quickstart

```bash
# redact a file to stdout
npx -y @reneturcios/log-redact app.log

# pipe anything through it
kubectl logs my-pod | npx -y @reneturcios/log-redact

# write to a file, with a per-type report on stderr
npx -y @reneturcios/log-redact app.log -o app.clean.log --report

# fail CI when a secret was present (exit 1)
npx -y @reneturcios/log-redact app.log --strict
```

Example:

```
$ echo 'login password=hunter2 key AKIAIOSFODNN7EXAMPLE' | npx -y @reneturcios/log-redact --report
login password=[REDACTED:key-value] key [REDACTED:aws-access-key]
log-redact: 2 redactions
  aws-access-key: 1
  key-value: 1
```

## What it catches

- **private-key**: PEM blocks, from `-----BEGIN ... PRIVATE KEY-----` through the END line, replaced wholesale.
- **aws-access-key**: `AKIA` and `ASIA` access key IDs.
- **github-token**: classic `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` tokens and fine-grained `github_pat_` tokens.
- **openai-key**: `sk-` and `sk-proj-` API keys.
- **slack-token**: `xox[baprs]-` workspace tokens.
- **jwt**: JSON Web Tokens (three base64url segments starting with `eyJ`).
- **bearer**: Bearer tokens in Authorization headers; the word Bearer is kept, the token is redacted.
- **basic-auth-url**: passwords inside URLs like `postgres://user:password@host`; only the password is redacted.
- **key-value**: values assigned to keys named password, passwd, pwd, secret, token, api-key, auth-token or access-key, quoted or bare; only the value is redacted.
- **credit-card**: 13 to 19 digit numbers, spaces and dashes allowed, that pass the Luhn check, so order IDs and other long numbers are left alone.
- **email**: email addresses, only with `--emails`. Off by default, because emails are often safe to share.

Patterns run most specific first, so a secret is counted once, under its most precise type, and an already redacted span is never matched again.

## Options

```
log-redact [file] [-o out] [--report] [--emails] [--strict]
```

- No file argument: reads stdin.
- `-o <file>`: write the redacted text to a file instead of stdout.
- `--report`: print per-type redaction counts to stderr.
- `--emails`: also redact email addresses.
- `--strict`: exit 1 when any redaction was made.
- `--version`, `--help`: print the version or this usage summary.

Exit codes: 0 means done (or clean under `--strict`), 1 means redactions were made under `--strict`, 2 means a usage error.

As a library:

```ts
import { redact, PATTERNS } from "@reneturcios/log-redact/dist/core.js";

const { text, findings, total } = redact(logText, { emails: true });
// text: the redacted log
// findings: [{ type: "aws-access-key", count: 1 }, ...]
// total: number of redactions
// opts.replacement overrides the whole replacement string
```

## Why

Debugging means sharing logs, and logs accumulate credentials: a connection string here, a debug header there, a key someone printed "just for a second" six months ago. Reviewing by eye does not scale and grep lists go stale. log-redact is the filter you put in the pipe so the safe version is the default version.

## Part of a suite

- [dep-replace](https://www.npmjs.com/package/@reneturcios/dep-replace): scan your dependencies for known lighter replacements.
- [lockfile-explain](https://www.npmjs.com/package/@reneturcios/lockfile-explain): what is actually inside your package-lock, in plain language.
- [env-doctor](https://www.npmjs.com/package/@reneturcios/env-doctor): audit `.env` against `.env.example` and your code.

## License

MIT © Rene Turcios
