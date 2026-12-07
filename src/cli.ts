#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { redact } from "./core.js";

const VERSION = "1.0.0";

function usage(): string {
  return [
    `log-redact ${VERSION}`,
    "",
    "Redact secrets (API keys, tokens, passwords, JWTs, private keys, payment cards) from logs and text.",
    "",
    "Usage:",
    "  log-redact [file] [-o out] [--report] [--emails] [--strict]",
    "  cat app.log | log-redact",
    "",
    "Options:",
    "  -o <file>   Write the redacted text to a file instead of stdout.",
    "  --report    Print per-type redaction counts to stderr.",
    "  --emails    Also redact email addresses (off by default).",
    "  --strict    Exit 1 when any redaction was made.",
    "  --version   Print the version.",
    "  --help      Print this help.",
    "",
    "Exit codes: 0 = done (or clean with --strict), 1 = redactions with --strict, 2 = usage error.",
  ].join("\n");
}

function main(argv: string[]): number {
  const args = argv.slice(2);
  if (args.includes("--version") || args.includes("-v")) {
    console.log(VERSION);
    return 0;
  }
  if (args.includes("--help") || args.includes("-h")) {
    console.log(usage());
    return 0;
  }
  const known = new Set(["--report", "--emails", "--strict"]);
  const positional: string[] = [];
  let outPath: string | null = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-o") {
      const value = args[i + 1];
      if (value === undefined) {
        console.error("log-redact: -o needs a file argument");
        return 2;
      }
      outPath = value;
      i++;
    } else if (a.startsWith("-") && a !== "-") {
      if (!known.has(a)) {
        console.error(`log-redact: unknown option ${a}`);
        console.error(usage());
        return 2;
      }
    } else {
      positional.push(a);
    }
  }
  if (positional.length > 1) {
    console.error(usage());
    return 2;
  }
  let input: string;
  if (positional.length === 1) {
    const file = resolve(positional[0]);
    if (!existsSync(file)) {
      console.error(`log-redact: no such file: ${file}`);
      return 2;
    }
    input = readFileSync(file, "utf8");
  } else {
    input = readFileSync(0, "utf8");
  }
  const result = redact(input, { emails: args.includes("--emails") });
  if (outPath !== null) {
    writeFileSync(resolve(outPath), result.text);
  } else {
    process.stdout.write(result.text);
  }
  if (args.includes("--report")) {
    console.error(`log-redact: ${result.total} redaction${result.total === 1 ? "" : "s"}`);
    for (const f of result.findings) {
      console.error(`  ${f.type}: ${f.count}`);
    }
  }
  if (args.includes("--strict") && result.total > 0) return 1;
  return 0;
}

process.exit(main(process.argv));
