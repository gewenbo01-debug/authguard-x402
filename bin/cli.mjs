#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import {
  auditJwtConfig,
  auditOauthSessionConfig,
  generateAuthFixtures,
  generateAuthHardenPlan,
  getSampleHardenPlan,
  getSampleJwtAudit,
  getSampleOauthAudit,
} from "../src/authEngine.js";
import { handleMcpRequest } from "../src/mcp.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  const scenario = getArg("--scenario", "jwt_alg_none_weak_secret");
  if (args.includes("--sample") || !target) {
    const out =
      scenario.includes("oauth") || scenario.includes("cors")
        ? getSampleOauthAudit(scenario)
        : getSampleJwtAudit(scenario);
    console.log(JSON.stringify(out, null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditOauthSessionConfig({ content: text, filename: target });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  if (!fs.existsSync(dir)) {
    console.error(JSON.stringify({ ok: false, error: `Directory not found: ${dir}` }));
    process.exit(1);
  }
  const results = [];
  for (const name of fs.readdirSync(dir)) {
    if (!/(?:auth|jwt|oauth|session|cors|webhook|nextauth|middleware)\.(?:ts|tsx|js|mjs|cjs|py|json)$/i.test(name)) {
      continue;
    }
    const full = path.join(dir, name);
    if (!fs.statSync(full).isFile()) continue;
    results.push(auditOauthSessionConfig({ content: fs.readFileSync(full, "utf8"), filename: full }));
  }
  console.log(JSON.stringify({ ok: true, dir, scanned: results.length, results }, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 1;
} else if (args.includes("--harden")) {
  const target = getArg("--harden");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleHardenPlan("jwt_alg_none_weak_secret"), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(generateAuthHardenPlan({ content: text, filename: target }), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateAuthFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`AuthGuard x402 CLI (https://authguard.psyverse.fun)
Usage:
  authguard-x402 --stdio
  authguard-x402 --audit <auth.ts|jwt>
  authguard-x402 --audit --sample [--scenario jwt_alg_none_weak_secret]
  authguard-x402 --scan-dir ./src
  authguard-x402 --harden <auth.ts>
  authguard-x402 --fixtures [all|jwt_alg_none_weak_secret|...]`);
}
