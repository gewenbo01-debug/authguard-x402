import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditJwtConfig,
  auditOauthSessionConfig,
  generateAuthHardenPlan,
  getSampleOauthAudit,
  validateAuthInput,
} from "../src/authEngine.js";
import { routeRequest } from "../src/router.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Engine deterministic checks
const badJwt = auditJwtConfig({
  token: "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.",
  content: 'const JWT_SECRET = "dev-secret"; jwt.decode(tok); jwt.verify(tok, pub, { ignoreExpiration: true });',
});
assert.equal(badJwt.verdict, "BLOCK");
assert.ok(badJwt.findings.some((f) => f.ruleId === "AG-001"));
assert.ok(badJwt.findings.some((f) => f.ruleId === "AG-002"));
assert.ok(badJwt.findings.some((f) => f.ruleId === "AG-004"));

const badOauth = auditOauthSessionConfig({
  content: [
    'const redirect_uri = "https://app.example.com/*";',
    'const code_challenge_method = "plain";',
    "app.use(cors({ origin: true, credentials: true }));",
    'res.cookie("sid", val, { httpOnly: false, secure: false, sameSite: "none" });',
    "if (expectedSig === req.headers['x-sig']) {}",
    'const client_secret = "oauth-hardcoded-secret-1234";',
  ].join("\n"),
});
assert.equal(badOauth.verdict, "BLOCK");
assert.ok(badOauth.findings.some((f) => f.ruleId === "AG-005"));
assert.ok(badOauth.findings.some((f) => f.ruleId === "AG-006"));
assert.ok(badOauth.findings.some((f) => f.ruleId === "AG-007"));
assert.ok(badOauth.findings.some((f) => f.ruleId === "AG-008"));
assert.ok(badOauth.findings.some((f) => f.ruleId === "AG-009"));
assert.ok(badOauth.findings.some((f) => f.ruleId === "AG-010"));

const cleanAuth = getSampleOauthAudit("hardened_auth_baseline");
assert.equal(cleanAuth.verdict, "ALLOW");
assert.equal(cleanAuth.riskScore, 0);

const plan = generateAuthHardenPlan({ content: 'const JWT_SECRET = "secret";' });
assert.ok(plan.patches.hardenedJwtVerifierJs.includes('algorithms: ["RS256", "EdDSA"]'));
assert.ok(plan.patches.hardenedOauthCorsCookieJs.includes("crypto.timingSafeEqual"));

assert.ok(validateAuthInput({ repo: "http://169.254.169.254" }));
assert.equal(validateAuthInput({ repo: "gewenbo01-debug/authguard-x402" }), null);

// 2. ZIP & HMAC & Multi-Chain ERC20 receipt check
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
const tok = signKitToken({ txHash: "0x" + "a".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);
assert.equal(verifyKitToken(tok + "x").valid, false);

const baseReceipt = {
  status: "0x1",
  logs: [
    {
      address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x" + "0".repeat(64),
        "0x" + "0".repeat(24) + "240c74a953fc04fe8cd713c68b53e94d9b449f8c",
      ],
      data: "0x" + (19_000_000).toString(16),
    },
  ],
};
assert.equal(evaluateTransferReceipt({ receipt: baseReceipt, chainKey: "base" }).ok, true);

// 3. HTTP server & x402 / MCP integration checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  for (const p of [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/jwt",
    "/api/sample/oauth",
    "/api/sample/harden-plan",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/badge.svg",
    "/report",
    "/guides/jwt-alg-none-and-algorithm-confusion",
  ]) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `GET ${p} failed`);
    const hr = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(hr.status, 200, `HEAD ${p} failed`);
  }

  for (const p of [
    "/api/auth/audit-jwt",
    "/api/auth/audit-oauth",
    "/api/auth/harden-plan",
    "/api/auth/fixtures",
  ]) {
    const r = await fetch(`${base}${p}`, { method: p.endsWith("fixtures") ? "GET" : "POST" });
    assert.equal(r.status, 402, `${p} expected 402`);
    const hdr = r.headers.get("payment-required");
    assert.ok(hdr && hdr.length <= 8192, `${p} PAYMENT-REQUIRED header missing or > 8KB (${hdr?.length})`);
  }

  const mcpRes = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }).then((r) => r.json());
  assert.equal(mcpRes.result.tools.length, 4);
  for (const t of mcpRes.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.equal(t.inputSchema.additionalProperties, false);
  }
} finally {
  server.close();
}

// 4. CLI stdio & sample smoke check
const cliRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--audit", "--sample"], { encoding: "utf8" });
assert.equal(cliRes.status, 0);
assert.ok(JSON.parse(cliRes.stdout).verdict === "BLOCK");

const stdioRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--stdio"], {
  input: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }) + "\n",
  encoding: "utf8",
});
assert.equal(stdioRes.status, 0);
assert.equal(JSON.parse(stdioRes.stdout.trim()).result.tools.length, 4);

console.log("AuthGuard x402 verification passed (all checks OK).");
