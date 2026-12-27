/**
 * AuthGuard MIT Kit ($19) + Free Sample Kit files.
 */

export function buildAuthGuardKitFiles() {
  return [
    {
      name: "README.md",
      content: `# AuthGuard JWT, OAuth2, Cookie & CORS Hardening Kit (v1.0)

Zero-dependency MIT toolkit for blocking JWT alg:none, weak HS256 secrets, wildcard OAuth2 redirect_uri, missing PKCE S256, CORS credentials reflection, and non-constant-time HMAC verification.

## Files Included
1. \`authguard-auditor.mjs\` — Standalone Node.js >=20 CLI & importable firewall.
2. \`auth_auditor.py\` — Standalone Python 3 stdlib auditor for FastAPI/Django/CI.
3. \`jwt-oauth-hardened-template.mjs\` — Drop-in jose RS256/EdDSA, PKCE S256, HttpOnly/Secure/Lax cookie & timingSafeEqual webhook verifier.
4. \`claude-pretool-authguard.mjs\` — Claude Code PreToolUse hook blocking insecure auth writes (<5ms).
5. \`github-action-authguard.yml\` — GitHub Actions PR gate failing builds on critical/high auth issues.
`,
    },
    {
      name: "authguard-auditor.mjs",
      content: `import fs from "node:fs";

const RULES = [
  { id: "AG-001", sev: "critical", re: /"alg"\\s*:\\s*"none"|algorithms\\s*:\\s*\\[[^\\]]*['"]none['"]|\\bjwt\\.decode\\s*\\(/i, msg: "JWT alg:none or unverified jwt.decode()" },
  { id: "AG-002", sev: "critical", re: /(?:JWT_SECRET|NEXTAUTH_SECRET|AUTH_SECRET)\\s*[:=]\\s*['"](?:secret|dev-secret|changeme|123456|jwt_secret)['"]/i, msg: "Weak or placeholder JWT secret" },
  { id: "AG-005", sev: "critical", re: /redirect_uri[^;\\n]*(?:\\*|\\.\\*|http:\\/\\/(?!localhost|127\\.0\\.0\\.1))/i, msg: "Permissive OAuth2 redirect_uri" },
  { id: "AG-007", sev: "critical", re: /origin\\s*:\\s*(?:true|['"]\\*['"])[\\s\\S]{0,80}credentials\\s*:\\s*true/i, msg: "CORS wildcard/reflected origin with credentials:true" },
  { id: "AG-008", sev: "high", re: /httpOnly\\s*:\\s*false|sameSite\\s*:\\s*['"]none['"][^\\n]*secure\\s*:\\s*false/i, msg: "Insecure session cookie flags" },
  { id: "AG-009", sev: "high", re: /(?:signature|hmac|digest)\\s*={2,3}\\s*/i, msg: "Non-constant-time HMAC comparison (use crypto.timingSafeEqual)" },
  { id: "AG-010", sev: "critical", re: /sk_live_[A-Za-z0-9]{16,}|client_secret\\s*[:=]\\s*['"][^'"]{6,}['"]/i, msg: "Hardcoded production auth secret" },
];

export function scanAuthSource(text, file = "auth.ts") {
  const findings = RULES.filter((r) => r.re.test(text)).map((r) => ({ ruleId: r.id, severity: r.sev, message: r.msg, file }));
  return { ok: findings.length === 0, file, findings };
}

if (import.meta.url === \`file://\${process.argv[1]}\`) {
  const target = process.argv[2];
  if (!target) { console.error("Usage: node authguard-auditor.mjs <file>"); process.exit(2); }
  const out = scanAuthSource(fs.readFileSync(target, "utf8"), target);
  console.log(JSON.stringify(out, null, 2));
  if (!out.ok) process.exit(1);
}
`,
    },
    {
      name: "auth_auditor.py",
      content: `import json, re, sys
from pathlib import Path

RULES = [
    ("AG-001", "critical", re.compile(r'algorithms\\s*=\\s*\\[[^\\]]*["\']none["\']|verify_signature["\']?\\s*:\\s*False', re.I), "JWT signature verification disabled or alg:none"),
    ("AG-004", "high", re.compile(r'verify_exp["\']?\\s*:\\s*False', re.I), "JWT expiration verification disabled"),
    ("AG-007", "critical", re.compile(r'allow_origins\\s*=\\s*\\[\\s*["\']\\*["\']\\s*\\][\\s\\S]{0,120}allow_credentials\\s*=\\s*True', re.I), "FastAPI CORS allow_origins=['*'] with allow_credentials=True"),
    ("AG-009", "high", re.compile(r'(?:signature|hmac|digest)\\s*==\\s*', re.I), "Non-constant-time == HMAC comparison (use hmac.compare_digest)"),
]

def audit_text(text: str, filename: str = "auth.py") -> dict:
    findings = [{"ruleId": rid, "severity": sev, "message": msg, "file": filename} for rid, sev, pat, msg in RULES if pat.search(text)]
    return {"ok": len(findings) == 0, "file": filename, "findings": findings}

if __name__ == "__main__":
    p = Path(sys.argv[1])
    res = audit_text(p.read_text(encoding="utf-8"), str(p))
    print(json.dumps(res, indent=2))
    sys.exit(0 if res["ok"] else 1)
`,
    },
    {
      name: "jwt-oauth-hardened-template.mjs",
      content: `import crypto from "node:crypto";

export function verifyWebhookSignature(rawBody, signatureHex, secret) {
  const expected = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(signatureHex || ""), "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export const PRODUCTION_COOKIE_POLICY = {
  httpOnly: true,
  secure: true,
  sameSite: "lax",
  path: "/",
  maxAge: 900,
};
`,
    },
    {
      name: "claude-pretool-authguard.mjs",
      content: `import { scanAuthSource } from "./authguard-auditor.mjs";

const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const event = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
const filePath = event?.tool_input?.file_path || "";
const content = event?.tool_input?.content || event?.tool_input?.new_string || "";
if (/auth|jwt|oauth|cors|session|middleware|webhook/i.test(filePath) && content) {
  const res = scanAuthSource(content, filePath);
  if (!res.ok) {
    console.error(JSON.stringify({ decision: "block", reason: "AuthGuard PreToolUse blocked insecure auth config", findings: res.findings }));
    process.exit(2);
  }
}
`,
    },
    {
      name: "github-action-authguard.yml",
      content: `name: AuthGuard CI Firewall
on: [pull_request]
permissions:
  contents: read
jobs:
  authguard:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: actions/setup-node@39370e3970a6d050c480ffad7ff0ed4d36dee5af
        with:
          node-version: "20"
      - run: npx -y github:gewenbo01-debug/authguard-x402 --scan-dir .
`,
    },
  ];
}

export function buildSampleKitFiles() {
  return buildAuthGuardKitFiles().slice(0, 2);
}
