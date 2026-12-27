/**
 * AuthGuard x402 — Deterministic JWT, OAuth2/OIDC, Cookie/Session & CORS Auth Policy Firewall.
 * Zero external dependencies, sub-5ms stateless evaluation.
 */

const WEAK_SECRET_LITERALS = new Set([
  "secret",
  "mysecret",
  "dev-secret",
  "dev_secret",
  "changeme",
  "password",
  "123456",
  "12345678",
  "jwt_secret",
  "jwt-secret",
  "supersecret",
  "test",
  "testing",
  "default",
  "keyboard cat",
  "shhhhh",
]);

const PRIVATE_HOST_RE =
  /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|::1|fc00:|fe80:)/i;

function makeFinding(ruleId, severity, title, detail, remediation, line = null) {
  return { ruleId, severity, title, detail, remediation, line };
}

function findLineNumber(text, pattern) {
  if (!text) return null;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (pattern.test(lines[i])) return i + 1;
  }
  return null;
}

function scoreFindings(findings) {
  let score = 0;
  for (const f of findings) {
    if (f.severity === "critical") score += 45;
    else if (f.severity === "high") score += 25;
    else if (f.severity === "medium") score += 12;
    else score += 5;
  }
  return Math.min(100, score);
}

function verdictFromFindings(findings) {
  if (findings.some((f) => f.severity === "critical" || f.severity === "high")) return "BLOCK";
  if (findings.some((f) => f.severity === "medium")) return "ASK_HUMAN";
  return "ALLOW";
}

export function validateAuthInput(body = {}) {
  if (!body || typeof body !== "object") return "Invalid JSON payload";
  const rawContent = body.content || body.config || body.code || body.token || body.jwt || "";
  if (rawContent && typeof rawContent !== "string") return "Input content must be a string";
  if (rawContent.length > 131072) return "Input exceeds 128KB maximum size";
  if (body.repo !== undefined) {
    if (typeof body.repo !== "string") return "repo must be a string";
    const r = body.repo.trim();
    if (!r) return "repo cannot be empty";
    if (/^https?:\/\//i.test(r)) {
      let u;
      try {
        u = new URL(r);
      } catch {
        return "Invalid GitHub repo URL";
      }
      if (u.hostname !== "github.com" || PRIVATE_HOST_RE.test(u.hostname)) {
        return "Only public github.com owner/repo URLs are allowed (SSRF protection)";
      }
    } else if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(r)) {
      return "repo must be 'owner/repo' or https://github.com/owner/repo";
    }
  }
  return null;
}

export function decodeJwtToken(token) {
  if (!token || typeof token !== "string") return null;
  const trimmed = token.trim();
  const match = trimmed.match(/eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{2,}(?:\.[A-Za-z0-9_-]*)?/);
  if (!match) return null;
  const parts = match[0].split(".");
  if (parts.length < 2) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return { raw: match[0], header, payload, hasSignature: Boolean(parts[2] && parts[2].length > 0) };
  } catch {
    return null;
  }
}

export function auditJwtConfig({ content = "", token = "", filename = "auth.ts" } = {}) {
  const text = [token, content].filter(Boolean).join("\n");
  const findings = [];
  const decoded = decodeJwtToken(text);

  if (decoded) {
    const alg = String(decoded.header?.alg || "");
    if (alg.toLowerCase() === "none" || !decoded.hasSignature) {
      findings.push(
        makeFinding(
          "AG-001",
          "critical",
          "JWT uses alg:none or lacks cryptographic signature",
          `Decoded JWT header alg="${alg || "missing"}", hasSignature=${decoded.hasSignature}. Attackers can forge arbitrary claims.`,
          "Reject alg:none and pin an explicit asymmetric allowlist such as algorithms: ['RS256'] or ['EdDSA']."
        )
      );
    }
    const kid = decoded.header?.kid;
    if (typeof kid === "string" && (/\.\.[\\/]/.test(kid) || /['";]|union\s+select/i.test(kid) || kid.includes("/dev/null"))) {
      findings.push(
        makeFinding(
          "AG-003",
          "high",
          "JWT kid header contains path traversal or SQL injection payload",
          `Header kid="${kid}" attempts filesystem traversal or SQL key lookup injection.`,
          "Restrict kid to an allowlisted UUID/alphanumeric regex ^[a-zA-Z0-9_-]{8,64}$ and lookup via static JWKS map."
        )
      );
    }
    for (const urlKey of ["jku", "x5u"]) {
      const val = decoded.header?.[urlKey];
      if (typeof val === "string") {
        findings.push(
          makeFinding(
            "AG-003",
            "critical",
            `JWT header embeds remote key URL (${urlKey})`,
            `Embedded ${urlKey}="${val}" can trigger SSRF or attacker-controlled JWKS key substitution.`,
            "Strip and reject jku/x5u headers; load JWKS strictly from a pinned server-side HTTPS endpoint."
          )
        );
      }
    }
    if (decoded.payload && typeof decoded.payload === "object") {
      if (decoded.payload.exp === undefined) {
        findings.push(
          makeFinding(
            "AG-004",
            "high",
            "JWT payload omits exp expiration claim",
            "Token has no exp timestamp and remains valid forever if leaked.",
            "Always set short-lived exp (<= 15m for access tokens) and enforce clock-skewed expiration checks."
          )
        );
      }
      if (decoded.payload.aud === undefined && decoded.payload.iss === undefined) {
        findings.push(
          makeFinding(
            "AG-004",
            "medium",
            "JWT payload omits both iss and aud claims",
            "Missing issuer/audience bindings allow cross-service token replay.",
            "Include and strictly verify iss and aud claims on every protected API."
          )
        );
      }
    }
  }

  if (/algorithms\s*:\s*\[[^\]]*['"]none['"]/i.test(text) || /["']alg["']\s*:\s*["']none["']/i.test(text)) {
    if (!findings.some((f) => f.ruleId === "AG-001")) {
      findings.push(
        makeFinding(
          "AG-001",
          "critical",
          "JWT configuration allows alg:none unsigned tokens",
          "Code or JSON permits 'none' in JWT algorithm configuration.",
          "Enforce algorithms: ['RS256'] or ['EdDSA'] and forbid 'none'.",
          findLineNumber(text, /none/i)
        )
      );
    }
  }

  if (/\bjwt\.decode\s*\(/i.test(text) && !/\bjwt\.verify\s*\(/i.test(text) && !/\bjose\.jwtVerify\s*\(/i.test(text)) {
    findings.push(
      makeFinding(
        "AG-001",
        "critical",
        "Authorization uses jwt.decode() without signature verification",
        "jwt.decode() parses unverified attacker JSON claims without checking cryptographic signatures.",
        "Replace jwt.decode() with jwt.verify(token, key, { algorithms: ['RS256'], issuer, audience }).",
        findLineNumber(text, /\bjwt\.decode\s*\(/i)
      )
    );
  }

  const secretMatches = [
    ...text.matchAll(/(?:JWT_SECRET|NEXTAUTH_SECRET|AUTH_SECRET|jwt\.sign\([^,]+,|secret\s*[:=])\s*['"]([^'"]{1,80})['"]/gi),
  ];
  for (const m of secretMatches) {
    const val = (m[1] || "").trim();
    if (!val || val.startsWith("process.env")) continue;
    if (WEAK_SECRET_LITERALS.has(val.toLowerCase()) || val.length < 32) {
      findings.push(
        makeFinding(
          "AG-002",
          "critical",
          "Hardcoded or weak JWT signing secret (< 32 chars)",
          `Found literal JWT secret of length ${val.length} in source/config.`,
          "Load a >= 256-bit random secret from environment/KMS or migrate to asymmetric RS256/EdDSA keys.",
          findLineNumber(text, new RegExp(val.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")))
        )
      );
      break;
    }
  }

  if (/ignoreExpiration\s*:\s*true|verify_exp\s*[:=]\s*False/i.test(text)) {
    findings.push(
      makeFinding(
        "AG-004",
        "high",
        "JWT verification disables expiration check (ignoreExpiration: true)",
        "Expired or stolen tokens remain accepted indefinitely.",
        "Remove ignoreExpiration: true and require exp <= 15m with refresh rotation.",
        findLineNumber(text, /ignoreExpiration|verify_exp/i)
      )
    );
  }

  if (/\bjwt\.verify\s*\(/i.test(text) && !/algorithms\s*:\s*\[/i.test(text)) {
    findings.push(
      makeFinding(
        "AG-004",
        "high",
        "jwt.verify() called without explicit algorithms allowlist",
        "Omitting algorithms: ['RS256'] exposes handlers to RS256-to-HS256 public key confusion.",
        "Pass explicit { algorithms: ['RS256'], issuer, audience } options to jwt.verify().",
        findLineNumber(text, /\bjwt\.verify\s*\(/i)
      )
    );
  }

  const ttlMatch = text.match(/expiresIn\s*:\s*['"]?(\d+)\s*d['"]?/i);
  if (ttlMatch && Number(ttlMatch[1]) > 30) {
    findings.push(
      makeFinding(
        "AG-011",
        "medium",
        `Excessive JWT lifetime (${ttlMatch[1]} days)`,
        "Long-lived JWT access tokens prevent timely session revocation after compromise.",
        "Cap access tokens at 15m and use rotating HttpOnly refresh tokens.",
        findLineNumber(text, /expiresIn/i)
      )
    );
  }

  if (/allowDangerousEmailAccountLinking\s*:\s*true|debug\s*:\s*true/i.test(text)) {
    findings.push(
      makeFinding(
        "AG-012",
        "medium",
        "Auth config enables dangerous account linking or debug logging",
        "allowDangerousEmailAccountLinking or debug:true can leak tokens or permit OAuth email takeover.",
        "Disable allowDangerousEmailAccountLinking and set debug: false in production.",
        findLineNumber(text, /allowDangerousEmailAccountLinking|debug\s*:\s*true/i)
      )
    );
  }

  const riskScore = scoreFindings(findings);
  return {
    ok: true,
    filename,
    engine: "authguard-jwt-v1",
    verdict: verdictFromFindings(findings),
    riskScore,
    findingsCount: findings.length,
    decodedJwt: decoded ? { header: decoded.header, payload: decoded.payload, hasSignature: decoded.hasSignature } : null,
    findings,
  };
}

export function auditOauthSessionConfig({ content = "", filename = "oauth-cors.ts" } = {}) {
  const text = String(content || "");
  const findings = [];

  if (/redirect_uri[^;\n]*(?:\*|\.\*|startsWith\s*\(|includes\s*\(|http:\/\/(?!localhost|127\.0\.0\.1))/i.test(text)) {
    findings.push(
      makeFinding(
        "AG-005",
        "critical",
        "OAuth2 redirect_uri uses wildcard, prefix match, or insecure http://",
        "Permissive redirect_uri matching allows authorization code interception via open redirects.",
        "Validate redirect_uri against an exact Set of pre-registered https:// callback URLs.",
        findLineNumber(text, /redirect_uri/i)
      )
    );
  }

  const mentionsOauth = /oauth|authorize|authorization_code|openid|oidc|redirect_uri/i.test(text);
  if (mentionsOauth) {
    if (/code_challenge_method\s*[:=]\s*['"]plain['"]/i.test(text) || (!/code_challenge|pkce/i.test(text) && /authorize|authorization_code/i.test(text))) {
      findings.push(
        makeFinding(
          "AG-006",
          "high",
          "OAuth2 flow missing PKCE S256 or downgraded to plain",
          "Authorization code flow without code_challenge_method=S256 is vulnerable to code interception.",
          "Enforce PKCE with code_challenge_method: 'S256' and verify code_verifier at token exchange.",
          findLineNumber(text, /code_challenge|authorize|authorization_code/i)
        )
      );
    }
    if (!/\bstate\b/i.test(text)) {
      findings.push(
        makeFinding(
          "AG-006",
          "high",
          "OAuth2 flow missing state CSRF protection parameter",
          "Absent state parameter permits login CSRF and session fixation attacks.",
          "Generate a cryptographic random state stored in an HttpOnly cookie and compare timing-safely on callback.",
          findLineNumber(text, /oauth|authorize|redirect_uri/i)
        )
      );
    }
  }

  const hasWildcardOrReflectedOrigin =
    /Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]?\*['"]?/i.test(text) ||
    /\borigin\s*:\s*(?:true|['"]\*['"]|req\.headers\.origin)/i.test(text);
  const hasCredentialsTrue =
    /Access-Control-Allow-Credentials['"]?\s*[:=,]\s*['"]?true['"]?/i.test(text) || /\bcredentials\s*:\s*true\b/i.test(text);
  if (hasWildcardOrReflectedOrigin && hasCredentialsTrue) {
    findings.push(
      makeFinding(
        "AG-007",
        "critical",
        "CORS reflects/wildcards Origin alongside credentials: true",
        "Combining wildcard or reflected Origin with credentials: true lets any attacker site make authenticated cross-origin requests.",
        "Replace origin:true/* with an explicit exact-match allowlist of trusted HTTPS origins.",
        findLineNumber(text, /origin|Allow-Origin/i)
      )
    );
  }

  if (/httpOnly\s*:\s*false/i.test(text) || (/Set-Cookie/i.test(text) && !/HttpOnly/i.test(text))) {
    findings.push(
      makeFinding(
        "AG-008",
        "high",
        "Session cookie missing HttpOnly flag",
        "Cookies without HttpOnly can be read directly via document.cookie in any XSS scenario.",
        "Set httpOnly: true on all session, CSRF, and refresh token cookies.",
        findLineNumber(text, /httpOnly|Set-Cookie/i)
      )
    );
  }

  if (/sameSite\s*:\s*['"]none['"]/i.test(text) && (/secure\s*:\s*false/i.test(text) || !/secure\s*:\s*true/i.test(text))) {
    findings.push(
      makeFinding(
        "AG-008",
        "high",
        "Cookie uses SameSite=None without Secure: true",
        "Browsers reject insecure SameSite=None cookies or expose them on plaintext links.",
        "Prefer sameSite: 'lax' (or 'strict') with secure: true and httpOnly: true.",
        findLineNumber(text, /sameSite/i)
      )
    );
  } else if (/secure\s*:\s*false/i.test(text) && /cookie|session/i.test(text)) {
    findings.push(
      makeFinding(
        "AG-008",
        "high",
        "Session cookie explicitly sets secure: false",
        "Session tokens can be transmitted over plaintext HTTP connections.",
        "Set secure: process.env.NODE_ENV === 'production' (true in prod HTTPS).",
        findLineNumber(text, /secure\s*:\s*false/i)
      )
    );
  }

  if (/(?:signature|hmac|digest|sig|expectedSig)\s*={2,3}\s*|(?:===|==)\s*(?:signature|hmac|digest|sig|expectedSig)/i.test(text)) {
    if (!/timingSafeEqual|compare_digest/i.test(text)) {
      findings.push(
        makeFinding(
          "AG-009",
          "high",
          "Webhook/HMAC signature compared with non-constant-time === / ==",
          "Standard equality short-circuits on first mismatch byte, creating a timing side channel.",
          "Check equal byte lengths and compare via crypto.timingSafeEqual (Node) or hmac.compare_digest (Python).",
          findLineNumber(text, /signature|hmac|digest|sig/i)
        )
      );
    }
  }

  if (/(?:client_secret|NEXTAUTH_SECRET|CLERK_SECRET_KEY|SUPABASE_SERVICE_ROLE_KEY)\s*[:=]\s*['"][^'"]{6,}['"]/i.test(text) || /sk_live_[A-Za-z0-9]{16,}/.test(text)) {
    findings.push(
      makeFinding(
        "AG-010",
        "critical",
        "Hardcoded OAuth client_secret or production auth key in source",
        "Embedded auth provider secrets in code can be leaked via repo clones or client bundles.",
        "Rotate the secret immediately and load it exclusively from runtime environment variables or KMS.",
        findLineNumber(text, /client_secret|NEXTAUTH_SECRET|CLERK_SECRET_KEY|SUPABASE_SERVICE_ROLE_KEY|sk_live_/i)
      )
    );
  }

  if (/allowDangerousEmailAccountLinking\s*:\s*true|debug\s*:\s*true/i.test(text)) {
    findings.push(
      makeFinding(
        "AG-012",
        "medium",
        "NextAuth / OAuth config enables dangerous account linking or debug mode",
        "Unverified email account linking can lead to cross-provider account takeover.",
        "Remove allowDangerousEmailAccountLinking: true and disable debug logging.",
        findLineNumber(text, /allowDangerousEmailAccountLinking|debug\s*:\s*true/i)
      )
    );
  }

  // Merge JWT checks if auth code mixes JWT + OAuth/CORS
  const jwtAudit = auditJwtConfig({ content: text, filename });
  for (const f of jwtAudit.findings) {
    if (!findings.some((existing) => existing.ruleId === f.ruleId && existing.title === f.title)) {
      findings.push(f);
    }
  }

  const riskScore = scoreFindings(findings);
  return {
    ok: true,
    filename,
    engine: "authguard-oauth-session-v1",
    verdict: verdictFromFindings(findings),
    riskScore,
    findingsCount: findings.length,
    findings,
  };
}

export function generateAuthHardenPlan({ content = "", token = "", filename = "auth.ts" } = {}) {
  const preAudit = auditOauthSessionConfig({ content: [token, content].filter(Boolean).join("\n"), filename });
  return {
    ok: true,
    filename,
    preAudit: {
      verdict: preAudit.verdict,
      riskScore: preAudit.riskScore,
      findingsCount: preAudit.findingsCount,
      ruleIds: preAudit.findings.map((f) => f.ruleId),
    },
    patches: {
      hardenedJwtVerifierJs: [
        'import { jwtVerify, createRemoteJWKSet } from "jose";',
        "",
        "const JWKS = createRemoteJWKSet(new URL(process.env.OIDC_JWKS_URL));",
        "",
        "export async function verifyAccessToken(token) {",
        "  const { payload } = await jwtVerify(token, JWKS, {",
        '    algorithms: ["RS256", "EdDSA"],',
        "    issuer: process.env.OIDC_ISSUER,",
        "    audience: process.env.OIDC_AUDIENCE,",
        "    clockTolerance: 5,",
        "  });",
        "  return payload;",
        "}",
      ].join("\n"),
      hardenedOauthCorsCookieJs: [
        'import crypto from "node:crypto";',
        "",
        'const ALLOWED_REDIRECTS = new Set(["https://app.example.com/api/auth/callback"]);',
        'const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);',
        "",
        "export function buildPkceChallenge() {",
        '  const verifier = crypto.randomBytes(32).toString("base64url");',
        '  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");',
        '  const state = crypto.randomBytes(24).toString("base64url");',
        '  return { verifier, challenge, method: "S256", state };',
        "}",
        "",
        "export const HARDENED_COOKIE_OPTS = {",
        "  httpOnly: true,",
        "  secure: true,",
        '  sameSite: "lax",',
        '  path: "/",',
        "  maxAge: 60 * 15,",
        "};",
        "",
        "export function verifyWebhookHmac(rawBody, receivedHex, secret) {",
        '  const expected = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");',
        '  const a = Buffer.from(expected, "utf8");',
        '  const b = Buffer.from(String(receivedHex || ""), "utf8");',
        "  return a.length === b.length && crypto.timingSafeEqual(a, b);",
        "}",
      ].join("\n"),
    },
  };
}

const SAMPLE_INPUTS = {
  jwt_alg_none_weak_secret: {
    filename: "jwt-middleware.ts",
    token:
      "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJzdXBlcmFkbWluIn0.",
    content: [
      'const JWT_SECRET = "dev-secret";',
      "export function authMiddleware(req) {",
      "  const user = jwt.decode(req.headers.authorization);",
      "  return jwt.verify(token, pubKey, { ignoreExpiration: true });",
      "}",
    ].join("\n"),
  },
  oauth_pkce_open_redirect: {
    filename: "oauth-config.ts",
    content: [
      "export const oauthConfig = {",
      '  client_secret: "supersecret-oauth-1234",',
      '  redirect_uri: "https://app.example.com/*",',
      '  code_challenge_method: "plain",',
      '  grant_type: "authorization_code",',
      "};",
    ].join("\n"),
  },
  cors_cookie_webhook_leaks: {
    filename: "cors-webhook.ts",
    content: [
      "app.use(cors({ origin: true, credentials: true }));",
      'res.cookie("sid", token, { httpOnly: false, secure: false, sameSite: "none" });',
      "if (expectedSig === req.headers['x-signature']) { processWebhook(); }",
    ].join("\n"),
  },
  long_ttl_dangerous_linking: {
    filename: "nextauth.config.ts",
    content: [
      "export const authOptions = {",
      '  session: { maxAge: 365 * 86400 },',
      '  jwt: { expiresIn: "365d" },',
      "  allowDangerousEmailAccountLinking: true,",
      "  debug: true,",
      "};",
    ].join("\n"),
  },
  hardened_auth_baseline: {
    filename: "auth-hardened.ts",
    content: [
      'import { jwtVerify } from "jose";',
      'import crypto from "node:crypto";',
      'const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);',
      'const cookie = { httpOnly: true, secure: true, sameSite: "lax", maxAge: 900 };',
      "export async function verify(token, key) {",
      '  return jwtVerify(token, key, { algorithms: ["RS256"], issuer: "https://auth.example.com", audience: "api" });',
      "}",
      "export function verifySig(a, b) {",
      "  return a.length === b.length && crypto.timingSafeEqual(a, b);",
      "}",
    ].join("\n"),
  },
};

export function getSampleJwtAudit(scenario = "jwt_alg_none_weak_secret") {
  const s = SAMPLE_INPUTS[scenario] || SAMPLE_INPUTS.jwt_alg_none_weak_secret;
  return { scenario, ...auditJwtConfig(s) };
}

export function getSampleOauthAudit(scenario = "oauth_pkce_open_redirect") {
  const s = SAMPLE_INPUTS[scenario] || SAMPLE_INPUTS.oauth_pkce_open_redirect;
  return { scenario, ...auditOauthSessionConfig(s) };
}

export function getSampleHardenPlan(scenario = "jwt_alg_none_weak_secret") {
  const s = SAMPLE_INPUTS[scenario] || SAMPLE_INPUTS.jwt_alg_none_weak_secret;
  return { scenario, ...generateAuthHardenPlan(s) };
}

export function generateAuthFixtures({ scenario = "all" } = {}) {
  if (scenario && scenario !== "all" && SAMPLE_INPUTS[scenario]) {
    const s = SAMPLE_INPUTS[scenario];
    return {
      ok: true,
      scenario,
      fixturesCount: 1,
      fixtures: [{ scenario, ...s, expected: auditOauthSessionConfig(s).verdict }],
    };
  }
  const fixtures = Object.entries(SAMPLE_INPUTS).map(([k, v]) => ({
    scenario: k,
    filename: v.filename,
    token: v.token || null,
    content: v.content,
    expectedVerdict: auditOauthSessionConfig(v).verdict,
  }));
  return { ok: true, scenario: "all", fixturesCount: fixtures.length, fixtures };
}

export async function auditPublicGithubRepo(repoInput) {
  const err = validateAuthInput({ repo: repoInput });
  if (err) throw new Error(err);
  const clean = repoInput.trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/, "").replace(/\/+$/, "");
  const [owner, repo] = clean.split("/");
  if (!owner || !repo) throw new Error("Invalid GitHub repository format");

  const treeRes = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/trees/HEAD?recursive=1`, {
    headers: { "User-Agent": "AuthGuard-x402/1.0" },
  });
  if (!treeRes.ok) {
    throw new Error(`GitHub repo lookup failed (HTTP ${treeRes.status})`);
  }
  const treeJson = await treeRes.json();
  const candidates = (treeJson.tree || [])
    .filter(
      (n) =>
        n.type === "blob" &&
        /(?:auth|jwt|oauth|session|cors|webhook|nextauth|middleware)\.(?:ts|tsx|js|mjs|cjs|py|json)$/i.test(n.path)
    )
    .slice(0, 5);

  const fileReports = [];
  for (const item of candidates) {
    const rawRes = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/HEAD/${item.path}`, {
      headers: { "User-Agent": "AuthGuard-x402/1.0" },
    });
    if (!rawRes.ok) continue;
    const text = (await rawRes.text()).slice(0, 65536);
    fileReports.push(auditOauthSessionConfig({ content: text, filename: item.path }));
  }

  const allFindings = fileReports.flatMap((r) => r.findings.map((f) => ({ ...f, filename: r.filename })));
  return {
    ok: true,
    repo: `${owner}/${repo}`,
    scannedFiles: fileReports.map((r) => r.filename),
    verdict: verdictFromFindings(allFindings),
    riskScore: scoreFindings(allFindings),
    findingsCount: allFindings.length,
    findings: allFindings,
  };
}
