export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/authguard-x402";
export const SERVICE_NAME = "AuthGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://authguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/authguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/authguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/authguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "authguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditJwtUsd: 0.002,
  auditJwtAtomic: "2000",
  auditOauthUsd: 0.002,
  auditOauthAtomic: "2000",
  hardenPlanUsd: 0.003,
  hardenPlanAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "jwt", scenario: "jwt_alg_none_weak_secret", label: "JWT alg:none + Weak HS256 Secret & Missing exp (BLOCK)" },
  { mode: "oauth", scenario: "oauth_pkce_open_redirect", label: "OAuth2 Wildcard redirect_uri + Missing PKCE/state (BLOCK)" },
  { mode: "oauth", scenario: "cors_cookie_webhook_leaks", label: "CORS Credentials Wildcard + Non-HttpOnly Cookie + === HMAC (BLOCK)" },
  { mode: "jwt", scenario: "long_ttl_dangerous_linking", label: "365d Session TTL + Dangerous OAuth Account Linking (ASK_HUMAN)" },
  { mode: "jwt", scenario: "hardened_auth_baseline", label: "Hardened RS256 Allowlist + PKCE S256 + Secure Cookie (ALLOW)" },
  { mode: "harden", scenario: "jwt_alg_none_weak_secret", label: "Generate Hardened JWT/OAuth2/CORS Remediation Patch" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 Auth & Session Security Chaos Fixtures" },
];

export const AUTHGUARD_GUIDES = [
  {
    slug: "jwt-alg-none-and-algorithm-confusion",
    title: "Stop JWT alg:none Bypass, Weak HS256 Secrets & RS256 Key Confusion Before Deploy",
    description:
      "Deterministic sub-5ms JWT verifier audit catching alg:none tokens, jwt.decode() without verify(), weak HMAC secrets, and kid SSRF/path traversal.",
    summary:
      "AI-generated auth middleware routinely calls jwt.decode() instead of jwt.verify() or omits the algorithms allowlist, letting attackers forge admin claims with alg:none or RS256-to-HS256 public key confusion.",
    competitor: "Manual JWT.io inspection or runtime auth failures",
    competitorRule:
      "JWT.io decodes payloads visually without flagging missing algorithms allowlists, weak signing secrets, or unvalidated kid/jku headers in your backend middleware.",
    pitfalls: [
      "Accepting tokens without enforcing algorithms: ['RS256'] or ['EdDSA'] enables alg:none and RS256-to-HS256 forgery.",
      "Using jwt.decode(token) for authorization trusts attacker-controlled JSON claims without verifying cryptographic signatures.",
      "Hardcoding short HS256 secrets like 'dev-secret' or 'changeme' lets offline crackers recover the signing key in seconds.",
    ],
    rows: [
      ["Audit Latency", "< 5ms deterministic rule check", "Manual review or live pentest window"],
      ["Pricing Model", "$0.002 Base USDC per API call or $19 kit", "$300+/mo enterprise AppSec SaaS"],
      ["Offline CLI / CI", "Zero-dependency Node/Python + PreToolUse hook", "Vendor cloud portal & API tokens required"],
    ],
    faqs: [
      {
        q: "How does JWT alg:none bypass work?",
        a: "When a backend JWT library does not enforce an explicit algorithms allowlist, an attacker sets header alg to none and strips the signature, causing naive verifiers to accept forged user or admin claims.",
      },
      {
        q: "Why is calling jwt.decode() dangerous in middleware?",
        a: "jwt.decode() only base64-decodes the payload without verifying the signature, expiration (exp), issuer (iss), or audience (aud).",
      },
      {
        q: "What is RS256 to HS256 algorithm confusion?",
        a: "If a verifier inspects the token header alg instead of pinning algorithms: ['RS256'], an attacker can sign an HS256 token using the server's public RSA key as the HMAC secret.",
      },
      {
        q: "How does AuthGuard x402 protect JWT kid and jku headers?",
        a: "AuthGuard flags path traversal (../), SQL metacharacters in kid, and untrusted or private-IP jku/x5u URLs before verification code reaches production.",
      },
      {
        q: "Can AuthGuard x402 run offline in CI and Claude Code?",
        a: "Yes. Run npx -y github:gewenbo01-debug/authguard-x402 --scan-dir . or install the $19 MIT kit for zero-network Node/Python hooks.",
      },
    ],
  },
  {
    slug: "oauth2-pkce-and-open-redirect-uri",
    title: "Block OAuth2 Open redirect_uri Wildcards, Missing PKCE S256 & State CSRF Leaks",
    description:
      "Pre-deploy OAuth2 and OIDC configuration firewall catching wildcard redirect_uri patterns, plain PKCE downgrades, and missing state CSRF checks.",
    summary:
      "Relaxing OAuth2 redirect_uri to wildcards or skipping PKCE S256 lets attackers steal authorization codes via open redirects and CSRF login injection.",
    competitor: "Provider dashboard spot-checks",
    competitorRule:
      "OAuth provider consoles do not inspect your local Express, NextAuth, or FastAPI code for missing state/nonce checks or regex open redirects.",
    pitfalls: [
      "Wildcard or prefix-matched redirect_uri rules leak authorization codes to attacker-controlled subdomains.",
      "Using code_challenge_method=plain or omitting PKCE exposes public SPAs, CLIs, and mobile apps to code interception.",
      "Skipping state and nonce validation permits login CSRF and token replay attacks.",
    ],
    rows: [
      ["OAuth2 / OIDC Coverage", "redirect_uri, PKCE S256, state/nonce, secrets", "Manual checklist"],
      ["Latency", "< 5ms stateless scan", "Post-breach incident response"],
      ["Cost", "$0.002 Base USDC or $19 MIT kit", "SaaS seat tax"],
    ],
    faqs: [
      {
        q: "Why must OAuth2 redirect_uri use exact string matching?",
        a: "Prefix, regex, or wildcard matching lets attackers append path traversal or open redirect parameters to steal authorization codes.",
      },
      {
        q: "Is PKCE S256 required for confidential clients too?",
        a: "Yes. OAuth 2.1 recommends PKCE with S256 for both public and confidential clients to prevent authorization code injection.",
      },
      {
        q: "What does missing OAuth state parameter allow?",
        a: "Without an unpredictable per-session state value, an attacker can force a victim browser to link or log into the attacker's account via CSRF.",
      },
      {
        q: "Does AuthGuard catch hardcoded OAuth client_secret values?",
        a: "Yes. Rule AG-010 blocks hardcoded client_secret, NEXTAUTH_SECRET, and live auth provider keys in source files.",
      },
      {
        q: "How can AI agents automate OAuth2 config checks?",
        a: "Connect AuthGuard's Streamable HTTP MCP at https://authguard.psyverse.fun/mcp or call POST /api/auth/audit-oauth via x402.",
      },
    ],
  },
  {
    slug: "cors-credentials-wildcard-and-cookie-flags",
    title: "Fix CORS Allow-Credentials Wildcard Reflection & Insecure Session Cookie Flags",
    description:
      "Deterministic audit for CORS origin reflection with credentials: true, missing HttpOnly/Secure flags, and SameSite=None misconfigurations.",
    summary:
      "Setting CORS origin: true or reflecting the Origin header alongside credentials: true turns every third-party webpage into an authenticated API caller.",
    competitor: "Browser DevTools trial-and-error",
    competitorRule:
      "Developers routinely silence CORS errors by setting origin: true and credentials: true without realizing it disables cross-origin credential isolation.",
    pitfalls: [
      "Reflecting req.headers.origin or setting origin: true with credentials: true lets arbitrary sites read private authenticated responses.",
      "Setting session cookies without HttpOnly exposes session identifiers to any XSS gadget.",
      "Using SameSite=None without Secure: true breaks modern browsers or leaks cookies over plaintext HTTP.",
    ],
    rows: [
      ["Cookie + CORS Rules", "HttpOnly, Secure, SameSite, Origin reflection", "Manual header inspection"],
      ["Remediation Output", "Drop-in hardened Express/Next.js middleware", "Generic error warnings"],
      ["Execution", "Local CLI, MCP, or x402 API", "Browser-only manual check"],
    ],
    faqs: [
      {
        q: "Why is CORS origin: true with credentials: true dangerous?",
        a: "In Express and Fastify CORS middleware, origin: true echoes any attacker Origin header back in Access-Control-Allow-Origin while allowing cookies to be sent and responses read.",
      },
      {
        q: "What cookie flags are required for session tokens?",
        a: "Session cookies should set httpOnly: true, secure: true in production, and sameSite: 'lax' or 'strict'.",
      },
      {
        q: "Can SameSite=None work without Secure?",
        a: "No. Browsers reject or downgrade SameSite=None cookies lacking the Secure attribute, and insecure transport exposes session cookies.",
      },
      {
        q: "Does AuthGuard generate fixed CORS and cookie middleware?",
        a: "Yes. Call POST /api/auth/harden-plan or run authguard-x402 --harden to emit hardened JWT, OAuth2, CORS, and cookie templates.",
      },
      {
        q: "Is source code stored during AuthGuard scans?",
        a: "No. AuthGuard runs stateless deterministic regex and JSON AST checks in memory with zero database persistence.",
      },
    ],
  },
  {
    slug: "timing-safe-webhook-hmac-verification",
    title: "Eliminate Timing Side-Channel Attacks in Webhook & API Signature Verification",
    description:
      "Detect non-constant-time === and == HMAC signature comparisons across Node.js, Python, and Go auth handlers before shipping.",
    summary:
      "Comparing webhook HMAC digests with === or == leaks signature bytes via timing differences and crashes or bypasses when buffers differ in length.",
    competitor: "Basic string equality tests",
    competitorRule:
      "Unit tests pass with === signature comparisons while remaining vulnerable to statistical timing leaks and missing timestamp replay windows.",
    pitfalls: [
      "Using expectedSig === receivedSig short-circuits on the first mismatched byte.",
      "Passing raw unpadded buffers of mismatched length directly to timingSafeEqual throws uncaught exceptions.",
      "Omitting webhook timestamp tolerance lets captured webhook payloads be replayed indefinitely.",
    ],
    rows: [
      ["Timing-Safe Audit", "Detects ===/== on signature/hmac/digest", "Runtime fuzzing"],
      ["Language Support", "JS/TS, Python, Go, Config JSON", "Single-language linters"],
      ["Fix Patch", "Exact timingSafeEqual + replay window snippet", "Alert only"],
    ],
    faqs: [
      {
        q: "Why should webhook signatures never use === or ==?",
        a: "Standard string equality returns early on the first differing character, creating a measurable timing side channel; use crypto.timingSafeEqual or hmac.compare_digest.",
      },
      {
        q: "How do I safely compare two hex HMAC digests in Node.js?",
        a: "Convert both digests to fixed-length Buffers, check bufA.length === bufB.length first, and then call crypto.timingSafeEqual(bufA, bufB).",
      },
      {
        q: "Should webhook verification also validate timestamps?",
        a: "Yes. Reject webhook signatures older than 300 seconds to prevent replay attacks.",
      },
      {
        q: "Does AuthGuard check Python and Node.js handlers?",
        a: "Yes. AuthGuard inspects both JavaScript/TypeScript and Python signature verification patterns.",
      },
      {
        q: "What does the $19 AuthGuard MIT Kit include?",
        a: "It includes standalone Node.js and Python auditors, hardened JWT/OAuth/CORS templates, a Claude Code PreToolUse hook, and a GitHub Actions workflow.",
      },
    ],
  },
  {
    slug: "claude-code-pretooluse-auth-firewall",
    title: "Enforce Deterministic Auth & Session Guardrails in Claude Code & GitHub Actions",
    description:
      "Zero-dependency PreToolUse hook and CI workflow blocking AI coding agents from committing weak JWT secrets, wildcard CORS, or NextAuth bypasses.",
    summary:
      "AI coding assistants frequently ship convenience defaults like NEXTAUTH_SECRET='secret' or allowDangerousEmailAccountLinking: true unless blocked deterministically before write.",
    competitor: "Post-commit SAST alerts",
    competitorRule:
      "Traditional SAST runs minutes after push in CI, after insecure secrets and auth bypasses have already entered git history.",
    pitfalls: [
      "Agents paste placeholder HS256 secrets or disable JWT expiration during local debugging and commit them.",
      "NextAuth allowDangerousEmailAccountLinking: true permits account takeover via unverified OAuth emails.",
      "Excessive 365-day JWT lifetimes keep compromised tokens valid long after revocation attempts.",
    ],
    rows: [
      ["Trigger Point", "PreToolUse (<5ms before file write)", "Post-push cloud SAST (minutes)"],
      ["Zero Dependencies", "Pure Node.js >=20 & Python stdlib", "Heavy CLI binaries"],
      ["Bundle Option", "$19 kit or $59 All-87-Kit Bundle", "$1,653+ separate SaaS tools"],
    ],
    faqs: [
      {
        q: "How does a Claude Code PreToolUse hook stop insecure auth code?",
        a: "The hook reads the proposed file content from stdin, runs AuthGuard deterministic rules in under 5ms, and exits non-zero to block the write when critical auth flaws appear.",
      },
      {
        q: "What happens with NextAuth allowDangerousEmailAccountLinking?",
        a: "AuthGuard flags allowDangerousEmailAccountLinking: true so developers verify provider email ownership before auto-merging user accounts.",
      },
      {
        q: "Can AuthGuard scan an existing repository locally?",
        a: "Yes. Run npx -y github:gewenbo01-debug/authguard-x402 --scan-dir . to audit auth, JWT, OAuth, and CORS files offline.",
      },
      {
        q: "How does x402 payment work for CI/agent API calls?",
        a: "Agents call POST /api/auth/audit-jwt or /api/auth/audit-oauth with a Base USDC x402 signature header for $0.002 per audit—no accounts or API keys needed.",
      },
      {
        q: "Is AuthGuard included in the Sovereign AI Bundle?",
        a: "Yes. AuthGuard is kit #87 in the $59 Sovereign AI Builder Bundle at https://sovereign-ai.psyverse.fun.",
      },
    ],
  },
];
