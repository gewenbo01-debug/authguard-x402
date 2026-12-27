import {
  AUTHGUARD_GUIDES,
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  generateAuthFixtures,
  getSampleHardenPlan,
  getSampleJwtAudit,
  getSampleOauthAudit,
} from "./authEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/auth/audit-jwt`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic JWT firewall: catches alg:none bypass, jwt.decode() without verify(), weak HS256 secrets, kid/jku traversal & missing exp/aud/iss ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditJwtAtomic,
        "JWT verifier & token security audit ($0.002 Base USDC)",
        `${baseUrl}/api/auth/audit-jwt`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/auth/audit-oauth`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic OAuth2/OIDC, Cookie & CORS firewall: blocks wildcard redirect_uri, missing PKCE S256/state, CORS origin:* + credentials:true, missing HttpOnly & === HMAC ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditOauthAtomic,
        "OAuth2, Cookie, CORS & webhook HMAC audit ($0.002 Base USDC)",
        `${baseUrl}/api/auth/audit-oauth`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/auth/harden-plan`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Audit JWT/OAuth2/CORS config and emit hardened jose RS256 verifier, PKCE S256, HttpOnly/Secure/Lax cookie & timingSafeEqual webhook code ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenPlanAtomic,
        "JWT, OAuth2, Cookie & CORS hardening plan ($0.003 Base USDC)",
        `${baseUrl}/api/auth/harden-plan`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/auth/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated JWT, OAuth2, Cookie & CORS security chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated JWT, OAuth2 & session security fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/auth/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic JWT, OAuth2/OIDC, Cookie & CORS Auth Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/jwt`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "JWT, OAuth2/OIDC, Cookie & CORS firewall catching alg:none, weak HS256 secrets, wildcard redirect_uri, missing PKCE S256 & credentials reflection.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    repository: GITHUB_REPO_URL,
    payment: { protocol: "x402", network: "eip155:8453", payTo: PAY_TO_ADDRESS },
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const x402Sec = { protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }] };
  return {
    openapi: "3.1.0",
    info: {
      title: `${SERVICE_NAME} API`,
      version: SERVICE_VERSION,
      description:
        "Deterministic sub-5ms JWT, OAuth2/OIDC, Cookie/Session & CORS auth firewall via x402 Base USDC.",
      "x-guidance":
        "Use FREE GET /api/sample/jwt or POST /api/preview first. Use PAID x402 endpoints /api/auth/audit-jwt ($0.002), /api/auth/audit-oauth ($0.002), /api/auth/harden-plan ($0.003), or /api/auth/fixtures ($0.002) with PAYMENT-SIGNATURE.",
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: { summary: "Service health and paid endpoint pricing", security: [], responses: { 200: { description: "OK" } } },
      },
      "/api/sample/jwt": {
        get: {
          summary: "Free calibrated JWT alg:none & weak HS256 sample audit",
          security: [],
          responses: { 200: { description: "Audit JSON", content: { "application/json": { example: getSampleJwtAudit() } } } },
        },
      },
      "/api/sample/oauth": {
        get: {
          summary: "Free calibrated OAuth2/CORS/Cookie sample audit",
          security: [],
          responses: { 200: { description: "Audit JSON", content: { "application/json": { example: getSampleOauthAudit() } } } },
        },
      },
      "/api/auth/audit-jwt": {
        post: {
          summary: "Paid x402 JWT token & verifier code firewall ($0.002 Base USDC)",
          "x-payment-info": { ...x402Sec, price: { mode: "fixed", amount: String(PRICING.auditJwtUsd), currency: "USD" } },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { content: { type: "string" }, token: { type: "string" }, filename: { type: "string" } },
                },
              },
            },
          },
          responses: {
            200: { description: "Audit result" },
            402: { description: "x402 Payment Required" },
          },
        },
      },
      "/api/auth/audit-oauth": {
        post: {
          summary: "Paid x402 OAuth2/OIDC, Cookie & CORS firewall ($0.002 Base USDC)",
          "x-payment-info": { ...x402Sec, price: { mode: "fixed", amount: String(PRICING.auditOauthUsd), currency: "USD" } },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { content: { type: "string" }, filename: { type: "string" } },
                },
              },
            },
          },
          responses: {
            200: { description: "Audit result" },
            402: { description: "x402 Payment Required" },
          },
        },
      },
      "/api/auth/harden-plan": {
        post: {
          summary: "Paid x402 JWT, OAuth2, Cookie & CORS hardening plan ($0.003 Base USDC)",
          "x-payment-info": { ...x402Sec, price: { mode: "fixed", amount: String(PRICING.hardenPlanUsd), currency: "USD" } },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { content: { type: "string" }, token: { type: "string" }, filename: { type: "string" } },
                },
                example: getSampleHardenPlan(),
              },
            },
          },
          responses: {
            200: { description: "Hardening plan" },
            402: { description: "x402 Payment Required" },
          },
        },
      },
      "/api/auth/fixtures": {
        get: {
          summary: "Paid x402 calibrated auth chaos fixtures ($0.002 Base USDC)",
          "x-payment-info": { ...x402Sec, price: { mode: "fixed", amount: String(PRICING.fixturesUsd), currency: "USD" } },
          parameters: [
            { name: "scenario", in: "query", required: false, schema: { type: "string", default: "all" } },
          ],
          responses: {
            200: { description: "Fixtures JSON", content: { "application/json": { example: generateAuthFixtures() } } },
            402: { description: "x402 Payment Required" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Deterministic sub-5ms JWT, OAuth2/OIDC, Cookie/Session & CORS auth firewall via x402 ($0.002 Base USDC), Streamable HTTP MCP & zero-network CLI.

- Canonical: ${baseUrl}
- Streamable HTTP MCP: ${baseUrl}/mcp
- x402 Catalog: ${baseUrl}/.well-known/x402.json
- OpenAPI 3.1: ${baseUrl}/openapi.json
- Free Sample Audits: ${baseUrl}/api/sample/jwt | ${baseUrl}/api/sample/oauth
- Paid x402 Endpoints (Base USDC to ${PAY_TO_ADDRESS}):
  - POST ${baseUrl}/api/auth/audit-jwt ($0.002)
  - POST ${baseUrl}/api/auth/audit-oauth ($0.002)
  - POST ${baseUrl}/api/auth/harden-plan ($0.003)
  - GET ${baseUrl}/api/auth/fixtures ($0.002)
- Self-Hosted MIT Kit ($19): ${baseUrl}/#kit | All-87-Kit Bundle ($59): ${HUB_URL}
- Guides:
${AUTHGUARD_GUIDES.map((g) => `  - ${baseUrl}/guides/${g.slug}: ${g.title}`).join("\n")}
- Payment Portal: ${PAYMENT_PORTAL}
`;
}
