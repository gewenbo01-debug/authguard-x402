import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditJwtConfig,
  auditOauthSessionConfig,
  generateAuthHardenPlan,
  getSampleHardenPlan,
  getSampleJwtAudit,
  getSampleOauthAudit,
  validateAuthInput,
} from "./authEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_jwt_verifier",
    description:
      "Deterministic JWT token & middleware firewall: catches alg:none, jwt.decode() without verify(), weak HS256 secrets, kid traversal/jku SSRF & missing exp/aud/iss.",
    annotations: {
      title: "JWT Token & Middleware Security Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 131072, description: "Auth middleware code or JWT config" },
        token: { type: "string", maxLength: 16384, description: "Optional raw JWT (eyJ...) string" },
        filename: { type: "string", maxLength: 256, description: "Optional file path label (default auth.ts)" },
        sample: { type: "boolean", description: "Return calibrated alg:none + weak secret sample audit" },
      },
    },
  },
  {
    name: "audit_oauth_cors_session",
    description:
      "Deterministic OAuth2/OIDC, Cookie & CORS firewall: blocks wildcard redirect_uri, missing PKCE S256/state, CORS origin:* + credentials:true, missing HttpOnly & === HMAC.",
    annotations: {
      title: "OAuth2, Cookie, CORS & Webhook Auth Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 131072, description: "OAuth2, NextAuth, CORS, cookie or webhook code" },
        filename: { type: "string", maxLength: 256, description: "Optional file path label (default oauth-cors.ts)" },
        sample: { type: "boolean", description: "Return calibrated OAuth2/CORS leak sample audit" },
      },
    },
  },
  {
    name: "generate_authguard_harden_plan",
    description:
      "Audit auth config and emit hardened jose RS256/EdDSA verifier, OAuth2 PKCE S256 + exact redirect allowlist, HttpOnly/Secure/Lax cookie & timingSafeEqual webhook code.",
    annotations: {
      title: "AuthGuard JWT, OAuth2 & CORS Harden Planner",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 131072, description: "Auth middleware/OAuth2/CORS code" },
        token: { type: "string", maxLength: 16384, description: "Optional raw JWT string" },
        filename: { type: "string", maxLength: 256, description: "Optional file path label" },
        sample: { type: "boolean", description: "Return calibrated hardening remediation plan" },
      },
    },
  },
  {
    name: "get_authguard_health",
    description: "Check AuthGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "AuthGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_authguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_jwt_verifier") {
      if (!args.sample && !args.content && !args.token) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'content' or 'token', or set sample: true" }],
        });
      }
      const err = validateAuthInput(args);
      if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/auth/audit-jwt",
        amountAtomic: PRICING.auditJwtAtomic,
        description: "JWT verifier & token security audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample
            ? getSampleJwtAudit("jwt_alg_none_weak_secret")
            : auditJwtConfig({ content: args.content || "", token: args.token || "", filename: args.filename || "auth.ts" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_oauth_cors_session") {
      if (!args.sample && !args.content) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'content' string or set sample: true" }],
        });
      }
      const err = validateAuthInput(args);
      if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/auth/audit-oauth",
        amountAtomic: PRICING.auditOauthAtomic,
        description: "OAuth2, Cookie, CORS & webhook HMAC audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample
            ? getSampleOauthAudit("oauth_pkce_open_redirect")
            : auditOauthSessionConfig({ content: args.content, filename: args.filename || "oauth-cors.ts" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "generate_authguard_harden_plan") {
      if (!args.sample && !args.content && !args.token) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'content'/'token' or set sample: true" }],
        });
      }
      const err = validateAuthInput(args);
      if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/auth/harden-plan",
        amountAtomic: PRICING.hardenPlanAtomic,
        description: "JWT, OAuth2, Cookie & CORS hardening plan ($0.003 Base USDC)",
        runner: async () =>
          args.sample
            ? getSampleHardenPlan("jwt_alg_none_weak_secret")
            : generateAuthHardenPlan({
                content: args.content || "",
                token: args.token || "",
                filename: args.filename || "auth.ts",
              }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
