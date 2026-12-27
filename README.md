# AuthGuard x402

Deterministic sub-5ms JWT, OAuth2/OIDC, Cookie/Session & CORS auth firewall via x402 (`$0.002` Base USDC), Streamable HTTP MCP, and zero-network CLI.

## Links

- **Live:** [authguard.psyverse.fun](https://authguard.psyverse.fun)
- **Streamable HTTP MCP:** `https://authguard.psyverse.fun/mcp`
- **Bundle ($59 for 87 Kits):** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **GitHub:** [github.com/gewenbo01-debug/authguard-x402](https://github.com/gewenbo01-debug/authguard-x402)
- **Support / Payment:** [psyverse.fun/payment](https://psyverse.fun/payment)

[![AuthGuard x402 MCP](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/authguard-x402/badge.svg)](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/authguard-x402)

## Quick Start

```bash
# Local zero-network audit
npx -y github:gewenbo01-debug/authguard-x402 --audit --sample
npx -y github:gewenbo01-debug/authguard-x402 --scan-dir ./src

# Stdio MCP for Claude Desktop / Cursor
npx -y github:gewenbo01-debug/authguard-x402 --stdio
```

## Paid x402 Endpoints (Base USDC · `eip155:8453`)

- `POST /api/auth/audit-jwt` — `$0.002`
- `POST /api/auth/audit-oauth` — `$0.002`
- `POST /api/auth/harden-plan` — `$0.003`
- `GET /api/auth/fixtures` — `$0.002`
