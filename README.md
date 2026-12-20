# Haven AI Security MCP

<!-- mcp-name: io.github.mikebillnova-create/haven-ai-security-mcp -->

A small, self-contained MCP server (JSON-RPC 2.0, Python standard library only) with three tools:

| Tool | What it does |
|---|---|
| `scan_ai_exposure(url)` | Passive scan of a public AI app: security headers, CORS, robots/llms, exposed `.env`/`config.json`/`.git/config`/`package.json`, public API docs (Swagger, ReDoc, OpenAPI) and public source maps. GET/HEAD only. |
| `audit_prompt_injection_surface(text)` | Static review of a system prompt or agent tool definition: injection phrases, powerful tools without a gate, URL arguments without a host allow-list, exfiltration patterns, and tokens in common formats pasted into the prompt. |
| `check_supabase_rls_config(sql)` | Review of Supabase/PostgreSQL migration SQL: tables without RLS, `USING (true)` / `WITH CHECK (true)`, `service_role` in policies, broad grants to `anon`. |

All three are fast pattern checks, not a full parser or a penetration test. They catch the common mistakes in minutes; a clean result does not prove an app is secure.

## Run

```sh
# stdio (what MCP clients use)
python3 server.py

# optional HTTP entry point: POST /mcp, GET /health
python3 server.py --http 8765
```

Client config (example for a stdio client):

```json
{"mcpServers": {"haven-ai-security": {"command": "python3", "args": ["/absolute/path/server.py"]}}}
```

## Test

```sh
python3 test_server.py
```

The self-test starts a local fixture HTTP server and checks the scanner, the redaction, the RLS and prompt reviews, and a full stdio round trip (`initialize`, `tools/list`, `tools/call`).

## Safety

- Only `GET` and `HEAD`, never a write method.
- The scanner refuses hosts that resolve to private, loopback, link-local or shared (CGNAT) addresses, and re-validates every redirect (SSRF guard).
- Every request has an 8-second timeout and responses are read with a size cap (at most 256 KB per file).
- Findings report names, not values: env and config findings list variable names only. Finding evidence and quotes go through a redactor that masks values assigned to secret-like names (`KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `CREDENTIAL`) and common token formats (OpenAI and Anthropic `sk-` keys, Stripe, GitHub, AWS, Slack, JWTs). It is pattern-based, so unusual formats can slip through: treat output from a real target as sensitive.

## Operator Pack (paid)

If you run audits with this server, the [Operator Pack](https://havendigital.co.uk/shop) (EUR 44) adds 21 extra rules, a 56-entry fix library, a report generator, a CI gate, a triage rubric and the client paperwork. Standard library only, and it reads this server's output; the server itself stays free and MIT.

## Manual review

The tools find the common, cheap-to-detect problems. For a hand-tested review with proof, a fix and a re-test, see https://havendigital.co.uk.

## Glama

[![Haven AI Security MCP server](https://glama.ai/mcp/servers/mikebillnova-create/haven-ai-security-mcp/badges/score.svg)](https://glama.ai/mcp/servers/mikebillnova-create/haven-ai-security-mcp)

This server is listed on Glama: https://glama.ai/mcp/servers/mikebillnova-create/haven-ai-security-mcp. There you can browse its tools and check its quality score before you install it.

## License

MIT
