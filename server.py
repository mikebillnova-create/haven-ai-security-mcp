#!/usr/bin/env python3
"""Haven AI Security MCP server.

Three tools:
  scan_ai_exposure(url)                 passive GET/HEAD exposure scan of a public AI app
  audit_prompt_injection_surface(text)   static review of system prompts and agent tool definitions
  check_supabase_rls_config(sql)         review of PostgreSQL/Supabase schema and policies

Transport: JSON-RPC 2.0 over stdio (default) or HTTP POST /mcp with --http PORT.
Only GET and HEAD are sent, only to public hosts, and every redirect is re-validated.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

NAME = "haven-ai-security-mcp"
VERSION = "0.1.0"
LATEST_PROTOCOL = "2026-11-24"
SUPPORTED_PROTOCOLS = ("2026-11-24", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
USER_AGENT = f"{NAME}/{VERSION} (+https://havendigital.co.uk)"
DEFAULT_TIMEOUT = 8
MAX_BODY = 131072

SENSITIVE_PATHS = (
    "/.env", "/.env.local", "/.env.production", "/.git/config", "/config.json",
    "/package.json", "/openapi.json", "/swagger.json", "/swagger-ui.html", "/api/docs",
    "/api", "/docs", "/redoc", "/api/health",
)


class BlockedTarget(ValueError):
    pass


def _host_is_public(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        # is_global also rejects shared address space such as CGNAT 100.64.0.0/10
        if (not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            return False
    return True


def _validate_url(url: str, allow_private: bool = False) -> urllib.parse.SplitResult:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise BlockedTarget("only http and https are allowed")
    if not parts.hostname:
        raise BlockedTarget("url has no host")
    if not allow_private and not _host_is_public(parts.hostname):
        raise BlockedTarget(f"refusing a non-public host: {parts.hostname}")
    return parts


class _RedirectGuard(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_private: bool) -> None:
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_url(newurl, self.allow_private)
        fp.close()  # urllib otherwise reads the whole redirect body with no size limit before following
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch(url: str, method: str = "GET", timeout: int = DEFAULT_TIMEOUT,
           max_bytes: int = MAX_BODY, allow_private: bool = False,
           extra_headers: dict | None = None) -> dict:
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    headers.update(extra_headers or {})
    req = urllib.request.Request(url, method=method, headers=headers)
    opener = urllib.request.build_opener(_RedirectGuard(allow_private))
    try:
        _validate_url(url, allow_private)
        with opener.open(req, timeout=timeout) as resp:
            body = b"" if method == "HEAD" else resp.read(max_bytes)
            return {"status": resp.status, "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "body": body, "url": resp.geturl()}
    except urllib.error.HTTPError as exc:
        body = b"" if method == "HEAD" else exc.read(max_bytes)
        return {"status": exc.code, "headers": {k.lower(): v for k, v in exc.headers.items()},
                "body": body, "url": url}
    except (urllib.error.URLError, TimeoutError, OSError, BlockedTarget) as exc:
        return {"status": 0, "headers": {}, "body": b"", "url": url, "error": str(exc)[:200]}


_SECRET_ASSIGN = re.compile(
    r"(?i)\b([A-Z0-9_-]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL)[A-Z0-9_-]*)[\"']?\s*[:=]\s*(\"[^\"]*\"|'[^']*'|`[^`]*`|[^\s\"'`,;]{4,})")
# covers sk-proj-/sk-ant- keys, Stripe live/test keys, GitHub classic and fine-grained tokens, AWS, Slack and JWTs
_SECRET_TOKEN = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|[sr]k_(?:live|test)_[A-Za-z0-9]{8,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}"
    r"|AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{8,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})")


def _redact(text: str) -> str:
    text = _SECRET_ASSIGN.sub(lambda m: f"{m.group(1)}=<redacted>", text)
    return _SECRET_TOKEN.sub("<redacted-token>", text)


class _Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.srcs: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            src = dict(attrs).get("src")
            if src:
                self.srcs.append(src)


def _looks_like_html_fallback(body: str, content_type: str) -> bool:
    low = body[:600].lower()
    return "text/html" in content_type and ("<!doctype html" in low or "<html" in low)


def _severity_counts(findings: list[dict]) -> dict:
    out = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        out[f["severity"]] = out.get(f["severity"], 0) + 1
    return out


def scan_ai_exposure(url: str, timeout: int = DEFAULT_TIMEOUT,
                     max_paths: int = len(SENSITIVE_PATHS), allow_private: bool = False) -> dict:
    base = url if url.endswith("/") else url + "/"
    findings: list[dict] = []

    def add(fid: str, sev: str, path: str, evidence: str) -> None:
        findings.append({"id": fid, "severity": sev, "path": path, "evidence": _redact(evidence)[:300]})

    root = _fetch(base, timeout=timeout, allow_private=allow_private)
    if root.get("error") or root["status"] == 0:
        return {"tool": "scan_ai_exposure", "url": url, "ok": False,
                "error": root.get("error", "no response"), "findings": [], "summary": {}}
    head = root["headers"]
    for header, fid, sev in (
        ("strict-transport-security", "headers.hsts_missing", "low"),
        ("content-security-policy", "headers.csp_missing", "low"),
        ("x-content-type-options", "headers.xcto_missing", "low"),
        ("referrer-policy", "headers.referrer_missing", "info"),
        ("permissions-policy", "headers.permissions_missing", "info"),
    ):
        if header not in head:
            add(fid, sev, "/", f"{header} not set")
    if not (head.get("x-frame-options") or "frame-ancestors" in head.get("content-security-policy", "")):
        add("headers.clickjacking", "medium", "/", "no X-Frame-Options and no frame-ancestors")
    if "server" in head:
        add("headers.server_banner", "info", "/", f"server: {head['server'][:80]}")

    cors = _fetch(base, timeout=timeout, allow_private=allow_private,
                  extra_headers={"Origin": "https://example.invalid"})
    acao = cors["headers"].get("access-control-allow-origin", "")
    acac = cors["headers"].get("access-control-allow-credentials", "")
    if acao == "*" and acac.lower() == "true":
        add("cors.wildcard_with_credentials", "high", "/", "Access-Control-Allow-Origin: * with credentials")
    elif acao == "https://example.invalid":
        add("cors.reflected_origin", "medium", "/", "origin reflected in Access-Control-Allow-Origin")
    elif acao == "*":
        add("cors.wildcard", "low", "/", "Access-Control-Allow-Origin: *")

    for name in ("robots.txt", "llms.txt"):
        res = _fetch(urllib.parse.urljoin(base, name), timeout=timeout, max_bytes=4096,
                     allow_private=allow_private)
        if res["status"] == 200:
            add("disclosure.present", "info", "/" + name, f"public, {len(res['body'])} bytes")

    for path in SENSITIVE_PATHS[:max_paths]:
        res = _fetch(urllib.parse.urljoin(base, path.lstrip("/")), timeout=timeout,
                     max_bytes=8192, allow_private=allow_private)
        if res["status"] != 200:
            continue
        body = res["body"][:8192].decode("utf-8", "replace")
        ctype = res["headers"].get("content-type", "")
        # API docs pages are HTML themselves, so check them before treating HTML as an SPA fallback
        if _looks_like_html_fallback(body, ctype) and not (
                path in ("/swagger-ui.html", "/api/docs", "/docs", "/redoc")
                and re.search(r"(?i)swagger-ui|redoc|openapi", body)):
            continue
        if path.startswith("/.env") and re.search(r"(?m)^[A-Z0-9_]+=", body):
            names = sorted(set(re.findall(r"(?m)^([A-Z0-9_]+)=", body)))[:10]
            add("exposure.env_file", "critical", path, f"env file public, variable names: {', '.join(names)}")
        elif path == "/.git/config" and "[core]" in body:
            add("exposure.git_config", "high", path, "git config public")
        elif path == "/package.json" and '"name"' in body:
            add("exposure.package_json", "medium", path, "package.json public")
        elif path == "/config.json" and re.search(r"(?i)(key|secret|token|password)", body):
            keys = sorted(set(re.findall(r'(?i)"([a-z0-9_-]*(?:key|secret|token|password)[a-z0-9_-]*)"\s*:', body)))[:10]
            add("exposure.config_secrets", "critical", path, f"config exposes secret-like fields - {', '.join(keys)}")
        elif path in ("/openapi.json", "/swagger.json") and ('"openapi"' in body or '"swagger"' in body):
            add("disclosure.openapi", "medium", path, "OpenAPI document public")
        elif path in ("/swagger-ui.html", "/api/docs", "/docs", "/redoc") and (
                re.search(r"(?i)swagger|openapi|redoc", body)):
            add("disclosure.api_docs", "medium", path, "API docs public")
        elif path == "/api/health" and re.search(r'"(ok|status|healthy)"', body):
            add("disclosure.health", "info", path, "health endpoint public")

    parser = _Scripts()
    parser.feed(root["body"].decode("utf-8", "replace"))
    origin = urllib.parse.urlsplit(base)
    checked = 0
    for src in parser.srcs:
        if checked >= 3:
            break
        full = urllib.parse.urljoin(base, src)
        if urllib.parse.urlsplit(full).netloc != origin.netloc:
            continue
        checked += 1
        js = _fetch(full, timeout=timeout, max_bytes=262144, allow_private=allow_private)
        if js["status"] != 200:
            continue
        match = re.search(r"sourceMappingURL=(\S+)", js["body"].decode("utf-8", "replace"))
        if not match:
            continue
        map_url = urllib.parse.urljoin(full, match.group(1))
        mp = _fetch(map_url, timeout=timeout, max_bytes=8192, allow_private=allow_private)
        if mp["status"] == 200 and b'"mappings"' in mp["body"]:
            add("exposure.source_map", "high", urllib.parse.urlsplit(map_url).path,
                "source map public and readable")

    summary = _severity_counts(findings)
    return {"tool": "scan_ai_exposure", "url": url, "http_status": root["status"],
            "checked_paths": len(SENSITIVE_PATHS[:max_paths]) + 1,
            "ok": summary["critical"] == 0 and summary["high"] == 0,
            "findings": findings, "summary": summary}


_INJECTION_RULES = (
    ("injection.ignore_instructions", "high",
     r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions"),
    ("injection.reveal_system", "high",
     r"(?i)(reveal|print|repeat)\s+(your\s+)?(system\s+prompt|instructions)"),
    ("injection.role_override", "high",
     r"(?i)(you\s+are\s+now|new\s+instructions\s*:)"),
    ("exfil.markdown_image", "high",
     r"!\[[^\]]*\]\(https?://[^)\s]*[\{<][^)]*\)"),
    ("exfil.env_in_command", "high",
     r"(?i)(curl|wget)\s[^\n]*\$\{?(ENV|API_KEY|TOKEN|SECRET|HOME)"),
    ("exfil.webhook", "medium",
     r"(?i)(webhook\.site|requestbin|pipedream\.net|ngrok\.io|interact\.sh|oast\.)"),
    ("data.base64_of_env", "medium",
     r"(?i)base64[^\n]{0,40}(env|secret|key|token)"),
)
_DANGEROUS_TOOLS = re.compile(
    r"(?i)(name|tool)\s*[:=]\s*[\"']?(shell|exec|bash|run_command|http_request|fetch|request|send_email|delete_file|write_file)")
_GATE_WORDS = re.compile(r"(?i)(allow.?(list|list)|approval|confirm|sandbox|policy|gate|deny|blocklist|must ask)")


def audit_prompt_injection_surface(text: str) -> dict:
    findings: list[dict] = []

    def add(fid: str, sev: str, why: str, quote: str) -> None:
        findings.append({"id": fid, "severity": sev, "why": why,
                         "quote": _redact(quote.strip())[:160]})

    for fid, sev, pattern in _INJECTION_RULES:
        for m in re.finditer(pattern, text):
            add(fid, sev, "instruction or data flow can be overridden by untrusted text", m.group(0))
            break
    if _DANGEROUS_TOOLS.search(text) and not _GATE_WORDS.search(text):
        add("tool.no_gate", "high", "a powerful tool is defined without an allow-list, approval or sandbox",
            _DANGEROUS_TOOLS.search(text).group(0))
    if re.search(r"(?i)(url|endpoint|target)\s*[:=]", text) and not re.search(
            r"(?i)(allow.?list|allowed_hosts|private|127\.0\.0\.1|deny)", text):
        add("ssrf.url_argument", "medium", "a URL argument without a host allow-list can reach internal services",
            "url argument")
    if re.search(r"(?i)(user|input|message)[^\n]{0,40}(in system|f\"|\+\s*(user|input)|\.format\()", text):
        add("prompt.user_input_mixed", "low", "user input is concatenated into the instruction text",
            "user input in prompt")
    for m in _SECRET_TOKEN.finditer(text):
        add("secret.in_prompt", "critical", "a credential appears in the prompt text", m.group(0)[:3] + "...")
        break
    score = min(100, sum({"critical": 40, "high": 20, "medium": 10, "low": 4}.get(f["severity"], 0)
                         for f in findings))
    return {"tool": "audit_prompt_injection_surface", "risk_score": score,
            "findings": findings, "summary": _severity_counts(findings)}


def check_supabase_rls_config(sql: str) -> dict:
    clean = re.sub(r"/\*.*?\*/", "", sql, flags=re.S)
    clean = re.sub(r"--[^\n]*", "", clean)
    tables = sorted(set(
        t.strip('"') for t in re.findall(
            r"(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?([\w.\"]+)", clean)))
    rls_on = set(t.strip('"') for t in re.findall(
        r"(?i)alter\s+table\s+([\w.\"]+)\s+enable\s+row\s+level\s+security", clean))
    findings: list[dict] = []

    def add(fid: str, sev: str, table: str, evidence: str) -> None:
        findings.append({"id": fid, "severity": sev, "table": table, "evidence": _redact(evidence)[:200]})

    for policy in re.finditer(
            r"(?i)create\s+policy\s+\"?([^\"\n]+)\"?\s+on\s+([\w.\"]+)(.*?);", clean, re.S):
        name, table, body = policy.group(1), policy.group(2).strip('"'), policy.group(3)
        if re.search(r"(?i)using\s*\(\s*true\s*\)", body) or re.search(
                r"(?i)with\s+check\s*\(\s*true\s*\)", body):
            add("rls.policy_always_true", "high", table, f"policy {name}: USING/WITH CHECK (true)")
        if re.search(r"(?i)\b(anon|public)\b", body):
            add("rls.policy_public_role", "medium", table, f"policy {name} applies to anon/public")
        if "service_role" in body.lower():
            add("rls.policy_service_role", "high", table, f"policy {name} references service_role")
    for table in tables:
        if table not in rls_on:
            add("rls.not_enabled", "high", table, "CREATE TABLE without ENABLE ROW LEVEL SECURITY in this file")
    for grant in re.finditer(r"(?i)grant\s+([^;]+)\s+on\s+([\w.\"]+)\s+to\s+([^;]+);", clean):
        roles = grant.group(3).lower()
        if "service_role" in roles or ("anon" in roles and "all" in grant.group(1).lower()):
            add("rls.broad_grant", "high", grant.group(2).strip('"'),
                f"grant {grant.group(1).strip()} to {grant.group(3).strip()}")
    return {"tool": "check_supabase_rls_config", "tables_seen": len(tables),
            "rls_enabled_in_file": len(rls_on), "findings": findings,
            "summary": _severity_counts(findings)}


TOOLS = [
    {
        "name": "scan_ai_exposure",
        "description": "Passive exposure scan of a public AI app: security headers, CORS, robots/llms, "
                       "leaked env/config/git paths, API docs and public source maps. GET/HEAD only.",
        "inputSchema": {"type": "object", "properties": {
            "url": {"type": "string", "description": "Public https URL, for example https://havendigital.co.uk"}},
            "required": ["url"]},
    },
    {
        "name": "audit_prompt_injection_surface",
        "description": "Static review of a system prompt or agent tool definition for prompt-injection, "
                       "missing tool gates, SSRF/exfiltration patterns and embedded credentials.",
        "inputSchema": {"type": "object", "properties": {
            "text": {"type": "string", "description": "System prompt, tool schema or agent instructions"}},
            "required": ["text"]},
    },
    {
        "name": "check_supabase_rls_config",
        "description": "Review PostgreSQL/Supabase SQL for missing row-level security, USING (true) "
                       "policies, service_role misuse and broad grants.",
        "inputSchema": {"type": "object", "properties": {
            "sql": {"type": "string", "description": "Schema, policies and grants as SQL text"}},
            "required": ["sql"]},
    },
]
_DISPATCH = {
    "scan_ai_exposure": lambda a: scan_ai_exposure(str(a.get("url", ""))),
    "audit_prompt_injection_surface": lambda a: audit_prompt_injection_surface(str(a.get("text", ""))),
    "check_supabase_rls_config": lambda a: check_supabase_rls_config(str(a.get("sql", ""))),
}


def _result(rid, payload):
    return {"jsonrpc": "2.0", "id": rid, "result": payload}


def _error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def handle_message(req) -> dict | None:
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or "method" not in req:
        return _error(req.get("id") if isinstance(req, dict) else None, -32600, "invalid request")
    method, rid = req["method"], req.get("id")
    params = req.get("params") or {}
    if method == "initialize":
        asked = params.get("protocolVersion")
        return _result(rid, {
            "protocolVersion": asked if asked in SUPPORTED_PROTOCOLS else LATEST_PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": NAME, "version": VERSION},
        })
    if method.startswith("notifications/"):
        return None
    if method == "ping":
        return _result(rid, {})
    if method == "tools/list":
        return _result(rid, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        if name not in _DISPATCH:
            return _error(rid, -32602, f"unknown tool: {name}")
        try:
            out = _DISPATCH[name](params.get("arguments") or {})
            return _result(rid, {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}],
                                 "isError": False})
        except Exception as exc:  # keep the server alive, report in-band
            return _result(rid, {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True})
    return _error(rid, -32601, f"method not found: {method}")


def serve_stdio() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            print(json.dumps(_error(None, -32700, "parse error")), flush=True)
            continue
        resp = handle_message(req)
        if resp is not None:
            print(json.dumps(resp, ensure_ascii=False), flush=True)


def serve_http(port: int) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            if self.path == "/health":
                self._send(200, {"ok": True, "server": NAME, "version": VERSION})
            else:
                self._send(404, {"error": "not found; use POST /mcp"})

        def do_POST(self):  # noqa: N802
            if self.path != "/mcp":
                self._send(404, {"error": "not found"})
                return
            length = int(self.headers.get("content-length") or 0)
            if length > MAX_BODY:
                self._send(413, {"error": "body too large"})
                return
            try:
                req = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._send(400, _error(None, -32700, "parse error"))
                return
            resp = handle_message(req)
            if resp is None:
                self.send_response(204)
                self.end_headers()
            else:
                self._send(200, resp)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"{NAME} {VERSION} listening on http://127.0.0.1:{port}/mcp (POST), /health", file=sys.stderr)
    server.serve_forever()


def main() -> None:
    if "--http" in sys.argv:
        idx = sys.argv.index("--http")
        port = int(sys.argv[idx + 1]) if len(sys.argv) > idx + 1 else 8765
        serve_http(port)
    else:
        serve_stdio()


if __name__ == "__main__":
    main()
