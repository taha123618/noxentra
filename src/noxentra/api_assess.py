"""Dedicated API Security Assessment (OpenAPI/Swagger, Postman, JWT, misconfigurations)."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

from noxentra.findings import Finding


@dataclass
class ApiEndpoint:
    """Normalized REST or GraphQL endpoint from an API specification."""

    method: str
    path: str
    auth_schemes: list[str] = field(default_factory=list)
    parameters: list[str] = field(default_factory=list)
    summary: str = ""


def _load_spec(path: Path) -> dict:
    try:
        # utf-8-sig tolerates a BOM, which Windows editors commonly add.
        raw = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValueError(f"Unreadable API specification {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid API specification in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"Invalid API specification in {path}")
    return data


def parse_openapi(spec: dict) -> list[ApiEndpoint]:
    """Extract normalized endpoints from OpenAPI 3.x or Swagger 2.0 specs."""
    endpoints: list[ApiEndpoint] = []
    global_sec = [
        k for item in (spec.get("security") or [])
        if isinstance(item, dict) for k in item
    ]
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return endpoints

    http_methods = {"get", "post", "put", "patch", "delete", "options", "head"}
    for path_str, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method, op in path_item.items():
            if method.lower() not in http_methods or not isinstance(op, dict):
                continue
            op_sec = op.get("security")
            if op_sec is None:
                auth = list(global_sec)
            else:
                auth = [k for item in op_sec if isinstance(item, dict) for k in item]
            params = [
                str(p.get("name"))
                for p in (op.get("parameters") or [])
                if isinstance(p, dict) and p.get("name")
            ]
            endpoints.append(
                ApiEndpoint(
                    method=method.upper(),
                    path=str(path_str),
                    auth_schemes=auth,
                    parameters=params,
                    summary=str(op.get("summary") or ""),
                )
            )
    return endpoints


def parse_postman(collection: dict) -> list[ApiEndpoint]:
    """Extract normalized endpoints from a Postman v2.1 collection."""
    endpoints: list[ApiEndpoint] = []

    def _walk(items: list) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("item"), list):
                _walk(item["item"])
                continue
            req = item.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method") or "GET").upper()
            url_obj = req.get("url")
            if isinstance(url_obj, dict):
                raw_path = "/" + "/".join(str(p) for p in (url_obj.get("path") or []))
                if raw_path == "/":
                    raw_path = str(url_obj.get("raw") or "/")
            else:
                raw_path = str(url_obj or "/")
            auth_obj = req.get("auth") if isinstance(req.get("auth"), dict) else {}
            auth = [str(auth_obj["type"])] if auth_obj.get("type") else []
            endpoints.append(
                ApiEndpoint(
                    method=method,
                    path=raw_path,
                    auth_schemes=auth,
                    summary=str(item.get("name") or ""),
                )
            )

    _walk(collection.get("item") or [])
    return endpoints


def audit_jwt(token: str, *, timestamp: str | None = None) -> list[Finding]:
    """Inspect a JWT header and payload for common configuration weaknesses."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    parts = token.strip().split(".")
    if len(parts) < 2:
        return []

    def _b64json(seg: str) -> dict:
        padded = seg + "=" * (-len(seg) % 4)
        try:
            return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        except (ValueError, json.JSONDecodeError):
            return {}

    header = _b64json(parts[0])
    payload = _b64json(parts[1])
    findings: list[Finding] = []
    alg = str(header.get("alg") or "").lower()
    if alg == "none" or not alg:
        findings.append(
            Finding(
                kind="vulnerability",
                target="jwt",
                name="JWT uses insecure 'alg=none' (CWE-347)",
                severity="critical",
                source_tool="api_assess",
                details={"alg": header.get("alg"), "cwe": "CWE-347"},
                raw=token[:48],
                timestamp=ts,
            )
        )
    if "exp" not in payload:
        findings.append(
            Finding(
                kind="misconfiguration",
                target="jwt",
                name="JWT missing expiration ('exp') claim (CWE-287)",
                severity="medium",
                source_tool="api_assess",
                details={"claims": sorted(payload.keys()), "cwe": "CWE-287"},
                raw=token[:48],
                timestamp=ts,
            )
        )
    return findings


def audit_api_spec(path: Path, *, timestamp: str | None = None) -> tuple[list[ApiEndpoint], list[Finding]]:
    """Load an OpenAPI/Swagger or Postman spec and emit inventory + security findings."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    spec = _load_spec(path)
    findings: list[Finding] = []

    if "info" in spec and "item" in spec:
        endpoints = parse_postman(spec)
    else:
        endpoints = parse_openapi(spec)
        for srv in spec.get("servers") or []:
            if isinstance(srv, dict):
                url = str(srv.get("url") or "")
                if url.startswith("http://"):
                    findings.append(
                        Finding(
                            kind="misconfiguration",
                            target=url,
                            name="API server uses unencrypted HTTP transport",
                            severity="medium",
                            source_tool="api_assess",
                            details={"server": url},
                            raw=url,
                            timestamp=ts,
                        )
                    )

    for ep in endpoints:
        if not ep.auth_schemes and ep.method in ("POST", "PUT", "PATCH", "DELETE"):
            findings.append(
                Finding(
                    kind="misconfiguration",
                    target=f"{ep.method} {ep.path}",
                    name=f"Unauthenticated state-changing API endpoint {ep.method} {ep.path} (CWE-287)",
                    severity="high",
                    source_tool="api_assess",
                    details={"method": ep.method, "path": ep.path, "cwe": "CWE-287"},
                    raw=f"{ep.method} {ep.path}",
                    timestamp=ts,
                )
            )
    findings.extend(sensitive_param_findings(endpoints, timestamp=ts))
    return endpoints, findings


# ── Inventory categorization & authorization matrix ──────────────────────────

_CATEGORY_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("auth", ("login", "logout", "auth", "oauth", "token", "session", "password")),
    ("admin", ("admin", "internal", "manage", "sudo", "root")),
    ("upload", ("upload", "attach", "file", "import")),
    ("payment", ("pay", "billing", "checkout", "invoice", "card")),
    ("data", ("user", "account", "customer", "export", "report", "search")),
    ("health", ("health", "status", "metrics", "ping")),
)
_SENSITIVE_PARAMS = frozenset({
    "password", "passwd", "token", "secret", "api_key", "apikey", "key",
    "ssn", "card", "cvv", "authorization",
})


def categorize_endpoints(endpoints: list[ApiEndpoint]) -> dict[str, list[ApiEndpoint]]:
    """Bucket endpoints by functional area inferred from their path."""
    buckets: dict[str, list[ApiEndpoint]] = {cat: [] for cat, _ in _CATEGORY_RULES}
    buckets["other"] = []
    for ep in endpoints:
        low = ep.path.lower()
        for cat, needles in _CATEGORY_RULES:
            if any(n in low for n in needles):
                buckets[cat].append(ep)
                break
        else:
            buckets["other"].append(ep)
    return {cat: items for cat, items in buckets.items() if items}


def auth_matrix(endpoints: list[ApiEndpoint]) -> list[dict[str, object]]:
    """Per-endpoint authentication/authorization coverage matrix."""
    return [
        {
            "method": ep.method,
            "path": ep.path,
            "authenticated": bool(ep.auth_schemes),
            "schemes": list(ep.auth_schemes),
            "state_changing": ep.method in ("POST", "PUT", "PATCH", "DELETE"),
        }
        for ep in endpoints
    ]


def sensitive_param_findings(
    endpoints: list[ApiEndpoint],
    *,
    timestamp: str | None = None,
) -> list[Finding]:
    """Flag sensitive field names carried as parameters (CWE-598 / data exposure)."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    findings: list[Finding] = []
    for ep in endpoints:
        exposed = sorted({p for p in ep.parameters if p.lower() in _SENSITIVE_PARAMS})
        if exposed:
            findings.append(
                Finding(
                    kind="misconfiguration",
                    target=f"{ep.method} {ep.path}",
                    name=(f"Sensitive parameter(s) {', '.join(exposed)} on {ep.method} {ep.path} "
                          "(CWE-598)"),
                    severity="medium" if ep.method == "GET" else "low",
                    source_tool="api_assess",
                    details={"method": ep.method, "path": ep.path,
                             "parameters": exposed, "cwe": "CWE-598"},
                    raw=f"{ep.method} {ep.path}",
                    timestamp=ts,
                )
            )
    return findings


def diff_api_endpoints(
    old: list[ApiEndpoint],
    new: list[ApiEndpoint],
    *,
    timestamp: str | None = None,
) -> list[Finding]:
    """Compare two API inventories and flag removed, added, and de-authorized endpoints."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    old_map = {(e.method, e.path): e for e in old}
    new_map = {(e.method, e.path): e for e in new}
    findings: list[Finding] = []
    for key in sorted(new_map.keys() - old_map.keys()):
        ep = new_map[key]
        findings.append(Finding(
            kind="service", target=f"{ep.method} {ep.path}",
            name=f"New API endpoint in this version: {ep.method} {ep.path}",
            severity="info", source_tool="api_assess",
            details={"change": "added", "method": ep.method, "path": ep.path},
            raw="", timestamp=ts,
        ))
    for key in sorted(old_map.keys() - new_map.keys()):
        ep = old_map[key]
        findings.append(Finding(
            kind="service", target=f"{ep.method} {ep.path}",
            name=f"API endpoint removed in this version: {ep.method} {ep.path}",
            severity="info", source_tool="api_assess",
            details={"change": "removed", "method": ep.method, "path": ep.path},
            raw="", timestamp=ts,
        ))
    for key in sorted(old_map.keys() & new_map.keys()):
        before, after = old_map[key], new_map[key]
        if before.auth_schemes and not after.auth_schemes:
            findings.append(Finding(
                kind="misconfiguration", target=f"{after.method} {after.path}",
                name=f"Authentication removed from API endpoint {after.method} {after.path} (CWE-306)",
                severity="high", source_tool="api_assess",
                details={"change": "auth-removed", "method": after.method,
                         "path": after.path, "cwe": "CWE-306"},
                raw="", timestamp=ts,
            ))
    return findings


# ── GraphQL & gRPC ───────────────────────────────────────────────────────────

@dataclass
class GraphQLInventory:
    """Operations exposed by a GraphQL schema."""

    queries: list[str] = field(default_factory=list)
    mutations: list[str] = field(default_factory=list)
    subscriptions: list[str] = field(default_factory=list)
    introspection: bool = False


_GRAPHQL_TYPE_START = re.compile(
    r"(?:extend\s+)?type\s+(Query|Mutation|Subscription)\b[^{]*\{", re.DOTALL
)


def _brace_block(text: str, open_index: int) -> str:
    """Return the contents of the `{...}` block starting at `open_index`."""
    depth = 0
    for index in range(open_index, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[open_index + 1:index]
    return text[open_index + 1:]


def _graphql_field_names(body: str) -> list[str]:
    """Top-level field names of a GraphQL type body.

    Tracks parentheses so argument names (`id: ID!`) are not mistaken for
    fields, and works whether the body is pretty-printed or on one line.
    """
    names: list[str] = []
    index, length, depth = 0, len(body), 0
    while index < length:
        char = body[index]
        if char == "#":
            while index < length and body[index] not in "\r\n":
                index += 1
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and (char.isalpha() or char == "_"):
            start = index
            while index < length and (body[index].isalnum() or body[index] == "_"):
                index += 1
            word = body[start:index]
            lookahead = index
            while lookahead < length and body[lookahead] in " \t\r\n":
                lookahead += 1
            if lookahead < length and body[lookahead] in "(:":  # "field: T" / "field(a): T"
                names.append(word)
            continue
        index += 1
    return names


def parse_graphql_sdl(text: str) -> GraphQLInventory:
    """Extract root query/mutation/subscription fields from GraphQL SDL text."""
    inv = GraphQLInventory()
    buckets = {
        "Query": inv.queries,
        "Mutation": inv.mutations,
        "Subscription": inv.subscriptions,
    }
    for match in _GRAPHQL_TYPE_START.finditer(text):
        body = _brace_block(text, match.end() - 1)
        buckets[match.group(1)].extend(_graphql_field_names(body))
    return inv


def audit_graphql(path: Path, *, timestamp: str | None = None) -> tuple[GraphQLInventory, list[Finding]]:
    """Parse a GraphQL SDL or introspection JSON and flag safe-default violations."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValueError(f"Unreadable GraphQL schema {path}: {exc}") from exc
    inventory: GraphQLInventory
    findings: list[Finding] = []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = None

    if isinstance(data, dict):
        schema = (data.get("data") or {}).get("__schema") if isinstance(data.get("data"), dict) else None
        if isinstance(schema, dict):
            inventory = GraphQLInventory(introspection=True)
            for t in schema.get("types") or []:
                if isinstance(t, dict) and t.get("name") in ("Query", "Mutation", "Subscription"):
                    names = [f.get("name") for f in (t.get("fields") or []) if isinstance(f, dict)]
                    target = {"Query": inventory.queries, "Mutation": inventory.mutations,
                              "Subscription": inventory.subscriptions}[str(t.get("name"))]
                    target.extend(str(n) for n in names if n)
            findings.append(Finding(
                kind="misconfiguration", target=str(path),
                name="GraphQL introspection is enabled in a captured schema response",
                severity="low", source_tool="api_assess",
                details={"category": "graphql", "introspection": True},
                raw=raw[:200], timestamp=ts,
            ))
        elif "openapi" in data or "swagger" in data or "paths" in data:
            raise ValueError(f"Not a GraphQL schema: {path}")
        else:
            inventory = GraphQLInventory()
    else:
        inventory = parse_graphql_sdl(raw)

    for name in inventory.mutations:
        if any(w in name.lower() for w in ("delete", "remove", "drop", "admin")):
            findings.append(Finding(
                kind="vulnerability", target=str(path),
                name=f"GraphQL mutation performs a destructive/admin action: {name}",
                severity="medium", source_tool="api_assess",
                details={"category": "graphql", "mutation": name},
                raw=name, timestamp=ts,
            ))
    return inventory, findings


@dataclass
class GrpcService:
    """A gRPC service declared in a .proto file."""

    name: str
    methods: list[str] = field(default_factory=list)
    streaming: list[str] = field(default_factory=list)


_GRPC_SERVICE_START = re.compile(r"\bservice\s+(\w+)\s*\{")
_GRPC_RPC = re.compile(
    r"\brpc\s+(\w+)\s*\(([^)]*)\)\s*returns\s*\(([^)]*)\)", re.DOTALL
)


def parse_grpc_proto(text: str) -> list[GrpcService]:
    """Extract gRPC services, methods, and streaming methods from a .proto file."""
    text = re.sub(r"//[^\n]*", "", text)
    services: list[GrpcService] = []
    for start in _GRPC_SERVICE_START.finditer(text):
        body = _brace_block(text, start.end() - 1)
        service = GrpcService(name=start.group(1))
        for rpc in _GRPC_RPC.finditer(body):
            name = rpc.group(1)
            service.methods.append(name)
            if "stream" in rpc.group(2) or "stream" in rpc.group(3):
                service.streaming.append(name)
        services.append(service)
    return services
