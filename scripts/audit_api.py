#!/usr/bin/env python3
"""
audit_api.py — Offline, zero-dependency OpenAPI 3.x / Swagger contract & security auditor.

Supports JSON, YAML, and YML specifications using Python 3.9+ stdlib only
(built-in lightweight YAML parser; PyYAML is not required).

Usage:
    python scripts/audit_api.py <spec-or-dir> --format text|md|json|html --out <file> --fail-on <sev>

MIT License — Copyright (c) 2026 YouraLabs
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

VERSION = "1.0.0"

SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

SEVERITY_WEIGHTS = {
    "CRITICAL": 20,
    "HIGH": 12,
    "MEDIUM": 6,
    "LOW": 3,
    "INFO": 1,
}

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}
PAGINATION_PARAMS = {"limit", "page", "cursor", "offset", "per_page", "pagesize", "page_size", "after", "before"}
STANDARD_ERROR_CODES = {"400", "401", "403", "404", "500"}
SINGLETON_SEGMENTS = {
    "health", "healthz", "ready", "readyz", "live", "livez",
    "status", "metrics", "version", "me", "profile", "info",
    "ping", "whoami", "config", "settings",
}
LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build", ".pytest_cache"}

SECRET_PATTERNS = [
    re.compile(r"\bghp_[A-Za-z0-9]{10,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{12,20}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
]

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
VERSIONED_PATH_RE = re.compile(r"(?:^|/)v\d+(?:/|$)", re.IGNORECASE)
VERB_WORDS = (
    "get", "fetch", "list", "retrieve", "find", "read", "show",
    "create", "add", "insert", "new", "make", "post",
    "update", "edit", "modify", "set", "change", "patch",
    "delete", "remove", "destroy", "drop", "erase",
)
VERB_SEGMENT_RE = re.compile(
    r"^(?:" + "|".join(VERB_WORDS) + r")(?:[A-Z_/-]|$)"
)
VERB_SNAKE_OR_KEBAB_RE = re.compile(
    r"^(?:" + "|".join(VERB_WORDS) + r")[-_][A-Za-z0-9]+$",
    re.IGNORECASE,
)


@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    file: str
    location: str
    message: str
    evidence: str
    remediation: str


# ---------------------------------------------------------------------------
# Lightweight zero-dependency YAML parser (handles OpenAPI 3.x / Swagger 2.x)
# ---------------------------------------------------------------------------

def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and in_double:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_top_level(text: str, sep: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    in_single = False
    in_double = False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and in_double:
            buf.append(ch)
            if i + 1 < len(text):
                buf.append(text[i + 1])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == sep and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_key_value(text: str) -> Optional[Tuple[str, str]]:
    in_single = False
    in_double = False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and in_double:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if i + 1 == len(text) or text[i + 1].isspace():
                key = text[:i].strip()
                val = text[i + 1:].strip()
                return key, val
        i += 1
    return None


def _unquote(token: str) -> str:
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        inner = token[1:-1]
        try:
            return json.loads(f'"{inner}"')
        except json.JSONDecodeError:
            return inner.replace('\\"', '"').replace("\\\\", "\\")
    if len(token) >= 2 and token[0] == "'" and token[-1] == "'":
        return token[1:-1].replace("''", "'")
    return token


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return None
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_top_level(inner, ",")]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: Dict[str, Any] = {}
        for item in _split_top_level(inner, ","):
            kv = _split_key_value(item)
            if kv is None:
                continue
            k, v = kv
            out[str(_unquote(k))] = _parse_scalar(v)
        return out
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return _unquote(s)
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"-?\d+", s):
        try:
            return int(s)
        except ValueError:
            pass
    if re.fullmatch(r"-?\d+\.\d+(?:[eE][+-]?\d+)?", s):
        try:
            return float(s)
        except ValueError:
            pass
    return s


def _preprocess_yaml_lines(text: str) -> List[Tuple[int, str]]:
    lines: List[Tuple[int, str]] = []
    for raw_line in text.splitlines():
        expanded = raw_line.replace("\t", "  ")
        stripped = _strip_yaml_comment(expanded)
        content = stripped.strip()
        if not content or content in ("---", "..."):
            continue
        indent = len(expanded) - len(expanded.lstrip(" "))
        lines.append((indent, content))
    return lines


def _parse_block_scalar(lines: List[Tuple[int, str]], start_idx: int, parent_indent: int, folded: bool) -> Tuple[str, int]:
    collected: List[str] = []
    idx = start_idx
    while idx < len(lines) and lines[idx][0] > parent_indent:
        collected.append(lines[idx][1])
        idx += 1
    sep = " " if folded else "\n"
    return sep.join(collected), idx


def _parse_yaml_block(lines: List[Tuple[int, str]], idx: int, base_indent: int) -> Tuple[Any, int]:
    if idx >= len(lines):
        return None, idx
    indent, content = lines[idx]
    if indent < base_indent:
        return None, idx
    if content == "-" or content.startswith("- "):
        return _parse_yaml_seq(lines, idx, indent)
    if _split_key_value(content) is not None:
        return _parse_yaml_map(lines, idx, indent)
    return _parse_scalar(content), idx + 1


def _parse_yaml_seq(lines: List[Tuple[int, str]], idx: int, seq_indent: int) -> Tuple[List[Any], int]:
    result: List[Any] = []
    while idx < len(lines):
        indent, content = lines[idx]
        if indent < seq_indent:
            break
        if indent > seq_indent:
            break
        if content == "-":
            after = ""
        elif content.startswith("- "):
            after = content[2:].strip()
        else:
            break

        idx += 1
        if not after:
            if idx < len(lines) and lines[idx][0] > seq_indent:
                val, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                result.append(val)
            else:
                result.append(None)
            continue

        kv = _split_key_value(after)
        if kv is not None and not (after.startswith("{") and after.endswith("}")):
            k_raw, v_raw = kv
            k = str(_unquote(k_raw))
            item_map: Dict[str, Any] = {}
            if v_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                item_map[k], idx = _parse_block_scalar(lines, idx, seq_indent, v_raw.startswith(">"))
            elif v_raw == "":
                if idx < len(lines) and lines[idx][0] > seq_indent:
                    val, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                    item_map[k] = val
                else:
                    item_map[k] = None
            else:
                item_map[k] = _parse_scalar(v_raw)

            # Parse continuation mapping keys belonging to this list item
            if idx < len(lines) and lines[idx][0] > seq_indent:
                cont_indent = lines[idx][0]
                if not lines[idx][1].startswith("- ") and lines[idx][1] != "-":
                    extra, idx = _parse_yaml_map(lines, idx, cont_indent)
                    item_map.update(extra)
            result.append(item_map)
        else:
            result.append(_parse_scalar(after))
    return result, idx


def _parse_yaml_map(lines: List[Tuple[int, str]], idx: int, map_indent: int) -> Tuple[Dict[str, Any], int]:
    result: Dict[str, Any] = {}
    while idx < len(lines):
        indent, content = lines[idx]
        if indent < map_indent:
            break
        if indent > map_indent:
            break
        if content == "-" or content.startswith("- "):
            break
        kv = _split_key_value(content)
        if kv is None:
            idx += 1
            continue
        k_raw, v_raw = kv
        k = str(_unquote(k_raw))
        idx += 1
        if v_raw in ("|", "|-", "|+", ">", ">-", ">+"):
            result[k], idx = _parse_block_scalar(lines, idx, map_indent, v_raw.startswith(">"))
        elif v_raw == "":
            if idx < len(lines) and lines[idx][0] > map_indent:
                val, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                result[k] = val
            else:
                result[k] = None
        else:
            result[k] = _parse_scalar(v_raw)
    return result, idx


def parse_yaml_light(text: str) -> Any:
    lines = _preprocess_yaml_lines(text)
    if not lines:
        return {}
    data, _ = _parse_yaml_block(lines, 0, lines[0][0])
    return data if data is not None else {}


def load_spec(path: Path) -> Any:
    raw = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".json":
        return json.loads(raw)
    return parse_yaml_light(raw)


def is_openapi_doc(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if "openapi" in data or "swagger" in data:
        return True
    return "paths" in data and "info" in data


def discover_specs(target: Path) -> List[Path]:
    if target.is_file():
        return [target]
    found: List[Path] = []
    if not target.exists():
        return found
    for p in sorted(target.rglob("*")):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() not in {".json", ".yaml", ".yml"}:
            continue
        try:
            doc = load_spec(p)
        except Exception:
            continue
        if is_openapi_doc(doc):
            found.append(p)
    return found


# ---------------------------------------------------------------------------
# Rule evaluation helpers
# ---------------------------------------------------------------------------

def redact_secret(text: str) -> str:
    redacted = text
    for rx in SECRET_PATTERNS:
        redacted = rx.sub("[REDACTED]", redacted)
    return redacted


def _walk_values(node: Any, location: str = "$") -> Iterable[Tuple[str, Any]]:
    if isinstance(node, dict):
        for k, v in node.items():
            child_loc = f"{location}.{k}"
            yield child_loc, v
            yield from _walk_values(v, child_loc)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            child_loc = f"{location}[{i}]"
            yield child_loc, item
            yield from _walk_values(item, child_loc)


def _is_localhost_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    host = (parsed.hostname or "").lower()
    return host in LOCALHOST_HOSTS


def _has_rate_limit_header(headers: Any) -> bool:
    if not isinstance(headers, dict):
        return False
    for name in headers.keys():
        low = str(name).lower()
        if "ratelimit" in low or low == "retry-after":
            return True
    return False


def _has_empty_success_schema(resp_code: str, resp_obj: Any) -> bool:
    if resp_code == "204" or not resp_code.startswith("2"):
        return False
    if not isinstance(resp_obj, dict):
        return True
    # Swagger 2.0 direct schema
    if "schema" in resp_obj:
        schema = resp_obj.get("schema")
        return not isinstance(schema, dict) or len(schema) == 0
    content = resp_obj.get("content")
    if not isinstance(content, dict) or not content:
        return True
    for media_obj in content.values():
        if isinstance(media_obj, dict):
            schema = media_obj.get("schema")
            if isinstance(schema, dict) and len(schema) > 0:
                return False
    return True


def _is_collection_get(path_str: str, method: str) -> bool:
    if method != "get":
        return False
    segments = [seg for seg in path_str.strip("/").split("/") if seg]
    if not segments:
        return False
    last = segments[-1]
    if last.startswith("{") and last.endswith("}"):
        return False
    if last.lower() in SINGLETON_SEGMENTS:
        return False
    if re.fullmatch(r"v\d+", last.lower()):
        return False
    return True


def _collect_param_names(path_item: Dict[str, Any], op: Dict[str, Any]) -> set:
    names = set()
    for container in (path_item.get("parameters"), op.get("parameters")):
        if not isinstance(container, list):
            continue
        for param in container:
            if isinstance(param, dict) and isinstance(param.get("name"), str):
                names.add(param["name"].lower())
    return names


def _path_has_verb(path_str: str) -> Optional[str]:
    for seg in path_str.strip("/").split("/"):
        if not seg or (seg.startswith("{") and seg.endswith("}")):
            continue
        if re.fullmatch(r"v\d+", seg, re.IGNORECASE):
            continue
        if VERB_SEGMENT_RE.match(seg) or VERB_SNAKE_OR_KEBAB_RE.match(seg):
            return seg
    return None


def _contains_wildcard_value(obj: Any) -> bool:
    if isinstance(obj, str):
        return obj.strip() == "*" or "*" in [p.strip() for p in obj.split(",")]
    if isinstance(obj, list):
        return any(_contains_wildcard_value(x) for x in obj)
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in ("default", "example", "const", "enum", "value", "origin", "origins", "allow_origins", "allowed_origins", "access-control-allow-origin"):
                if _contains_wildcard_value(v):
                    return True
            elif isinstance(v, dict) and _contains_wildcard_value(v):
                return True
    return False


# ---------------------------------------------------------------------------
# Spec auditor (ACG-001 through ACG-012)
# ---------------------------------------------------------------------------

def audit_spec(doc: Dict[str, Any], file_label: str) -> List[Finding]:
    findings: List[Finding] = []
    seen_secrets: set = set()
    seen_cors: set = set()

    # ACG-001 (CRITICAL): Hardcoded secret/token literal (auto-redacted)
    for loc, val in _walk_values(doc):
        if not isinstance(val, str):
            continue
        for rx in SECRET_PATTERNS:
            if rx.search(val):
                key = (loc, rx.pattern)
                if key in seen_secrets:
                    continue
                seen_secrets.add(key)
                findings.append(Finding(
                    rule="ACG-001",
                    severity="CRITICAL",
                    category="Secrets",
                    file=file_label,
                    location=loc,
                    message="Hardcoded token or secret literal detected in API specification.",
                    evidence=redact_secret(val)[:120],
                    remediation="Remove the literal secret immediately, rotate the credential, and use an unmistakably fake placeholder.",
                ))
                break

    # ACG-002 (CRITICAL) & ACG-003 (HIGH): servers transport checks
    servers = doc.get("servers")
    if not isinstance(servers, list) or len(servers) == 0:
        findings.append(Finding(
            rule="ACG-003",
            severity="HIGH",
            category="Transport",
            file=file_label,
            location="$.servers",
            message="Missing or empty `servers` block; HTTPS transport cannot be verified.",
            evidence="servers: missing/empty",
            remediation="Declare at least one `https://` server entry under top-level `servers`.",
        ))
    else:
        for i, srv in enumerate(servers):
            url = srv.get("url") if isinstance(srv, dict) else (srv if isinstance(srv, str) else "")
            if isinstance(url, str) and url.strip().lower().startswith("http://") and not _is_localhost_url(url.strip()):
                findings.append(Finding(
                    rule="ACG-002",
                    severity="CRITICAL",
                    category="Transport",
                    file=file_label,
                    location=f"$.servers[{i}].url",
                    message="Plain `http://` non-localhost server URL exposes API traffic to interception.",
                    evidence=url.strip(),
                    remediation="Switch the server URL to `https://` and enforce TLS 1.2+ with HSTS.",
                ))

    # ACG-004 (HIGH): Root explicit security: [] opt-out
    top_security = doc.get("security")
    has_top_security = isinstance(top_security, list) and len(top_security) > 0
    if isinstance(top_security, list) and len(top_security) == 0:
        findings.append(Finding(
            rule="ACG-004",
            severity="HIGH",
            category="Auth",
            file=file_label,
            location="$.security",
            message="Top-level `security: []` explicitly disables authentication across the API.",
            evidence="security: []",
            remediation="Define a security requirement under top-level `security` referencing `components.securitySchemes`.",
        ))

    # ACG-005 (HIGH): Wildcard CORS (*) in headers or x- extensions
    for loc, val in _walk_values(doc):
        last_key = loc.rsplit(".", 1)[-1].split("[", 1)[0].lower()
        is_cors_header = "access-control-allow-origin" in last_key
        is_cors_ext = last_key.startswith("x-") and "cors" in last_key
        if (is_cors_header or is_cors_ext) and _contains_wildcard_value(val):
            if loc in seen_cors:
                continue
            seen_cors.add(loc)
            findings.append(Finding(
                rule="ACG-005",
                severity="HIGH",
                category="CORS",
                file=file_label,
                location=loc,
                message="Wildcard CORS (`*`) detected in header or vendor extension.",
                evidence=f"{last_key}: *",
                remediation="Restrict CORS origins to an explicit allowlist of trusted `https://` domains.",
            ))

    # ACG-011 (LOW): Missing semver info.version or missing securitySchemes
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    info_ver = info.get("version")
    if not isinstance(info_ver, str) or not SEMVER_RE.match(info_ver.strip()):
        findings.append(Finding(
            rule="ACG-011",
            severity="LOW",
            category="Metadata",
            file=file_label,
            location="$.info.version",
            message="Missing or non-semver `info.version`.",
            evidence=f"info.version={info_ver!r}",
            remediation="Use strict semantic versioning (e.g., `1.0.0`) for `info.version`.",
        ))

    components = doc.get("components") if isinstance(doc.get("components"), dict) else {}
    sec_schemes = components.get("securitySchemes") or doc.get("securityDefinitions")
    if not isinstance(sec_schemes, dict) or len(sec_schemes) == 0:
        findings.append(Finding(
            rule="ACG-011",
            severity="LOW",
            category="Metadata",
            file=file_label,
            location="$.components.securitySchemes",
            message="Missing `components.securitySchemes` definition.",
            evidence="securitySchemes: missing/empty",
            remediation="Define authentication schemes (e.g., `bearerAuth`, `oauth2`, or `apiKey`) under `components.securitySchemes`.",
        ))

    # Per-path and per-operation checks
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return findings

    for path_str, path_item in paths.items():
        if not isinstance(path_str, str) or not isinstance(path_item, dict):
            continue

        # ACG-009 (LOW): Verb in REST path
        verb_seg = _path_has_verb(path_str)
        if verb_seg:
            findings.append(Finding(
                rule="ACG-009",
                severity="LOW",
                category="Naming",
                file=file_label,
                location=f"$.paths.{path_str}",
                message=f"Verb segment `{verb_seg}` used in REST path instead of resource noun.",
                evidence=path_str,
                remediation="Use plural resource nouns with HTTP methods (e.g., `GET /v1/users`, `POST /v1/orders`).",
            ))

        # ACG-010 (LOW): Unversioned path
        if not VERSIONED_PATH_RE.search(path_str):
            findings.append(Finding(
                rule="ACG-010",
                severity="LOW",
                category="Versioning",
                file=file_label,
                location=f"$.paths.{path_str}",
                message="Unversioned endpoint path (missing `/v1/`, `/v2/`, etc.).",
                evidence=path_str,
                remediation="Prefix public routes with a major version segment such as `/v1/`.",
            ))

        for method, op in path_item.items():
            method_low = str(method).lower()
            if method_low not in HTTP_METHODS or not isinstance(op, dict):
                continue
            op_loc = f"$.paths.{path_str}.{method_low}"

            # ACG-004 (HIGH): Auth opt-out or missing auth
            op_sec = op.get("security")
            if isinstance(op_sec, list) and len(op_sec) == 0:
                findings.append(Finding(
                    rule="ACG-004",
                    severity="HIGH",
                    category="Auth",
                    file=file_label,
                    location=f"{op_loc}.security",
                    message="Endpoint explicitly opts out of authentication via `security: []`.",
                    evidence=f"{method_low.upper()} {path_str} -> security: []",
                    remediation="Remove `security: []` or confirm public access is strictly intentional and rate-limited.",
                ))
            elif op_sec is None and not has_top_security:
                # Avoid duplicate if root already reported explicit security: []
                if not (isinstance(top_security, list) and len(top_security) == 0):
                    findings.append(Finding(
                        rule="ACG-004",
                        severity="HIGH",
                        category="Auth",
                        file=file_label,
                        location=op_loc,
                        message="Endpoint has no authentication requirement and no top-level `security` default.",
                        evidence=f"{method_low.upper()} {path_str} (no security)",
                        remediation="Add a top-level `security` block or per-operation `security` requirement.",
                    ))

            responses = op.get("responses") if isinstance(op.get("responses"), dict) else {}
            resp_codes = {str(k) for k in responses.keys()}

            # ACG-006 (MEDIUM): Missing 429 or RateLimit / Retry-After headers
            has_429 = "429" in resp_codes
            has_rl_headers = any(
                isinstance(r, dict) and _has_rate_limit_header(r.get("headers"))
                for r in responses.values()
            )
            if not has_429 or not has_rl_headers:
                findings.append(Finding(
                    rule="ACG-006",
                    severity="MEDIUM",
                    category="Rate Limit",
                    file=file_label,
                    location=f"{op_loc}.responses",
                    message="Missing `429` rate-limit response or `RateLimit`/`Retry-After` headers.",
                    evidence=f"429={'yes' if has_429 else 'no'}, headers={'yes' if has_rl_headers else 'no'}",
                    remediation="Add a `429` response documenting `Retry-After` and `RateLimit-*` headers.",
                ))

            # ACG-007 (MEDIUM): Missing error responses or empty response schema
            missing_errs = sorted(STANDARD_ERROR_CODES - resp_codes)
            empty_success = [
                code for code, robj in responses.items()
                if _has_empty_success_schema(str(code), robj)
            ]
            if missing_errs or empty_success:
                details = []
                if missing_errs:
                    details.append(f"missing errors: {','.join(missing_errs)}")
                if empty_success:
                    details.append(f"empty schema on: {','.join(sorted(map(str, empty_success)))}")
                findings.append(Finding(
                    rule="ACG-007",
                    severity="MEDIUM",
                    category="Errors",
                    file=file_label,
                    location=f"{op_loc}.responses",
                    message="Incomplete error responses or empty success response schema.",
                    evidence="; ".join(details),
                    remediation="Declare `400`/`401`/`403`/`404`/`500` error schemas (e.g., `application/problem+json`) and non-empty success schemas.",
                ))

            # ACG-008 (MEDIUM): Collection GET missing pagination params
            if _is_collection_get(path_str, method_low):
                pnames = _collect_param_names(path_item, op)
                if not (pnames & PAGINATION_PARAMS):
                    findings.append(Finding(
                        rule="ACG-008",
                        severity="MEDIUM",
                        category="Pagination",
                        file=file_label,
                        location=f"{op_loc}.parameters",
                        message="Collection `GET` endpoint lacks pagination parameters.",
                        evidence=f"{method_low.upper()} {path_str} (no limit/page/cursor/offset)",
                        remediation="Add bounded pagination query parameters such as `limit` and `cursor` (or `page`/`offset`).",
                    ))

            # ACG-012 (INFO): Missing operationId or summary
            missing_docs = []
            if not isinstance(op.get("operationId"), str) or not op["operationId"].strip():
                missing_docs.append("operationId")
            if not isinstance(op.get("summary"), str) or not op["summary"].strip():
                missing_docs.append("summary")
            if missing_docs:
                findings.append(Finding(
                    rule="ACG-012",
                    severity="INFO",
                    category="Docs",
                    file=file_label,
                    location=op_loc,
                    message=f"Endpoint missing {', '.join(missing_docs)}.",
                    evidence=f"{method_low.upper()} {path_str}",
                    remediation="Provide a unique `operationId` and concise `summary` for every operation.",
                ))

    return findings


def compute_score(findings: Sequence[Finding]) -> int:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    return max(0, 100 - penalty)


def summarize_counts(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# Report formatters (text, md, json, offline html)
# ---------------------------------------------------------------------------

def format_text(files: Sequence[str], findings: Sequence[Finding], score: int) -> str:
    counts = summarize_counts(findings)
    lines = [
        f"API Contract Guard v{VERSION} (YouraLabs)",
        f"Files scanned: {len(files)} | Score: {score}/100 | Findings: {len(findings)}",
        f"CRITICAL={counts['CRITICAL']} HIGH={counts['HIGH']} MEDIUM={counts['MEDIUM']} LOW={counts['LOW']} INFO={counts['INFO']}",
    ]
    if not findings:
        lines.append("PASS: No findings detected.")
        return "\n".join(lines)
    lines.append("-" * 72)
    for f in findings:
        lines.append(f"[{f.severity}] {f.rule} ({f.category}) {f.file} @ {f.location}")
        lines.append(f"  {f.message}")
        lines.append(f"  Evidence: {f.evidence}")
    return "\n".join(lines)


def format_markdown(files: Sequence[str], findings: Sequence[Finding], score: int) -> str:
    counts = summarize_counts(findings)
    lines = [
        "# API Contract Guard Audit Report",
        "",
        f"- **API Health Score:** `{score}/100`",
        f"- **Files Scanned:** `{len(files)}`",
        f"- **Total Findings:** `{len(findings)}`",
        f"- **Breakdown:** CRITICAL `{counts['CRITICAL']}` | HIGH `{counts['HIGH']}` | MEDIUM `{counts['MEDIUM']}` | LOW `{counts['LOW']}` | INFO `{counts['INFO']}`",
        "",
    ]
    if not findings:
        lines.append("All checked OpenAPI specifications passed with zero findings.")
        return "\n".join(lines)
    lines.extend([
        "| Rule | Severity | Category | Location | Finding | Evidence |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    for f in findings:
        msg = f.message.replace("|", "\\|")
        ev = f.evidence.replace("|", "\\|")
        loc = f"`{f.file}` `{f.location}`"
        lines.append(f"| `{f.rule}` | **{f.severity}** | {f.category} | {loc} | {msg} | `{ev}` |")
    return "\n".join(lines)


def format_json(files: Sequence[str], findings: Sequence[Finding], score: int) -> str:
    payload = {
        "tool": "api-contract-guard",
        "author": "YouraLabs",
        "version": VERSION,
        "score": score,
        "files_scanned": len(files),
        "files": list(files),
        "summary": summarize_counts(findings),
        "total_findings": len(findings),
        "findings": [asdict(f) for f in findings],
    }
    return json.dumps(payload, indent=2)


def format_html(files: Sequence[str], findings: Sequence[Finding], score: int) -> str:
    counts = summarize_counts(findings)
    total = max(1, len(findings))
    score_color = "#22c55e" if score >= 85 else ("#f59e0b" if score >= 60 else "#ef4444")

    badge_colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#f59e0b",
        "LOW": "#38bdf8",
        "INFO": "#94a3b8",
    }

    rows = []
    for f in findings:
        bc = badge_colors.get(f.severity, "#94a3b8")
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(f.rule)}</code></td>"
            f"<td><span class='badge' style='background:{bc}22;color:{bc};border:1px solid {bc}55'>{html.escape(f.severity)}</span></td>"
            f"<td>{html.escape(f.category)}</td>"
            f"<td><div class='loc'>{html.escape(f.file)}</div><div class='subloc'>{html.escape(f.location)}</div></td>"
            f"<td><div>{html.escape(f.message)}</div><div class='rem'>Fix: {html.escape(f.remediation)}</div></td>"
            f"<td><code>{html.escape(f.evidence)}</code></td>"
            "</tr>"
        )
    if not rows:
        rows.append("<tr><td colspan='6' class='empty'>Clean scan — zero findings detected.</td></tr>")

    bars = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        c = counts[sev]
        pct = round((c / total) * 100) if findings else 0
        bc = badge_colors[sev]
        bars.append(
            f"<div class='bar-row'><span class='bar-lbl'>{sev}</span>"
            f"<div class='bar-track'><div class='bar-fill' style='width:{pct}%;background:{bc}'></div></div>"
            f"<span class='bar-cnt'>{c}</span></div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>API Contract Guard — YouraLabs Report</title>
<style>
  :root {{
    --bg: #0b1020; --panel: #121a30; --border: #24304f;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #6366f1;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 28px; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: radial-gradient(circle at top right, #1e2952 0%, var(--bg) 52%);
    color: var(--text); line-height: 1.45;
  }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  .hdr {{
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap;
    gap: 12px; margin-bottom: 22px; padding-bottom: 14px; border-bottom: 1px solid var(--border);
  }}
  .brand {{ font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }}
  .brand span {{ color: #818cf8; }}
  .meta {{ color: var(--muted); font-size: 13px; }}
  .kpis {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 14px; margin-bottom: 20px;
  }}
  .card {{
    background: rgba(18, 26, 48, 0.88); border: 1px solid var(--border);
    border-radius: 12px; padding: 16px 18px;
  }}
  .kpi-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }}
  .kpi-val {{ font-size: 28px; font-weight: 700; margin-top: 6px; }}
  .bars {{ margin-bottom: 20px; }}
  .bar-row {{ display: flex; align-items: center; gap: 10px; margin: 7px 0; font-size: 12px; }}
  .bar-lbl {{ width: 72px; color: var(--muted); font-weight: 600; }}
  .bar-track {{ flex: 1; height: 9px; background: #1a2440; border-radius: 99px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 99px; }}
  .bar-cnt {{ width: 28px; text-align: right; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; background: #0f162a; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; color: #c7d2fe; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 700; }}
  .loc {{ font-weight: 600; }}
  .subloc {{ color: var(--muted); font-size: 11px; word-break: break-all; }}
  .rem {{ color: var(--muted); font-size: 12px; margin-top: 4px; }}
  .empty {{ text-align: center; color: #22c55e; padding: 26px; font-weight: 600; }}
  footer {{ margin-top: 18px; color: var(--muted); font-size: 12px; text-align: right; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div class="brand">API Contract <span>Guard</span></div>
    <div class="meta">YouraLabs &middot; Offline Report &middot; v{html.escape(VERSION)}</div>
  </div>
  <div class="kpis">
    <div class="card"><div class="kpi-label">API Health Score</div><div class="kpi-val" style="color:{score_color}">{score}/100</div></div>
    <div class="card"><div class="kpi-label">Specs Scanned</div><div class="kpi-val">{len(files)}</div></div>
    <div class="card"><div class="kpi-label">Critical / High</div><div class="kpi-val" style="color:#f97316">{counts['CRITICAL'] + counts['HIGH']}</div></div>
    <div class="card"><div class="kpi-label">Total Findings</div><div class="kpi-val">{len(findings)}</div></div>
  </div>
  <div class="card bars">
    <div class="kpi-label" style="margin-bottom:8px">Severity Breakdown</div>
    {''.join(bars)}
  </div>
  <div class="card" style="padding:0;overflow:auto">
    <table>
      <thead><tr><th>Rule</th><th>Severity</th><th>Category</th><th>Location</th><th>Issue &amp; Remediation</th><th>Evidence</th></tr></thead>
      <tbody>{''.join(rows)}</tbody>
    </table>
  </div>
  <footer>Zero-dependency offline audit &middot; MIT License &copy; 2026 YouraLabs</footer>
</div>
</body>
</html>
"""


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Audit OpenAPI JSON/YAML specs for security and contract issues.")
    parser.add_argument("target", help="Path to an OpenAPI spec file (.json/.yaml/.yml) or directory.")
    parser.add_argument("--format", choices=("text", "md", "json", "html"), default="text", help="Output format.")
    parser.add_argument("--out", help="Write report output to a file path instead of stdout.")
    parser.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"), default=None,
                        help="Exit with code 1 if any finding meets or exceeds this severity.")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 2

    spec_files = discover_specs(target)
    if not spec_files:
        print(f"Error: no OpenAPI JSON/YAML specs found at {target}", file=sys.stderr)
        return 2

    all_findings: List[Finding] = []
    file_labels: List[str] = []
    base = target.parent if target.is_file() else target
    for sp in spec_files:
        try:
            doc = load_spec(sp)
        except Exception as exc:
            print(f"Error: failed to parse {sp}: {exc}", file=sys.stderr)
            return 2
        try:
            rel = str(sp.relative_to(base)).replace("\\", "/")
        except ValueError:
            rel = sp.name
        file_labels.append(rel)
        if isinstance(doc, dict):
            all_findings.extend(audit_spec(doc, rel))

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity.lower(), 0), f.rule, f.location))
    score = compute_score(all_findings)

    if args.format == "md":
        rendered = format_markdown(file_labels, all_findings, score)
    elif args.format == "json":
        rendered = format_json(file_labels, all_findings, score)
    elif args.format == "html":
        rendered = format_html(file_labels, all_findings, score)
    else:
        rendered = format_text(file_labels, all_findings, score)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f.severity.lower(), -1) >= threshold for f in all_findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
