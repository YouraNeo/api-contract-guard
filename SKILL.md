---
name: api-contract-guard
description: >-
  Audit OpenAPI 3.x/Swagger JSON and YAML specifications for hardcoded secrets,
  insecure HTTP servers, missing auth or security: [] opt-outs, wildcard CORS,
  missing rate-limit and error schemas, unpaginated collections, and REST contract
  anti-patterns using a zero-dependency local Python scanner.
license: MIT
author: YouraLabs
version: 1.0.0
compatibility:
  - claude-code
  - antigravity
  - cursor
  - codex-cli
  - gemini-cli
  - deepseek
network_access: none
---

# API Contract Guard (`YouraLabs`)

Offline, zero-dependency OpenAPI security & REST contract auditor.
Runs locally with Python 3.9+ standard library only — **zero external API hosts**,
**zero installs** (built-in YAML analyzer, no PyYAML needed), and **zero network calls**.

## When to Activate

- Reviewing, designing, or auditing OpenAPI `.json`, `.yaml`, or `.yml` specs before release.
- Checking API contracts for auth opt-outs (`security: []`), plain `http://` servers, wildcard CORS, or leaked tokens.
- Standardizing versioning (`/v1/`), pagination, `429` rate-limit headers, and error response schemas.

## Core Workflow

1. **Run the deterministic scanner first:**
   ```bash
   python scripts/audit_api.py <spec-or-dir> --format md
   ```
   Options:
   - `--format text` (compact terminal summary, default)
   - `--format md` (structured Markdown audit report)
   - `--format json` (machine-readable output for agents/CI)
   - `--format html --out api-audit-report.html` (self-contained offline HTML dashboard)
   - `--out <file>` (write report to a UTF-8 file instead of stdout)
   - `--fail-on critical|high|medium|low|info` (exits `1` when threshold met)

2. **Remediate strictly by severity (`CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW` -> `INFO`):**
   - Load `references/owasp-api-checklist.md` for OWASP API Security Top 10 mappings and remediation snippets.
   - Load `references/contract-standards.md` for REST versioning, pagination, `problem+json` error envelopes, and OpenAPI 3.1 checklists.

3. **Re-run the scanner to verify improvement:**
   ```bash
   python scripts/audit_api.py <spec-or-dir> --fail-on high
   ```
   Report before/after API Health Score (`0-100`), files scanned, and exact rules resolved.

## Rule Coverage (`ACG-001` - `ACG-012`)

| Rule | Severity | Category | Check |
| --- | --- | --- | --- |
| `ACG-001` | CRITICAL | Secrets | Hardcoded token/secret literal (`ghp_`, `github_pat_`, `AKIA`, `sk-`, auto-redacted to `[REDACTED]`) |
| `ACG-002` | CRITICAL | Transport | Plain `http://` non-localhost server URL in `servers` |
| `ACG-003` | HIGH | Transport | Missing `servers` block (no free HTTPS points when absent) |
| `ACG-004` | HIGH | Auth | Explicit `security: []` opt-out or missing auth with no top-level `security` |
| `ACG-005` | HIGH | CORS | Wildcard CORS (`*`) in headers or `x-` extensions |
| `ACG-006` | MEDIUM | Rate Limit | Missing `429` response or `RateLimit`/`Retry-After` headers |
| `ACG-007` | MEDIUM | Errors | Missing error responses (`400`/`401`/`403`/`404`/`500`) or empty response schema |
| `ACG-008` | MEDIUM | Pagination | Collection `GET` endpoint missing pagination params (`limit`, `page`, `cursor`, `offset`) |
| `ACG-009` | LOW | Naming | Verb in REST path (e.g., `/getUsers`, `/createOrder`, `/deleteItem`, `/updateUser`) |
| `ACG-010` | LOW | Versioning | Unversioned path (missing `/v1/`, `/v2/`, etc.) |
| `ACG-011` | LOW | Metadata | Missing semver `info.version` or missing `components.securitySchemes` |
| `ACG-012` | INFO | Docs | Missing `operationId` or `summary` on endpoint |

## Security & Portability Guarantee

- **Zero network access:** Python 3.9+ stdlib only (`re`, `json`, `html`, `pathlib`, `argparse`).
- **UTF-8 & CRLF safe:** Works identically on Windows PowerShell, macOS, and Linux.
- **100% YouraLabs-Original Edition:** MIT License — Copyright (c) 2026 YouraLabs.
