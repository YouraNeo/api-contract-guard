# OWASP API Security Top 10 Checklist

Quick remediation reference for `api-contract-guard` findings.

## Top 10 Mapping

| OWASP API Risk | Related Rules | Primary Contract Control |
| --- | --- | --- |
| **API1:2023** Broken Object Level Authorization (BOLA/IDOR) | `ACG-004`, `ACG-007` | Require scoped auth on every resource path; return `403`/`404` consistently without leaking existence |
| **API2:2023** Broken Authentication | `ACG-001`, `ACG-004`, `ACG-011` | Define `components.securitySchemes`, enforce top-level `security`, remove `security: []`, rotate leaked tokens |
| **API3:2023** Broken Object Property Level Authorization | `ACG-007` | Define explicit request/response schemas; reject unexpected properties (`additionalProperties: false`) |
| **API4:2023** Unrestricted Resource Consumption | `ACG-006`, `ACG-008` | Require pagination (`limit`/`cursor`) on collection `GET` endpoints and declare `429` with `Retry-After` / `RateLimit-*` |
| **API5:2023** Broken Function Level Authorization | `ACG-004`, `ACG-009` | Enforce role/scope arrays inside `security` requirements on admin/mutating endpoints |
| **API6:2023** Unrestricted Access to Sensitive Business Flows | `ACG-006` | Document rate limits and idempotency headers on checkout, signup, and password-reset endpoints |
| **API7:2023** Server Side Request Forgery (SSRF) | `ACG-007` | Constrain URL-typed schema inputs with `format: uri`, allowlists, and strict length bounds |
| **API8:2023** Security Misconfiguration | `ACG-002`, `ACG-003`, `ACG-005` | Require `https://` in `servers`, disallow wildcard `*` CORS with credentials, document explicit error schemas |
| **API9:2023** Improper Inventory Management | `ACG-010`, `ACG-011`, `ACG-012` | Version paths (`/v1/`), use semver `info.version`, give every operation an `operationId` and `summary` |
| **API10:2023** Unsafe Consumption of APIs | `ACG-002`, `ACG-007` | Validate upstream responses against strict OpenAPI schemas over TLS |

## Remediation Snippets

### HTTPS Servers & Auth Baseline (`ACG-002`, `ACG-003`, `ACG-004`, `ACG-011`)

```yaml
info:
  title: Orders API
  version: 1.2.0
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
```

### Explicit CORS Header (`ACG-005`)

Avoid `"*"` in `Access-Control-Allow-Origin`. Reflect or list trusted origins:

```yaml
headers:
  Access-Control-Allow-Origin:
    schema:
      type: string
      enum:
        - https://app.example.com
```

### Rate-Limit Response (`ACG-006`)

```yaml
"429":
  description: Too Many Requests
  headers:
    Retry-After:
      schema:
        type: integer
        example: 60
    RateLimit-Remaining:
      schema:
        type: integer
  content:
    application/problem+json:
      schema:
        $ref: "#/components/schemas/Problem"
```

### Secret Hygiene (`ACG-001`)

Never place live API keys, tokens, or AWS access keys in `example`, `default`, or `description` fields. Use unmistakable placeholders such as `REPLACE_WITH_TOKEN` or reference environment variables in documentation.
