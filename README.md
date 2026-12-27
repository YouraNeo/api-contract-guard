# API Contract Guard (`YouraLabs`)

Offline, zero-dependency OpenAPI 3.x / Swagger security and REST contract auditor.
Runs with Python 3.9+ standard library only — **no PyYAML, no installs, no network access**.

## Quick Start

```bash
# Terminal summary
python scripts/audit_api.py path/to/openapi.yaml

# Markdown audit report
python scripts/audit_api.py path/to/specs/ --format md

# Machine-readable JSON with CI gate
python scripts/audit_api.py openapi.json --format json --fail-on high

# Offline HTML dashboard
python scripts/audit_api.py openapi.yaml --format html --out api-audit-report.html
```

## What It Checks (`ACG-001` – `ACG-012`)

- **CRITICAL:** Hardcoded secrets/tokens (auto-redacted to `[REDACTED]`), plain `http://` non-localhost servers.
- **HIGH:** Missing `servers` block, `security: []` opt-outs / missing auth, wildcard CORS (`*`).
- **MEDIUM:** Missing `429` / rate-limit headers, missing error responses or empty response schemas, unpaginated collection `GET` endpoints.
- **LOW:** Verbs in REST paths, unversioned paths, missing semver `info.version` or `securitySchemes`.
- **INFO:** Missing `operationId` or `summary`.

## Testing

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 YouraLabs.
