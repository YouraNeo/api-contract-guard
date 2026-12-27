# Changelog — YouraLabs

All notable changes to `api-contract-guard` are documented here.

## v1.0.0 — 2026-12-27

### Added
- Initial 100% YouraLabs-original clean-slate release under MIT License (`Copyright (c) 2026 YouraLabs`).
- Zero-dependency Python 3.9+ stdlib scanner (`scripts/audit_api.py`) supporting OpenAPI `.json`, `.yaml`, and `.yml` via a built-in lightweight YAML parser (no PyYAML required).
- Complete `ACG-001` through `ACG-012` rule engine covering secrets (auto-redacted to `[REDACTED]`), transport security, missing `servers`, auth opt-outs (`security: []`), wildcard CORS, rate-limit responses/headers, error responses & empty schemas, collection pagination, REST naming verbs, path versioning, metadata/securitySchemes, and operation documentation.
- Multi-format reporting (`text`, `md`, `json`, offline `html` dashboard), `--out` file output, `--fail-on` CI gating, and `0-100` API Health Score.
- Reference guides: `references/owasp-api-checklist.md` and `references/contract-standards.md`.
- Unit test suite (`tests/test_audit_api.py`) covering vulnerable JSON, vulnerable YAML, clean hardened JSON (`100/100`), and output formats.
