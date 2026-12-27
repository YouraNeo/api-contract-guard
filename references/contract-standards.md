# REST API Contract Standards

Concise checklist for OpenAPI 3.1 contract quality, versioning, pagination, and error envelopes.

## 1. Versioning (`ACG-010`, `ACG-011`)

- Prefix public routes with a major version segment: `/v1/orders`, `/v2/orders`.
- Keep `info.version` in strict semantic versioning (`MAJOR.MINOR.PATCH`, e.g., `1.0.0`).
- Introduce breaking changes only under a new major path segment; deprecate old operations with `deprecated: true`.

## 2. Resource Naming (`ACG-009`)

Use plural nouns and HTTP methods rather than RPC verbs:

| Avoid | Prefer |
| --- | --- |
| `GET /v1/getUsers` | `GET /v1/users` |
| `POST /v1/createOrder` | `POST /v1/orders` |
| `PUT /v1/updateUser/{id}` | `PATCH /v1/users/{id}` |
| `DELETE /v1/deleteItem/{id}` | `DELETE /v1/items/{id}` |

## 3. Collection Pagination (`ACG-008`)

Every collection `GET` endpoint should bound result sizes with explicit query parameters (`cursor` preferred for large datasets, or `limit` + `offset` / `page`):

```json
{
  "parameters": [
    {
      "name": "limit",
      "in": "query",
      "schema": { "type": "integer", "minimum": 1, "maximum": 100, "default": 25 }
    },
    {
      "name": "cursor",
      "in": "query",
      "schema": { "type": "string" }
    }
  ]
}
```

## 4. Standard Error Envelope (`ACG-007`)

Use RFC 9457 / `application/problem+json` consistently across `400`, `401`, `403`, `404`, `429`, and `500`:

```json
{
  "type": "https://api.example.com/problems/validation-error",
  "title": "Invalid request payload",
  "status": 400,
  "detail": "Field 'quantity' must be greater than zero.",
  "instance": "/v1/orders"
}
```

## 5. OpenAPI 3.1 Readiness Checklist

- `openapi` set to `3.1.0` (or `3.0.x`).
- Every non-`204` success response defines a concrete `content` media type and non-empty `schema`.
- Every operation defines a unique `operationId` (`ACG-012`) and concise `summary` (`ACG-012`).
- Reusable components (`Problem`, `PageInfo`, `bearerAuth`) live under `components/`.
- No inline credentials, internal hostnames, or wildcard CORS headers in specs.
