import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "audit_api.py"
SPEC = importlib.util.spec_from_file_location("audit_api", SCRIPT_PATH)
audit_api = importlib.util.module_from_spec(SPEC)
import sys
sys.modules["audit_api"] = audit_api
SPEC.loader.exec_module(audit_api)

FAKE_GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0"
FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def make_vulnerable_json_spec(include_servers: bool = True) -> dict:
    spec = {
        "openapi": "3.1.0",
        "info": {
            "title": "Vulnerable Demo API",
            "version": "v1",
            "description": f"Debug token {FAKE_GH_TOKEN}",
        },
        "x-cors": {
            "allow_origins": ["*"],
        },
        "security": [],
        "paths": {
            "/getUsers": {
                "get": {
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "headers": {
                                "Access-Control-Allow-Origin": {
                                    "schema": {"type": "string", "default": "*"}
                                }
                            },
                            "content": {
                                "application/json": {
                                    "schema": {}
                                }
                            },
                        }
                    },
                }
            },
            "/createOrder": {
                "post": {
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object"},
                                    "example": {"apiKey": FAKE_AWS_KEY},
                                }
                            },
                        }
                    }
                }
            },
        },
    }
    if include_servers:
        spec["servers"] = [{"url": "http://api.insecure.example.com"}]
    return spec


def make_clean_json_spec() -> dict:
    problem_ref = {"$ref": "#/components/schemas/Problem"}
    error_responses = {
        "400": {"description": "Bad Request", "content": {"application/problem+json": {"schema": problem_ref}}},
        "401": {"description": "Unauthorized", "content": {"application/problem+json": {"schema": problem_ref}}},
        "403": {"description": "Forbidden", "content": {"application/problem+json": {"schema": problem_ref}}},
        "404": {"description": "Not Found", "content": {"application/problem+json": {"schema": problem_ref}}},
        "429": {
            "description": "Too Many Requests",
            "headers": {
                "Retry-After": {"schema": {"type": "integer"}},
                "RateLimit-Remaining": {"schema": {"type": "integer"}},
            },
            "content": {"application/problem+json": {"schema": problem_ref}},
        },
        "500": {"description": "Server Error", "content": {"application/problem+json": {"schema": problem_ref}}},
    }
    return {
        "openapi": "3.1.0",
        "info": {"title": "Hardened Orders API", "version": "1.2.0"},
        "servers": [{"url": "https://api.example.com"}],
        "security": [{"bearerAuth": []}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
            },
            "schemas": {
                "Problem": {
                    "type": "object",
                    "properties": {"title": {"type": "string"}, "status": {"type": "integer"}},
                },
                "OrderList": {
                    "type": "object",
                    "properties": {"items": {"type": "array", "items": {"type": "object"}}},
                },
            },
        },
        "paths": {
            "/v1/orders": {
                "get": {
                    "operationId": "listOrders",
                    "summary": "List orders with cursor pagination",
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "maximum": 100}},
                        {"name": "cursor", "in": "query", "schema": {"type": "string"}},
                    ],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "headers": {"RateLimit-Remaining": {"schema": {"type": "integer"}}},
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/OrderList"}}},
                        },
                        **error_responses,
                    },
                }
            }
        },
    }


VULNERABLE_YAML = f"""openapi: "3.0.3"
info:
  title: Legacy YAML API
  version: draft
  description: "key={FAKE_GH_TOKEN}"
servers:
  - url: http://legacy.example.com
security: []
paths:
  /deleteItem:
    get:
      security: []
      responses:
        "200":
          description: OK
          headers:
            Access-Control-Allow-Origin:
              schema:
                type: string
                default: "*"
"""


class TestAuditApi(unittest.TestCase):
    def test_vulnerable_json_catches_all_12_rules_and_redacts(self):
        doc_with_http = make_vulnerable_json_spec(include_servers=True)
        findings = audit_api.audit_spec(doc_with_http, "vuln-http.json")
        rules = {f.rule for f in findings}

        doc_no_servers = make_vulnerable_json_spec(include_servers=False)
        findings_no_srv = audit_api.audit_spec(doc_no_servers, "vuln-nosrv.json")
        rules |= {f.rule for f in findings_no_srv}

        expected = {f"ACG-{i:03d}" for i in range(1, 13)}
        self.assertEqual(expected, rules, f"Missing rules: {sorted(expected - rules)}")

        # Ensure secrets are strictly redacted in evidence
        secret_findings = [f for f in findings if f.rule == "ACG-001"]
        self.assertGreaterEqual(len(secret_findings), 2)
        for sf in secret_findings:
            self.assertIn("[REDACTED]", sf.evidence)
            self.assertNotIn(FAKE_GH_TOKEN, sf.evidence)
            self.assertNotIn(FAKE_AWS_KEY, sf.evidence)

        # Ensure security: [] is explicitly flagged
        sec_findings = [f for f in findings if f.rule == "ACG-004"]
        self.assertTrue(any("security: []" in f.evidence for f in sec_findings))

    def test_vulnerable_yaml_without_pyyaml(self):
        parsed = audit_api.parse_yaml_light(VULNERABLE_YAML)
        self.assertIsInstance(parsed, dict)
        self.assertEqual(parsed.get("openapi"), "3.0.3")
        self.assertEqual(parsed.get("servers")[0]["url"], "http://legacy.example.com")

        findings = audit_api.audit_spec(parsed, "legacy.yaml")
        rules = {f.rule for f in findings}
        for required in ("ACG-001", "ACG-002", "ACG-004", "ACG-005", "ACG-006", "ACG-007", "ACG-008", "ACG-009", "ACG-010", "ACG-011", "ACG-012"):
            self.assertIn(required, rules, f"Missing {required} in YAML scan")

    def test_clean_hardened_json_scores_100(self):
        doc = make_clean_json_spec()
        findings = audit_api.audit_spec(doc, "clean.json")
        score = audit_api.compute_score(findings)
        self.assertEqual(findings, [])
        self.assertEqual(score, 100)

    def test_output_formats_and_cli_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            spec_file = tmp_path / "vuln.json"
            spec_file.write_text(json.dumps(make_vulnerable_json_spec()), encoding="utf-8")

            # JSON output + --out + --fail-on critical -> exit 1
            out_json = tmp_path / "report.json"
            rc = audit_api.main([str(spec_file), "--format", "json", "--out", str(out_json), "--fail-on", "critical"])
            self.assertEqual(rc, 1)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["tool"], "api-contract-guard")
            self.assertLess(data["score"], 100)
            self.assertNotIn(FAKE_GH_TOKEN, out_json.read_text(encoding="utf-8"))

            # Markdown output
            out_md = tmp_path / "report.md"
            audit_api.main([str(spec_file), "--format", "md", "--out", str(out_md)])
            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("# API Contract Guard Audit Report", md_text)
            self.assertIn("ACG-001", md_text)

            # Offline HTML output
            out_html = tmp_path / "report.html"
            audit_api.main([str(spec_file), "--format", "html", "--out", str(out_html)])
            html_text = out_html.read_text(encoding="utf-8")
            self.assertIn("API Contract Guard", html_text)
            self.assertIn("API Health Score", html_text)
            self.assertNotIn(FAKE_GH_TOKEN, html_text)


if __name__ == "__main__":
    unittest.main()
