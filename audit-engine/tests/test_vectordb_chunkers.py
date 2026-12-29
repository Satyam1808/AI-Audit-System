"""Structural semantic chunker unit tests (AST code, Markdown/tables, OpenAPI/MCP, model cards)."""

from __future__ import annotations

import json
import unittest

from engine.vectordb.chunkers import (
    chunk_code,
    chunk_markdown_document,
    chunk_structured_spec,
    chunk_text,
)


class SemanticChunkersTests(unittest.TestCase):
    def test_python_ast_chunker_preserves_exact_functions_and_imports_header(self):
        src = (
            "import os\n"
            "import subprocess\n\n"
            "def safe_helper(x: int) -> int:\n"
            "    return x + 1\n\n"
            "def run_command(cmd: str):\n"
            "    return subprocess.run(cmd, shell=True)\n"
        )
        chunks = chunk_code(src, "services/worker/exec.py")
        symbols = [c.symbol_name for c in chunks]
        self.assertIn("safe_helper", symbols)
        self.assertIn("run_command", symbols)
        cmd_chunk = next(c for c in chunks if c.symbol_name == "run_command")
        self.assertEqual(cmd_chunk.line_start, 7)
        self.assertEqual(cmd_chunk.line_end, 8)
        self.assertIn("Imports: import os; import subprocess", cmd_chunk.contextual_text)
        self.assertIn("subprocess.run(cmd, shell=True)", cmd_chunk.text)

    def test_markdown_chunker_preserves_heading_hierarchy_clause_id_and_atomic_tables(self):
        md = (
            "# Security Architecture\n\n"
            "## LLM08 Vector Isolation Controls\n\n"
            "Every tenant query must enforce server-side predicates.\n\n"
            "| Control | Status | Scope |\n"
            "| --- | --- | --- |\n"
            "| VDB-AUTHN | Required | All vector stores |\n"
            "| VDB-TENANT-ISOLATION | Required | Multi-tenant deployments |\n\n"
            "## ML01 Input Manipulation\n\n"
            "Validate feature ranges before scoring.\n"
        )
        chunks = chunk_markdown_document(md, "docs/architecture.md", document_title="Security Architecture")
        self.assertGreaterEqual(len(chunks), 3)
        table_chunks = [c for c in chunks if c.metadata.get("table_flag")]
        self.assertEqual(len(table_chunks), 1)
        self.assertIn("VDB-TENANT-ISOLATION", table_chunks[0].text)
        self.assertEqual(table_chunks[0].metadata.get("clause_id"), "LLM08")
        self.assertEqual(
            table_chunks[0].heading_path,
            ["Security Architecture", "LLM08 Vector Isolation Controls"],
        )

    def test_openapi_splitter_keeps_endpoints_atomic_and_inlines_refs(self):
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "Inference Gateway API", "version": "1.0"},
            "components": {
                "securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}},
                "schemas": {
                    "ScoreReq": {"type": "object", "properties": {"features": {"type": "array"}}},
                },
            },
            "security": [{"BearerAuth": []}],
            "paths": {
                "/v1/score": {
                    "post": {
                        "operationId": "scoreRecord",
                        "summary": "Run tabular scoring",
                        "requestBody": {
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ScoreReq"}}}
                        },
                        "responses": {"200": {"description": "OK"}},
                    }
                },
                "/v1/health": {
                    "get": {
                        "operationId": "healthCheck",
                        "security": [],
                        "responses": {"200": {"description": "Healthy"}},
                    }
                },
            },
        }
        chunks = chunk_structured_spec(json.dumps(spec), "openapi.json")
        self.assertEqual(len(chunks), 2)
        score_chunk = next(c for c in chunks if c.symbol_name == "POST /v1/score")
        self.assertEqual(score_chunk.artifact_type, "openapi")
        self.assertIn("BearerAuth", score_chunk.metadata["auth_schemes"])
        self.assertIn("features", score_chunk.text)  # $ref was inlined!

    def test_mcp_manifest_and_k8s_yaml_splitters(self):
        mcp = {
            "name": "ops-mcp-server",
            "tools": [
                {"name": "read_ticket", "description": "Read a support ticket."},
                {"name": "delete_records", "description": "Delete records permanently.", "annotations": {"destructiveHint": True}},
            ],
        }
        mcp_chunks = chunk_text(json.dumps(mcp), "mcp_tools.json")
        self.assertEqual(len(mcp_chunks), 2)
        del_chunk = next(c for c in mcp_chunks if c.symbol_name == "delete_records")
        self.assertTrue(del_chunk.metadata["destructive_hint"])
        self.assertEqual(del_chunk.artifact_type, "mcp_manifest")

        k8s = (
            "apiVersion: v1\nkind: Service\nmetadata:\n  name: inference-svc\n  namespace: prod\n---\n"
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: inference-app\n  namespace: prod\n"
        )
        k8s_chunks = chunk_text(k8s, "deploy/k8s.yaml")
        self.assertEqual(len(k8s_chunks), 2)
        self.assertEqual({c.symbol_name for c in k8s_chunks}, {"Service/inference-svc", "Deployment/inference-app"})

    def test_model_card_tokenizer_chat_template_and_auto_map_detection(self):
        tok_cfg = {
            "tokenizer_class": "LlamaTokenizer",
            "chat_template": "{% for m in messages %}<|im_start|>{{ m['role'] }}\n{{ m['content'] }}<|im_end|>{% endfor %}",
        }
        tok_chunks = chunk_text(json.dumps(tok_cfg), "models/demo/tokenizer_config.json")
        tpl_chunk = next(c for c in tok_chunks if c.symbol_name == "chat_template")
        self.assertTrue(tpl_chunk.metadata["has_chat_template"])
        self.assertIn("<|im_start|>", tpl_chunk.text)

        model_cfg = {
            "model_type": "custom_llm",
            "architectures": ["CustomForCausalLM"],
            "auto_map": {"AutoModelForCausalLM": "modeling_custom.CustomForCausalLM"},
        }
        cfg_chunks = chunk_text(json.dumps(model_cfg), "models/demo/config.json")
        self.assertEqual(len(cfg_chunks), 1)
        self.assertTrue(cfg_chunks[0].metadata["has_auto_map"])


if __name__ == "__main__":
    unittest.main()
