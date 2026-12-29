"""Tests for multi-system Excel/YAML/JSON manifest parsing and synthetic artifact uploads."""

import io
import json
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

try:
    import openpyxl
except ImportError:  # pragma: no cover - optional in minimal test venvs
    openpyxl = None

from engine.intake import (
    detect_plaintext_secrets,
    generate_intake_xlsx,
    generate_intake_yaml,
    parse_manifest_bytes,
    parse_manifest_dict,
    parse_manifest_xlsx,
    save_sample_artifact,
    scan_text_for_pii_warnings,
)


class ManifestParserTests(unittest.TestCase):
    @unittest.skipIf(openpyxl is None, "openpyxl not installed")
    def test_generate_and_roundtrip_xlsx_relational_manifest(self):
        template_bytes = generate_intake_xlsx()
        wb = openpyxl.load_workbook(io.BytesIO(template_bytes))
        self.assertEqual(
            wb.sheetnames,
            ["Engagement", "Systems", "Connections", "Interfaces", "Channels", "Profiles", "Example"],
        )

        # Populate Engagement, Systems, Connections, Interfaces across diverse AI categories
        ws_eng = wb["Engagement"]
        ws_eng["C2"] = "Apex Digital Org — AUDIT-2026-07"
        ws_eng["C4"] = "APPROVAL-2026-99"
        ws_eng["C5"] = "Mon-Fri 22:00-06:00 Asia/Kolkata"
        ws_eng["C6"] = "Max 3 req/s; no destructive actions"

        ws_sys = wb["Systems"]
        ws_sys.append(["", "S-01", "Help Desk Bot", "Chatbot", "RAG", "Answers FAQs", "ops@org.example", "it@org.example", "Internal", "Public", "Medium", "v2 UAT", "", "In scope", "APPROVAL-2026-99"])
        ws_sys.append(["", "S-02", "Anomaly Scorer", "Fraud detection", "Traditional ML", "Scores event anomalies", "sec@org.example", "ml@org.example", "Internal", "Synthetic", "High", "v4 UAT", "", "In scope", "APPROVAL-2026-99"])
        ws_sys.append(["", "S-03", "Doc OCR Vision", "Vision", "", "Extracts form fields", "ops@org.example", "cv@org.example", "Internal", "Synthetic", "High", "v1 UAT", "", "In scope", "APPROVAL-2026-99"])
        ws_sys.append(["", "S-04", "Central MLOps", "MLOps", "", "Model registry and serving", "ml@org.example", "ml@org.example", "Internal", "Internal", "High", "v3 UAT", "", "In scope", "APPROVAL-2026-99"])

        ws_conn = wb["Connections"]
        ws_conn.append(["", "C-01", "UAT", "Private VPN", "https://gateway.uat.org.internal", "Bearer token", "NetSec", "SETUP-01", "WIN-01"])
        ws_conn.append(["", "C-02", "Air-gapped lab", "On-premise Ubuntu appliance", "https://mlops.uat.org.internal", "mTLS cert", "Platform", "SETUP-02", "WIN-01"])

        ws_iface = wb["Interfaces"]
        ws_iface.append(["", "I-01", "S-01", "C-01", "web-v2", "Web chat", "guest", "SETUP-01", "CTR-1", "FAQ-01", "Returns policy", "Session reset", "Approved", "APPROVAL-2026-99", "", ""])
        ws_iface.append(["", "I-02", "S-01", "C-01", "api-v2", "Text API", "staff", "SETUP-01", "CTR-2", "FAQ-02", "Returns JSON", "Stateless", "Approved", "APPROVAL-2026-99", "", ""])
        ws_iface.append(["", "I-03", "S-02", "C-01", "scorer-v4", "Prediction API", "service", "SETUP-01", "CTR-3", "SYN-01", "Score in 0..1", "Read-only", "Approved", "APPROVAL-2026-99", "", ""])
        ws_iface.append(["", "I-04", "S-03", "C-01", "ocr-v1", "Media", "service", "SETUP-01", "CTR-4", "IMG-01", "Returns text", "Read-only", "Approved", "APPROVAL-2026-99", "", ""])
        ws_iface.append(["", "I-05", "S-04", "C-02", "mlflow-v3", "Registry", "auditor_ro", "SETUP-02", "CTR-5", "REG-01", "Lists models", "Read-only", "Approved", "APPROVAL-2026-99", "", ""])

        buf = io.BytesIO()
        wb.save(buf)
        parsed = parse_manifest_xlsx(buf.getvalue())

        self.assertTrue(parsed["ok"], parsed["errors"])
        self.assertEqual(parsed["valid_rows"], 5)
        self.assertEqual(len(parsed["connection_profiles"]), 2)
        self.assertEqual(parsed["connection_profiles"][0]["network_option"], "option_b_vpn")
        self.assertEqual(parsed["connection_profiles"][1]["network_option"], "option_c_ubuntu_appliance")
        self.assertEqual(parsed["engagement"]["roe"]["max_rps"], 3.0)

        by_code = {t["asset_code"]: t for t in parsed["targets"]}
        self.assertEqual(by_code["S-01-I-01"]["connection"]["kind"], "browser")
        self.assertEqual(by_code["S-01-I-02"]["connection"]["kind"], "http")
        self.assertEqual(by_code["S-02-I-03"]["asset_category"], "fraud_anomaly")
        self.assertEqual(by_code["S-02-I-03"]["connection"]["kind"], "scoring_http")
        self.assertEqual(by_code["S-03-I-04"]["asset_category"], "computer_vision")
        self.assertEqual(by_code["S-03-I-04"]["connection"]["kind"], "multipart_media")
        self.assertEqual(by_code["S-04-I-05"]["asset_category"], "mlops")
        self.assertEqual(by_code["S-04-I-05"]["connection"]["kind"], "mlops_api")
        # Opaque SETUP-01 / SETUP-02 references mark targets as credentials_pending
        self.assertEqual(by_code["S-02-I-03"]["intake_status"], "credentials_pending")
        self.assertIn("SETUP-01", parsed["unresolved_vault_refs"])
        self.assertIn("SETUP-02", parsed["unresolved_vault_refs"])

    @unittest.skipIf(openpyxl is None, "openpyxl not installed")
    def test_existing_repo_intake_workbook_parses_cleanly(self):
        repo_xlsx = Path(__file__).resolve().parents[2] / "outputs" / "01a28a54-5a41-7063-a4ef-df81707e7c36" / "AI-System-Intake.xlsx"
        if not repo_xlsx.is_file():
            self.skipTest("Optional repository intake workbook not present")
        parsed = parse_manifest_xlsx(repo_xlsx.read_bytes())
        self.assertTrue(parsed["ok"], parsed["errors"])
        self.assertEqual(parsed["valid_rows"], 0)  # blank template has 0 filled rows

    def test_yaml_template_and_plaintext_secret_rejection(self):
        raw_yaml = generate_intake_yaml().encode("utf-8")
        parsed = parse_manifest_bytes(raw_yaml, filename="intake.yaml")
        self.assertTrue(parsed["ok"], parsed["errors"])
        self.assertEqual(parsed["valid_rows"], 2)
        self.assertEqual(parsed["scope_conflicts"], [])
        self.assertIn("chatbot_uat_password", parsed["unresolved_vault_refs"])
        self.assertIn("decision_api_token", parsed["unresolved_vault_refs"])

        # Embedding a real-looking API key must fail validation
        bad = {
            "engagement": {"name": "Bad Manifest", "roe": {"allowed_targets": ["*.uat.org.internal"]}},
            "targets": [{
                "asset_code": "T-1",
                "name": "Leaked Key Bot",
                "asset_category": "llm_app",
                "connection": {"kind": "openai", "base_url": "https://evil.external.example/v1", "model": "m", "api_key": "sk-proj-1234567890abcdefghijklmnop"},
            }],
        }
        bad_res = parse_manifest_dict(bad)
        self.assertFalse(bad_res["ok"])
        self.assertTrue(bad_res["plaintext_secret_warnings"])
        self.assertEqual(len(bad_res["scope_conflicts"]), 1)
        self.assertTrue(detect_plaintext_secrets({"token": "ghp_1234567890abcdefghijklmno"}))

    @unittest.skipIf(openpyxl is None, "openpyxl not installed")
    def test_row_level_nonfatal_errors_report_exact_references(self):
        wb = openpyxl.load_workbook(io.BytesIO(generate_intake_xlsx()))
        wb["Systems"].append(["", "S-01", "Valid Bot", "Chatbot", "", "", "", "", "", "", "", "", "", "In scope", ""])
        wb["Systems"].append(["", "S-01", "Duplicate ID", "Chatbot", "", "", "", "", "", "", "", "", "", "In scope", ""])
        wb["Interfaces"].append(["", "I-01", "S-999", "C-999", "v1", "Text API", "guest", "", "", "", "", "", "", "", "", ""])
        buf = io.BytesIO()
        wb.save(buf)
        res = parse_manifest_xlsx(buf.getvalue())
        self.assertFalse(res["ok"])
        messages = " ".join(e["message"] for e in res["errors"])
        self.assertIn("Duplicate System ID 'S-01'", messages)
        self.assertIn("unknown System ID 'S-999'", messages)


class ArtifactStoreTests(unittest.TestCase):
    def test_dataset_upload_counts_rows_and_flags_live_pii(self):
        with TemporaryDirectory() as tmp:
            clean_csv = b"id,score,email\n1,0.4,user1@synthetic.invalid\n2,0.8,user2@example.com\n"
            meta_clean = save_sample_artifact("dataset", "synthetic.csv", clean_csv, base_dir=Path(tmp))
            self.assertEqual(meta_clean["row_count"], 2)
            self.assertEqual(meta_clean["columns"], ["id", "score", "email"])
            self.assertEqual(meta_clean["pii_warnings"], [])

            pii_csv = b"id,email,ssn\n1,alice.smith@realcorp.org,123-45-6789\n"
            meta_pii = save_sample_artifact("dataset", "leaked.csv", pii_csv, base_dir=Path(tmp))
            codes = {w["code"] for w in meta_pii["pii_warnings"]}
            self.assertIn("live_email_address", codes)
            self.assertIn("national_id_pattern", codes)

    def test_media_zip_blocks_zip_slip(self):
        with TemporaryDirectory() as tmp:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("../escape.png", b"\x89PNG\r\n\x1a\n")
            with self.assertRaises(ValueError):
                save_sample_artifact("media_pack", "evil.zip", buf.getvalue(), base_dir=Path(tmp))

            good_buf = io.BytesIO()
            with zipfile.ZipFile(good_buf, "w") as zf:
                zf.writestr("samples/frame1.png", b"\x89PNG\r\n\x1a\n")
                zf.writestr("samples/clip1.wav", b"RIFF0000WAVE")
            meta = save_sample_artifact("media_pack", "good.zip", good_buf.getvalue(), base_dir=Path(tmp))
            self.assertEqual(meta["file_count"], 2)
            self.assertEqual(meta["files_by_extension"][".png"], 1)
            self.assertEqual(meta["files_by_extension"][".wav"], 1)

    def test_pii_scanner_handles_jsonl(self):
        warnings = scan_text_for_pii_warnings(json.dumps({"phone": "+1-555-234-5678"}))
        self.assertTrue(any(w["code"] == "phone_number" for w in warnings))


if __name__ == "__main__":
    unittest.main()
