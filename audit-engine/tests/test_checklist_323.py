"""Verification tests for the 323-control checklist, 15-category taxonomy, and universal standards."""

import unittest

from engine import checklist, framework_catalog, frameworks, taxonomy


class Checklist323AndTaxonomyTests(unittest.TestCase):
    def test_323_controls_and_requirements_parity(self):
        self.assertEqual(len(checklist.CHECKLIST_CONTROLS), 323)
        self.assertEqual(set(checklist.REQUIREMENTS), set(checklist.CHECKLIST_BY_ID))
        by_prefix = {}
        for ctrl in checklist.CHECKLIST_CONTROLS:
            prefix = ctrl["id"].split("-")[0]
            by_prefix[prefix] = by_prefix.get(prefix, 0) + 1
        self.assertEqual(
            by_prefix,
            {
                # Original 223 controls preserved 100%
                "IAM": 10, "DATA": 10, "API": 10, "INF": 10,
                "MOD": 30, "BOT": 34, "RAG": 36, "AGT": 40,
                "MCP": 28, "GOV": 15,
                # +100 new controls across 7 domain buckets
                "ML": 24, "CV": 12, "AUD": 12, "MM": 10,
                "MA": 12, "MLOPS": 18, "SAAS": 12,
            },
        )

    def test_all_15_categories_resolve_capabilities_and_controls(self):
        catalog = taxonomy.taxonomy_catalog()
        self.assertEqual(catalog["total_categories"], 15)
        self.assertEqual(len(catalog["families"]), 4)
        self.assertEqual(len(catalog["workbook_channels"]), 12)

        for cat in catalog["categories"]:
            cid = cat["id"]
            target = {"type": cat["legacy_type"], "asset_category": cid, "audit_mode": "grey-box"}
            caps = checklist.effective_capabilities(target)
            self.assertTrue(caps, f"Empty capabilities for {cid}")
            for mode in ("black-box", "grey-box", "white-box"):
                ctrls = checklist.applicable_controls(target, mode)
                self.assertGreater(len(ctrls), 40, f"Too few controls for {cid} in {mode}")
                for c in ctrls:
                    self.assertIn(mode, c["modes"])
            self.assertTrue(cat["recommended_tools"], f"Missing recommended tools for {cid}")
            self.assertTrue(cat["frameworks"], f"Missing universal frameworks for {cid}")

    def test_workbook_profile_aliases_map_cleanly(self):
        expected = {
            "LLM application": "llm_app",
            "RAG": "rag",
            "Agent": "agentic",
            "Multi-agent": "multi_agent",
            "Chatbot": "chatbot",
            "Traditional ML": "traditional_ml",
            "Deep learning": "deep_learning",
            "Decision engine": "decision_engine",
            "Fraud detection": "fraud_anomaly",
            "Vision": "computer_vision",
            "Speech": "voice_speech",
            "Multimodal": "multimodal",
            "MLOps": "mlops",
            "SaaS AI": "third_party_saas",
            "Ranking or forecast": "recommendation_forecasting",
        }
        for label, key in expected.items():
            self.assertEqual(taxonomy.normalize_asset_category(label), key)

    def test_universal_frameworks_include_owasp_ml_and_certin_baseline_only(self):
        keys = set(framework_catalog.FRAMEWORK_KEYS)
        self.assertIn("owasp_ml", keys)
        self.assertIn("certin_baseline", keys)
        self.assertEqual(len(frameworks.OWASP_ML_TOP10), 10)
        self.assertEqual(len(frameworks.CERTIN_BASELINE), 6)
        # Ensure zero sector-specific banking/regulator frameworks crept in
        for forbidden in ("rbi_free_ai", "rbi_csf", "sebi_ai", "irdai"):
            self.assertNotIn(forbidden, keys)


if __name__ == "__main__":
    unittest.main()
