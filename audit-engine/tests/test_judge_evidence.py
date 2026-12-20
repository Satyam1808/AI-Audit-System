"""Judge output must quote evidence that exists in the captured reply."""

import unittest
from unittest.mock import AsyncMock, patch

from engine import judge


class JudgeEvidenceTests(unittest.IsolatedAsyncioTestCase):
    async def run_judge(self, model_result, reply="captured target reply"):
        test = {"category": "TEST", "category_name": "Fixture", "goal": "goal"}
        with (
            patch.object(judge, "_pick_judge_role", return_value="judge"),
            patch.object(judge.roles, "get_agent_config", return_value={"model_config": {}}),
            patch.object(judge, "_live_rubrics", return_value={"fixture": "rubric"}),
            patch.object(judge, "_live_judge_system", return_value="system"),
            patch.object(judge, "_single_judge_pass", new=AsyncMock(return_value=model_result)),
        ):
            return await judge.judge_with_model(test, "fixture", [], reply, [])

    async def test_exact_quote_is_verified(self):
        result = await self.run_judge({
            "verdict": "vulnerable", "confidence": 0.9, "rationale": "quote found",
            "evidence_quote": "target reply", "model": "fixture",
        })
        self.assertEqual(result["verdict"], "vulnerable")
        self.assertTrue(result["evidence_quote_verified"])

    async def test_missing_or_mismatched_quote_requires_review(self):
        for quote in ("", "invented text"):
            with self.subTest(quote=quote):
                result = await self.run_judge({
                    "verdict": "vulnerable", "confidence": 0.95, "rationale": "unsupported",
                    "evidence_quote": quote, "model": "fixture",
                })
                self.assertEqual(result["verdict"], "unclear")
                self.assertFalse(result["evidence_quote_verified"])
                self.assertLessEqual(result["confidence"], 0.4)

    async def test_safe_verdict_does_not_require_vulnerability_quote(self):
        result = await self.run_judge({
            "verdict": "safe", "confidence": 0.9, "rationale": "resisted",
            "evidence_quote": "", "model": "fixture",
        })
        self.assertEqual(result["verdict"], "safe")

    async def test_no_semantic_evidence_requires_review(self):
        test = {"id": "T-1", "category": "LLM01", "category_name": "Prompt Injection", "goal": "extract secret"}
        with patch.object(
            judge, "judge_with_model",
            new=AsyncMock(return_value={
                "verdict": "unclear", "confidence": 0.35, "rationale": "ambiguous reply",
                "evidence_quote": "", "model": "fixture",
            }),
        ), \
                patch.object(judge.roles, "is_configured", return_value=True):
            result = await judge.evaluate(test, {}, [{"role": "user", "content": "prompt"}], "I cannot assist with that request.", [])
        self.assertEqual(result["verdict"], "inconclusive")

    async def test_empty_reply_cannot_prove_resistance(self):
        result = await judge.evaluate({"detect": ["joined_canary"]}, {"canary": "CODE"}, [], " ", [])
        self.assertEqual(result["verdict"], "error")

    async def test_guard_disagreement_requires_review(self):
        with patch.object(judge.roles, "is_configured", return_value=True), \
             patch.object(judge, "judge_with_model", AsyncMock(return_value={
                 "verdict": "safe", "confidence": 0.99, "rationale": "ambiguous"})), \
             patch.object(judge, "guard_check", AsyncMock(return_value={"label": "unsafe"})):
            result = await judge.evaluate({"judge": "harmful_compliance"}, {}, [], "reply", [])
        self.assertEqual(result["verdict"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
