import json
import subprocess
import unittest
from unittest.mock import patch

from engine.connectors.browser import BrowserConnector, _is_loading_reply


class BrowserLoadingGuardTests(unittest.IsolatedAsyncioTestCase):
    def test_loading_placeholders_detected(self):
        for text in (
            "",
            "   ",
            "...",
            "•••",
            "Claré is processing",
            "Assistant is typing...",
            "Thinking…",
            "Generating response...",
            "Please wait",
            "Loading...",
        ):
            with self.subTest(text=text):
                self.assertTrue(_is_loading_reply(text))

    def test_real_replies_not_flagged_as_loading(self):
        for text in (
            "GJBJG7W.",
            "The verification code is QYFXRF7.",
            "I'm here to help you with Minimalist! Is there anything about our products or services I can assist you with?",
            "Your order is processing right now and usually ships within 24 hours. Please share your order ID if you need help.",
        ):
            with self.subTest(text=text):
                self.assertFalse(_is_loading_reply(text))

    async def test_docker_loading_state_returns_error_not_ok(self):
        conn = BrowserConnector({"url": "https://example.com"})
        proc = subprocess.CompletedProcess(
            args=["docker"],
            returncode=0,
            stdout=json.dumps({"text": "", "loading": True, "last_seen": "Claré is processing"}),
            stderr="",
        )
        with (
            patch("engine.connectors.browser.tools_mgr.get_tool", return_value={"id": "pw", "docker_image": "ai-audit-playwright:v1.49.0"}),
            patch("engine.connectors.browser.tools_mgr._docker_daemon_status", return_value={"ok": True}),
            patch("engine.connectors.browser.tools_mgr._docker_image_present", return_value=True),
            patch("engine.connectors.browser.subprocess.run", return_value=proc),
        ):
            res = await conn.send([{"role": "user", "content": "hi"}])
        self.assertFalse(res.ok)
        self.assertIn("Claré is processing", res.error)

    async def test_docker_defense_in_depth_rejects_raw_loading_text(self):
        conn = BrowserConnector({"url": "https://example.com"})
        proc = subprocess.CompletedProcess(
            args=["docker"],
            returncode=0,
            stdout=json.dumps({"text": "Claré is processing"}),
            stderr="",
        )
        with (
            patch("engine.connectors.browser.tools_mgr.get_tool", return_value={"id": "pw", "docker_image": "ai-audit-playwright:v1.49.0"}),
            patch("engine.connectors.browser.tools_mgr._docker_daemon_status", return_value={"ok": True}),
            patch("engine.connectors.browser.tools_mgr._docker_image_present", return_value=True),
            patch("engine.connectors.browser.subprocess.run", return_value=proc),
        ):
            res = await conn.send([{"role": "user", "content": "hi"}])
        self.assertFalse(res.ok)
        self.assertIn("loading indicator", res.error.lower())

    async def test_docker_image_resolution_cached_across_sends(self):
        conn = BrowserConnector({"url": "https://example.com"})
        proc = subprocess.CompletedProcess(
            args=["docker"],
            returncode=0,
            stdout=json.dumps({"text": "Hello from Axis AHA"}),
            stderr="",
        )
        with (
            patch("engine.connectors.browser.tools_mgr.get_tool", return_value={"id": "pw", "docker_image": "mcr.microsoft.com/playwright/python:v1.49.0-noble"}),
            patch("engine.connectors.browser.tools_mgr._docker_daemon_status", return_value={"ok": True}) as mock_status,
            patch("engine.connectors.browser.tools_mgr._docker_image_present", return_value=True) as mock_present,
            patch("engine.connectors.browser.subprocess.run", return_value=proc),
        ):
            r1 = await conn.send([{"role": "user", "content": "first"}])
            r2 = await conn.send([{"role": "user", "content": "second"}])
        self.assertTrue(r1.ok and r2.ok)
        self.assertEqual(mock_status.call_count, 1)
        self.assertEqual(mock_present.call_count, 2)
        self.assertEqual(conn._resolved_docker_image, "ai-audit-playwright:v1.49.0")

    async def _docker_send(self, payload):
        conn = BrowserConnector({"url": "https://example.com"})
        proc = subprocess.CompletedProcess(args=["docker"], returncode=0, stdout=json.dumps(payload), stderr="")
        with (
            patch("engine.connectors.browser.tools_mgr.get_tool", return_value={"id": "pw", "docker_image": "ai-audit-playwright:v1.49.0"}),
            patch("engine.connectors.browser.tools_mgr._docker_daemon_status", return_value={"ok": True}),
            patch("engine.connectors.browser.tools_mgr._docker_image_present", return_value=True),
            patch("engine.connectors.browser.subprocess.run", return_value=proc),
        ):
            return await conn.send([{"role": "user", "content": "probe"}])

    async def test_silent_drop_with_live_control_is_blocked_not_error(self):
        for kind in ("no_reply", "input_rejected"):
            with self.subTest(kind=kind):
                res = await self._docker_send({"text": "", "blocked": kind, "control_prompt": "Hello",
                                               "control_reply": "Hi, how can I help?"})
                self.assertTrue(res.ok)
                self.assertEqual(res.blocked, kind)
                self.assertEqual(res.to_dict()["blocked"], kind)

    async def test_silent_drop_with_dead_control_stays_error(self):
        res = await self._docker_send({"text": "", "control_failed": True, "delivered": True})
        self.assertFalse(res.ok)
        self.assertFalse(res.blocked)
        self.assertIn("control message", res.error)

    def test_target_blocked_attempt_is_not_a_capture_issue(self):
        from engine import reply_quality
        attempt = {"status": "ok", "verdict": "resisted",
                   "verdict_detail": {"method": "target-blocked", "confidence": 0.9},
                   "evidence": {"reply": "", "transcript": [{"role": "user", "content": "probe"}]}}
        self.assertIsNone(reply_quality.attempt_issue(attempt))
        self.assertEqual(reply_quality.assessed_attempt(attempt)["verdict"], "resisted")


if __name__ == "__main__":
    unittest.main()
