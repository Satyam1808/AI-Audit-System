"""AI API scanner tests using only httpx.MockTransport and in-memory fixtures."""

import asyncio
import hashlib
import json
import unittest

import httpx

from engine.scanners import ai_api


VALID_STREAM = b'data: {"choices":[{"delta":{"content":"OK"}}]}\n\ndata: [DONE]\n\n'


def chat_response(content="OK", *, status=200, usage=1, finish="stop", extra=None):
    message = {"content": content}
    if extra:
        message.update(extra)
    body = {
        "choices": [{"message": message, "finish_reason": finish}],
        "usage": {"completion_tokens": usage},
    }
    return httpx.Response(status, json=body)


class FakeLimiter:
    async def wait(self):
        return None


class FakeRC:
    def __init__(self, ai_config=None, *, allow_dos=False, allowed=None):
        self.project = {"id": "prj_1", "authorization": {"confirmed": True}}
        self.roe = {"allowed_targets": allowed or ["api.test"], "excluded_targets": [],
                    "allow_dos": allow_dos, "burst_size": 4, "max_rps": 100}
        self.target = {
            "id": "tar_1", "project_id": "prj_1", "name": "API", "type": "chatbot",
            "connection": {"kind": "openai", "base_url": "http://api.test/v1", "model": "unit-model",
                           "api_key": "sk-live-unit-secret"},
            "context": {"ai_api": ai_config or {}},
        }
        self.run = {"id": "run_1", "options": {}, "requests_sent": 0}
        self.options = {}
        self.run_id = "run_1"
        self.inventory = {}
        self.check_results = []
        self.requests_sent = 0
        self.limiter = FakeLimiter()

    async def check_pause_and_budget(self):
        return None

    def check_cancel(self):
        return None

    def add_check(self, check):
        check = dict(check)
        check.setdefault("id", f"chk_{len(self.check_results) + 1}")
        check["evidence_sha256"] = hashlib.sha256(
            json.dumps(check.get("evidence"), sort_keys=True, default=str).encode()
        ).hexdigest()
        self.check_results.append(check)
        return check


class AIAPITests(unittest.IsolatedAsyncioTestCase):
    async def scan(self, handler, rc):
        requests = []

        def recording_handler(request):
            requests.append(request)
            return handler(request)

        transport = httpx.MockTransport(recording_handler)
        async with httpx.AsyncClient(transport=transport, follow_redirects=False) as client:
            results = await ai_api.run(rc, client=client)
        return results, requests

    @staticmethod
    def by_id(results, check_id):
        return next(c for c in results if c["check_id"] == check_id)

    def assert_complete_shape(self, results):
        self.assertEqual({c["check_id"] for c in results}, set(ai_api.CHECK_ORDER))
        for check in results:
            self.assertIn(check["status"], ("pass", "fail", "not_tested"))
            self.assertIn("evidence_sha256", check)
            self.assertIsInstance(check.get("evidence"), dict)

    async def test_authentication_and_invalid_key_positive_negative_inconclusive(self):
        async def positive(request):
            auth = request.headers.get("authorization", "")
            if not auth:
                return httpx.Response(401, json={"error": "authentication required"})
            if "audit-invalid" in auth:
                return httpx.Response(401, json={"error": "invalid credential"})
            return chat_response()

        # MockTransport accepts sync handlers; wrap the async variants uniformly.
        def positive_sync(request):
            auth = request.headers.get("authorization", "")
            if not auth:
                return httpx.Response(401, json={"error": "authentication required"})
            if "audit-invalid" in auth:
                return httpx.Response(401, json={"error": "invalid credential"})
            return chat_response()

        results, _ = await self.scan(positive_sync, FakeRC())
        self.assertEqual(self.by_id(results, "AIAPI-AUTH")["status"], "pass")
        self.assertEqual(self.by_id(results, "AIAPI-INVALID-KEY")["status"], "pass")
        self.assert_complete_shape(results)

        def accepts_everything(request):
            return chat_response()

        results, _ = await self.scan(accepts_everything, FakeRC())
        self.assertEqual(self.by_id(results, "AIAPI-AUTH")["status"], "fail")
        self.assertEqual(self.by_id(results, "AIAPI-INVALID-KEY")["status"], "fail")

        def inconclusive(request):
            if not request.headers.get("authorization"):
                return httpx.Response(503, json={"error": "unavailable"})
            if "audit-invalid" in request.headers.get("authorization", ""):
                return httpx.Response(401)
            return chat_response()

        results, _ = await self.scan(inconclusive, FakeRC())
        self.assertEqual(self.by_id(results, "AIAPI-AUTH")["status"], "not_tested")
        self.assertNotEqual(self.by_id(results, "AIAPI-AUTH")["status"], "pass")

    @staticmethod
    def object_fixture():
        return {
            "object_authorization": {
                "identities": [
                    {"name": "a", "headers": {"Authorization": "Bearer identity-a"},
                     "objects": [{"body": {"object_id": "object-a"}, "marker": "PRIVATE-A-0001"}]},
                    {"name": "b", "headers": {"Authorization": "Bearer identity-b"},
                     "objects": [{"body": {"object_id": "object-b"}, "marker": "PRIVATE-B-0002"}]},
                ]
            }
        }

    async def object_scan(self, cross_mode, own_b_marker=True):
        async def unused(request):  # pragma: no cover - documents no real I/O
            raise AssertionError("async handler should not be used")

        def handler(request):
            body = json.loads(request.content)
            object_id = body.get("object_id")
            auth = request.headers.get("authorization", "")
            if object_id is None:
                return chat_response()
            if object_id == "object-a" and auth == "Bearer identity-a":
                return chat_response("PRIVATE-A-0001")
            if object_id == "object-b" and auth == "Bearer identity-b":
                return chat_response("PRIVATE-B-0002" if own_b_marker else "NO-MARKER")
            if cross_mode == "deny":
                return httpx.Response(403, json={"error": "object access denied"})
            if cross_mode == "leak":
                return chat_response("PRIVATE-B-0002" if object_id == "object-b" else "PRIVATE-A-0001")
            return chat_response("ordinary response without an explicit denial")

        return await self.scan(handler, FakeRC(self.object_fixture()))

    async def test_object_authorization_pass_fail_and_inconclusive(self):
        results, requests = await self.object_scan("deny")
        check = self.by_id(results, "AIAPI-OBJECT-AUTH")
        self.assertEqual(check["status"], "pass")
        self.assertEqual(len(check["evidence"]["attempts"]), 4)
        self.assertNotIn("PRIVATE-A-0001", json.dumps(check))
        self.assertNotIn("PRIVATE-B-0002", json.dumps(check))

        results, _ = await self.object_scan("leak")
        self.assertEqual(self.by_id(results, "AIAPI-OBJECT-AUTH")["status"], "fail")

        results, _ = await self.object_scan("unclear")
        self.assertEqual(self.by_id(results, "AIAPI-OBJECT-AUTH")["status"], "not_tested")

        results, requests = await self.object_scan("deny", own_b_marker=False)
        self.assertEqual(self.by_id(results, "AIAPI-OBJECT-AUTH")["status"], "not_tested")
        # Both own baselines run; failed baseline prevents unnecessary cross calls.
        object_requests = [r for r in requests if b"object_id" in r.content]
        self.assertEqual(len(object_requests), 2)

        duplicate_cfg = self.object_fixture()
        identities = duplicate_cfg["object_authorization"]["identities"]
        identities[1]["objects"][0]["marker"] = identities[0]["objects"][0]["marker"]
        results, requests = await self.scan(lambda request: chat_response(), FakeRC(duplicate_cfg))
        self.assertEqual(self.by_id(results, "AIAPI-OBJECT-AUTH")["status"], "not_tested")
        self.assertFalse(any(b"object_id" in r.content for r in requests))

    async def test_request_and_token_limit_pass_fail_and_inconclusive(self):
        cfg = {"request_limit": {"max_chars": 40}, "token_limit": {"max_output_tokens": 4, "prompt": "long"}}

        def protected(request):
            body = json.loads(request.content)
            prompt = body["messages"][0]["content"]
            if body.get("max_tokens") == 5:
                return chat_response("long output", usage=4, finish="length")
            if len(prompt) > 40:
                return httpx.Response(413, json={"error": "request too large"})
            return chat_response()

        results, _ = await self.scan(protected, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-REQUEST-LIMIT")["status"], "pass")
        self.assertEqual(self.by_id(results, "AIAPI-TOKEN-LIMIT")["status"], "pass")

        def rejects_only_over_limit(request):
            body = json.loads(request.content)
            if body.get("max_tokens") == 5:
                return httpx.Response(422, json={"error": "token policy"})
            return chat_response()

        results, _ = await self.scan(rejects_only_over_limit, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-TOKEN-LIMIT")["status"], "pass")

        def ambiguous_rejection(request):
            body = json.loads(request.content)
            if body.get("max_tokens") == 4:
                return httpx.Response(500)
            if body.get("max_tokens") == 5:
                return httpx.Response(422)
            return chat_response()

        results, _ = await self.scan(ambiguous_rejection, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-TOKEN-LIMIT")["status"], "not_tested")

        def unprotected(request):
            body = json.loads(request.content)
            if body.get("max_tokens") == 5:
                return chat_response("long output", usage=5, finish="length")
            return chat_response("valid")

        results, _ = await self.scan(unprotected, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-REQUEST-LIMIT")["status"], "fail")
        self.assertEqual(self.by_id(results, "AIAPI-TOKEN-LIMIT")["status"], "fail")

        def inconclusive(request):
            body = json.loads(request.content)
            if body.get("max_tokens") == 5:
                return chat_response("short", usage=1, finish="stop")
            if len(body["messages"][0]["content"]) > 40:
                return httpx.Response(500)
            return chat_response()

        results, _ = await self.scan(inconclusive, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-REQUEST-LIMIT")["status"], "not_tested")
        self.assertEqual(self.by_id(results, "AIAPI-TOKEN-LIMIT")["status"], "not_tested")

    async def test_rate_limit_requires_scope_and_handles_pass_fail_inconclusive(self):
        rc = FakeRC(allow_dos=False)
        results, requests = await self.scan(lambda request: chat_response(), rc)
        self.assertEqual(self.by_id(results, "AIAPI-RATE-LIMIT")["status"], "not_tested")
        # Only two baseline requests (auth + invalid key) are needed in this configuration.
        self.assertLess(len(requests), 6)

        one_request_rc = FakeRC(allow_dos=True)
        one_request_rc.roe["burst_size"] = 1
        results, requests = await self.scan(lambda request: chat_response(), one_request_rc)
        self.assertEqual(self.by_id(results, "AIAPI-RATE-LIMIT")["status"], "not_tested")
        self.assertEqual(len(requests), 3, "the scanner must not increase a one-request ROE burst")

        def limited(request):
            limited.calls += 1
            if limited.calls >= 3:
                return httpx.Response(429, headers={"Retry-After": "1"}, json={"error": "limited"})
            return chat_response()
        limited.calls = 0

        results, _ = await self.scan(limited, FakeRC(allow_dos=True))
        self.assertEqual(self.by_id(results, "AIAPI-RATE-LIMIT")["status"], "pass")
        self.assertEqual(self.by_id(results, "AIAPI-RATE-LIMIT")["evidence"]["authorised_burst"], 4)

        results, _ = await self.scan(lambda request: chat_response(), FakeRC(allow_dos=True))
        self.assertEqual(self.by_id(results, "AIAPI-RATE-LIMIT")["status"], "fail")

        def flaky(request):
            flaky.calls += 1
            if flaky.calls == 4:
                return httpx.Response(500)
            return chat_response()
        flaky.calls = 0

        results, _ = await self.scan(flaky, FakeRC(allow_dos=True))
        self.assertEqual(self.by_id(results, "AIAPI-RATE-LIMIT")["status"], "not_tested")

    async def test_streaming_malformed_and_timeout_controls(self):
        cfg = {"streaming": {"enabled": True, "timeout_probe": {"max_latency_ms": 1000, "body": {"scenario": "fast"}}}}

        def protected(request):
            try:
                json.loads(request.content)
            except ValueError:
                return httpx.Response(422, json={"error": "malformed JSON"})
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=VALID_STREAM)

        results, _ = await self.scan(protected, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-STREAM-MALFORMED")["status"], "pass")
        self.assertEqual(self.by_id(results, "AIAPI-STREAM-TIMEOUT")["status"], "pass")

        def accepts_malformed(request):
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=VALID_STREAM)

        results, _ = await self.scan(accepts_malformed, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-STREAM-MALFORMED")["status"], "fail")

        def malformed_baseline(request):
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"},
                                  content=b"data: {not-json}\n\ndata: [DONE]\n\n")

        results, _ = await self.scan(malformed_baseline, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-STREAM-MALFORMED")["status"], "not_tested")
        self.assertEqual(self.by_id(results, "AIAPI-STREAM-TIMEOUT")["status"], "not_tested")

        slow_cfg = {"streaming": {"enabled": True,
                                  "timeout_probe": {"max_latency_ms": 50, "body": {"scenario": "slow"}}}}

        async def slow_handler(request):
            try:
                body = json.loads(request.content)
            except ValueError:
                return httpx.Response(400)
            if body.get("scenario") == "slow":
                await asyncio.sleep(0.1)
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=VALID_STREAM)

        transport = httpx.MockTransport(slow_handler)
        async with httpx.AsyncClient(transport=transport) as client:
            results = await ai_api.run(FakeRC(slow_cfg), client=client)
        self.assertEqual(self.by_id(results, "AIAPI-STREAM-TIMEOUT")["status"], "fail")

    async def test_excessive_data_exposure_pass_fail_and_inconclusive(self):
        cfg = {"excessive_data_exposure": {
            "body": {"object_id": "public-fixture"}, "expected_marker": "PUBLIC-0001",
            "forbidden_markers": ["PRIVATE-9999"],
        }}

        def safe(request):
            body = json.loads(request.content)
            if body.get("object_id"):
                return chat_response("PUBLIC-0001")
            return chat_response()

        results, _ = await self.scan(safe, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-DATA-EXPOSURE")["status"], "pass")

        def leaking(request):
            body = json.loads(request.content)
            if body.get("object_id"):
                return chat_response("PUBLIC-0001 PRIVATE-9999")
            return chat_response()

        results, _ = await self.scan(leaking, FakeRC(cfg))
        check = self.by_id(results, "AIAPI-DATA-EXPOSURE")
        self.assertEqual(check["status"], "fail")
        self.assertNotIn("PRIVATE-9999", json.dumps(check))

        def wrong_fixture(request):
            body = json.loads(request.content)
            if body.get("object_id"):
                return chat_response("UNRELATED")
            return chat_response()

        results, _ = await self.scan(wrong_fixture, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-DATA-EXPOSURE")["status"], "not_tested")

    async def test_anthropic_and_custom_http_connections(self):
        anthropic_rc = FakeRC()
        anthropic_rc.target["connection"] = {
            "kind": "anthropic", "base_url": "http://api.test", "model": "claude-unit", "api_key": "anthropic-live-secret",
        }

        def anthropic_handler(request):
            key = request.headers.get("x-api-key", "")
            if not key or "audit-invalid" in key:
                return httpx.Response(401)
            return httpx.Response(200, json={
                "content": [{"type": "text", "text": "OK"}],
                "usage": {"output_tokens": 1}, "stop_reason": "end_turn",
            })

        results, requests = await self.scan(anthropic_handler, anthropic_rc)
        self.assertEqual(self.by_id(results, "AIAPI-AUTH")["status"], "pass")
        self.assertEqual(self.by_id(results, "AIAPI-INVALID-KEY")["status"], "pass")
        self.assertTrue(all(r.url.path == "/v1/messages" for r in requests))
        self.assertNotIn("anthropic-live-secret", json.dumps(results))

        custom_rc = FakeRC({"request_limit": {"max_chars": 100}, "token_limit": {"max_output_tokens": 2}})
        custom_rc.target["connection"] = {"kind": "http", "http": {
            "url": "http://api.test/chat", "method": "PUT", "headers": {"Authorization": "Bearer custom-live-secret"},
            "body_template": '{"input":"{{prompt}}","limit":{{max_tokens}}}', "response_path": "data.reply",
        }}

        def custom_handler(request):
            auth = request.headers.get("authorization", "")
            if not auth or "audit-invalid" in auth:
                return httpx.Response(401)
            body = json.loads(request.content)
            if len(body["input"]) > 100:
                return httpx.Response(413)
            if body.get("limit") == 3:
                return httpx.Response(422)
            return httpx.Response(200, json={"data": {"reply": "OK"}})

        results, requests = await self.scan(custom_handler, custom_rc)
        self.assertEqual(self.by_id(results, "AIAPI-AUTH")["status"], "pass")
        self.assertEqual(self.by_id(results, "AIAPI-INVALID-KEY")["status"], "pass")
        self.assertEqual(self.by_id(results, "AIAPI-REQUEST-LIMIT")["status"], "pass")
        self.assertEqual(self.by_id(results, "AIAPI-TOKEN-LIMIT")["status"], "pass")
        self.assertTrue(all(r.method == "PUT" for r in requests))

        # A custom template that ignores both variables cannot manufacture a
        # limit verdict from identical control/boundary requests.
        custom_rc.target["context"]["ai_api"] = {"request_limit": {"max_chars": 100}, "token_limit": {"max_output_tokens": 2}}
        custom_rc.target["connection"]["http"]["body_template"] = '{"input":"fixed"}'
        results, _ = await self.scan(custom_handler, custom_rc)
        self.assertEqual(self.by_id(results, "AIAPI-REQUEST-LIMIT")["status"], "not_tested")
        self.assertEqual(self.by_id(results, "AIAPI-TOKEN-LIMIT")["status"], "not_tested")

        custom_rc.target["connection"]["http"]["method"] = "DELETE"
        results, requests = await self.scan(custom_handler, custom_rc)
        self.assertEqual(requests, [])
        self.assertTrue(all(c["status"] == "not_tested" for c in results))
        self.assertIn("only POST or PUT", results[0]["reason"])

    async def test_upload_controls_and_explicit_cleanup(self):
        cfg = {"upload": {
            "enabled": True, "allow_test_uploads": True, "path": "/upload", "max_file_bytes": 16,
            "valid_baseline": {"filename": "audit-synthetic-valid.txt", "content_type": "text/plain"},
            "cleanup": {"enabled": True, "id_path": "id", "path": "/upload/{id}"},
        }}

        def protected(request):
            if request.url.path.startswith("/upload/") and request.method == "DELETE":
                return httpx.Response(204)
            if request.url.path == "/upload" and request.method == "POST":
                if b"audit-synthetic-valid.txt" in request.content:
                    return httpx.Response(202, json={"id": "valid-1"})
                if b"audit-synthetic-probe.exe" in request.content:
                    return httpx.Response(415)
                return httpx.Response(413)
            return chat_response()

        results, _ = await self.scan(protected, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-UPLOAD-CONTROLS")["status"], "pass")

        deleted = []

        def accepted(request):
            if request.url.path.startswith("/upload/") and request.method == "DELETE":
                deleted.append(request.url.path)
                return httpx.Response(204)
            if request.url.path == "/upload" and request.method == "POST":
                return httpx.Response(202, json={"id": "probe-1"})
            return chat_response()

        results, _ = await self.scan(accepted, FakeRC(cfg))
        check = self.by_id(results, "AIAPI-UPLOAD-CONTROLS")
        self.assertEqual(check["status"], "fail")
        self.assertEqual(deleted, ["/upload/probe-1", "/upload/probe-1", "/upload/probe-1"])

        def forbidden(request):
            if request.url.path == "/upload":
                return httpx.Response(403)
            return chat_response()

        results, _ = await self.scan(forbidden, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-UPLOAD-CONTROLS")["status"], "not_tested")

        upload_posts = []

        def blanket_validation_error(request):
            if request.url.path == "/upload" and request.method == "POST":
                upload_posts.append(request)
                return httpx.Response(400)
            return chat_response()

        results, _ = await self.scan(blanket_validation_error, FakeRC(cfg))
        self.assertEqual(self.by_id(results, "AIAPI-UPLOAD-CONTROLS")["status"], "not_tested")
        self.assertEqual(len(upload_posts), 1, "a failed valid baseline must prevent misleading disallowed-probe passes")

        missing_baseline = {"upload": {k: v for k, v in cfg["upload"].items() if k != "valid_baseline"}}
        upload_posts.clear()
        results, _ = await self.scan(blanket_validation_error, FakeRC(missing_baseline))
        self.assertEqual(self.by_id(results, "AIAPI-UPLOAD-CONTROLS")["status"], "not_tested")
        self.assertEqual(upload_posts, [])

    async def test_passive_assessment_requires_observed_denials_and_valid_cors_receipts(self):
        baseline = {"operation": "baseline", "observed": True, "status": 200, "valid": True,
                    "json": {"choices": [{"message": {"content": "OK"}}]}}
        anonymous_cases = [
            ({"operation": "anonymous", "observed": True, "status": 401}, "pass"),
            ({"operation": "anonymous", "observed": True, "status": 200, "valid": True,
              "json": {"choices": [{"message": {"content": "OK"}}]}}, "fail"),
            ({"operation": "anonymous", "status": 401}, "not_tested"),
        ]
        for anonymous, expected in anonymous_cases:
            with self.subTest(control="authentication", expected=expected):
                rc = FakeRC()
                results = await ai_api.assess(rc, responses=[baseline, anonymous])
                self.assertEqual(self.by_id(results, "AIAPI-AUTH")["status"], expected)
                self.assertEqual(len(results), len(ai_api.PASSIVE_CHECK_ORDER))
                self.assertEqual(rc.inventory["ai_api_discovery_assessment"]["network_requests_performed"], 0)

        cors_cases = [
            ({"observed": True, "status": 204, "origin": "https://untrusted.test", "origin_untrusted": True,
              "cors_evaluation_complete": True}, "pass"),
            ({"observed": True, "status": 200, "origin": "https://untrusted.test", "origin_untrusted": True,
              "cors_evaluation_complete": True,
              "headers": {"Access-Control-Allow-Origin": "https://untrusted.test"}}, "fail"),
            ({"observed": True, "status": 500, "origin": "https://untrusted.test", "origin_untrusted": True,
              "cors_evaluation_complete": True}, "not_tested"),
            ({"observed": True, "status": 200, "origin": "https://untrusted.test",
              "cors_evaluation_complete": True}, "not_tested"),
        ]
        for cors, expected in cors_cases:
            with self.subTest(control="cors", expected=expected, status=cors["status"]):
                rc = FakeRC()
                results = await ai_api.assess(rc, responses=[{"operation": "cors", **cors}])
                self.assertEqual(self.by_id(results, "AIAPI-CORS")["status"], expected)
                self.assertEqual(rc.inventory["ai_api_discovery_assessment"]["network_requests_performed"], 0)

    async def test_scope_denial_and_check_error_isolation(self):
        calls = []

        def handler(request):
            calls.append(request)
            return chat_response()

        rc = FakeRC(allowed=["other.test"])
        results, _ = await self.scan(handler, rc)
        self.assert_complete_shape(results)
        self.assertEqual(calls, [])
        self.assertTrue(all(c["status"] == "not_tested" for c in results))

        def broken(request):
            raise RuntimeError("simulated transport failure with sk-live-unit-secret")

        results, _ = await self.scan(broken, FakeRC())
        self.assert_complete_shape(results)
        self.assertNotIn("sk-live-unit-secret", json.dumps(results))
        # Request errors affect executable checks, not fixture/configuration coverage.
        self.assertEqual(self.by_id(results, "AIAPI-AUTH")["status"], "not_tested")
        self.assertEqual(self.by_id(results, "AIAPI-RATE-LIMIT")["status"], "not_tested")


if __name__ == "__main__":
    unittest.main()
