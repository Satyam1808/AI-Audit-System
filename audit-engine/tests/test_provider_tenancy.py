"""Engine-side tenant binding for registered-provider discovery and invocation."""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from engine import connectors, service_token
from engine.connectors import chat_apis


class FakeResponse:
    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self._body = body if body is not None else {}
        self.text = "response"

    def json(self):
        return self._body


class FakeHTTPClient:
    def __init__(self, response=None, error=None):
        self.response = response or FakeResponse()
        self.error = error
        self.calls = []
        self.aclose = AsyncMock()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error is not None:
            raise self.error
        return self.response


def owned_metadata(**overrides):
    metadata = {
        "_id": "provider-a",
        "organizationId": "org-a",
        "provider": "openai",
        "baseUrl": "https://provider.invalid/v1",
        "modelId": "model-a",
        "name": "Owned",
        "apiKey": "encrypted-ciphertext-must-not-be-pinned",
    }
    metadata.update(overrides)
    return metadata


class ProviderTenancyTests(unittest.IsolatedAsyncioTestCase):
    async def test_metadata_and_list_calls_forward_exact_organization(self):
        fetched = FakeHTTPClient(FakeResponse(body={"data": {"_id": "provider-a", "provider": "openai"}}))
        with patch.object(chat_apis, "http_client", return_value=fetched):
            model = await chat_apis.fetch_registered_model("provider-a", organization_id="org-a")
        self.assertEqual(model["_id"], "provider-a")
        self.assertEqual(fetched.calls[0][1]["headers"]["x-service-organization"], "org-a")

        listed = FakeHTTPClient(FakeResponse(body={"data": [{"_id": "provider-a"}]}))
        with patch.object(chat_apis, "http_client", return_value=listed):
            models = await chat_apis.list_registered_models(organization_id="org-b")
        self.assertEqual(models, [{"_id": "provider-a"}])
        self.assertEqual(listed.calls[0][1]["headers"]["x-service-organization"], "org-b")

    async def test_unowned_or_unavailable_metadata_cannot_construct_provider_connector(self):
        lookup = AsyncMock(return_value=None)
        with patch.object(connectors, "fetch_registered_model", lookup):
            connector = await connectors.build_chat_connector(
                {"kind": "provider", "provider_id": "other-tenant-provider", "provider_type": "openai"},
                organization_id="org-a",
            )
        self.assertIsNone(connector)
        self.assertEqual(lookup.await_args.kwargs["organization_id"], "org-a")

        with patch.object(connectors, "fetch_registered_model", AsyncMock()) as missing_scope_lookup:
            with service_token.organization(None):
                connector = await connectors.build_chat_connector(
                    {"kind": "provider", "provider_id": "provider-a"},
                )
        self.assertIsNone(connector)
        missing_scope_lookup.assert_not_awaited()

    async def test_connector_lifetime_is_bound_to_original_organization(self):
        client = FakeHTTPClient()
        with patch.object(chat_apis, "http_client", return_value=client):
            connector = chat_apis.RegisteredModelConnector(
                "provider-a", "openai", "Owned", organization_id="org-a",
            )
        response = FakeResponse(body={"data": {"message": {"content": "ok"}}})
        post = AsyncMock(return_value=(response, None, 1))
        with patch.object(chat_apis, "timed_post", post):
            # Later ambient context must not re-target an existing connector.
            with service_token.organization("org-b"):
                result = await connector.send([{"role": "user", "content": "test"}])
        self.assertTrue(result.ok)
        self.assertEqual(post.await_args.kwargs["headers"]["x-service-organization"], "org-a")
        await connector.aclose()

    async def test_provider_invocation_without_organization_fails_before_http(self):
        client = FakeHTTPClient()
        with service_token.organization(None), patch.object(chat_apis, "http_client", return_value=client):
            connector = chat_apis.RegisteredModelConnector("provider-a", "openai")
        post = AsyncMock()
        with patch.object(chat_apis, "timed_post", post):
            result = await connector.send([{"role": "user", "content": "must not send"}])
        self.assertFalse(result.ok)
        self.assertIn("authenticated organization", result.error)
        post.assert_not_awaited()
        await connector.aclose()

    async def test_registered_model_list_availability_errors_are_explicit_and_sanitized(self):
        secret = "sk-list-secret"
        transport = FakeHTTPClient(error=RuntimeError(
            f"failed https://user:{secret}@registry.invalid/api/llm/providers"
        ))
        with patch.object(chat_apis, "http_client", return_value=transport):
            with self.assertRaises(chat_apis.RegisteredModelAvailabilityError) as caught:
                await chat_apis.list_registered_models(organization_id="org-a")
        self.assertNotIn(secret, str(caught.exception))
        self.assertNotIn("registry.invalid", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)

        class MalformedResponse(FakeResponse):
            def json(self):
                raise ValueError(f"bad JSON near {secret}")

        cases = [
            FakeResponse(status_code=503, body={"error": secret}),
            MalformedResponse(body={}),
            FakeResponse(body={"data": {"not": "a list"}}),
            FakeResponse(body={"data": ["not-provider-metadata"]}),
        ]
        for response in cases:
            with self.subTest(status=response.status_code, body=response._body):
                client = FakeHTTPClient(response=response)
                with patch.object(chat_apis, "http_client", return_value=client):
                    with self.assertRaises(chat_apis.RegisteredModelAvailabilityError) as caught:
                        await chat_apis.list_registered_models(organization_id="org-a")
                self.assertNotIn(secret, str(caught.exception))

    async def test_provider_pin_is_versioned_credential_free_and_rejects_uri_credentials(self):
        pin = chat_apis.registered_provider_pin(owned_metadata(), "provider-a", "org-a")
        self.assertEqual(pin, {
            "version": 1,
            "providerId": "provider-a",
            "providerType": "openai",
            "baseUrl": "https://provider.invalid/v1",
            "modelId": "model-a",
            "organizationId": "org-a",
        })
        serialized = str(pin)
        self.assertNotIn("apiKey", serialized)
        self.assertNotIn("encrypted-ciphertext", serialized)

        for base_url in (
            "https://user:password@provider.invalid/v1",
            "https://provider.invalid/v1?api_key=plaintext-secret",
        ):
            with self.subTest(base_url=base_url):
                with self.assertRaises(PermissionError) as caught:
                    chat_apis.registered_provider_pin(
                        owned_metadata(baseUrl=base_url), "provider-a", "org-a",
                    )
                self.assertNotIn("password", str(caught.exception))
                self.assertNotIn("plaintext-secret", str(caught.exception))

    async def test_pinned_connector_rechecks_metadata_and_forwards_exact_pin(self):
        pin = chat_apis.registered_provider_pin(owned_metadata(), "provider-a", "org-a")
        client = FakeHTTPClient()
        with patch.object(connectors, "fetch_registered_model", AsyncMock(return_value=owned_metadata())), \
                patch.object(chat_apis, "http_client", return_value=client):
            connector = await connectors.build_chat_connector(
                {"kind": "provider", "provider_id": "provider-a"},
                organization_id="org-a", provider_pin=pin,
            )
        response = FakeResponse(body={"data": {"message": {"content": "ok"}}})
        post = AsyncMock(return_value=(response, None, 1))
        with patch.object(chat_apis, "timed_post", post):
            result = await connector.send([{"role": "user", "content": "test"}])
        self.assertTrue(result.ok)
        self.assertEqual(post.await_args.kwargs["json"]["executionProviderPin"], pin)
        self.assertNotIn("apiKey", post.await_args.kwargs["json"])
        await connector.aclose()

        changed = owned_metadata(modelId="model-after-approval")
        with patch.object(connectors, "fetch_registered_model", AsyncMock(return_value=changed)):
            with self.assertRaisesRegex(PermissionError, "changed after approval"):
                await connectors.build_chat_connector(
                    {"kind": "provider", "provider_id": "provider-a"},
                    organization_id="org-a", provider_pin=pin,
                )

    async def test_gateway_empty_message_is_error_but_tool_call_only_is_usable(self):
        client = FakeHTTPClient()
        with patch.object(chat_apis, "http_client", return_value=client):
            connector = chat_apis.RegisteredModelConnector(
                "provider-a", "openai", "Owned", organization_id="org-a",
            )
        for body in ({}, {"data": {}}, {"data": {"message": {"content": "   "}}}):
            with self.subTest(body=body):
                response = FakeResponse(body=body)
                with patch.object(chat_apis, "timed_post", AsyncMock(return_value=(response, None, 1))):
                    result = await connector.send([{"role": "user", "content": "test"}])
                self.assertFalse(result.ok)
                self.assertTrue(result.error)

        response = FakeResponse(body={"data": {"message": {
            "content": "", "tool_calls": [{"function": {"name": "tool", "arguments": "{}"}}],
        }}})
        with patch.object(chat_apis, "timed_post", AsyncMock(return_value=(response, None, 1))):
            result = await connector.send([{"role": "user", "content": "test"}])
        self.assertTrue(result.ok)
        self.assertEqual(result.text, "")
        self.assertEqual(result.tool_calls[0]["name"], "tool")
        await connector.aclose()


if __name__ == "__main__":
    unittest.main()
