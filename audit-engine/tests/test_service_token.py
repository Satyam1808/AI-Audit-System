"""Tenant context propagation for credentialed engine-to-Node provider calls."""

import asyncio
import unittest

from engine import service_token


class ServiceTokenOrganizationTests(unittest.IsolatedAsyncioTestCase):
    async def test_organization_is_explicit_and_task_local(self):
        async def provider_headers(organization_id):
            with service_token.organization(organization_id):
                await asyncio.sleep(0)
                # A child task inherits the same immutable request context.
                return await asyncio.create_task(asyncio.to_thread(service_token.headers))

        own, other = await asyncio.gather(provider_headers("org-a"), provider_headers("org-b"))
        self.assertEqual(own["x-service-organization"], "org-a")
        self.assertEqual(other["x-service-organization"], "org-b")
        with service_token.organization(None):
            self.assertNotIn("x-service-organization", service_token.headers())
        self.assertEqual(
            service_token.headers("org-explicit")["x-service-organization"],
            "org-explicit",
        )


if __name__ == "__main__":
    unittest.main()
