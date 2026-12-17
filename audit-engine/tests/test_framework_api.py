"""Framework-catalog mounting, RBAC, and tenant snapshot regressions."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from engine import access, framework_catalog, main


class FrameworkCatalogApiTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.request = SimpleNamespace(headers={})
        self.actor = access.Actor("framework-admin", "admin", "org-a")

    async def test_router_is_mounted_and_read_endpoints_require_gateway_identity(self):
        # FastAPI 0.162 represents included routers lazily instead of flattening
        # each child route into app.routes. OpenAPI exposes the effective paths.
        paths = set(main.app.openapi()["paths"])
        for suffix in ("", "/frameworks", "/controls", "/technical-categories", "/versions", "/snapshots"):
            self.assertIn("/api/audit/framework-catalog" + suffix, paths)
        snapshot = {
            "schema_version": 1, "catalog_version": "fixture", "catalog_digest": "a" * 64,
            "snapshot_id": "fwcat_fixture", "captured_at": "2026-01-01T00:00:00+00:00",
            "frameworks": [], "controls": [], "technical_categories": [], "modules": [],
        }
        with patch.object(framework_catalog.access, "require", return_value=self.actor) as require, \
                patch.object(framework_catalog, "catalog_snapshot", return_value=snapshot):
            result = await framework_catalog.get_catalog(self.request)
        require.assert_called_once_with(self.request, "read")
        self.assertEqual(result["snapshot_id"], "fwcat_fixture")

    async def test_registry_mutations_require_registry_admin(self):
        for function, registrar in (
            (framework_catalog.post_framework, "register_framework"),
            (framework_catalog.post_control, "register_control"),
        ):
            with self.subTest(registrar=registrar), \
                    patch.object(framework_catalog.access, "require", return_value=self.actor) as require, \
                    patch.object(framework_catalog, registrar, return_value={"id": "registered"}) as register:
                result = await function(self.request, {"name": "fixture"})
            require.assert_called_once_with(self.request, "registry_admin")
            register.assert_called_once_with({"name": "fixture", "created_by": "framework-admin"})
            self.assertEqual(result["id"], "registered")

    async def test_snapshot_route_and_query_are_restricted_to_actor_organization(self):
        with patch.object(framework_catalog.access, "require", return_value=self.actor), \
                patch.object(framework_catalog, "list_catalog_snapshots", return_value=[]) as list_snapshots:
            await framework_catalog.get_snapshots(self.request, include_current=False)
        list_snapshots.assert_called_once_with(include_current=False, organization_id="org-a")

        runs = [
            {"id": "run-a", "organization_id": "org-a", "framework_catalog": {"snapshot_id": "own"}},
            {"id": "run-b", "organization_id": "org-b", "framework_catalog": {"snapshot_id": "other"}},
            {"id": "run-legacy", "framework_catalog": {"snapshot_id": "unowned"}},
        ]

        def scoped_list(_table, order, **filters):
            self.assertEqual(order, "created_at DESC")
            return [run for run in runs if run.get("organization_id") == filters.get("organization_id")]

        with patch.object(framework_catalog.store, "list", side_effect=scoped_list):
            result = framework_catalog.list_catalog_snapshots(include_current=False, organization_id="org-a")
        self.assertEqual([item["run_id"] for item in result], ["run-a"])


if __name__ == "__main__":
    unittest.main()
