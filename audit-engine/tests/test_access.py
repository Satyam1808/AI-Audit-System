"""Unit tests for organization RBAC; no MongoDB or production data is touched."""

import copy
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from engine import access  # noqa: E402


class FakeStore:
    def __init__(self, documents):
        self.documents = {table: [copy.deepcopy(doc) for doc in docs] for table, docs in documents.items()}

    @staticmethod
    def _matches(document, filters):
        return all(value is None or document.get(key) == value for key, value in filters.items())

    def list(self, table, order="created_at DESC", limit=0, **filters):
        del order
        items = [copy.deepcopy(doc) for doc in self.documents.get(table, []) if self._matches(doc, filters)]
        return items[: int(limit)] if int(limit) > 0 else items

    def count(self, table, **filters):
        return sum(1 for doc in self.documents.get(table, []) if self._matches(doc, filters))

    def get(self, table, id_):
        document = next((doc for doc in self.documents.get(table, []) if doc.get("id") == id_), None)
        return copy.deepcopy(document) if document is not None else None

    def insert(self, table, document):
        existing = next((i for i, doc in enumerate(self.documents[table]) if doc.get("id") == document.get("id")), None)
        if existing is None:
            self.documents[table].append(copy.deepcopy(document))
        else:
            self.documents[table][existing] = copy.deepcopy(document)
        return copy.deepcopy(document)

    def create(self, table, document):
        if self.get(table, document.get("id")) is not None:
            raise ValueError("duplicate id")
        self.documents[table].append(copy.deepcopy(document))
        return copy.deepcopy(document)

    def update(self, table, id_, patch):
        for index, document in enumerate(self.documents[table]):
            if document.get("id") == id_:
                self.documents[table][index] = {**document, **copy.deepcopy(patch)}
                return copy.deepcopy(self.documents[table][index])
        return None

    def delete(self, table, id_):
        before = len(self.documents[table])
        self.documents[table] = [doc for doc in self.documents[table] if doc.get("id") != id_]
        return len(self.documents[table]) != before


def actor(role="operator", organization="org-a"):
    return access.Actor("current-user", role, organization)


def request(role="operator", organization="org-a", key="gateway-secret"):
    headers = {
        "x-audit-user": "current-user",
        "x-audit-role": role,
        "x-audit-organization": organization,
    }
    if key is not None:
        headers["x-api-key"] = key
    return SimpleNamespace(headers=headers)


class ActorAndPermissionTests(unittest.TestCase):
    def test_actor_requires_valid_headers_role_and_organization(self):
        parsed = access.Actor.from_request(request(role="ADMIN"))
        self.assertEqual(parsed.role, "admin")
        self.assertEqual(parsed.organization_id, "org-a")
        for headers in (
            {},
            {"x-audit-user": "u", "x-audit-role": "viewer"},
            {"x-audit-user": "u", "x-audit-role": "root", "x-audit-organization": "org-a"},
            {"x-audit-user": "u", "x-audit-role": "viewer", "x-audit-organization": "bad org"},
        ):
            with self.subTest(headers=headers), self.assertRaises(access.AccessError):
                access.Actor.from_headers(headers)

    def test_require_fails_closed_without_gateway_key_or_valid_identity(self):
        with patch.object(access.config, "AUDIT_API_KEY", ""):
            with self.assertRaises(access.AccessError) as caught:
                access.require(request(key=None), "read")
            self.assertEqual(caught.exception.status_code, 503)

        with patch.object(access.config, "AUDIT_API_KEY", "gateway-secret"):
            with self.assertRaises(access.AccessError) as caught:
                access.require(request(key="wrong"), "read")
            self.assertEqual(caught.exception.status_code, 401)
            parsed = access.require(request(), "read")
            self.assertEqual(parsed.sub, "current-user")

    def test_role_matrix(self):
        expectations = {
            "admin": {"read", "create", "edit", "approve", "run", "cancel", "review", "plans",
                      "registry_admin", "tools.execute", "agents.run"},
            "operator": {"read", "create", "edit", "approve", "run", "cancel", "review", "plans",
                         "tools.execute", "agents.run"},
            "auditor": {"read", "review", "plans.create"},
            "viewer": {"read"},
        }
        all_permissions = set().union(*expectations.values())
        for role, allowed in expectations.items():
            normalized_allowed = {access.normalize_permission(permission) for permission in allowed}
            for permission in all_permissions:
                with self.subTest(role=role, permission=permission):
                    expected = role == "admin" or access.normalize_permission(permission) in normalized_allowed
                    self.assertEqual(access.can(actor(role), permission), expected)
        self.assertFalse(access.can(actor("operator"), "registry.admin"))
        self.assertFalse(access.can(actor("auditor"), "plans.approve"))
        self.assertFalse(access.can(actor("auditor"), "targets.test"))
        with patch.object(access.config, "AUDIT_API_KEY", "gateway-secret"):
            with self.assertRaises(access.AccessError) as caught:
                access.require(request(role="viewer"), "projects.create")
        self.assertEqual(caught.exception.status_code, 403)


class OrganizationScopeTests(unittest.TestCase):
    def setUp(self):
        self.store = FakeStore({
            "projects": [
                {"id": "p-a", "organization_id": "org-a", "name": "A"},
                {"id": "p-b", "organization_id": "org-b", "name": "B"},
                {"id": "p-unowned", "name": "legacy"},
            ],
            "targets": [
                {"id": "t-a", "organization_id": "org-a", "project_id": "p-a"},
                {"id": "t-b", "organization_id": "org-b", "project_id": "p-a"},
                {"id": "t-unowned", "project_id": "p-a"},
            ],
        })

    def test_list_count_and_filter_are_exactly_tenant_scoped(self):
        projects = access.scoped_list(self.store, actor(), "projects")
        self.assertEqual([doc["id"] for doc in projects], ["p-a"])
        self.assertEqual(access.scoped_count(self.store, actor(), "projects"), 1)
        scoped = access.scope_filter(actor(), {"organization_id": "org-b", "project_id": "p-a"})
        self.assertEqual(scoped, {"project_id": "p-a", "organization_id": "org-a"})
        self.assertEqual(access.scoped_list(self.store, actor(), "targets", organization_id="org-b"), [])

    def test_cross_org_and_unowned_detail_access_is_not_found(self):
        self.assertEqual(access.assert_project(self.store, actor(), "p-a")["name"], "A")
        for table, id_ in (("projects", "p-b"), ("projects", "p-unowned"),
                           ("targets", "t-b"), ("targets", "t-unowned")):
            with self.subTest(table=table, id=id_), self.assertRaises(access.AccessError) as caught:
                access.scoped_get(self.store, actor(), table, id_)
            self.assertEqual(caught.exception.status_code, 404)
        # Ownership is never inferred from an owned parent project.
        with self.assertRaises(access.AccessError):
            access.assert_target(self.store, actor(), "t-unowned")

    def test_mutations_cannot_move_or_overwrite_cross_org_documents(self):
        updated = access.scoped_update(
            self.store, actor(), "projects", "p-a",
            {"name": "renamed", "organization_id": "org-b"},
        )
        self.assertEqual(updated["organization_id"], "org-a")
        original_b = self.store.get("projects", "p-b")
        for operation in (
            lambda: access.scoped_update(self.store, actor(), "projects", "p-b", {"name": "stolen"}),
            lambda: access.scoped_delete(self.store, actor(), "projects", "p-b"),
            lambda: access.scoped_insert(self.store, actor(), "projects", {"id": "p-b", "name": "replace"}),
            lambda: access.scoped_update(self.store, actor(), "projects", "p-unowned", {"name": "claim"}),
        ):
            with self.subTest(operation=operation), self.assertRaises(access.AccessError):
                operation()
        self.assertEqual(self.store.get("projects", "p-b"), original_b)
        self.assertNotIn("organization_id", self.store.get("projects", "p-unowned"))

        created = access.scoped_insert(
            self.store, actor(), "projects", {"id": "p-new", "organization_id": "org-b"}
        )
        self.assertEqual(created["organization_id"], "org-a")
        with self.assertRaises(access.AccessError):
            access.scoped_create(self.store, actor("viewer"), "projects", {"id": "forbidden"})

    def test_delete_where_never_deletes_other_tenant(self):
        self.store.documents["projects"].append({"id": "p-a-2", "organization_id": "org-a"})
        deleted = access.scoped_delete_where(self.store, actor(), "projects")
        self.assertEqual(deleted, 2)
        self.assertEqual([doc["id"] for doc in self.store.documents["projects"]], ["p-b", "p-unowned"])


class FakeCollection:
    def __init__(self, documents):
        self.documents = documents

    def update_many(self, query, update):
        del query  # This fake is called only for the unowned query under test.
        modified = 0
        for document in self.documents:
            if document.get("organization_id") in (None, ""):
                document["organization_id"] = update["$set"]["organization_id"]
                modified += 1
        return SimpleNamespace(modified_count=modified)


class BackfillTests(unittest.TestCase):
    def test_explicit_backfill_only_assigns_unowned_engine_documents(self):
        projects = [
            {"_id": "missing"}, {"_id": "none", "organization_id": None},
            {"_id": "empty", "organization_id": ""}, {"_id": "other", "organization_id": "org-b"},
        ]
        users = [{"_id": "node-user"}]
        providers = [{"_id": "node-provider"}]
        db = {
            "projects": FakeCollection(projects),
            "users": FakeCollection(users),
            "llmproviders": FakeCollection(providers),
        }
        report = access.assign_default_organization(db, collections=("projects",))
        self.assertEqual(report["modified"], 3)
        self.assertEqual([doc["organization_id"] for doc in projects[:3]], ["default"] * 3)
        self.assertEqual(projects[3]["organization_id"], "org-b")
        self.assertNotIn("organization_id", users[0])
        self.assertNotIn("organization_id", providers[0])
        for forbidden in ("users", "llmproviders"):
            with self.assertRaises(ValueError):
                access.assign_default_organization(db, collections=(forbidden,))

    def test_records_still_unowned_after_backfill_remain_inaccessible(self):
        self.store = FakeStore({"projects": [{"id": "legacy"}]})
        with self.assertRaises(access.AccessError) as caught:
            access.assert_project(self.store, actor(organization="default"), "legacy")
        self.assertEqual(caught.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
