"""Decision-model registry regressions using an isolated agent store."""

import copy
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet
from pymongo.errors import DuplicateKeyError

from engine import agents_mgr, roles, vault


SHARED_PROVIDER_ID = "507f1f77bcf86cd799439011"


class FakeRegistryStore:
    """Minimal store which enforces the real unique agents.slug invariant."""

    def __init__(self):
        self.documents = {}
        self.settings = {}

    def count(self, table):
        return len(self.documents.get(table, {}))

    def get(self, table, document_id):
        return copy.deepcopy(self.documents.get(table, {}).get(document_id))

    def list(self, table, order="created_at DESC", limit=0, **filters):
        del order
        rows = [
            copy.deepcopy(document)
            for document in self.documents.get(table, {}).values()
            if all(value is None or document.get(key) == value for key, value in filters.items())
        ]
        return rows[:limit] if limit else rows

    def insert(self, table, document):
        saved = copy.deepcopy(document)
        if table == "agents":
            for other_id, other in self.documents.get(table, {}).items():
                if other_id != saved["id"] and other.get("slug") == saved.get("slug"):
                    raise DuplicateKeyError("duplicate agents.slug")
        self.documents.setdefault(table, {})[saved["id"]] = saved
        return copy.deepcopy(saved)

    def get_setting(self, key, default=None):
        return copy.deepcopy(self.settings.get(key, default))

    def set_setting(self, key, value):
        self.settings[key] = copy.deepcopy(value)


def identity(document):
    return {
        key: copy.deepcopy(document.get(key))
        for key in (
            "id", "slug", "role_key", "name", "enabled", "builtin", "description",
            "system_prompt", "skill_slugs", "tool_slugs", "safety_controls",
        )
    }


class DecisionModelTests(unittest.TestCase):
    def setUp(self):
        self.store = FakeRegistryStore()
        for template in agents_mgr.DEFAULT_AGENTS:
            self.store.insert("agents", {
                "id": f"agent_{template['slug']}",
                **copy.deepcopy(template),
                "builtin": True,
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
            })
        self.patches = [
            patch.object(agents_mgr, "store", self.store),
            patch.object(agents_mgr, "ensure_seeded", lambda: None),
            patch.object(vault, "_fernet", Fernet(Fernet.generate_key())),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

    def test_same_registered_provider_can_be_reused_by_every_decision_role(self):
        guard = self.store.get("agents", "agent_guard")
        guard["enabled"] = False
        self.store.insert("agents", guard)
        before = {
            role: identity(self.store.get("agents", f"agent_{role}"))
            for role in roles.ROLE_NAMES
        }

        for role in roles.ROLE_NAMES:
            response = roles.set_role(role, {
                "source": "provider",
                "provider_id": SHARED_PROVIDER_ID,
                "provider_name": "Shared registered model",
                "provider_type": "openai",
            })
            self.assertEqual(response[role]["provider_id"], SHARED_PROVIDER_ID)

        configured = roles.get_roles()
        self.assertEqual(set(configured), set(roles.ROLE_NAMES))
        for role in roles.ROLE_NAMES:
            with self.subTest(role=role):
                self.assertEqual(configured[role]["provider_id"], SHARED_PROVIDER_ID)
                self.assertEqual(configured[role]["source"], "provider")
                self.assertEqual(identity(self.store.get("agents", f"agent_{role}")), before[role])
        self.assertEqual(self.store.count("agents"), len(agents_mgr.DEFAULT_AGENTS))
        self.assertFalse(self.store.get("agents", "agent_guard")["enabled"])

    def test_partial_agent_update_preserves_identity_and_disabled_state(self):
        guard = self.store.get("agents", "agent_guard")
        guard["enabled"] = False
        self.store.insert("agents", guard)
        before = identity(guard)

        agents_mgr.upsert_agent({"model_config": {
            "source": "provider",
            "provider_id": SHARED_PROVIDER_ID,
            "provider_name": "Shared registered model",
            "provider_type": "openai",
        }}, agent_id="agent_guard")

        self.assertEqual(identity(self.store.get("agents", "agent_guard")), before)

    def test_explicit_cross_agent_slug_collision_remains_rejected(self):
        before = identity(self.store.get("agents", "agent_judge"))
        with self.assertRaises(DuplicateKeyError):
            agents_mgr.upsert_agent({"slug": "attacker"}, agent_id="agent_judge")
        self.assertEqual(identity(self.store.get("agents", "agent_judge")), before)

    def test_masked_direct_endpoint_secret_is_preserved_byte_for_byte(self):
        writer = self.store.get("agents", "agent_writer")
        ciphertext = vault.encrypt("fixture-only-decision-model-secret")
        writer["model_config"] = {
            "source": "openai",
            "base_url": "https://provider.invalid/v1",
            "model": "shared-model",
            "api_key": ciphertext,
            "temperature": 0.2,
        }
        self.store.insert("agents", writer)

        roles.set_role("writer", {
            "source": "openai",
            "base_url": "https://provider.invalid/v1",
            "model": "shared-model",
            "api_key": vault.MASK,
        })

        stored = self.store.get("agents", "agent_writer")["model_config"]
        self.assertTrue(stored["api_key"] == ciphertext)
        self.assertEqual(roles.get_roles()["writer"]["api_key"], vault.MASK)
        serialized = str(roles.get_roles()["writer"])
        self.assertNotIn(ciphertext, serialized)


if __name__ == "__main__":
    unittest.main()
