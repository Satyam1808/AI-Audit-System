"""Focused lazy-key and authenticated-decryption vault regressions."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from engine import vault


class VaultReadinessTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="audit-vault-test-")
        self.key_file = Path(self.temporary.name) / "engine.key"
        self.patches = [
            patch.object(vault.config, "KEY_FILE", self.key_file),
            patch.object(vault, "_fernet", None),
            patch.dict(os.environ, {"ENGINE_SECRET_KEY": ""}),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.temporary.cleanup()

    def test_missing_key_with_migrated_ciphertext_fails_closed_without_generating(self):
        original_key = Fernet.generate_key()
        ciphertext = "enc:" + Fernet(original_key).encrypt(b"migrated secret").decode()

        with self.assertRaises(vault.VaultReadinessError) as caught:
            vault.decrypt(ciphertext)

        self.assertFalse(self.key_file.exists())
        self.assertNotIn(ciphertext, str(caught.exception))
        self.assertNotIn(original_key.decode(), str(caught.exception))
        # Encryption is not a hidden key-generation path either.
        with self.assertRaises(vault.VaultReadinessError):
            vault.encrypt("new development secret")
        self.assertFalse(self.key_file.exists())

    def test_new_installation_can_deliberately_initialize_and_round_trip(self):
        self.assertIsNone(vault.initialize_key())
        self.assertTrue(self.key_file.is_file())
        durable_key = self.key_file.read_bytes()
        self.assertEqual(durable_key, durable_key.strip())

        ciphertext = vault.encrypt("correct horse battery staple")
        self.assertTrue(ciphertext.startswith("enc:"))
        self.assertNotIn("correct horse battery staple", ciphertext)
        self.assertEqual(vault.decrypt(ciphertext), "correct horse battery staple")

        sealed = vault.seal({
            "api_key": "top-secret",
            "headers": {"Authorization": "Bearer secret"},
            "browser": {"login_steps": [{"action": "fill", "value": "password"}]},
        })
        self.assertEqual(vault.unseal(sealed), {
            "api_key": "top-secret",
            "headers": {"Authorization": "Bearer secret"},
            "browser": {"login_steps": [{"action": "fill", "value": "password"}]},
        })

    def test_wrong_key_decryption_raises_sanitized_error_not_empty_plaintext(self):
        vault.initialize_key()
        configured_key = self.key_file.read_bytes()
        ciphertext = "enc:" + Fernet(Fernet.generate_key()).encrypt(b"do not return as empty").decode()

        with self.assertRaises(vault.VaultDecryptionError) as caught:
            vault.decrypt(ciphertext)

        message = str(caught.exception)
        self.assertNotEqual(message, "")
        self.assertNotIn(ciphertext, message)
        self.assertNotIn(configured_key.decode(), message)
        self.assertNotIn("do not return as empty", message)

    def test_correct_environment_key_decrypts_existing_ciphertext(self):
        key = Fernet.generate_key()
        ciphertext = "enc:" + Fernet(key).encrypt(b"migrated plaintext").decode()
        with patch.dict(os.environ, {"ENGINE_SECRET_KEY": key.decode()}):
            self.assertEqual(vault.decrypt(ciphertext), "migrated plaintext")
        self.assertFalse(self.key_file.exists())

    def test_malformed_ciphertext_is_an_explicit_failure(self):
        vault.initialize_key()
        with self.assertRaises(vault.VaultDecryptionError):
            vault.decrypt("enc:not-a-valid-fernet-token")
        # Actual empty plaintext remains valid only when it was not encrypted.
        self.assertEqual(vault.decrypt(""), "")


if __name__ == "__main__":
    unittest.main()
