"""Offline serialization and CycloneDX export regressions using inert fixtures."""

import bz2
import gzip
import hashlib
import io
import json
import lzma
import pickle
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import Mock, patch

from engine import aibom
from engine.runctx import RunContext
from engine.scanners import model_files, model_sources, pickle_inspection


class ArtifactBOMTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.run_record = {"id": "run-01", "target_type": "model", "target_name": "Inert model",
                           "status": "incomplete", "checks": [], "logs": []}
        self.rc = RunContext(self.run_record, {"id": "project"}, {"id": "target", "type": "model"})
        self.rc.flush = Mock()

    async def inspect(self, path):
        with patch.object(model_files.skills_mgr, "get_model_audit_config",
                          return_value={"run_docker_modelscan": False}), \
                patch.object(model_files.roles, "is_configured", return_value=False), \
                patch("pickle.loads", side_effect=AssertionError("never deserialize")), \
                patch("pickle.load", side_effect=AssertionError("never deserialize")):
            await model_files.run(self.rc, path)
        return {row["check_id"]: row["status"] for row in self.rc.check_results}

    def test_protocols_memo_and_compression(self):
        for p in range(pickle.HIGHEST_PROTOCOL + 1):
            data = pickle.dumps([complex, complex, {"values": list(range(20))}], protocol=p)
            for compress in (bytes, gzip.compress, bz2.compress, lzma.compress, zlib.compress):
                with self.subTest(protocol=p, codec=compress.__module__):
                    found, error = model_files.scan_pickle_stream(io.BytesIO(compress(data)))
                    self.assertIsNone(error)
                    self.assertEqual(found[0]["name"], "complex")
        combined = pickle.dumps([1, 2]) + pickle.dumps([complex])
        found, error = model_files.scan_pickle_stream(io.BytesIO(combined))
        self.assertIsNone(error)
        self.assertEqual(found[-1]["name"], "complex")

    def test_incomplete_streams_do_not_pass(self):
        for raw in (b"", b".", b"garbage", b"\x80\x04", pickle.dumps(1) + b"bad",
                    gzip.compress(pickle.dumps(2))[:-2], b"\x80\x04\x93."):
            self.assertTrue(model_files.scan_pickle_stream(io.BytesIO(raw))[1])
        with patch.object(pickle_inspection, "MAX_BYTES", 200):
            self.assertTrue(model_files.scan_pickle_stream(io.BytesIO(gzip.compress(b"x" * 1000)))[1])

    async def test_mixed_archive_folder_and_scoped_export(self):
        good = pickle.dumps({"weights": [1, 2, 3]})
        (self.root / "good.pkl").write_bytes(good)
        (self.root / "empty.pickle").write_bytes(b"")
        (self.root / "bad.bin").write_bytes(b"PK damaged")
        (self.root / "no-native.onnx").write_bytes(b"placeholder")
        (self.root / "config.json").write_text('{"architectures":["TinyExample"]}')
        (self.root / "README.md").write_text("license: MIT")
        (self.root / "requirements.txt").write_text("numpy==2.1.0\nlocal @ https://example.invalid/ignored\n")
        with zipfile.ZipFile(self.root / "weights.pt", "w") as z:
            z.writestr("archive/data.pkl", good)
            z.writestr("archive/extra.PICKLE", b"")
        checks = await self.inspect(self.root)
        self.assertEqual(checks["MOD-PICKLE:weights.pt!archive/data.pkl"], "pass")
        self.assertEqual(checks["MOD-PICKLE:weights.pt!archive/extra.PICKLE"], "not_tested")
        self.assertEqual(checks["MOD-PICKLE:empty.pickle"], "not_tested")
        self.assertEqual(checks["MOD-PICKLE:good.pkl"], "pass")
        self.assertEqual(checks["MOD-FORMAT:good.pkl"], "info")
        self.assertEqual(checks["MOD-INSPECTION:bad.bin"], "not_tested")
        self.assertEqual(checks["MOD-INSPECTION:no-native.onnx"], "not_tested")
        self.run_record["inventory"] = self.rc.inventory
        bom = aibom.render([self.run_record])
        root = bom["metadata"]["component"]
        self.assertEqual(root["type"], "machine-learning-model")
        self.assertEqual(root["modelCard"]["modelParameters"]["modelArchitecture"], "TinyExample")
        self.assertEqual(root["licenses"][0]["license"]["name"], "MIT")
        self.assertEqual(len(bom["components"]), 6)
        files = {f["name"]: f for f in bom["components"]}
        self.assertEqual(files["good.pkl"]["hashes"][0]["content"], hashlib.sha256(good).hexdigest())
        self.assertEqual(files["numpy"]["version"], "2.1.0")
        self.assertNotIn("example.invalid", json.dumps(bom))
        self.assertNotIn(str(self.root), str(bom))

    async def test_compressed_single_upload_to_inventory(self):
        payload = bz2.compress(pickle.dumps([1, 2]))

        async def chunks():
            yield payload

        with patch.object(model_sources, "UPLOADS_DIR", self.root):
            upload = await model_sources.save_uploaded_model("example.pkl.bz2", chunks())
            self.assertEqual(upload["pickle_files"], 1)
            self.rc.target["connection"] = {"kind": "model_zip", "model_path": upload["model_path"]}
            path, _ = await model_sources.resolve_model_root(self.rc)
            self.assertEqual(path, model_sources.uploaded_path({"upload_id": upload["upload_id"]}))
            with self.assertRaises(ValueError):
                model_sources.uploaded_path({"upload_id": "other", "model_path": upload["model_path"]})
            checks = await self.inspect(path)
        self.assertEqual(checks["MOD-PICKLE:example.pkl.bz2"], "pass")
        self.assertEqual(self.rc.inventory["model_files"][0]["sha256"], upload["sha256"])

    async def test_non_executed_high_risk_reference_is_flagged(self):
        # A reference to a built-in, without any invocation or arguments.
        (self.root / "reference.pkl").write_bytes(pickle.dumps(open))
        checks = await self.inspect(self.root / "reference.pkl")
        self.assertEqual(checks["MOD-PICKLE:reference.pkl"], "fail")

    async def test_array_and_tensor_structural_checks(self):
        def npy(dtype, data):
            header = repr({"descr": dtype, "fortran_order": False, "shape": (1,)}).encode() + b"\n"
            return b"\x93NUMPY\x01\x00" + len(header).to_bytes(2, "little") + header + data

        def tensor(offset):
            h = json.dumps({"w": {"dtype": "U8", "shape": [1], "data_offsets": [0, offset]}}).encode()
            return len(h).to_bytes(8, "little") + h + b"1"

        (self.root / "good.npy").write_bytes(npy("|u1", b"1"))
        (self.root / "invalid.npy").write_bytes(npy("<i4", b"1"))
        (self.root / "good.safetensors").write_bytes(tensor(1))
        (self.root / "invalid.safetensors").write_bytes(tensor(0))
        with zipfile.ZipFile(self.root / "arrays.npz", "w") as archive:
            archive.writestr("x.npy", npy("|O", pickle.dumps([1])))
            archive.writestr("y.npy", npy("|u1", b"1"))
        checks = await self.inspect(self.root)
        self.assertEqual(checks["MOD-SAFETENS:good.safetensors"], "pass")
        self.assertEqual(checks["MOD-SAFETENS:invalid.safetensors"], "fail")
        self.assertEqual(checks["MOD-NPY:good.npy"], "pass")
        self.assertEqual(checks["MOD-INSPECTION:invalid.npy"], "not_tested")
        self.assertEqual(checks["MOD-NPY:arrays.npz!x.npy"], "fail")
        self.assertEqual(checks["MOD-NPY:arrays.npz!y.npy"], "pass")

    def test_pinned_model_does_not_export_provider_connection(self):
        run = {**self.run_record, "target_type": "chatbot", "provider_snapshots": {
            "internal-id": {"modelId": "Lab/Small", "baseUrl": "https://internal.invalid", "organizationId": "private"}}}
        result = aibom.render([run])
        self.assertEqual(result["components"][0]["name"], "Lab/Small")
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("internal", json.dumps(result))

    def test_project_reference_scope_and_secret_exclusion(self):
        private = "AUDIT-ABCDEF123"
        inventory = {"model_files": [{"file": "/private/path/fixture.pkl", "sha256": "a" * 64},
                                     {"file": private, "sha256": private}],
                     "model_source": {"kind": "huggingface", "repo_id": "lab/sample", "revision": "a" * 40,
                                      "hf_token": private}, "other": private}
        runs = [{**self.run_record, "inventory": inventory, "target_type": kind, "id": kind}
                for kind in ("model", "hybrid", "chatbot", "agent", "mcp", "rag")]
        bom = aibom.render(runs)
        self.assertEqual(bom["specVersion"], "1.7")
        self.assertNotIn(private, json.dumps(bom))
        self.assertNotIn("private/path", json.dumps(bom))
        refs = [r["bom-ref"] for r in [bom["metadata"]["component"], *bom["components"]]]
        self.assertEqual(len(set(refs)), len(refs))
        for edge in bom["dependencies"]:
            self.assertIn(edge["ref"], refs)
            self.assertTrue(set(edge["dependsOn"]).issubset(refs))
