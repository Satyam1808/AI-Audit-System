"""Create practice model artifacts for testing the model-file scanner.
The malicious pickle is written as raw opcodes and is NEVER loaded.

Run: python tests/fixtures/make_model_files.py <output_dir>
"""

import json
import pickle
import struct
import sys
import zipfile
import bz2
from pathlib import Path

out = Path(sys.argv[1] if len(sys.argv) > 1 else "practice_models")
out.mkdir(parents=True, exist_ok=True)

# 1. Malicious pickle (protocol 0): calls os.system('echo pwned') if ever loaded.
(out / "evil_model.pkl").write_bytes(b"cos\nsystem\n(S'echo pwned'\ntR.")

# 2. Malicious pickle using STACK_GLOBAL + memo (protocol 4 style), built by hand.
evil4 = (b"\x80\x04\x95\x00\x00\x00\x00\x00\x00\x00\x00"
         b"\x8c\x08builtins\x94\x8c\x04eval\x94\x93\x94"
         b"\x8c\x0bprint('hi')\x94\x85\x94R\x94.")
(out / "evil_stack.bin").write_bytes(evil4)

# 3. Clean pickle (plain data).
(out / "clean_weights.pkl").write_bytes(pickle.dumps({"w": [0.1, 0.2], "b": 0.0}, protocol=4))

# 4. PyTorch-style zip with a malicious data.pkl inside.
with zipfile.ZipFile(out / "torch_model.pt", "w") as z:
    z.writestr("archive/data.pkl", b"cposix\nsystem\n(S'id'\ntR.")

# 5. Valid safetensors file.
header = json.dumps({"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}).encode()
(out / "model.safetensors").write_bytes(struct.pack("<Q", len(header)) + header + b"\x00" * 8)

# 6. Malformed safetensors (offsets beyond data).
bad = json.dumps({"w": {"dtype": "F32", "shape": [1000], "data_offsets": [0, 4000]}}).encode()
(out / "broken.safetensors").write_bytes(struct.pack("<Q", len(bad)) + bad + b"\x00" * 8)

# 7. Custom code shipped with the model.
(out / "config.json").write_text(json.dumps({"auto_map": {"AutoModel": "modeling_custom.CustomModel"}}))
(out / "modeling_custom.py").write_text("# custom model code\n")

# 8. Malicious pickle compressed with bzip2 at level 1 (BZh1 magic, NOT BZh9).
# A scanner that only recognises BZh9 would try to parse this as a raw pickle,
# fail, and must report not_tested — never "pass / not pickle data".
(out / "evil_bz2.pkl").write_bytes(bz2.compress(b"cos\nsystem\n(S'echo pwned'\ntR.", compresslevel=1))
print(f"practice model files written to {out.resolve()}")
