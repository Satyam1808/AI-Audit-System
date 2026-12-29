"""Model card, tokenizer config (Jinja chat_template), config.json, and AI-BOM chunker."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping

from .base import ArtifactChunk, deterministic_point_id
from .document import chunk_markdown_document

_LICENSE_RE = re.compile(r"(?i)\blicense\s*:\s*([A-Za-z0-9._\-+ ]{2,60})")


def chunk_tokenizer_config(text: str, file_path: str) -> List[ArtifactChunk]:
    """Extract Jinja ``chat_template`` into an atomic security-indexed chunk."""
    try:
        doc = json.loads(text)
    except Exception:
        return []
    if not isinstance(doc, Mapping):
        return []

    parent_id = deterministic_point_id("model_artifact", file_path)
    model_name = str(Path(file_path).parent.name or "model")
    chunks: List[ArtifactChunk] = []
    idx = 0

    chat_template = doc.get("chat_template")
    if chat_template:
        rendered_tpl = (
            json.dumps(chat_template, indent=2, ensure_ascii=False)
            if not isinstance(chat_template, str) else chat_template
        )
        header = f"Model: {model_name} | Artifact: {Path(file_path).name} | Section: chat_template\n"
        chunks.append(ArtifactChunk(
            text=rendered_tpl,
            contextual_text=header + rendered_tpl,
            artifact_type="model_card",
            file_path=file_path,
            chunk_index=idx,
            language="jinja",
            symbol_name="chat_template",
            heading_path=[model_name, Path(file_path).name, "chat_template"],
            parent_chunk_id=parent_id,
            metadata={"has_chat_template": True, "has_auto_map": False},
        ))
        idx += 1

    rest = {k: v for k, v in doc.items() if k != "chat_template"}
    if rest:
        rendered = json.dumps(rest, indent=2, ensure_ascii=False, default=str)[:4000]
        header = f"Model: {model_name} | Artifact: {Path(file_path).name} | Section: tokenizer_metadata\n"
        chunks.append(ArtifactChunk(
            text=rendered,
            contextual_text=header + rendered,
            artifact_type="model_card",
            file_path=file_path,
            chunk_index=idx,
            language="json",
            symbol_name="tokenizer_metadata",
            heading_path=[model_name, Path(file_path).name, "tokenizer_metadata"],
            parent_chunk_id=parent_id,
            metadata={"has_chat_template": bool(chat_template), "has_auto_map": False},
        ))
    return chunks


def chunk_model_config(text: str, file_path: str) -> List[ArtifactChunk]:
    """Index model ``config.json`` highlighting ``auto_map`` (trust_remote_code) & architectures."""
    try:
        doc = json.loads(text)
    except Exception:
        return []
    if not isinstance(doc, Mapping):
        return []

    parent_id = deterministic_point_id("model_config", file_path)
    model_name = str(doc.get("_name_or_path") or Path(file_path).parent.name or "model")
    has_auto_map = isinstance(doc.get("auto_map"), Mapping) and bool(doc.get("auto_map"))
    rendered = json.dumps(doc, indent=2, ensure_ascii=False, default=str)[:4000]
    header = (
        f"Model: {model_name} | Artifact: {Path(file_path).name} | "
        f"auto_map (trust_remote_code): {has_auto_map}\n"
    )
    return [ArtifactChunk(
        text=rendered,
        contextual_text=header + rendered,
        artifact_type="model_card",
        file_path=file_path,
        chunk_index=0,
        language="json",
        symbol_name="model_config",
        heading_path=[model_name, Path(file_path).name],
        parent_chunk_id=parent_id,
        metadata={
            "has_auto_map": has_auto_map,
            "has_chat_template": False,
            "architectures": list(doc.get("architectures") or []),
            "model_type": str(doc.get("model_type") or ""),
        },
    )]


def chunk_aibom(text: str, file_path: str) -> List[ArtifactChunk]:
    """Chunk CycloneDX AI-BOM into 1 atomic chunk per component/model/dataset."""
    try:
        doc = json.loads(text)
    except Exception:
        return []
    if not isinstance(doc, Mapping) or str(doc.get("bomFormat") or "").lower() != "cyclonedx":
        return []

    parent_id = deterministic_point_id("aibom", file_path)
    chunks: List[ArtifactChunk] = []
    for idx, comp in enumerate(doc.get("components") or []):
        if not isinstance(comp, Mapping):
            continue
        name = str(comp.get("name") or f"component_{idx}")
        ctype = str(comp.get("type") or "component")
        rendered = json.dumps(comp, indent=2, ensure_ascii=False, default=str)
        header = f"AI-BOM Component: {ctype}/{name} ({file_path})\n"
        chunks.append(ArtifactChunk(
            text=rendered,
            contextual_text=header + rendered,
            artifact_type="aibom",
            file_path=file_path,
            chunk_index=idx,
            language="json",
            symbol_name=f"{ctype}/{name}",
            heading_path=[file_path, ctype, name],
            parent_chunk_id=parent_id,
            metadata={"component_type": ctype, "component_name": name, "version": str(comp.get("version") or "")},
        ))
    return chunks


def chunk_model_card_readme(text: str, file_path: str) -> List[ArtifactChunk]:
    lic_match = _LICENSE_RE.search(text[:1200])
    license_spdx = lic_match.group(1).strip() if lic_match else ""
    return chunk_markdown_document(
        text,
        file_path,
        document_title=Path(file_path).parent.name or "Model Card",
        artifact_type="model_card",
        max_tokens=500,
        overlap_tokens=50,
        extra_metadata={"license_spdx": license_spdx, "has_chat_template": False, "has_auto_map": False},
    )
