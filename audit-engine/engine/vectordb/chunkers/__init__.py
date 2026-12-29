"""Unified router dispatching files and text to structural semantic chunkers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional

from .base import ArtifactChunk
from .code_ast import EXT_TO_LANGUAGE, chunk_code, detect_language
from .document import chunk_markdown_document, extract_docx_markdown, extract_pdf_markdown
from .model_card import (
    chunk_aibom,
    chunk_model_card_readme,
    chunk_model_config,
    chunk_tokenizer_config,
)
from .openapi_mcp import chunk_structured_spec

__all__ = [
    "ArtifactChunk",
    "chunk_file",
    "chunk_text",
    "chunk_code",
    "chunk_markdown_document",
    "chunk_structured_spec",
    "chunk_tokenizer_config",
    "chunk_model_config",
    "chunk_aibom",
    "chunk_model_card_readme",
]


def chunk_text(
    text: str,
    file_path: str = "document.md",
    *,
    artifact_type: Optional[str] = None,
    document_title: Optional[str] = None,
) -> List[ArtifactChunk]:
    """Route raw text + filename to the most accurate structural chunker."""
    name = Path(file_path).name.lower()
    suffix = Path(file_path).suffix.lower()

    if name == "tokenizer_config.json":
        res = chunk_tokenizer_config(text, file_path)
        if res:
            return res
    if name == "config.json":
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and (
                "architectures" in parsed or "auto_map" in parsed or "model_type" in parsed
            ):
                res = chunk_model_config(text, file_path)
                if res:
                    return res
        except Exception:
            pass
    if suffix == ".json" and '"cyclonedx"' in text.lower()[:500]:
        res = chunk_aibom(text, file_path)
        if res:
            return res
    if artifact_type == "model_card" or (name == "readme.md" and "model" in file_path.lower()):
        return chunk_model_card_readme(text, file_path)
    if artifact_type in ("openapi", "mcp_manifest", "config") or suffix in (".json", ".yaml", ".yml"):
        return chunk_structured_spec(text, file_path)
    if artifact_type == "code" or suffix in EXT_TO_LANGUAGE or name == "dockerfile" or name.startswith("dockerfile."):
        return chunk_code(text, file_path, language=detect_language(file_path))
    return chunk_markdown_document(
        text,
        file_path,
        document_title=document_title,
        artifact_type=artifact_type or "document",
    )


def chunk_file(
    path: Path,
    *,
    relative_path: Optional[str] = None,
    artifact_type: Optional[str] = None,
    document_title: Optional[str] = None,
) -> List[ArtifactChunk]:
    """Read a file from disk and chunk it structurally."""
    p = Path(path)
    rel = relative_path or p.name
    suffix = p.suffix.lower()
    if suffix == ".pdf":
        text = extract_pdf_markdown(p)
        return chunk_markdown_document(
            text, rel, document_title=document_title or p.stem, artifact_type=artifact_type or "document"
        )
    if suffix == ".docx":
        text = extract_docx_markdown(p)
        return chunk_markdown_document(
            text, rel, document_title=document_title or p.stem, artifact_type=artifact_type or "document"
        )
    text = p.read_text(encoding="utf-8", errors="ignore")
    return chunk_text(text, rel, artifact_type=artifact_type, document_title=document_title)
