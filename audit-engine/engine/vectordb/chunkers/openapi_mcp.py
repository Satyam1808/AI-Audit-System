"""Schema-aware splitter for OpenAPI/Swagger, MCP/A2A manifests, and K8s YAML.

Produces atomic, zero-overlap chunks per API operation (method + path with
resolved ``$ref`` schemas and security schemes), per MCP/A2A tool/prompt/
resource definition, or per Kubernetes/IaC YAML resource block.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Optional

import yaml

from .base import ArtifactChunk, deterministic_point_id, split_by_tokens_sentences

_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options", "head")


def _resolve_ref(doc: Mapping[str, Any], ref: str, depth: int = 0) -> Any:
    if depth > 4 or not isinstance(ref, str) or not ref.startswith("#/"):
        return {"$ref": ref}
    cur: Any = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return {"$ref": ref}
    return _inline_refs(doc, cur, depth + 1)


def _inline_refs(doc: Mapping[str, Any], node: Any, depth: int = 0) -> Any:
    if depth > 4:
        return node
    if isinstance(node, Mapping):
        if "$ref" in node and isinstance(node["$ref"], str):
            return _resolve_ref(doc, node["$ref"], depth + 1)
        return {k: _inline_refs(doc, v, depth + 1) for k, v in list(node.items())[:40]}
    if isinstance(node, list):
        return [_inline_refs(doc, item, depth + 1) for item in node[:20]]
    return node


def _chunk_openapi(doc: Mapping[str, Any], file_path: str) -> List[ArtifactChunk]:
    info = doc.get("info") if isinstance(doc.get("info"), Mapping) else {}
    api_title = str(info.get("title") or file_path)
    sec_schemes = list(((doc.get("components") or {}).get("securitySchemes") or doc.get("securityDefinitions") or {}).keys())
    global_security = doc.get("security") or []
    parent_id = deterministic_point_id("openapi", file_path)

    chunks: List[ArtifactChunk] = []
    chunk_index = 0
    for path, path_item in (doc.get("paths") or {}).items():
        if not isinstance(path_item, Mapping):
            continue
        for method in _HTTP_METHODS:
            op = path_item.get(method)
            if not isinstance(op, Mapping):
                continue
            op_id = str(op.get("operationId") or f"{method.upper()} {path}")
            auth_list = op.get("security") if "security" in op else global_security
            auth_names = [
                k for item in (auth_list or []) if isinstance(item, Mapping) for k in item.keys()
            ] or sec_schemes or ["none_declared"]
            compact = {
                "path": path,
                "method": method.upper(),
                "operationId": op_id,
                "summary": op.get("summary") or "",
                "description": op.get("description") or "",
                "security": auth_names,
                "parameters": _inline_refs(doc, op.get("parameters") or []),
                "requestBody": _inline_refs(doc, op.get("requestBody") or {}),
                "responses": {
                    str(code): (val.get("description") if isinstance(val, Mapping) else str(val))
                    for code, val in list((op.get("responses") or {}).items())[:8]
                },
            }
            rendered = json.dumps(compact, indent=2, ensure_ascii=False, default=str)
            header = f"API: {method.upper()} {path} | Title: {api_title} | Auth: {', '.join(auth_names)}\n"
            chunks.append(ArtifactChunk(
                text=rendered,
                contextual_text=header + rendered,
                artifact_type="openapi",
                file_path=file_path,
                chunk_index=chunk_index,
                language="json",
                symbol_name=f"{method.upper()} {path}",
                heading_path=[api_title, f"{method.upper()} {path}"],
                parent_chunk_id=parent_id,
                metadata={
                    "endpoint_path": path,
                    "http_method": method.upper(),
                    "operation_id": op_id,
                    "auth_schemes": auth_names,
                },
            ))
            chunk_index += 1
    return chunks


def _chunk_mcp_or_a2a(doc: Mapping[str, Any], file_path: str) -> List[ArtifactChunk]:
    parent_id = deterministic_point_id("mcp_manifest", file_path)
    server_name = str(doc.get("name") or doc.get("server") or file_path)
    chunks: List[ArtifactChunk] = []
    chunk_index = 0

    for section_key in ("tools", "prompts", "resources", "skills"):
        items = doc.get(section_key)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, Mapping):
                continue
            name = str(item.get("name") or item.get("id") or f"{section_key}_{chunk_index}")
            annotations = item.get("annotations") if isinstance(item.get("annotations"), Mapping) else {}
            destructive = bool(
                annotations.get("destructiveHint")
                or item.get("destructiveHint")
                or any(tok in name.lower() for tok in ("delete", "drop", "exec", "shell", "write", "transfer", "pay"))
            )
            rendered = json.dumps(item, indent=2, ensure_ascii=False, default=str)
            header = f"MCP/{section_key[:-1].upper()}: {name} | Server: {server_name} | DestructiveHint: {destructive}\n"
            chunks.append(ArtifactChunk(
                text=rendered,
                contextual_text=header + rendered,
                artifact_type="mcp_manifest",
                file_path=file_path,
                chunk_index=chunk_index,
                language="json",
                symbol_name=name,
                heading_path=[server_name, section_key, name],
                parent_chunk_id=parent_id,
                metadata={
                    "mcp_section": section_key,
                    "mcp_tool_name": name,
                    "destructive_hint": destructive,
                },
            ))
            chunk_index += 1
    return chunks


def _chunk_k8s_yaml(docs: List[Any], file_path: str) -> List[ArtifactChunk]:
    parent_id = deterministic_point_id("k8s_yaml", file_path)
    chunks: List[ArtifactChunk] = []
    chunk_index = 0
    for item in docs:
        if not isinstance(item, Mapping) or "kind" not in item:
            continue
        kind = str(item.get("kind"))
        meta = item.get("metadata") if isinstance(item.get("metadata"), Mapping) else {}
        name = str(meta.get("name") or f"unnamed_{chunk_index}")
        ns = str(meta.get("namespace") or "default")
        rendered = yaml.safe_dump(item, sort_keys=False, allow_unicode=True)
        header = f"IaC: {kind}/{name} (namespace={ns}, file={file_path})\n"
        chunks.append(ArtifactChunk(
            text=rendered,
            contextual_text=header + rendered,
            artifact_type="iac",
            file_path=file_path,
            chunk_index=chunk_index,
            language="yaml",
            symbol_name=f"{kind}/{name}",
            heading_path=[file_path, f"{kind}/{name}"],
            parent_chunk_id=parent_id,
            metadata={"resource_kind": kind, "resource_name": name, "namespace": ns},
        ))
        chunk_index += 1
    return chunks


def chunk_structured_spec(text: str, file_path: str) -> List[ArtifactChunk]:
    """Parse JSON or YAML and route to OpenAPI, MCP/A2A, K8s, or generic object splitter."""
    raw = str(text or "").strip()
    if not raw:
        return []

    docs: List[Any] = []
    try:
        parsed = json.loads(raw)
        docs = [parsed]
    except Exception:
        try:
            docs = [d for d in yaml.safe_load_all(raw) if d is not None]
        except Exception:
            docs = []

    if len(docs) == 1 and isinstance(docs[0], Mapping):
        doc = docs[0]
        if ("openapi" in doc or "swagger" in doc) and isinstance(doc.get("paths"), Mapping):
            res = _chunk_openapi(doc, file_path)
            if res:
                return res
        if any(isinstance(doc.get(k), list) for k in ("tools", "prompts", "resources", "skills")):
            res = _chunk_mcp_or_a2a(doc, file_path)
            if res:
                return res

    if docs and any(isinstance(d, Mapping) and "kind" in d for d in docs):
        res = _chunk_k8s_yaml(docs, file_path)
        if res:
            return res

    # Fallback: clean token-window split for arbitrary config JSON/YAML
    parent_id = deterministic_point_id("config", file_path)
    pieces = split_by_tokens_sentences(raw, max_tokens=500, overlap_tokens=40)
    return [
        ArtifactChunk(
            text=piece,
            contextual_text=f"Config: {file_path}\n{piece}",
            artifact_type="config",
            file_path=file_path,
            chunk_index=idx,
            language="yaml" if file_path.endswith((".yml", ".yaml")) else "json",
            symbol_name=file_path,
            heading_path=[file_path],
            parent_chunk_id=parent_id,
        )
        for idx, piece in enumerate(pieces)
    ]
