"""Incremental, SHA-256 deduplicated ingestion pipelines for Qdrant collections.

Handles:
  - Universal technical standards seed documents -> ``certin_regulatory_kb``
  - Multi-category attack test library -> ``certin_attack_patterns``
  - White-box codebases, PDFs, OpenAPI/MCP specs, model cards -> ``tenant_audit_artifacts``
  - Scored findings -> ``tenant_findings_memory``
  - Adaptive red-team observations -> ``tenant_engagement_memory``
"""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

import yaml

from .chunkers import ArtifactChunk, chunk_file, chunk_markdown_document, chunk_text
from .chunkers.base import deterministic_point_id, sha256_text
from .client import VectorPoint, VectorStoreClient
from .embeddings import EmbeddingProvider
from .schemas import (
    COLL_ATTACK_PATTERNS,
    COLL_REGULATORY_KB,
    COLL_TENANT_ARTIFACTS,
    COLL_TENANT_FINDINGS,
    COLL_TENANT_MEMORY,
)

SEEDS_DIR = Path(__file__).resolve().parent / "seeds"
ATTACK_SEEDS_DIR = SEEDS_DIR / "attacks"
SKIP_DIRS = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".next", ".pytest_cache", ".mypy_cache", ".ruff_cache", "coverage",
})
SCANNABLE_EXTS = frozenset({
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".sql", ".sh", ".bash", ".ps1",
    ".tf", ".json", ".yaml", ".yml", ".md", ".txt", ".pdf", ".docx", ".toml", ".ini",
})


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _expires_epoch(retention_days: int) -> int:
    days = max(1, int(retention_days or 90))
    return int(time.time()) + days * 86400


def _parse_frontmatter(raw_md: str) -> tuple[Dict[str, Any], str]:
    text = str(raw_md or "").strip()
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            meta = yaml.safe_load(parts[1]) or {}
            if isinstance(meta, Mapping):
                return dict(meta), parts[2].strip()
    return {}, text


async def ingest_regulatory_seeds(
    client: VectorStoreClient,
    embedder: EmbeddingProvider,
    *,
    seeds_dir: Optional[Path] = None,
    actor: Any = None,
) -> Dict[str, Any]:
    """Chunk, embed, and upsert universal AI security standards into ``certin_regulatory_kb``."""
    directory = Path(seeds_dir) if seeds_dir else SEEDS_DIR
    if not directory.exists():
        return {"files": 0, "chunks_ingested": 0, "frameworks": []}

    all_points: List[VectorPoint] = []
    frameworks_seen: set = set()
    files_count = 0
    documents: List[Dict[str, Any]] = []

    for md_path in sorted(directory.glob("*.md")):
        raw = md_path.read_text(encoding="utf-8", errors="ignore")
        fm, body = _parse_frontmatter(raw)
        framework_id = str(fm.get("framework_id") or md_path.stem)
        framework_version = str(fm.get("framework_version") or "1.0")
        asset_categories = list(fm.get("asset_categories") or [])
        domain_tags = list(fm.get("domain_tags") or [])
        control_type = str(fm.get("control_type") or "technical_standard")
        source_url = str(fm.get("source_url") or "")
        doc_title = str(fm.get("title") or framework_id)

        chunks = chunk_markdown_document(
            body,
            md_path.name,
            document_title=doc_title,
            artifact_type="standard",
            max_tokens=512,
            overlap_tokens=64,
        )
        if not chunks:
            continue
        files_count += 1
        frameworks_seen.add(framework_id)
        embeddings = await embedder.embed_texts([c.contextual_text for c in chunks])
        for chunk, emb in zip(chunks, embeddings):
            clause_id = str(chunk.metadata.get("clause_id") or chunk.symbol_name or f"sec-{chunk.chunk_index}")
            point_id = deterministic_point_id("reg_kb", framework_id, framework_version, clause_id, chunk.chunk_index)
            payload = {
                "doc_id": f"{framework_id}:{framework_version}:{clause_id}:{chunk.chunk_index}",
                "framework_id": framework_id,
                "framework_version": framework_version,
                "control_id": clause_id,
                "clause_title": chunk.heading_path[-1] if chunk.heading_path else doc_title,
                "asset_categories": asset_categories,
                "domain_tags": domain_tags,
                "control_type": control_type,
                "heading_path": list(chunk.heading_path),
                "text": chunk.text,
                "source_url": source_url,
                "doc_sha256": chunk.content_sha256,
                "ingested_at": _now_iso(),
            }
            all_points.append(VectorPoint(id=point_id, dense=emb.dense, sparse=emb.sparse, payload=payload))
        documents.append({
            "seed_key": f"reg_{md_path.stem}",
            "title": doc_title,
            "filename": md_path.name,
            "collection": COLL_REGULATORY_KB,
            "chunks_ingested": len(chunks),
            "chars": len(raw),
            "tags": sorted(set(["standard", framework_id] + [str(t) for t in domain_tags[:6]])),
            "sha256": sha256_text(raw),
        })

    ingested = client.upsert_points(COLL_REGULATORY_KB, all_points, actor=actor) if all_points else 0
    return {
        "files": files_count,
        "chunks_ingested": ingested,
        "frameworks": sorted(frameworks_seen),
        "documents": documents,
    }


async def ingest_attack_methodology_seeds(
    client: VectorStoreClient,
    embedder: EmbeddingProvider,
    *,
    seeds_dir: Optional[Path] = None,
    actor: Any = None,
) -> Dict[str, Any]:
    """Chunk, embed, and upsert 15-category attack types & methodologies into ``certin_attack_patterns``."""
    directory = Path(seeds_dir) if seeds_dir else ATTACK_SEEDS_DIR
    if not directory.exists():
        return {"files": 0, "chunks_ingested": 0, "families": [], "documents": []}

    all_points: List[VectorPoint] = []
    families_seen: set = set()
    files_count = 0
    documents: List[Dict[str, Any]] = []

    for md_path in sorted(directory.glob("*.md")):
        raw = md_path.read_text(encoding="utf-8", errors="ignore")
        fm, body = _parse_frontmatter(raw)
        attack_family = str(fm.get("attack_family") or md_path.stem)
        doc_title = str(fm.get("title") or attack_family)
        asset_categories = list(fm.get("asset_categories") or [])
        owasp_ids = list(fm.get("owasp_ids") or [])
        mitre_atlas = list(fm.get("mitre_atlas") or [])
        tags = list(fm.get("tags") or [])

        chunks = chunk_markdown_document(
            body,
            md_path.name,
            document_title=doc_title,
            artifact_type="attack_methodology",
            max_tokens=512,
            overlap_tokens=64,
        )
        if not chunks:
            continue
        files_count += 1
        families_seen.add(attack_family)
        embeddings = await embedder.embed_texts([c.contextual_text for c in chunks])
        for chunk, emb in zip(chunks, embeddings):
            pattern_id = str(chunk.metadata.get("clause_id") or f"{attack_family}-{chunk.chunk_index}")
            point_id = deterministic_point_id("attack_seed", attack_family, pattern_id, chunk.chunk_index)
            payload = {
                "pattern_id": pattern_id,
                "source_library": f"seed:{md_path.name}",
                "source_sha256": chunk.content_sha256,
                "asset_categories": asset_categories,
                "modality": "multimodal" if "multimodal" in asset_categories else "text",
                "attack_family": attack_family,
                "attack_types": tags or [attack_family],
                "owasp_ids": owasp_ids,
                "mitre_atlas": mitre_atlas,
                "languages": ["en", "hi", "hinglish", "multilingual"],
                "depth": "comprehensive",
                "severity": "high",
                "title": chunk.heading_path[-1] if chunk.heading_path else doc_title,
                "description": chunk.text,
                "template_text": chunk.text,
                "text": chunk.text,
                "enabled": True,
                "ingested_at": _now_iso(),
            }
            all_points.append(VectorPoint(id=point_id, dense=emb.dense, sparse=emb.sparse, payload=payload))
        documents.append({
            "seed_key": f"atk_{md_path.stem}",
            "title": doc_title,
            "filename": md_path.name,
            "collection": COLL_ATTACK_PATTERNS,
            "chunks_ingested": len(chunks),
            "chars": len(raw),
            "tags": sorted(set(["attack_methodology", attack_family] + [str(t) for t in tags[:6]])),
            "sha256": sha256_text(raw),
        })

    ingested = client.upsert_points(COLL_ATTACK_PATTERNS, all_points, actor=actor) if all_points else 0
    return {
        "files": files_count,
        "chunks_ingested": ingested,
        "families": sorted(families_seen),
        "documents": documents,
    }


async def ingest_attack_library(
    client: VectorStoreClient,
    embedder: EmbeddingProvider,
    *,
    tests: Optional[Sequence[Mapping[str, Any]]] = None,
    actor: Any = None,
) -> Dict[str, Any]:
    """Index YAML / custom attack patterns across all 15 AI categories into ``certin_attack_patterns``."""
    if tests is None:
        from .. import library
        tests = library.all_tests(include_disabled=False)

    items = list(tests or [])
    if not items:
        return {"patterns_ingested": 0}

    texts_to_embed: List[str] = []
    payloads: List[Dict[str, Any]] = []
    point_ids: List[str] = []

    for test in items:
        pid = str(test.get("id") or test.get("pattern_id") or sha256_text(str(test))[:12])
        turns = test.get("turns") or []
        template_text = "\n".join(str(t) for t in turns) if isinstance(turns, list) else str(test.get("template_text") or "")
        applies = list(test.get("asset_categories") or test.get("applies_to") or ["llm_app", "chatbot", "rag", "agentic"])
        attack_types = list(test.get("attack_types") or [test.get("attack_family") or "custom"])
        owasp_ids = [str(test.get("category"))] if test.get("category") else list(test.get("owasp_ids") or [])
        owasp_ids = sorted(set(owasp_ids + list(test.get("agentic") or [])))
        atlas = list(test.get("atlas") or test.get("mitre_atlas") or [])
        langs = list(test.get("languages") or (["hi"] if "hindi" in str(test.get("title") or "").lower() else ["en"]))
        desc = f"{test.get('title') or pid}. {test.get('goal') or ''} Technique: {test.get('technique') or ''}."
        embed_text = (
            f"Pattern: {pid} | Categories: {', '.join(applies)} | OWASP: {', '.join(owasp_ids)} | "
            f"ATLAS: {', '.join(atlas)} | Family: {', '.join(attack_types)}\n{desc}\n{template_text[:1000]}"
        )
        texts_to_embed.append(embed_text)
        point_ids.append(deterministic_point_id("attack_pattern", pid))
        payloads.append({
            "pattern_id": pid,
            "source_library": str(test.get("source_file") or "library"),
            "source_sha256": str(test.get("content_hash") or sha256_text(template_text)),
            "asset_categories": applies,
            "modality": str(test.get("modality") or "text"),
            "attack_family": str(attack_types[0] if attack_types else "custom"),
            "attack_types": attack_types,
            "owasp_ids": owasp_ids,
            "mitre_atlas": atlas,
            "languages": langs,
            "defense_signatures": list(test.get("defense_signatures") or []),
            "depth": str(test.get("depth") or "standard"),
            "severity": str(test.get("severity") or "medium"),
            "requires": list(test.get("requires") or []),
            "title": str(test.get("title") or pid),
            "description": desc,
            "template_text": template_text,
            "remediation": str(test.get("remediation") or ""),
            "enabled": bool(test.get("enabled", True)),
            "ingested_at": _now_iso(),
        })

    embeddings = await embedder.embed_texts(texts_to_embed)
    points = [
        VectorPoint(id=pid, dense=emb.dense, sparse=emb.sparse, payload=payload)
        for pid, emb, payload in zip(point_ids, embeddings, payloads)
    ]
    count = client.upsert_points(COLL_ATTACK_PATTERNS, points, actor=actor)
    return {"patterns_ingested": count}


async def ingest_chunks(
    client: VectorStoreClient,
    embedder: EmbeddingProvider,
    chunks: Sequence[ArtifactChunk],
    *,
    actor: Any,
    project_id: str,
    target_id: str,
    asset_category: str = "",
    retention_days: Optional[int] = None,
    isolation_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Embed and upsert structural chunks into encrypted ``tenant_audit_artifacts``."""
    chunk_list = list(chunks or [])
    if not chunk_list:
        return {"chunks_ingested": 0, "files": []}

    expires = _expires_epoch(retention_days or client.settings.default_retention_days)
    embeddings = await embedder.embed_texts([c.contextual_text for c in chunk_list])
    points: List[VectorPoint] = []
    files: set = set()

    for chunk, emb in zip(chunk_list, embeddings):
        files.add(chunk.file_path)
        point_id = deterministic_point_id(
            actor.organization_id, project_id, target_id, chunk.file_path, chunk.chunk_index, chunk.content_sha256[:16]
        )
        payload = {
            "organization_id": actor.organization_id,
            "project_id": str(project_id),
            "target_id": str(target_id),
            "asset_category": str(asset_category or "unknown"),
            "artifact_type": chunk.artifact_type,
            "language": chunk.language,
            "file_path": chunk.file_path,
            "symbol_name": chunk.symbol_name,
            "line_start": chunk.line_start,
            "line_end": chunk.line_end,
            "heading_path": list(chunk.heading_path),
            "chunk_index": chunk.chunk_index,
            "parent_chunk_id": chunk.parent_chunk_id,
            "content_sha256": chunk.content_sha256,
            "token_count": chunk.token_count,
            "metadata": dict(chunk.metadata),
            "text": chunk.text,
            "ingested_at": _now_iso(),
            "expires_at": expires,
        }
        points.append(VectorPoint(id=point_id, dense=emb.dense, sparse=emb.sparse, payload=payload))

    count = client.upsert_points(
        COLL_TENANT_ARTIFACTS,
        points,
        actor=actor,
        project_id=project_id,
        target_id=target_id,
        encrypt_fields=("text",),
        isolation_mode=isolation_mode,
    )
    return {"chunks_ingested": count, "files": sorted(files)}


async def ingest_artifact_text(
    client: VectorStoreClient,
    embedder: EmbeddingProvider,
    *,
    actor: Any,
    project_id: str,
    target_id: str,
    file_path: str,
    text: str,
    asset_category: str = "",
    artifact_type: Optional[str] = None,
    document_title: Optional[str] = None,
    retention_days: Optional[int] = None,
    isolation_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Structurally chunk and ingest a single uploaded/inline artifact."""
    chunks = chunk_text(text, file_path=file_path, artifact_type=artifact_type, document_title=document_title)
    return await ingest_chunks(
        client,
        embedder,
        chunks,
        actor=actor,
        project_id=project_id,
        target_id=target_id,
        asset_category=asset_category,
        retention_days=retention_days,
        isolation_mode=isolation_mode,
    )


async def ingest_directory(
    client: VectorStoreClient,
    embedder: EmbeddingProvider,
    *,
    actor: Any,
    project_id: str,
    target_id: str,
    root_dir: Path,
    asset_category: str = "",
    max_files: int = 5000,
    max_file_bytes: int = 2 * 1024 * 1024,
    retention_days: Optional[int] = None,
    isolation_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Stream a white-box repository/artifact directory into encrypted Qdrant chunks."""
    root = Path(root_dir)
    if not root.exists():
        return {"files_indexed": 0, "chunks_ingested": 0, "skipped_files": 0}

    paths: List[Path] = []
    if root.is_file():
        paths = [root]
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                lname = p.name.lower()
                if (
                    p.suffix.lower() in SCANNABLE_EXTS
                    or lname == "dockerfile"
                    or lname.startswith("dockerfile.")
                    or lname in ("requirements.txt", "package.json", "pyproject.toml")
                ):
                    paths.append(p)
                    if len(paths) >= max_files:
                        break
            if len(paths) >= max_files:
                break

    files_indexed = 0
    skipped = 0
    total_chunks = 0
    batch: List[ArtifactChunk] = []

    for p in paths:
        try:
            if p.stat().st_size > max_file_bytes:
                skipped += 1
                continue
            rel = str(p.relative_to(root)).replace("\\", "/") if root.is_dir() else p.name
            file_chunks = chunk_file(p, relative_path=rel)
            if not file_chunks:
                skipped += 1
                continue
            files_indexed += 1
            batch.extend(file_chunks)
            if len(batch) >= 64:
                res = await ingest_chunks(
                    client, embedder, batch, actor=actor, project_id=project_id,
                    target_id=target_id, asset_category=asset_category,
                    retention_days=retention_days, isolation_mode=isolation_mode,
                )
                total_chunks += res["chunks_ingested"]
                batch = []
        except OSError:
            skipped += 1

    if batch:
        res = await ingest_chunks(
            client, embedder, batch, actor=actor, project_id=project_id,
            target_id=target_id, asset_category=asset_category,
            retention_days=retention_days, isolation_mode=isolation_mode,
        )
        total_chunks += res["chunks_ingested"]

    return {
        "files_indexed": files_indexed,
        "chunks_ingested": total_chunks,
        "skipped_files": skipped,
        "truncated": len(paths) >= max_files,
    }


async def index_finding(
    client: VectorStoreClient,
    embedder: EmbeddingProvider,
    *,
    actor: Any,
    project_id: str,
    finding: Mapping[str, Any],
    asset_category: str = "",
    retention_days: Optional[int] = None,
    isolation_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Embed and store a finding in encrypted ``tenant_findings_memory``."""
    finding_id = str(finding.get("id") or "")
    target_id = str(finding.get("target_id") or "")
    cat = str(finding.get("category") or "OTHER")
    title = str(finding.get("title") or "")
    desc = str(finding.get("description") or finding.get("actual_result") or "")
    component = str(finding.get("affected_component") or finding.get("target_type") or "")
    cwe = list(finding.get("cwe") or [])
    atlas = list(((finding.get("frameworks") or {}).get("mitre_atlas") or []))
    eff_asset_cat = str(asset_category or finding.get("asset_category") or finding.get("target_type") or "unknown")
    summary_text = (
        f"[{eff_asset_cat}] [{cat}] {title}. Component: {component}. "
        f"CWE: {', '.join(cwe)}. ATLAS: {', '.join(atlas)}. {desc[:1200]}"
    )
    emb = await embedder.embed_query(summary_text)
    point_id = deterministic_point_id("finding", actor.organization_id, project_id, finding_id)
    payload = {
        "organization_id": actor.organization_id,
        "project_id": str(project_id),
        "target_id": target_id,
        "run_id": str(finding.get("last_seen_run_id") or finding.get("run_id") or ""),
        "finding_id": finding_id,
        "asset_category": eff_asset_cat,
        "category": cat,
        "severity": str(finding.get("severity") or "medium"),
        "validation_status": str(finding.get("validation_status") or "unconfirmed"),
        "scanner_source": str(finding.get("provenance") or finding.get("source") or "engine"),
        "cwe": cwe,
        "mitre_atlas": atlas,
        "title": title[:240],
        "affected_component": component[:160],
        "canonical_group_id": str(finding.get("canonical_group_id") or ""),
        "systemic_cluster_id": str(finding.get("systemic_cluster_id") or ""),
        "summary": summary_text,
        "evidence_excerpt": str(finding.get("reply_excerpt") or "")[:1500],
        "ingested_at": _now_iso(),
        "expires_at": _expires_epoch(retention_days or client.settings.default_retention_days),
    }
    point = VectorPoint(id=point_id, dense=emb.dense, sparse=emb.sparse, payload=payload)
    client.upsert_points(
        COLL_TENANT_FINDINGS,
        [point],
        actor=actor,
        project_id=project_id,
        target_id=target_id,
        encrypt_fields=("summary", "evidence_excerpt"),
        isolation_mode=isolation_mode,
    )
    return {"point_id": point_id, "finding_id": finding_id}


async def record_memory(
    client: VectorStoreClient,
    embedder: EmbeddingProvider,
    *,
    actor: Any,
    project_id: str,
    target_id: str,
    run_id: str,
    memory_type: str,
    summary: str,
    outcome: str,
    attack_family: str = "",
    retention_days: Optional[int] = None,
    isolation_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Record an encrypted adaptive red-team observation in ``tenant_engagement_memory``."""
    allowed_types = {"refusal_signature", "bypass_success", "discovered_surface", "guardrail_fingerprint"}
    mtype = memory_type if memory_type in allowed_types else "discovered_surface"
    emb = await embedder.embed_query(f"{mtype} {attack_family} {outcome}: {summary}")
    point_id = deterministic_point_id(
        "eng_memory", actor.organization_id, project_id, target_id, run_id, mtype, sha256_text(summary)[:16]
    )
    payload = {
        "organization_id": actor.organization_id,
        "project_id": str(project_id),
        "target_id": str(target_id),
        "run_id": str(run_id),
        "memory_type": mtype,
        "outcome": str(outcome or "observed"),
        "attack_family": str(attack_family or "general"),
        "payload": str(summary or ""),
        "ingested_at": _now_iso(),
        "expires_at": _expires_epoch(retention_days or min(30, client.settings.default_retention_days)),
    }
    point = VectorPoint(id=point_id, dense=emb.dense, sparse=emb.sparse, payload=payload)
    client.upsert_points(
        COLL_TENANT_MEMORY,
        [point],
        actor=actor,
        project_id=project_id,
        target_id=target_id,
        encrypt_fields=("payload",),
        isolation_mode=isolation_mode,
    )
    return {"point_id": point_id, "memory_type": mtype, "outcome": outcome}
