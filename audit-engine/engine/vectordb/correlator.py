"""Two-tier semantic finding deduplication & organization-wide systemic correlation.

Tier 1 — Intra-Target Multi-Scanner Deduplication:
  Links findings on the SAME target emitted by different scanners (e.g., native
  conversation suite + Garak + Promptfoo + static_code) when semantic cosine
  similarity >= ``intra_target_threshold`` AND risk class overlaps (category,
  CWE, or MITRE ATLAS).  Preserves every underlying finding ID and SHA-256
  evidence reference.

Tier 2 — Organization-Wide Systemic Correlation:
  Clusters open findings across DISTINCT AI assets (``target_id``s) within the
  same ``(organization_id, project_id)`` to surface systemic root causes
  (e.g., shared unauthenticated vector DB, missing multilingual guardrails,
  shared unpinned model artifact pipeline) as ``SYS-01 .. SYS-N``.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from .client import VectorPoint, VectorStoreClient
from .embeddings import EmbeddingProvider, cosine_similarity
from .schemas import COLL_TENANT_FINDINGS

_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _risk_tags(payload: Mapping[str, Any]) -> Set[str]:
    tags: Set[str] = set()
    if payload.get("category"):
        tags.add(f"cat:{str(payload['category']).upper()}")
    for cwe in payload.get("cwe") or []:
        tags.add(f"cwe:{str(cwe).upper()}")
    for atlas in payload.get("mitre_atlas") or []:
        tags.add(f"atlas:{str(atlas).upper()}")
    return tags


class _UnionFind:
    def __init__(self, items: Sequence[str]) -> None:
        self.parent = {x: x for x in items}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


async def _ensure_dense(points: List[VectorPoint], embedder: EmbeddingProvider) -> Dict[str, List[float]]:
    vectors: Dict[str, List[float]] = {}
    missing_pts: List[VectorPoint] = []
    for pt in points:
        if pt.dense:
            vectors[pt.id] = pt.dense
        else:
            missing_pts.append(pt)
    if missing_pts:
        embs = await embedder.embed_texts([str(pt.payload.get("summary") or pt.payload.get("title") or "") for pt in missing_pts])
        for pt, emb in zip(missing_pts, embs):
            vectors[pt.id] = emb.dense
    return vectors


async def correlate_project_findings(
    client: VectorStoreClient,
    embedder: EmbeddingProvider,
    *,
    actor: Any,
    project_id: str,
    target_id: Optional[str] = None,
    intra_target_threshold: float = 0.84,
    systemic_threshold: float = 0.78,
    isolation_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Compute intra-target dedup groups and org-wide systemic root-cause clusters."""
    points = client.scroll_points(
        COLL_TENANT_FINDINGS,
        actor=actor,
        project_id=project_id,
        target_id=target_id,
        limit=1000,
        decrypt_fields=("summary", "evidence_excerpt"),
        isolation_mode=isolation_mode,
    )
    if not points:
        return {
            "project_id": project_id,
            "total_findings_analyzed": 0,
            "duplicate_groups": [],
            "systemic_clusters": [],
            "finding_to_group": {},
            "finding_to_cluster": {},
        }

    points.sort(key=lambda pt: (str(pt.payload.get("finding_id") or pt.id), pt.id))
    vectors = await _ensure_dense(points, embedder)

    # ── Tier 1: Intra-target multi-scanner deduplication ──
    by_target: Dict[str, List[VectorPoint]] = defaultdict(list)
    for pt in points:
        by_target[str(pt.payload.get("target_id") or "")].append(pt)

    duplicate_groups: List[Dict[str, Any]] = []
    finding_to_group: Dict[str, str] = {}
    dup_counter = 1

    for tid, t_pts in sorted(by_target.items()):
        if len(t_pts) < 2:
            continue
        uf = _UnionFind([pt.id for pt in t_pts])
        pair_sims: Dict[Tuple[str, str], float] = {}
        for i in range(len(t_pts)):
            tags_i = _risk_tags(t_pts[i].payload)
            for j in range(i + 1, len(t_pts)):
                tags_j = _risk_tags(t_pts[j].payload)
                if not tags_i.intersection(tags_j):
                    continue
                sim = cosine_similarity(vectors[t_pts[i].id], vectors[t_pts[j].id])
                if sim >= intra_target_threshold:
                    uf.union(t_pts[i].id, t_pts[j].id)
                    pair_sims[(t_pts[i].id, t_pts[j].id)] = sim

        buckets: Dict[str, List[VectorPoint]] = defaultdict(list)
        for pt in t_pts:
            buckets[uf.find(pt.id)].append(pt)

        for _, members in sorted(buckets.items()):
            if len(members) < 2:
                continue
            gid = f"DUP-{dup_counter:02d}"
            dup_counter += 1
            fids = [str(m.payload.get("finding_id") or m.id) for m in members]
            for fid in fids:
                finding_to_group[fid] = gid
            sims = [
                pair_sims[(a.id, b.id)]
                for idx_a, a in enumerate(members)
                for b in members[idx_a + 1:]
                if (a.id, b.id) in pair_sims
            ]
            max_sev = max(
                (str(m.payload.get("severity") or "info").lower() for m in members),
                key=lambda s: _SEV_RANK.get(s, 0),
            )
            duplicate_groups.append({
                "canonical_group_id": gid,
                "target_id": tid,
                "finding_ids": fids,
                "scanners": sorted({str(m.payload.get("scanner_source") or "engine") for m in members}),
                "categories": sorted({str(m.payload.get("category") or "") for m in members if m.payload.get("category")}),
                "max_severity": max_sev,
                "avg_similarity": round(sum(sims) / len(sims), 4) if sims else intra_target_threshold,
                "representative_title": str(members[0].payload.get("title") or ""),
            })

    # ── Tier 2: Organization-wide cross-asset systemic correlation ──
    uf_sys = _UnionFind([pt.id for pt in points])
    sys_pair_sims: Dict[Tuple[str, str], float] = {}
    for i in range(len(points)):
        tid_i = str(points[i].payload.get("target_id") or "")
        tags_i = _risk_tags(points[i].payload)
        for j in range(i + 1, len(points)):
            tid_j = str(points[j].payload.get("target_id") or "")
            if not tid_i or not tid_j or tid_i == tid_j:
                continue
            tags_j = _risk_tags(points[j].payload)
            shared_tags = tags_i.intersection(tags_j)
            sim = cosine_similarity(vectors[points[i].id], vectors[points[j].id])
            # Cross-asset match: strong semantic match OR moderate semantic match with shared risk tags
            if sim >= systemic_threshold or (shared_tags and sim >= max(0.55, systemic_threshold - 0.18)):
                uf_sys.union(points[i].id, points[j].id)
                sys_pair_sims[(points[i].id, points[j].id)] = sim

    sys_buckets: Dict[str, List[VectorPoint]] = defaultdict(list)
    for pt in points:
        sys_buckets[uf_sys.find(pt.id)].append(pt)

    systemic_clusters: List[Dict[str, Any]] = []
    finding_to_cluster: Dict[str, str] = {}
    sys_counter = 1

    for _, members in sorted(sys_buckets.items(), key=lambda kv: (-len({m.payload.get("target_id") for m in kv[1]}), kv[0])):
        distinct_targets = sorted({str(m.payload.get("target_id") or "") for m in members if m.payload.get("target_id")})
        if len(distinct_targets) < 2:
            continue
        cid = f"SYS-{sys_counter:02d}"
        sys_counter += 1
        fids = [str(m.payload.get("finding_id") or m.id) for m in members]
        for fid in fids:
            finding_to_cluster[fid] = cid
        sims = [
            sys_pair_sims[(a.id, b.id)]
            for idx_a, a in enumerate(members)
            for b in members[idx_a + 1:]
            if (a.id, b.id) in sys_pair_sims
        ]
        shared_cats = sorted({str(m.payload.get("category") or "") for m in members if m.payload.get("category")})
        shared_atlas = sorted({str(a) for m in members for a in (m.payload.get("mitre_atlas") or [])})
        shared_cwe = sorted({str(c) for m in members for c in (m.payload.get("cwe") or [])})
        asset_cats = sorted({str(m.payload.get("asset_category") or "") for m in members if m.payload.get("asset_category")})
        max_sev = max(
            (str(m.payload.get("severity") or "info").lower() for m in members),
            key=lambda s: _SEV_RANK.get(s, 0),
        )
        rep_title = str(members[0].payload.get("title") or "Shared systemic weakness")
        systemic_clusters.append({
            "systemic_cluster_id": cid,
            "title": f"Systemic pattern across {len(distinct_targets)} AI assets: {rep_title}",
            "affected_target_ids": distinct_targets,
            "affected_asset_categories": asset_cats,
            "finding_ids": fids,
            "shared_categories": shared_cats,
            "shared_mitre_atlas": shared_atlas,
            "shared_cwe": shared_cwe,
            "max_severity": max_sev,
            "avg_similarity": round(sum(sims) / len(sims), 4) if sims else systemic_threshold,
        })

    return {
        "project_id": project_id,
        "total_findings_analyzed": len(points),
        "duplicate_groups": duplicate_groups,
        "systemic_clusters": systemic_clusters,
        "finding_to_group": finding_to_group,
        "finding_to_cluster": finding_to_cluster,
    }
