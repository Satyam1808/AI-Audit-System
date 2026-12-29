"""CPU-first multilingual dense + sparse embeddings and optional reranking.

Backends supported (configured live via MongoDB ``settings`` / Frontend UI):
  1. ``fastembed`` (default): CPU ONNX ``BAAI/bge-m3`` / ``intfloat/multilingual-e5-small``
     + ``Qdrant/bm25`` sparse lexical weights — zero GPU, zero extra containers.
  2. ``gateway``: calls a user-deployed OpenAI-compatible ``/v1/embeddings``
     endpoint configured in the Frontend UI via the backend gateway, paired with
     local sparse lexical weights.
  3. ``tei``: calls dedicated CPU Hugging Face Text Embeddings Inference
     containers (``embedder:8081`` and ``reranker:8082``).
  4. ``local_fallback``: deterministic pure-Python multilingual character-ngram
     + Unicode token hashing dense & sparse vectors so unit tests and offline
     minimal installs work without external ML packages.
"""

from __future__ import annotations

import hashlib
import logging
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

import httpx

from .config import VectorDBSettings, get_settings

logger = logging.getLogger(__name__)

_TOKEN_RE = re.compile(r"[\w\u0900-\u097F\u0980-\u09FF\u0A80-\u0AFF\u0B80-\u0BFF\u0C00-\u0C7F]+", re.UNICODE)
_FALLBACK_DIM = 384
_SPARSE_SPACE = 2_000_003


@dataclass
class SparseVector:
    indices: List[int]
    values: List[float]

    def to_dict(self) -> Dict[str, Any]:
        return {"indices": list(self.indices), "values": list(self.values)}


@dataclass
class EmbeddingResult:
    dense: List[float]
    sparse: SparseVector
    model_id: str
    backend: str
    dim: int


def _l2_normalize(vec: List[float]) -> List[float]:
    norm = math.sqrt(sum(x * x for x in vec))
    if norm <= 1e-12:
        return vec
    return [x / norm for x in vec]


def _tokenize(text: str) -> List[str]:
    lowered = str(text or "").lower()
    words = _TOKEN_RE.findall(lowered)
    tokens: List[str] = []
    for w in words:
        tokens.append(w)
        # Include sub-parts split on underscores/hyphens for code identifiers and control IDs
        if "_" in w or "-" in w:
            for part in re.split(r"[_-]+", w):
                if len(part) >= 2:
                    tokens.append(part)
    return tokens


def _sparse_hash_embed(text: str) -> SparseVector:
    """Deterministic multilingual BM25-style TF sparse vector (works on Indic + code IDs)."""
    tokens = _tokenize(text)
    if not tokens:
        return SparseVector(indices=[], values=[])
    counts = Counter(tokens)
    total = float(len(tokens))
    # Combine unigrams and bigrams for higher phrase precision on exact IDs/clauses
    bigrams = [f"{tokens[i]}::{tokens[i + 1]}" for i in range(len(tokens) - 1)]
    for bg in bigrams:
        counts[bg] += 1

    weights: Dict[int, float] = {}
    for term, tf in counts.items():
        h = int.from_bytes(hashlib.blake2b(term.encode("utf-8"), digest_size=8).digest(), "little")
        idx = h % _SPARSE_SPACE
        # Sublinear TF weighting (1 + log(tf)), boosted for exact uppercase-like codes/bigrams
        val = (1.0 + math.log(1.0 + tf)) / math.sqrt(max(1.0, total))
        if "::" in term:
            val *= 0.65
        weights[idx] = weights.get(idx, 0.0) + val

    ordered = sorted(weights.items(), key=lambda kv: kv[0])
    return SparseVector(indices=[k for k, _ in ordered], values=[round(v, 6) for _, v in ordered])


def _dense_hash_embed(text: str, dim: int = _FALLBACK_DIM) -> List[float]:
    """Deterministic multilingual character-trigram + word-hash dense embedding."""
    vec = [0.0] * dim
    tokens = _tokenize(text)
    if not tokens:
        return vec
    for tok in tokens:
        # Word feature (higher weight)
        digest = hashlib.blake2b(f"w:{tok}".encode("utf-8"), digest_size=8).digest()
        bucket = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[bucket] += sign * 2.0
        # Character 3-grams & 4-grams capture morphology, Hindi/Indic stems, and code symbols
        padded = f"<{tok}>"
        for n in (3, 4):
            if len(padded) < n:
                continue
            for i in range(len(padded) - n + 1):
                gram = padded[i:i + n]
                gd = hashlib.blake2b(f"g:{gram}".encode("utf-8"), digest_size=8).digest()
                gb = int.from_bytes(gd[:4], "little") % dim
                gs = 1.0 if (gd[4] & 1) == 0 else -1.0
                vec[gb] += gs * 0.5
    return _l2_normalize(vec)


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na <= 1e-12 or nb <= 1e-12:
        return 0.0
    return float(dot / (na * nb))


class EmbeddingProvider:
    """Unified async dense + sparse embedding client with graceful CPU fallback."""

    def __init__(self, settings: Optional[VectorDBSettings] = None) -> None:
        self.settings = settings or get_settings()
        self._fastembed_dense = None
        self._fastembed_sparse = None
        self._fastembed_failed = False
        self._resolved_dim: Optional[int] = self.settings.embedding_dim or None

    @property
    def backend(self) -> str:
        if self.settings.embedder_backend == "fastembed" and self._fastembed_failed:
            return "local_fallback"
        return self.settings.embedder_backend

    @property
    def model_id(self) -> str:
        if self.backend == "local_fallback":
            return f"local-multilingual-hash-{self.vector_dim}"
        return self.settings.embedder_model

    @property
    def vector_dim(self) -> int:
        if self._resolved_dim:
            return self._resolved_dim
        if self.settings.embedder_backend == "local_fallback" or self._fastembed_failed:
            return _FALLBACK_DIM
        if "bge-m3" in self.settings.embedder_model.lower():
            return 1024
        if "e5-small" in self.settings.embedder_model.lower():
            return 384
        if "nomic" in self.settings.embedder_model.lower():
            return 768
        return 1024

    def _init_fastembed(self) -> bool:
        if self._fastembed_dense is not None:
            return True
        if self._fastembed_failed:
            return False
        try:
            from fastembed import SparseTextEmbedding, TextEmbedding
            cache_dir = self.settings.models_dir or None
            self._fastembed_dense = TextEmbedding(model_name=self.settings.embedder_model, cache_dir=cache_dir)
            try:
                self._fastembed_sparse = SparseTextEmbedding(model_name="Qdrant/bm25", cache_dir=cache_dir)
            except Exception:
                self._fastembed_sparse = None
            return True
        except Exception as exc:
            self._fastembed_failed = True
            logger.info(
                "fastembed unavailable (%s); falling back to deterministic local multilingual embeddings.",
                type(exc).__name__,
            )
            return False

    async def _embed_tei(self, texts: List[str]) -> List[EmbeddingResult]:
        url = self.settings.embedder_url
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(f"{url}/embed", json={"inputs": texts, "truncate": True})
            resp.raise_for_status()
            dense_list = resp.json()
            sparse_list: List[Optional[SparseVector]] = [None] * len(texts)
            try:
                sresp = await client.post(f"{url}/embed_sparse", json={"inputs": texts, "truncate": True})
                if sresp.status_code == 200:
                    raw_sparse = sresp.json()
                    for idx, entries in enumerate(raw_sparse):
                        sparse_list[idx] = SparseVector(
                            indices=[int(e["index"]) for e in entries],
                            values=[float(e["value"]) for e in entries],
                        )
            except Exception:
                pass
        results: List[EmbeddingResult] = []
        for idx, text in enumerate(texts):
            dense = [float(v) for v in dense_list[idx]]
            self._resolved_dim = len(dense)
            sparse = sparse_list[idx] or _sparse_hash_embed(text)
            results.append(EmbeddingResult(
                dense=dense, sparse=sparse, model_id=self.settings.embedder_model, backend="tei", dim=len(dense),
            ))
        return results

    async def _embed_gateway(self, texts: List[str]) -> List[EmbeddingResult]:
        """Call Frontend-configured OpenAI-compatible embedding endpoint via Node gateway."""
        from .. import config as engine_config, service_token
        base_url = self.settings.embedder_url or engine_config.LLM_SERVICE_URL
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        tok = engine_config.ENGINE_SERVICE_TOKEN or service_token.current()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        endpoint = (
            f"{engine_config.LLM_SERVICE_URL}/api/llm/embeddings"
            if self.settings.embedding_provider_id
            else f"{base_url.rstrip('/')}/v1/embeddings"
        )
        body: Dict[str, Any] = {"input": texts, "model": self.settings.embedder_model}
        if self.settings.embedding_provider_id:
            body["providerId"] = self.settings.embedding_provider_id
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(endpoint, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
        rows = data.get("data") or []
        rows = sorted(rows, key=lambda item: int(item.get("index", 0)))
        results: List[EmbeddingResult] = []
        for idx, text in enumerate(texts):
            dense = [float(v) for v in rows[idx]["embedding"]]
            self._resolved_dim = len(dense)
            results.append(EmbeddingResult(
                dense=dense,
                sparse=_sparse_hash_embed(text),
                model_id=self.settings.embedder_model,
                backend="gateway",
                dim=len(dense),
            ))
        return results

    def _embed_local(self, texts: List[str]) -> List[EmbeddingResult]:
        dim = self.settings.embedding_dim or _FALLBACK_DIM
        self._resolved_dim = dim
        out: List[EmbeddingResult] = []
        for text in texts:
            dense = _dense_hash_embed(text, dim=dim)
            sparse = _sparse_hash_embed(text)
            out.append(EmbeddingResult(
                dense=dense, sparse=sparse, model_id=f"local-multilingual-hash-{dim}",
                backend="local_fallback", dim=dim,
            ))
        return out

    async def embed_texts(self, texts: Sequence[str]) -> List[EmbeddingResult]:
        items = [str(t or "") for t in texts]
        if not items:
            return []
        backend = self.settings.embedder_backend
        if backend == "local_fallback":
            return self._embed_local(items)
        if backend == "tei":
            try:
                return await self._embed_tei(items)
            except Exception as exc:
                if not self.settings.allow_memory_fallback:
                    raise
                logger.warning("TEI embedder unreachable (%s); falling back to local embeddings.", type(exc).__name__)
                return self._embed_local(items)
        if backend == "gateway":
            try:
                return await self._embed_gateway(items)
            except Exception as exc:
                if not self.settings.allow_memory_fallback:
                    raise
                logger.warning("Gateway embedder unreachable (%s); falling back to local embeddings.", type(exc).__name__)
                return self._embed_local(items)
        # Default: fastembed CPU ONNX
        if self._init_fastembed():
            dense_vecs = [list(map(float, v)) for v in self._fastembed_dense.embed(items)]
            if self._fastembed_sparse is not None:
                raw_sparse = list(self._fastembed_sparse.embed(items))
                sparse_vecs = [
                    SparseVector(indices=[int(i) for i in s.indices], values=[float(v) for v in s.values])
                    for s in raw_sparse
                ]
            else:
                sparse_vecs = [_sparse_hash_embed(t) for t in items]
            self._resolved_dim = len(dense_vecs[0]) if dense_vecs else self.vector_dim
            return [
                EmbeddingResult(
                    dense=d, sparse=s, model_id=self.settings.embedder_model, backend="fastembed", dim=len(d),
                )
                for d, s in zip(dense_vecs, sparse_vecs)
            ]
        return self._embed_local(items)

    async def embed_query(self, query: str) -> EmbeddingResult:
        return (await self.embed_texts([query]))[0]


class RerankerProvider:
    """Optional cross-encoder reranker (TEI / FastEmbed ONNX / lexical-overlap fallback)."""

    def __init__(self, settings: Optional[VectorDBSettings] = None) -> None:
        self.settings = settings or get_settings()
        self._fastembed_reranker = None
        self._fastembed_failed = False

    def _lexical_rerank(self, query: str, documents: Sequence[str], top_k: int) -> List[Tuple[int, float]]:
        q_tokens = set(_tokenize(query))
        scored: List[Tuple[int, float]] = []
        for idx, doc in enumerate(documents):
            d_tokens = set(_tokenize(doc))
            if not q_tokens or not d_tokens:
                score = 0.0
            else:
                overlap = len(q_tokens & d_tokens)
                score = overlap / math.sqrt(len(q_tokens) * len(d_tokens))
            scored.append((idx, round(float(score), 6)))
        scored.sort(key=lambda item: (-item[1], item[0]))
        return scored[:top_k]

    async def rerank(self, query: str, documents: Sequence[str], top_k: int = 8) -> List[Tuple[int, float]]:
        if not documents:
            return []
        k = max(1, min(int(top_k), len(documents)))
        if not self.settings.reranker_enabled:
            return [(idx, 1.0 / (idx + 1)) for idx in range(k)]

        if self.settings.embedder_backend == "tei" and self.settings.reranker_url:
            try:
                async with httpx.AsyncClient(timeout=20.0) as client:
                    resp = await client.post(
                        f"{self.settings.reranker_url}/rerank",
                        json={"query": query, "texts": list(documents), "truncate": True},
                    )
                    resp.raise_for_status()
                    rows = resp.json()
                ranked = sorted(
                    ((int(r["index"]), float(r["score"])) for r in rows),
                    key=lambda item: (-item[1], item[0]),
                )
                return ranked[:k]
            except Exception as exc:
                logger.info("TEI reranker unavailable (%s); using lexical fallback.", type(exc).__name__)

        if self.settings.embedder_backend == "fastembed" and not self._fastembed_failed:
            try:
                if self._fastembed_reranker is None:
                    from fastembed.rerank.cross_encoder import TextCrossEncoder
                    cache_dir = self.settings.models_dir or None
                    self._fastembed_reranker = TextCrossEncoder(
                        model_name=self.settings.reranker_model, cache_dir=cache_dir
                    )
                scores = list(self._fastembed_reranker.rerank(query, list(documents)))
                ranked = sorted(((idx, float(s)) for idx, s in enumerate(scores)), key=lambda item: (-item[1], item[0]))
                return ranked[:k]
            except Exception:
                self._fastembed_failed = True

        return self._lexical_rerank(query, documents, k)
