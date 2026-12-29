"""Shared chunking primitives, deterministic point IDs, and token utilities."""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List

_VDB_UUID_NAMESPACE = uuid.UUID("c417a90a-6e2b-4d4a-9f88-1b7c3e42a015")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?।])\s+|\n{2,}")


def sha256_text(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8", "replace")).hexdigest()


def deterministic_point_id(*parts: Any) -> str:
    """Return a valid UUIDv5 string (Qdrant-native point ID) from canonical parts."""
    key = "|".join(str(p or "") for p in parts)
    return str(uuid.uuid5(_VDB_UUID_NAMESPACE, key))


def estimate_tokens(text: str) -> int:
    """Fast token count approximation (uses tiktoken when installed, else ~4 chars/token)."""
    if not text:
        return 0
    try:
        import tiktoken
        enc = tiktoken.get_encoding("cl100k_base")
        return len(enc.encode(text, disallowed_special=()))
    except Exception:
        words = len(text.split())
        chars_est = len(text) // 4
        return max(1, max(int(words * 1.3), chars_est))


@dataclass
class ArtifactChunk:
    """Normalized structural chunk ready for embedding and encrypted Qdrant storage."""

    text: str
    contextual_text: str
    artifact_type: str
    file_path: str
    chunk_index: int
    content_sha256: str = ""
    token_count: int = 0
    language: str = ""
    symbol_name: str = ""
    line_start: int = 1
    line_end: int = 1
    heading_path: List[str] = field(default_factory=list)
    parent_chunk_id: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.content_sha256:
            self.content_sha256 = sha256_text(self.text)
        if not self.token_count:
            self.token_count = estimate_tokens(self.contextual_text or self.text)


def split_by_tokens_sentences(
    text: str,
    *,
    max_tokens: int = 512,
    overlap_tokens: int = 80,
) -> List[str]:
    """Sentence-aligned token window splitter (never splits mid-word)."""
    raw = str(text or "").strip()
    if not raw:
        return []
    if estimate_tokens(raw) <= max_tokens:
        return [raw]

    units = [u.strip() for u in _SENTENCE_SPLIT_RE.split(raw) if u and u.strip()]
    if not units:
        units = [raw]

    chunks: List[str] = []
    buf: List[str] = []
    buf_tokens = 0

    for unit in units:
        u_tokens = estimate_tokens(unit)
        if u_tokens > max_tokens:
            # Flush existing buffer first
            if buf:
                chunks.append(" ".join(buf).strip())
                buf, buf_tokens = [], 0
            # Line/word fallback for gigantic single sentences
            words = unit.split()
            step = max(20, int(max_tokens * 0.75))
            stride = max(10, step - max(0, int(overlap_tokens * 0.75)))
            for start in range(0, len(words), stride):
                piece = " ".join(words[start:start + step]).strip()
                if piece:
                    chunks.append(piece)
                if start + step >= len(words):
                    break
            continue

        if buf and buf_tokens + u_tokens > max_tokens:
            chunks.append(" ".join(buf).strip())
            # Carry sentence-aligned overlap into the next chunk
            overlap_buf: List[str] = []
            ov_tokens = 0
            for prev in reversed(buf):
                pt = estimate_tokens(prev)
                if overlap_buf and ov_tokens + pt > overlap_tokens:
                    break
                overlap_buf.insert(0, prev)
                ov_tokens += pt
            buf = overlap_buf
            buf_tokens = ov_tokens

        buf.append(unit)
        buf_tokens += u_tokens

    if buf:
        final = " ".join(buf).strip()
        if final and (not chunks or final != chunks[-1]):
            chunks.append(final)
    return chunks


def split_lines_with_overlap(
    lines: List[str],
    *,
    start_line: int = 1,
    max_tokens: int = 700,
    overlap_tokens: int = 64,
) -> List[tuple]:
    """Split code lines preserving exact ``(text, line_start, line_end)``."""
    if not lines:
        return []
    full = "\n".join(lines)
    if estimate_tokens(full) <= max_tokens:
        return [(full, start_line, start_line + len(lines) - 1)]

    out = []
    idx = 0
    n = len(lines)
    while idx < n:
        cur: List[str] = []
        cur_tokens = 0
        seg_start = idx
        while idx < n:
            ln = lines[idx]
            lt = max(1, estimate_tokens(ln))
            if cur and cur_tokens + lt > max_tokens:
                break
            cur.append(ln)
            cur_tokens += lt
            idx += 1
        out.append(("\n".join(cur), start_line + seg_start, start_line + idx - 1))
        if idx >= n:
            break
        # Backtrack by overlap_tokens lines
        back_tokens = 0
        back_lines = 0
        for prev in reversed(cur):
            back_tokens += max(1, estimate_tokens(prev))
            back_lines += 1
            if back_tokens >= overlap_tokens:
                break
        if back_lines < len(cur):
            idx = max(seg_start + 1, idx - back_lines)
    return out
