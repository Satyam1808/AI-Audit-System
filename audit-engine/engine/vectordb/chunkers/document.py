"""Heading-aware Markdown, PDF, DOCX, and plain-text semantic chunker.

Preserves ``H1 > H2 > H3`` heading paths, keeps Markdown tables atomic up to
1,024 tokens, and enforces sentence-aligned overlap strictly within the same
heading (never crossing major section boundaries).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .base import ArtifactChunk, deterministic_point_id, estimate_tokens, split_by_tokens_sentences

_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*#*$")
_CLAUSE_ID_RE = re.compile(
    r"\b((?:LLM|ML|ASI)\d{2}|AML\.T\d{4}(?:\.\d{3})?|A\.\d+(?:\.\d+)*|(?:GOVERN|MAP|MEASURE|MANAGE)\s+\d+\.\d+|(?:GV|MS)-\d+\.\d+|CERTIN-[A-Z0-9-]+|V\d+(?:\.\d+)*)\b"
)


def extract_pdf_markdown(file_path: Path) -> str:
    """Convert PDF to heading/table-preserving Markdown offline (graceful fallback)."""
    try:
        import pymupdf4llm
        return str(pymupdf4llm.to_markdown(str(file_path)))
    except Exception:
        pass
    try:
        import fitz  # PyMuPDF
        doc = fitz.open(str(file_path))
        pages = [f"## Page {idx + 1}\n\n{page.get_text('text')}" for idx, page in enumerate(doc)]
        doc.close()
        return "\n\n".join(pages)
    except Exception:
        pass
    try:
        from pypdf import PdfReader
        reader = PdfReader(str(file_path))
        return "\n\n".join(
            f"## Page {idx + 1}\n\n{page.extract_text() or ''}"
            for idx, page in enumerate(reader.pages)
        )
    except Exception:
        return file_path.read_text(encoding="utf-8", errors="ignore")


def extract_docx_markdown(file_path: Path) -> str:
    try:
        import docx
        document = docx.Document(str(file_path))
        lines: List[str] = []
        for para in document.paragraphs:
            text = para.text.strip()
            if not text:
                continue
            style = (para.style.name or "").lower() if para.style else ""
            if style.startswith("heading 1"):
                lines.append(f"# {text}")
            elif style.startswith("heading 2"):
                lines.append(f"## {text}")
            elif style.startswith("heading 3"):
                lines.append(f"### {text}")
            else:
                lines.append(text)
        for tbl in document.tables:
            rows = [[cell.text.strip().replace("\n", " ") for cell in row.cells] for row in tbl.rows]
            if rows:
                lines.append("")
                lines.append("| " + " | ".join(rows[0]) + " |")
                lines.append("| " + " | ".join("---" for _ in rows[0]) + " |")
                for r in rows[1:]:
                    lines.append("| " + " | ".join(r) + " |")
                lines.append("")
        return "\n".join(lines)
    except Exception:
        return file_path.read_text(encoding="utf-8", errors="ignore")


def _split_tables_and_prose(section_text: str) -> List[Tuple[bool, str]]:
    """Separate Markdown table blocks from surrounding prose so tables stay atomic."""
    lines = section_text.splitlines()
    blocks: List[Tuple[bool, str]] = []
    buf: List[str] = []
    in_table = False

    def flush() -> None:
        nonlocal buf
        joined = "\n".join(buf).strip()
        if joined:
            blocks.append((in_table, joined))
        buf = []

    for line in lines:
        is_tbl_line = line.strip().startswith("|") and line.strip().endswith("|")
        if is_tbl_line != in_table:
            flush()
            in_table = is_tbl_line
        buf.append(line)
    flush()
    return blocks


def chunk_markdown_document(
    text: str,
    file_path: str,
    *,
    document_title: Optional[str] = None,
    artifact_type: str = "document",
    max_tokens: int = 512,
    table_max_tokens: int = 1024,
    overlap_tokens: int = 80,
    extra_metadata: Optional[Dict[str, Any]] = None,
) -> List[ArtifactChunk]:
    """Chunk Markdown/policy/standard documents along heading & table boundaries."""
    raw = str(text or "").strip()
    if not raw:
        return []

    title = document_title or Path(file_path).stem
    lines = raw.splitlines()
    sections: List[Tuple[List[str], int, int, str]] = []
    heading_stack: List[Tuple[int, str]] = []
    cur_lines: List[str] = []
    cur_start = 1

    def flush_section(end_line: int) -> None:
        nonlocal cur_lines
        body = "\n".join(cur_lines).strip()
        if body:
            path = [h for _, h in heading_stack] or [title]
            sections.append((path, cur_start, max(cur_start, end_line), body))
        cur_lines = []

    for idx, line in enumerate(lines, start=1):
        m = _HEADING_RE.match(line.strip())
        if m:
            flush_section(idx - 1)
            level = len(m.group(1))
            heading_text = m.group(2).strip()
            heading_stack = [(lvl, txt) for lvl, txt in heading_stack if lvl < level]
            heading_stack.append((level, heading_text))
            cur_start = idx
            cur_lines = [line]
        else:
            if not cur_lines:
                cur_start = idx
            cur_lines.append(line)
    flush_section(len(lines))

    chunks: List[ArtifactChunk] = []
    chunk_index = 0
    for hpath, s_line, e_line, sec_body in sections:
        section_str = " > ".join(hpath)
        parent_id = deterministic_point_id("doc_section", file_path, section_str)
        clause_match = _CLAUSE_ID_RE.search(section_str) or _CLAUSE_ID_RE.search(sec_body[:400])
        clause_id = clause_match.group(1) if clause_match else ""

        for is_table, block in _split_tables_and_prose(sec_body):
            limit = table_max_tokens if is_table else max_tokens
            if is_table and estimate_tokens(block) <= limit:
                pieces = [block]
            elif is_table:
                # Split oversized table on row boundaries preserving header row
                t_lines = block.splitlines()
                header_rows = t_lines[:2] if len(t_lines) >= 2 else []
                body_rows = t_lines[2:] if len(t_lines) >= 2 else t_lines
                pieces = []
                row_buf: List[str] = []
                for row in body_rows:
                    candidate = "\n".join(header_rows + row_buf + [row])
                    if row_buf and estimate_tokens(candidate) > limit:
                        pieces.append("\n".join(header_rows + row_buf))
                        row_buf = [row]
                    else:
                        row_buf.append(row)
                if row_buf:
                    pieces.append("\n".join(header_rows + row_buf))
            else:
                pieces = split_by_tokens_sentences(block, max_tokens=max_tokens, overlap_tokens=overlap_tokens)

            for piece in pieces:
                prefix = f"Doc: {title} | Section: {section_str}"
                if clause_id:
                    prefix += f" | Clause: {clause_id}"
                prefix += "\n"
                meta = {
                    **(extra_metadata or {}),
                    "document_title": title,
                    "clause_id": clause_id,
                    "table_flag": is_table,
                }
                chunks.append(ArtifactChunk(
                    text=piece,
                    contextual_text=prefix + piece,
                    artifact_type=artifact_type,
                    file_path=file_path,
                    chunk_index=chunk_index,
                    language="markdown",
                    symbol_name=clause_id or hpath[-1],
                    line_start=s_line,
                    line_end=e_line,
                    heading_path=list(hpath),
                    parent_chunk_id=parent_id,
                    metadata=meta,
                ))
                chunk_index += 1
    return chunks
