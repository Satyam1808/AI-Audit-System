"""AST-aware source code and IaC structural chunker.

Uses Python's built-in ``ast`` module for ``.py`` files (exact function/class
boundaries with zero external dependency), ``tree-sitter-language-pack`` when
available for JS/TS/Java/Go/SQL/Shell, and clean structural block anchors
(classes, functions, Terraform resources, Dockerfile stages) as a graceful
fallback when ``tree-sitter`` is not installed.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .base import ArtifactChunk, deterministic_point_id, estimate_tokens, split_lines_with_overlap

EXT_TO_LANGUAGE: Dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".java": "java",
    ".go": "go",
    ".sql": "sql",
    ".sh": "bash",
    ".bash": "bash",
    ".ps1": "powershell",
    ".tf": "hcl",
    ".dockerfile": "dockerfile",
}

_IMPORT_RE = re.compile(r"^\s*(?:import\s+.+|from\s+\S+\s+import\s+.+|const\s+.+=\s*require\(.+\))", re.M)
_STRUCTURAL_RE: Dict[str, re.Pattern] = {
    "javascript": re.compile(
        r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][\w$]*)|class\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>)"
    ),
    "typescript": re.compile(
        r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][\w$]*)|class\s+([A-Za-z_$][\w$]*)|interface\s+([A-Za-z_$][\w$]*)|(?:const|let)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?\()"
    ),
    "java": re.compile(r"^\s*(?:public|private|protected)?\s*(?:static\s+)?(?:class|interface|enum|[\w<>\[\]]+\s+([A-Za-z_][\w]*)\s*\()"),
    "go": re.compile(r"^\s*(?:func\s+(?:\([^)]*\)\s*)?([A-Za-z_][\w]*)|type\s+([A-Za-z_][\w]*)\s+(?:struct|interface))"),
    "hcl": re.compile(r'^\s*(resource|module|data|variable|output)\s+"([^"]+)"(?:\s+"([^"]+)")?'),
    "dockerfile": re.compile(r"^\s*FROM\s+(\S+)", re.I),
}
_STRUCTURAL_RE["tsx"] = _STRUCTURAL_RE["typescript"]


def detect_language(file_path: str) -> str:
    p = Path(file_path)
    if p.name.lower() == "dockerfile" or p.name.lower().startswith("dockerfile."):
        return "dockerfile"
    return EXT_TO_LANGUAGE.get(p.suffix.lower(), "text")


def _extract_imports_summary(text: str, max_items: int = 8) -> str:
    matches = [m.group(0).strip() for m in _IMPORT_RE.finditer(text)]
    if not matches:
        return "none"
    compact = [re.sub(r"\s+", " ", item)[:80] for item in matches[:max_items]]
    return "; ".join(compact)


def _python_ast_spans(text: str) -> List[Tuple[str, int, int, List[str]]]:
    """Extract exact ``(symbol_name, start_line, end_line, heading_path)`` via Python ``ast``."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    spans: List[Tuple[str, int, int, List[str]]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = min([node.lineno] + [getattr(d, "lineno", node.lineno) for d in node.decorator_list])
            end = getattr(node, "end_lineno", start)
            spans.append((node.name, start, end, [f"def {node.name}"]))
        elif isinstance(node, ast.ClassDef):
            c_start = min([node.lineno] + [getattr(d, "lineno", node.lineno) for d in node.decorator_list])
            c_end = getattr(node, "end_lineno", c_start)
            # If the whole class fits in 650 tokens, keep it atomic; otherwise split per method.
            class_lines = text.splitlines()[c_start - 1:c_end]
            if estimate_tokens("\n".join(class_lines)) <= 650:
                spans.append((node.name, c_start, c_end, [f"class {node.name}"]))
            else:
                methods = [n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
                if not methods:
                    spans.append((node.name, c_start, c_end, [f"class {node.name}"]))
                else:
                    first_m = min(
                        min([m.lineno] + [getattr(d, "lineno", m.lineno) for d in m.decorator_list])
                        for m in methods
                    )
                    if first_m > c_start:
                        spans.append((f"{node.name}.__header__", c_start, first_m - 1, [f"class {node.name}"]))
                    for m in methods:
                        m_start = min([m.lineno] + [getattr(d, "lineno", m.lineno) for d in m.decorator_list])
                        m_end = getattr(m, "end_lineno", m_start)
                        spans.append((f"{node.name}.{m.name}", m_start, m_end, [f"class {node.name}", f"def {m.name}"]))
    return spans


def _tree_sitter_spans(text: str, language: str) -> List[Tuple[str, int, int, List[str]]]:
    """Use ``tree-sitter-language-pack`` if installed for multi-language AST extraction."""
    try:
        from tree_sitter_language_pack import get_parser
        parser = get_parser(language)
    except Exception:
        return []
    raw = text.encode("utf-8", "replace")
    tree = parser.parse(raw)
    target_types = {
        "function_definition", "function_declaration", "method_definition", "method_declaration",
        "class_definition", "class_declaration", "interface_declaration", "lexical_declaration",
        "type_declaration", "export_statement",
    }
    spans: List[Tuple[str, int, int, List[str]]] = []
    for child in tree.root_node.children:
        if child.type in target_types:
            start = child.start_point[0] + 1
            end = child.end_point[0] + 1
            name_node = child.child_by_field_name("name")
            sym = (
                raw[name_node.start_byte:name_node.end_byte].decode("utf-8", "replace")
                if name_node is not None else f"{child.type}@{start}"
            )
            spans.append((sym, start, end, [sym]))
    return spans


def _regex_structural_spans(text: str, language: str) -> List[Tuple[str, int, int, List[str]]]:
    pattern = _STRUCTURAL_RE.get(language)
    if pattern is None:
        return []
    lines = text.splitlines()
    anchors: List[Tuple[str, int]] = []
    for idx, line in enumerate(lines, start=1):
        m = pattern.match(line)
        if m:
            groups = [g for g in m.groups() if g]
            sym = ".".join(groups) if groups else f"block_{idx}"
            anchors.append((sym, idx))
    if not anchors:
        return []
    spans: List[Tuple[str, int, int, List[str]]] = []
    for i, (sym, start) in enumerate(anchors):
        end = anchors[i + 1][1] - 1 if i + 1 < len(anchors) else len(lines)
        spans.append((sym, start, max(start, end), [sym]))
    return spans


def chunk_code(
    text: str,
    file_path: str,
    *,
    language: Optional[str] = None,
    max_tokens: int = 700,
    hard_max_tokens: int = 900,
    overlap_tokens: int = 64,
) -> List[ArtifactChunk]:
    """Chunk source code along AST/function/class boundaries with contextual headers."""
    lang = language or detect_language(file_path)
    lines = str(text or "").splitlines()
    if not lines:
        return []

    imports_summary = _extract_imports_summary(text)
    parent_id = deterministic_point_id("code_file", file_path)

    spans: List[Tuple[str, int, int, List[str]]] = []
    if lang == "python":
        spans = _python_ast_spans(text)
    if not spans and lang not in ("text", "dockerfile", "hcl"):
        spans = _tree_sitter_spans(text, lang)
    if not spans:
        spans = _regex_structural_spans(text, lang)

    chunks: List[ArtifactChunk] = []
    chunk_index = 0
    covered_lines: set = set()

    def _emit(symbol: str, seg_lines: List[str], l_start: int, l_end: int, hpath: List[str]) -> None:
        nonlocal chunk_index
        body = "\n".join(seg_lines).strip("\n")
        if not body.strip():
            return
        sub_segs = (
            [(body, l_start, l_end)]
            if estimate_tokens(body) <= hard_max_tokens
            else split_lines_with_overlap(seg_lines, start_line=l_start, max_tokens=max_tokens, overlap_tokens=overlap_tokens)
        )
        for sub_text, s_line, e_line in sub_segs:
            header = f"File: {file_path} | Symbol: {symbol} | Imports: {imports_summary}\n"
            chunks.append(ArtifactChunk(
                text=sub_text,
                contextual_text=header + sub_text,
                artifact_type="iac" if lang in ("hcl", "dockerfile") else "code",
                file_path=file_path,
                chunk_index=chunk_index,
                language=lang,
                symbol_name=symbol,
                line_start=s_line,
                line_end=e_line,
                heading_path=[file_path] + list(hpath),
                parent_chunk_id=parent_id,
                metadata={"imports_summary": imports_summary},
            ))
            chunk_index += 1

    if spans:
        # Capture top-level module preamble (imports, constants, config) before first symbol
        first_start = min(s[1] for s in spans)
        if first_start > 1:
            preamble = lines[:first_start - 1]
            if "\n".join(preamble).strip():
                _emit("__module_header__", preamble, 1, first_start - 1, ["module_header"])
                covered_lines.update(range(1, first_start))

        for sym, start, end, hpath in spans:
            seg = lines[start - 1:end]
            _emit(sym, seg, start, end, hpath)
            covered_lines.update(range(start, end + 1))

        # Capture any uncovered trailing/top-level code blocks
        gap_lines: List[str] = []
        gap_start = 0
        for ln_no in range(1, len(lines) + 1):
            if ln_no not in covered_lines:
                if not gap_lines:
                    gap_start = ln_no
                gap_lines.append(lines[ln_no - 1])
            elif gap_lines:
                if "\n".join(gap_lines).strip():
                    _emit(f"__top_level_{gap_start}__", gap_lines, gap_start, ln_no - 1, ["top_level"])
                gap_lines = []
        if gap_lines and "\n".join(gap_lines).strip():
            _emit(f"__top_level_{gap_start}__", gap_lines, gap_start, len(lines), ["top_level"])
    else:
        for seg_text, s_line, e_line in split_lines_with_overlap(
            lines, start_line=1, max_tokens=max_tokens, overlap_tokens=overlap_tokens
        ):
            _emit(Path(file_path).stem, seg_text.splitlines(), s_line, e_line, [Path(file_path).name])

    return chunks
