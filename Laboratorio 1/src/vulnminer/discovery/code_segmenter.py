"""Segmentación de archivos de código y configuración en unidades lógicas (`CodeUnit`) con rango de líneas."""

from __future__ import annotations

import ast

from vulnminer.domain.enums import Language
from vulnminer.domain.models import CodeUnit
from vulnminer.features.dataset_cleaner import normalize_source_snippet


def _chunk_by_lines(
    service_name: str,
    file_path: str,
    language: Language,
    lines: list[str],
    window: int = 45,
    overlap: int = 10,
) -> list[CodeUnit]:
    """Divide un archivo en ventanas superpuestas de líneas cuando no se segmenta por AST."""
    total = len(lines)
    if total == 0:
        return []
    if total <= window + 15:
        snippet = normalize_source_snippet("\n".join(lines))
        if not snippet:
            return []
        return [
            CodeUnit(
                service_name=service_name,
                file_path=file_path,
                language=language,
                start_line=1,
                end_line=total,
                code=snippet,
            )
        ]

    units: list[CodeUnit] = []
    step = max(1, window - overlap)
    start_idx = 0
    while start_idx < total:
        end_idx = min(total, start_idx + window)
        snippet = normalize_source_snippet("\n".join(lines[start_idx:end_idx]))
        if snippet:
            units.append(
                CodeUnit(
                    service_name=service_name,
                    file_path=file_path,
                    language=language,
                    start_line=start_idx + 1,
                    end_line=end_idx,
                    code=snippet,
                )
            )
        if end_idx >= total:
            break
        start_idx += step
    return units


def _segment_python(
    service_name: str,
    file_path: str,
    content: str,
    lines: list[str],
) -> list[CodeUnit]:
    """Segmenta código Python por funciones/métodos mediante `ast`, con respaldo por ventanas."""
    if len(lines) <= 50:
        return _chunk_by_lines(service_name, file_path, Language.PYTHON, lines, window=50)

    try:
        tree = ast.parse(content)
    except SyntaxError:
        return _chunk_by_lines(service_name, file_path, Language.PYTHON, lines)

    func_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and getattr(node, "end_lineno", None) is not None
    ]
    if not func_nodes:
        return _chunk_by_lines(service_name, file_path, Language.PYTHON, lines)

    # Ordenar por línea de inicio y evitar duplicar funciones anidadas dentro de otras ya extraídas
    func_nodes.sort(key=lambda n: (n.lineno, -(n.end_lineno or n.lineno)))
    units: list[CodeUnit] = []
    covered_until = 0
    for node in func_nodes:
        start = node.lineno
        if node.decorator_list:
            start = min(start, min(d.lineno for d in node.decorator_list))
        end = node.end_lineno or node.lineno
        if start <= covered_until:
            continue
        covered_until = max(covered_until, end)
        snippet = normalize_source_snippet("\n".join(lines[start - 1 : end]))
        if snippet:
            units.append(
                CodeUnit(
                    service_name=service_name,
                    file_path=file_path,
                    language=Language.PYTHON,
                    start_line=start,
                    end_line=end,
                    code=snippet,
                )
            )

    return units if units else _chunk_by_lines(service_name, file_path, Language.PYTHON, lines)


def segment_file(
    service_name: str,
    file_path: str,
    content: str,
    language: Language,
) -> list[CodeUnit]:
    """Segmenta un archivo en unidades lógicas (`CodeUnit`) preservando líneas exactas."""
    normalized_raw = content.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized_raw.split("\n")

    if language == Language.PYTHON:
        return _segment_python(service_name, file_path, normalized_raw, lines)
    if language == Language.CONFIG:
        return _chunk_by_lines(service_name, file_path, language, lines, window=70, overlap=10)
    return _chunk_by_lines(service_name, file_path, language, lines, window=45, overlap=10)
