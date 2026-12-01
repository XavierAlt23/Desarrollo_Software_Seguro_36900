"""Interfaz de línea de comandos (CLI) funcional de VulnMiner (RF07, Secc. 8.2)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vulnminer import __version__
from vulnminer.discovery import discover_project, segment_file
from vulnminer.domain.enums import Standard
from vulnminer.domain.models import CodeUnit
from vulnminer.ml.inference import infer_findings, load_model_bundle
from vulnminer.reporting import (
    EXPORTER_REGISTRY,
    build_scan_report,
    export_reports,
    format_console_report,
)

_STANDARD_MAP: dict[str, Standard] = {
    "owasp2025": Standard.OWASP_TOP_10_2025,
    "api2023": Standard.OWASP_API_2023,
}


def parse_standards(raw: str) -> tuple[Standard, ...]:
    """Valida y convierte el parámetro `--standards` en una tupla de estándares."""
    tokens = [tok.strip().lower() for tok in raw.split(",") if tok.strip()]
    if not tokens:
        raise ValueError("Debe especificar al menos un estándar en --standards (owasp2025, api2023).")

    selected: list[Standard] = []
    for tok in tokens:
        std = _STANDARD_MAP.get(tok)
        if std is None:
            valid = ", ".join(sorted(_STANDARD_MAP.keys()))
            raise ValueError(f"Estándar no soportado '{tok}'. Opciones válidas: {valid}.")
        if std not in selected:
            selected.append(std)
    return tuple(selected)


def parse_formats(raw: str) -> tuple[str, ...]:
    """Valida y convierte el parámetro `--format` en formatos de reporte soportados."""
    tokens = [tok.strip().lower() for tok in raw.split(",") if tok.strip()]
    if not tokens:
        raise ValueError("Debe especificar al menos un formato en --format (json, html).")

    selected: list[str] = []
    for tok in tokens:
        if tok not in EXPORTER_REGISTRY:
            valid = ", ".join(sorted(EXPORTER_REGISTRY.keys()))
            raise ValueError(f"Formato no soportado '{tok}'. Opciones válidas: {valid}.")
        if tok not in selected:
            selected.append(tok)
    return tuple(selected)


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos CLI compatible con la Sección 8.2 del PDF."""
    parser = argparse.ArgumentParser(
        prog="vulnminer",
        description="VulnMiner — Análisis de seguridad basado en minería de datos (SEMMA) para microservicios.",
    )
    parser.add_argument("--version", action="version", version=f"vulnminer {__version__}")

    subparsers = parser.add_subparsers(dest="command", help="Comandos disponibles")
    scan_parser = subparsers.add_parser(
        "scan",
        help="Analiza un proyecto de microservicios desde su directorio raíz.",
    )
    scan_parser.add_argument("target", help="Directorio raíz del proyecto a analizar (ej. .)")
    scan_parser.add_argument(
        "--standards",
        default="owasp2025,api2023",
        help="Estándares a reportar separados por coma (default: owasp2025,api2023)",
    )
    scan_parser.add_argument(
        "--format",
        default="json,html",
        help="Formatos de salida separados por coma (default: json,html)",
    )
    scan_parser.add_argument(
        "--output",
        default="./reportes",
        help="Directorio de salida para los reportes generados",
    )
    scan_parser.add_argument(
        "--artifacts-dir",
        default=None,
        help="Ruta opcional a la carpeta de artefactos serializados (.joblib y model_metadata.json)",
    )
    return parser


def run_scan(args: argparse.Namespace) -> int:
    """Ejecuta el flujo completo de escaneo CLI sin reentrenamiento."""
    try:
        standards = parse_standards(args.standards)
        formats = parse_formats(args.format)
    except ValueError as exc:
        print(f"Error de argumentos: {exc}", file=sys.stderr)
        return 2

    target_path = Path(args.target)
    output_dir = Path(args.output)
    if output_dir.exists() and not output_dir.is_dir():
        print(
            f"Error de salida: '{output_dir}' existe y es un archivo; se requiere un directorio.",
            file=sys.stderr,
        )
        return 2

    try:
        discovery = discover_project(target_path, exclude_paths=(output_dir,))
    except (FileNotFoundError, NotADirectoryError) as exc:
        print(f"Error en ruta objetivo: {exc}", file=sys.stderr)
        return 2

    try:
        artifacts_dir = Path(args.artifacts_dir) if args.artifacts_dir else None
        bundle = load_model_bundle(artifacts_dir=artifacts_dir)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(f"Error al cargar artefactos del modelo: {exc}", file=sys.stderr)
        return 1

    code_units: list[CodeUnit] = []
    for item in discovery.files:
        units = segment_file(
            service_name=item.service_name,
            file_path=item.relative_path,
            content=item.content,
            language=item.language,
        )
        code_units.extend(units)

    findings = infer_findings(
        units=code_units,
        bundle=bundle,
        standards=standards,
    )

    report = build_scan_report(
        discovery=discovery,
        findings=findings,
        standards=standards,
        code_units_count=len(code_units),
        model_metadata=bundle.metadata,
    )

    try:
        generated_files = export_reports(report=report, formats=formats, output_dir=output_dir)
    except OSError as exc:
        print(f"Error al escribir reportes en '{output_dir}': {exc}", file=sys.stderr)
        return 1

    print(format_console_report(report=report, generated_files=generated_files))
    return 0


def main(argv: list[str] | None = None) -> int:
    """Punto de entrada principal del CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "scan":
        return run_scan(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
