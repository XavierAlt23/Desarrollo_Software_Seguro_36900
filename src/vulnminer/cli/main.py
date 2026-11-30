"""Interfaz de línea de comandos (CLI) base de VulnMiner."""

import argparse
import sys

from vulnminer import __version__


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
    return parser


def main(argv: list[str] | None = None) -> int:
    """Punto de entrada principal del CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "scan":
        print(
            "VulnMiner CLI inicializado (Fase 0B). El motor de escaneo se integrará tras completar las fases SEMMA."
        )
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
