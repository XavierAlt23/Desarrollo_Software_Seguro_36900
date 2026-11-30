# VulnMiner

Herramienta CLI inteligente basada en minería de datos y aprendizaje supervisado (metodología **SEMMA**) para la clasificación de posibles vulnerabilidades en arquitecturas de microservicios conforme a **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**.

> Proyecto académico — Universidad de las Fuerzas Armadas ESPE — Desarrollo de Software Seguro (Laboratorio 1).

## Instalación en entorno local (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\pip install -e .
```

## Verificación

```powershell
.\.venv\Scripts\pytest
.\.venv\Scripts\vulnminer --help
```
