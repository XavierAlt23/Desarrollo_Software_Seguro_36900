<#
.SYNOPSIS
    Demostración funcional de VulnMiner (Entregable 9, punto 8).

.DESCRIPTION
    Analiza un proyecto de microservicios con el modelo ya serializado (sin reentrenar)
    y guarda los reportes JSON/HTML junto con la salida de consola.

.EXAMPLE
    .\scripts\demo.ps1 -Target C:\ruta\proyecto-docente
    .\scripts\demo.ps1 -Target C:\ruta\proyecto-docente -Output .\reportes_seguridad\docente
#>
param(
    [Parameter(Mandatory = $true)][string]$Target,
    [string]$Output = ""
)

$RepoRoot = Split-Path -Parent $PSScriptRoot
$VulnMiner = Join-Path $RepoRoot '.venv\Scripts\vulnminer.exe'

if (-not (Test-Path $VulnMiner)) {
    Write-Error "No se encontró $VulnMiner. Ejecute: py -3.12 -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements.txt; .\.venv\Scripts\python.exe -m pip install -e ."
    exit 1
}
if (-not (Test-Path $Target -PathType Container)) {
    Write-Error "El objetivo debe ser un directorio existente: $Target"
    exit 2
}

$TargetPath = (Resolve-Path $Target).Path
if ($Output -eq "") {
    $Output = Join-Path $RepoRoot ("reportes_seguridad\" + (Split-Path -Leaf $TargetPath))
}
New-Item -ItemType Directory -Force $Output | Out-Null

$env:PYTHONIOENCODING = 'utf-8'
& $VulnMiner scan $TargetPath --standards owasp2025,api2023 --format json,html --output $Output |
    Tee-Object -FilePath (Join-Path $Output 'consola.txt')
$rc = $LASTEXITCODE

Write-Host ""
Write-Host "Código de salida: $rc"
Write-Host "Reportes en: $Output"
$Html = Join-Path $Output 'analisis.html'
if ($rc -eq 0 -and (Test-Path $Html)) { Start-Process $Html }
exit $rc
