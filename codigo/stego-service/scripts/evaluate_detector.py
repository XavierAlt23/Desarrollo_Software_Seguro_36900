"""
Evalúa el detector LSB con imágenes limpias reales y las mismas imágenes
con LSB incrustado, e informa falsos positivos y falsos negativos.

Uso:
  python scripts/evaluate_detector.py <foto1> <foto2> ... [--umbral-sospecha 0.12] [--umbral-duda 0.06]

Cada foto se evalúa en dos tamaños (800x600 y 1024x768) para variar la
textura. Las cargas se incrustan de forma secuencial (fracción de la
capacidad LSB total).

Los resultados "dudosos" cuentan como fallo para no mejorar la cifra por
abstención (misma regla de K06/K07 del análisis de riesgos).
"""

import argparse
import sys
from pathlib import Path

import numpy as np
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.services.lsb_analysis import analyze_lsb  # noqa: E402

SIZES = ((800, 600), (1024, 768))
RATIOS = (0.05, 0.10, 0.25, 0.50, 1.00)


def embed(pixels: np.ndarray, ratio: float, seed: int = 1) -> np.ndarray:
    rng = np.random.default_rng(seed)
    flat = pixels.copy().ravel()
    n = int(flat.size * ratio)
    flat[:n] = (flat[:n] & 0xFE) | rng.integers(0, 2, n, dtype=np.uint8)
    return flat.reshape(pixels.shape)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("images", nargs="+")
    parser.add_argument("--umbral-sospecha", type=float, default=0.12)
    parser.add_argument("--umbral-duda", type=float, default=0.06)
    args = parser.parse_args()

    scores = {0.0: []}
    scores.update({r: [] for r in RATIOS})

    for path in args.images:
        for size in SIZES:
            base = np.asarray(Image.open(path).convert("RGB").resize(size), dtype=np.uint8)
            for ratio in scores:
                pixels = base if ratio == 0.0 else embed(base, ratio)
                result = analyze_lsb(pixels, args.umbral_sospecha, args.umbral_duda)
                scores[ratio].append(result.score)

    s_hi, s_lo = args.umbral_sospecha, args.umbral_duda
    clean = np.array(scores[0.0])
    n = len(clean)

    print(f"Muestras limpias: {n} ({len(args.images)} fotos x {len(SIZES)} tamaños)")
    print(f"Umbrales: sospechoso >= {s_hi}, no concluyente >= {s_lo}\n")
    print(f"Falso positivo (limpia marcada sospechosa)       : {(clean >= s_hi).mean():.1%}")
    print(f"Bloqueo de limpias (sospechosa + no concluyente) : {(clean >= s_lo).mean():.1%}   <- análogo a K07 (meta <= 10 %)")
    print(f"Puntaje limpias: mín {clean.min():.3f}  mediana {np.median(clean):.3f}  máx {clean.max():.3f}\n")

    print("Carga (fracción LSB) | detectada como sospechosa | falso negativo (no sospechosa) | fallo K06 (ni sospechosa ni dudosa)")
    for ratio in RATIOS:
        s = np.array(scores[ratio])
        print(
            f"{ratio:>20.2f} | {(s >= s_hi).mean():>25.1%} | {(s < s_hi).mean():>30.1%} | {(s < s_lo).mean():>36.1%}"
        )


if __name__ == "__main__":
    main()
