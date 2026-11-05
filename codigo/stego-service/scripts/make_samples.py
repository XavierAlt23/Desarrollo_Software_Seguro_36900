"""
Genera las muestras de prueba a partir de una fotografía cualquiera:

  clean.png        imagen original sin modificar
  clean.bmp        la misma imagen en BMP
  lsb_text.png     mensaje de texto oculto en los LSB (carga pequeña)
  lsb_25.png       25 % de la capacidad LSB reemplazada por bits aleatorios
  lsb_50.png       50 %
  lsb_100.png      100 %

Uso:
  python scripts/make_samples.py <foto.jpg|png> [carpeta_salida] [ancho alto]

El reemplazo es secuencial desde el primer byte, como hacen las
herramientas LSB más comunes. Es la técnica que el detector pretende
encontrar; no es una prueba de que no existan otras.
"""

import sys
from pathlib import Path

import numpy as np
from PIL import Image

MESSAGE = (
    "Mensaje secreto de prueba para el Proyecto Integrador de Desarrollo "
    "de Software Seguro. Si puede leer esto, la imagen contiene datos ocultos. "
) * 40


def embed_ratio(pixels: np.ndarray, ratio: float, seed: int = 7) -> np.ndarray:
    rng = np.random.default_rng(seed)
    flat = pixels.copy().ravel()
    n = int(flat.size * ratio)
    flat[:n] = (flat[:n] & 0xFE) | rng.integers(0, 2, n, dtype=np.uint8)
    return flat.reshape(pixels.shape)


def embed_text(pixels: np.ndarray, text: str) -> np.ndarray:
    bits = np.unpackbits(np.frombuffer(text.encode("utf-8"), dtype=np.uint8))
    flat = pixels.copy().ravel()
    if bits.size > flat.size:
        raise ValueError("El mensaje no cabe en la imagen")
    flat[: bits.size] = (flat[: bits.size] & 0xFE) | bits
    return flat.reshape(pixels.shape)


def main() -> None:
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    source = Path(sys.argv[1])
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("samples")
    size = (int(sys.argv[3]), int(sys.argv[4])) if len(sys.argv) > 4 else (800, 600)
    out_dir.mkdir(parents=True, exist_ok=True)

    original = Image.open(source).convert("RGB").resize(size)
    pixels = np.asarray(original, dtype=np.uint8)

    original.save(out_dir / "clean.png")
    original.save(out_dir / "clean.bmp")

    variants = {
        "lsb_text.png": embed_text(pixels, MESSAGE),
        "lsb_25.png": embed_ratio(pixels, 0.25),
        "lsb_50.png": embed_ratio(pixels, 0.50),
        "lsb_100.png": embed_ratio(pixels, 1.00),
    }
    for name, array in variants.items():
        Image.fromarray(array, "RGB").save(out_dir / name)

    print(f"Muestras generadas en {out_dir.resolve()}")


if __name__ == "__main__":
    main()
