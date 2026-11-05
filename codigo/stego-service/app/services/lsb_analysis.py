"""
Detección estadística de esteganografía LSB (reemplazo del bit menos
significativo) en imágenes sin pérdida (PNG / BMP).

Técnicas:

1. RS Analysis (Fridrich, Goljan y Du, 2001). Estima la fracción de
   píxeles cuyo LSB fue reemplazado. Es el indicador principal.
2. Prueba chi-cuadrado de pares de valores (Westfeld y Pfitzmann, 1999).
   Indicador complementario: se informa, pero no decide solo.

El resultado es un INDICIO, no una prueba. Las limitaciones están
documentadas en LIMITATIONS y en el README.
"""

import math
from dataclasses import dataclass, field

import numpy as np

TECHNIQUE = "lsb_rs_analysis+chi_square"

LIMITATIONS = (
    "Resultado indicativo, no concluyente. Detecta reemplazo de LSB en "
    "imágenes sin pérdida; cargas muy pequeñas, LSB matching, "
    "esteganografía en otros dominios o imágenes sintéticas muy lisas "
    "pueden producir falsos negativos o falsos positivos."
)

STATUS_CLEAN = "sin_indicios"
STATUS_SUSPECT = "sospechoso"
STATUS_INCONCLUSIVE = "no_concluyente"
STATUS_ERROR = "error"

# Máscara de la RS Analysis (grupos de 4 píxeles)
_MASK = np.array([0, 1, 1, 0], dtype=np.int16)

# Mínimo de muestras por canal para que las estadísticas tengan sentido
MIN_SAMPLES_PER_CHANNEL = 20_000


@dataclass
class LsbResult:
    status: str
    score: float
    threshold_suspect: float
    threshold_inconclusive: float
    indicators: dict = field(default_factory=dict)


def _discrimination(groups: np.ndarray) -> np.ndarray:
    """Suma de diferencias absolutas entre vecinos de cada grupo."""
    return np.abs(np.diff(groups, axis=1)).sum(axis=1)


def _flip(groups: np.ndarray, mask: np.ndarray) -> np.ndarray:
    """
    Aplica la función de flipping por posición según la máscara:
    1  -> F1  (x <-> x^1)
    -1 -> F-1 (desplazamiento inverso)
    0  -> identidad
    """
    f1 = groups ^ 1
    fm1 = ((groups + 1) ^ 1) - 1
    out = groups.copy()
    out = np.where(mask == 1, f1, out)
    out = np.where(mask == -1, fm1, out)
    return out


def _rs_counts(groups: np.ndarray, mask: np.ndarray) -> tuple[int, int]:
    base = _discrimination(groups)
    flipped = _discrimination(_flip(groups, mask))
    return int((flipped > base).sum()), int((flipped < base).sum())


def rs_estimate(channel: np.ndarray) -> dict:
    """Estima la fracción de bits LSB reemplazados en un canal."""
    flat = channel.astype(np.int16).ravel()
    usable = (flat.size // 4) * 4
    groups = flat[:usable].reshape(-1, 4)
    n_groups = groups.shape[0]

    r_m, s_m = _rs_counts(groups, _MASK)
    r_nm, s_nm = _rs_counts(groups, -_MASK)

    # Imagen con todos los LSB invertidos (equivale a "1 - p/2")
    inverted = groups ^ 1
    r_m1, s_m1 = _rs_counts(inverted, _MASK)
    r_nm1, s_nm1 = _rs_counts(inverted, -_MASK)

    d0 = (r_m - s_m) / n_groups
    d1 = (r_m1 - s_m1) / n_groups
    dn0 = (r_nm - s_nm) / n_groups
    dn1 = (r_nm1 - s_nm1) / n_groups

    # 2(d1 + d0) z^2 + (dn0 - dn1 - d1 - 3 d0) z + (d0 - dn0) = 0
    a = 2 * (d1 + d0)
    b = dn0 - dn1 - d1 - 3 * d0
    c = d0 - dn0

    p_hat = 0.0
    valid = True
    saturated = False
    if abs(a) < 1e-12:
        if abs(b) < 1e-12:
            valid = False
        else:
            x = -c / b
            p_hat = x / (x - 0.5) if abs(x - 0.5) > 1e-12 else 0.0
    else:
        disc = b * b - 4 * a * c
        if disc < 0:
            # Sin raíz real: ocurre cuando casi todo el plano LSB fue
            # reemplazado (Rm ≈ Sm). Se toma la raíz más cercana
            # (discriminante 0) y se informa como caso saturado.
            disc = 0.0
            saturated = True
        root = np.sqrt(disc)
        x1 = (-b + root) / (2 * a)
        x2 = (-b - root) / (2 * a)
        x = x1 if abs(x1) < abs(x2) else x2
        p_hat = x / (x - 0.5) if abs(x - 0.5) > 1e-12 else 0.0

        # En una imagen limpia Rm >> Sm. Si casi coinciden, el plano LSB
        # es prácticamente aleatorio: reemplazo (casi) total.
        if saturated and (r_m + s_m) > 0:
            if abs(r_m - s_m) / (r_m + s_m) < 0.05:
                p_hat = 1.0

    p_hat = float(np.clip(p_hat, 0.0, 1.0)) if valid else 0.0

    return {
        "rs_estimated_fraction": round(p_hat, 4),
        "rs_valid": valid,
        "rs_saturated": saturated,
        "rm": round(r_m / n_groups, 4),
        "sm": round(s_m / n_groups, 4),
        "r_nm": round(r_nm / n_groups, 4),
        "s_nm": round(s_nm / n_groups, 4),
    }


def _gammaincc(a: float, x: float) -> float:
    """Q(a, x): función gamma incompleta regularizada superior."""
    if x <= 0:
        return 1.0
    log_prefix = -x + a * math.log(x) - math.lgamma(a)
    if x < a + 1.0:
        # serie para P(a, x); Q = 1 - P
        term = total = 1.0 / a
        n = a
        for _ in range(1000):
            n += 1.0
            term *= x / n
            total += term
            if abs(term) < abs(total) * 1e-14:
                break
        return max(0.0, 1.0 - total * math.exp(log_prefix))
    # fracción continua (Lentz) para Q(a, x)
    tiny = 1e-300
    b = x + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / b
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        d = tiny if abs(d) < tiny else d
        c = b + an / c
        c = tiny if abs(c) < tiny else c
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-14:
            break
    return min(1.0, math.exp(log_prefix) * h)


def chi2_sf(statistic: float, dof: int) -> float:
    """P(X >= statistic) para una chi-cuadrado con `dof` grados."""
    return _gammaincc(dof / 2.0, statistic / 2.0)


def chi_square_pov(channel: np.ndarray) -> dict:
    """
    Prueba de pares de valores sobre todo el canal. Un p-valor cercano
    a 1 indica que los pares (2k, 2k+1) están igualados, como ocurre
    tras un reemplazo masivo de LSB.
    """
    hist = np.bincount(channel.astype(np.int64).ravel(), minlength=256)[:256]
    even = hist[0::2].astype(np.float64)
    odd = hist[1::2].astype(np.float64)
    expected = (even + odd) / 2.0

    mask = expected >= 5.0  # regla habitual de validez de chi-cuadrado
    dof = int(mask.sum()) - 1
    if dof < 1:
        return {"chi2_p_value": None, "chi2_dof": max(dof, 0)}

    stat = float((((even - expected) ** 2)[mask] / expected[mask]).sum())
    p_value = chi2_sf(stat, dof)
    return {
        "chi2_p_value": round(p_value, 6),
        "chi2_statistic": round(stat, 2),
        "chi2_dof": dof,
    }


def analyze_lsb(
    pixels: np.ndarray,
    threshold_suspect: float,
    threshold_inconclusive: float,
) -> LsbResult:
    """
    pixels: arreglo (alto, ancho) o (alto, ancho, canales) de enteros
    de 8 bits. Clasificación según la mayor estimación RS entre canales.
    """
    if pixels.ndim == 2:
        pixels = pixels[:, :, np.newaxis]

    channels = {}
    names = ["canal_0", "canal_1", "canal_2", "canal_3"]
    estimates = []
    too_small = False

    for idx in range(pixels.shape[2]):
        channel = pixels[:, :, idx]
        if channel.size < MIN_SAMPLES_PER_CHANNEL:
            too_small = True
        info = rs_estimate(channel)
        info.update(chi_square_pov(channel))
        channels[names[idx]] = info
        estimates.append(info["rs_estimated_fraction"])

    score = float(max(estimates)) if estimates else 0.0

    if too_small:
        status = STATUS_INCONCLUSIVE
    elif score >= threshold_suspect:
        status = STATUS_SUSPECT
    elif score >= threshold_inconclusive:
        status = STATUS_INCONCLUSIVE
    else:
        status = STATUS_CLEAN

    return LsbResult(
        status=status,
        score=round(score, 4),
        threshold_suspect=threshold_suspect,
        threshold_inconclusive=threshold_inconclusive,
        indicators={
            "anomaly_score": round(score, 4),
            "threshold": threshold_suspect,
            "threshold_inconclusive": threshold_inconclusive,
            "image_too_small": too_small,
            "channels": channels,
        },
    )
