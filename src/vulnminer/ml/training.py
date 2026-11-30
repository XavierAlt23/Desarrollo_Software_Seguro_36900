"""Entrenamiento, ajuste de hiperparámetros, comparación y selección de modelos (Fase 4: Model).

Reglas estrictas de integridad científica y cero fuga de datos:
- Todos los modelos se ajustan EXCLUSIVAMENTE sobre `X_train` e `y_train`.
- La búsqueda de hiperparámetros, la comparación experimental, la selección del modelo
  y la calibración de umbrales por clase se realizan EXCLUSIVAMENTE sobre `X_val` e `y_val`.
- El conjunto `test` no se carga ni se consulta en ningún punto de esta fase (reservado para Assess).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    f1_score,
    hamming_loss,
    precision_score,
    recall_score,
)
from sklearn.multiclass import OneVsRestClassifier


@dataclass(frozen=True)
class ModelExperimentResult:
    """Resultado experimental reproducible de un modelo candidato evaluado sobre `val`."""

    model_name: str
    algorithm: str
    hyperparams: dict[str, Any]
    uses_class_weight: bool
    precision_macro_05: float
    recall_macro_05: float
    f1_macro_05: float
    precision_micro_05: float
    recall_micro_05: float
    f1_micro_05: float
    hamming_loss_05: float
    precision_macro_opt: float
    recall_macro_opt: float
    f1_macro_opt: float
    precision_micro_opt: float
    recall_micro_opt: float
    f1_micro_opt: float
    hamming_loss_opt: float
    thresholds: dict[str, float]


def compute_multilabel_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    """Calcula Precision, Recall, F1 (macro y micro) y Hamming Loss para clasificación multietiqueta."""
    return {
        "precision_macro": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "precision_micro": round(float(precision_score(y_true, y_pred, average="micro", zero_division=0)), 4),
        "recall_micro": round(float(recall_score(y_true, y_pred, average="micro", zero_division=0)), 4),
        "f1_micro": round(float(f1_score(y_true, y_pred, average="micro", zero_division=0)), 4),
        "hamming_loss": round(float(hamming_loss(y_true, y_pred)), 4),
    }


def compute_per_class_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: list[str],
) -> pd.DataFrame:
    """Calcula Precision, Recall, F1 y soporte por cada categoría OWASP."""
    rows: list[dict[str, object]] = []
    for idx, cls_name in enumerate(class_names):
        yt = y_true[:, idx]
        yp = y_pred[:, idx]
        rows.append(
            {
                "owasp_category": cls_name,
                "support_true": int(yt.sum()),
                "predicted_positive": int(yp.sum()),
                "precision": round(float(precision_score(yt, yp, zero_division=0)), 4),
                "recall": round(float(recall_score(yt, yp, zero_division=0)), 4),
                "f1": round(float(f1_score(yt, yp, zero_division=0)), 4),
            }
        )
    return pd.DataFrame(rows)


def optimize_per_class_thresholds(
    y_true_val: np.ndarray,
    y_prob_val: np.ndarray,
    class_names: list[str],
    threshold_grid: np.ndarray | None = None,
) -> dict[str, float]:
    """Encuentra el umbral óptimo por categoría OWASP en `val` maximizando F1 sin tocar `test`."""
    if threshold_grid is None:
        threshold_grid = np.round(np.arange(0.20, 0.81, 0.05), 2)

    thresholds: dict[str, float] = {}
    for idx, cls_name in enumerate(class_names):
        yt = y_true_val[:, idx]
        probs = y_prob_val[:, idx]
        best_thr = 0.50
        best_f1 = float(f1_score(yt, (probs >= 0.50).astype(int), zero_division=0))

        for thr in threshold_grid:
            yp = (probs >= thr).astype(int)
            score = float(f1_score(yt, yp, zero_division=0))
            # En empate de F1, preferir el umbral más cercano a 0.50 para mayor estabilidad
            if score > best_f1 + 1e-9 or (
                abs(score - best_f1) <= 1e-9 and abs(float(thr) - 0.50) < abs(best_thr - 0.50)
            ):
                best_f1 = score
                best_thr = float(thr)

        thresholds[cls_name] = round(best_thr, 2)
    return thresholds


def apply_thresholds(
    y_prob: np.ndarray,
    thresholds: dict[str, float],
    class_names: list[str],
) -> np.ndarray:
    """Convierte probabilidades multietiqueta `(N, C)` en predicciones binarias aplicando umbrales por clase."""
    y_pred = np.zeros_like(y_prob, dtype=np.int32)
    for idx, cls_name in enumerate(class_names):
        thr = float(thresholds.get(cls_name, 0.50))
        y_pred[:, idx] = (y_prob[:, idx] >= thr).astype(np.int32)
    return y_pred


def _build_ovr_logreg(
    c_value: float,
    class_weight: str | None,
    max_iter: int = 2000,
    random_state: int = 42,
) -> OneVsRestClassifier:
    base = LogisticRegression(
        C=c_value,
        class_weight=class_weight,
        max_iter=max_iter,
        solver="lbfgs",
        random_state=random_state,
    )
    return OneVsRestClassifier(base)


def _build_ovr_rf(
    n_estimators: int,
    max_depth: int | None,
    min_samples_leaf: int,
    class_weight: str | None,
    random_state: int = 42,
) -> OneVsRestClassifier:
    base = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        min_samples_leaf=min_samples_leaf,
        class_weight=class_weight,
        n_jobs=1,
        random_state=random_state,
    )
    return OneVsRestClassifier(base)


def _evaluate_candidate(
    model_name: str,
    algorithm: str,
    hyperparams: dict[str, Any],
    uses_class_weight: bool,
    estimator: OneVsRestClassifier,
    X_train: sparse.spmatrix | np.ndarray,
    y_train: np.ndarray,
    X_val: sparse.spmatrix | np.ndarray,
    y_val: np.ndarray,
    class_names: list[str],
) -> tuple[OneVsRestClassifier, ModelExperimentResult, np.ndarray]:
    """Entrena un candidato en `train` y lo evalúa en `val` (umbral 0.50 y umbrales calibrados)."""
    estimator.fit(X_train, y_train)
    y_prob_val = estimator.predict_proba(X_val)

    default_thrs = {c: 0.50 for c in class_names}
    y_pred_05 = apply_thresholds(y_prob_val, default_thrs, class_names)
    m05 = compute_multilabel_metrics(y_val, y_pred_05)

    opt_thrs = optimize_per_class_thresholds(y_val, y_prob_val, class_names)
    y_pred_opt = apply_thresholds(y_prob_val, opt_thrs, class_names)
    mopt = compute_multilabel_metrics(y_val, y_pred_opt)

    result = ModelExperimentResult(
        model_name=model_name,
        algorithm=algorithm,
        hyperparams=hyperparams,
        uses_class_weight=uses_class_weight,
        precision_macro_05=m05["precision_macro"],
        recall_macro_05=m05["recall_macro"],
        f1_macro_05=m05["f1_macro"],
        precision_micro_05=m05["precision_micro"],
        recall_micro_05=m05["recall_micro"],
        f1_micro_05=m05["f1_micro"],
        hamming_loss_05=m05["hamming_loss"],
        precision_macro_opt=mopt["precision_macro"],
        recall_macro_opt=mopt["recall_macro"],
        f1_macro_opt=mopt["f1_macro"],
        precision_micro_opt=mopt["precision_micro"],
        recall_micro_opt=mopt["recall_micro"],
        f1_micro_opt=mopt["f1_micro"],
        hamming_loss_opt=mopt["hamming_loss"],
        thresholds=opt_thrs,
    )
    return estimator, result, y_prob_val


def train_and_select_models(
    X_train: sparse.spmatrix | np.ndarray,
    y_train: np.ndarray,
    X_val: sparse.spmatrix | np.ndarray,
    y_val: np.ndarray,
    class_names: list[str],
    random_state: int = 42,
) -> dict[str, Any]:
    """Ejecuta baseline, búsqueda de hiperparámetros y selección de mejor modelo usando solo `train` y `val`."""
    experiments: list[tuple[OneVsRestClassifier, ModelExperimentResult, np.ndarray]] = []

    # 1. Baselines sin class_weight (referencia para demostrar efecto del desbalance)
    experiments.append(
        _evaluate_candidate(
            model_name="logreg_baseline_unweighted",
            algorithm="LogisticRegression (OvR)",
            hyperparams={"C": 1.0, "class_weight": None, "max_iter": 2000},
            uses_class_weight=False,
            estimator=_build_ovr_logreg(1.0, None, random_state=random_state),
            X_train=X_train,
            y_train=y_train,
            X_val=X_val,
            y_val=y_val,
            class_names=class_names,
        )
    )
    experiments.append(
        _evaluate_candidate(
            model_name="rf_baseline_unweighted",
            algorithm="RandomForestClassifier (OvR)",
            hyperparams={"n_estimators": 100, "max_depth": None, "min_samples_leaf": 1, "class_weight": None},
            uses_class_weight=False,
            estimator=_build_ovr_rf(100, None, 1, None, random_state=random_state),
            X_train=X_train,
            y_train=y_train,
            X_val=X_val,
            y_val=y_val,
            class_names=class_names,
        )
    )

    # 2. Ajuste de hiperparámetros en Regresión Logística con class_weight='balanced'
    for c_val in (0.1, 0.5, 1.0, 2.0, 5.0):
        experiments.append(
            _evaluate_candidate(
                model_name=f"logreg_balanced_C{c_val}",
                algorithm="LogisticRegression (OvR)",
                hyperparams={"C": c_val, "class_weight": "balanced", "max_iter": 2000},
                uses_class_weight=True,
                estimator=_build_ovr_logreg(c_val, "balanced", random_state=random_state),
                X_train=X_train,
                y_train=y_train,
                X_val=X_val,
                y_val=y_val,
                class_names=class_names,
            )
        )

    # 3. Ajuste de hiperparámetros en Random Forest con class_weight='balanced' / 'balanced_subsample'
    rf_grid = [
        (150, None, 1, "balanced"),
        (150, 30, 1, "balanced_subsample"),
        (150, 20, 2, "balanced"),
    ]
    for n_est, max_d, min_leaf, cw in rf_grid:
        depth_tag = "none" if max_d is None else str(max_d)
        cw_tag = "bal_sub" if cw == "balanced_subsample" else "bal"
        experiments.append(
            _evaluate_candidate(
                model_name=f"rf_{cw_tag}_n{n_est}_d{depth_tag}_l{min_leaf}",
                algorithm="RandomForestClassifier (OvR)",
                hyperparams={
                    "n_estimators": n_est,
                    "max_depth": max_d,
                    "min_samples_leaf": min_leaf,
                    "class_weight": cw,
                },
                uses_class_weight=True,
                estimator=_build_ovr_rf(n_est, max_d, min_leaf, cw, random_state=random_state),
                X_train=X_train,
                y_train=y_train,
                X_val=X_val,
                y_val=y_val,
                class_names=class_names,
            )
        )

    # Seleccionar el mejor modelo según f1_macro_opt en `val` (desempate por f1_micro_opt y menor hamming_loss_opt)
    best_est, best_res, best_prob_val = max(
        experiments,
        key=lambda item: (item[1].f1_macro_opt, item[1].f1_micro_opt, -item[1].hamming_loss_opt),
    )

    y_pred_best_val = apply_thresholds(best_prob_val, best_res.thresholds, class_names)
    per_class_val_df = compute_per_class_metrics(y_val, y_pred_best_val, class_names)

    return {
        "experiments": [res for _, res, _ in experiments],
        "best_estimator": best_est,
        "best_result": best_res,
        "best_prob_val": best_prob_val,
        "per_class_val_df": per_class_val_df,
    }


def predict_with_artifacts(
    snippets: list[str],
    feature_pipeline: Any,
    model: OneVsRestClassifier,
    class_names: list[str],
    thresholds: dict[str, float],
    review_floor: float = 0.25,
) -> list[dict[str, Any]]:
    """Realiza inferencia lista para la CLI usando pipeline, modelo y umbrales serializados."""
    if not snippets:
        return []
    X_feat = feature_pipeline.transform(snippets)
    probs = model.predict_proba(X_feat)
    preds = apply_thresholds(probs, thresholds, class_names)

    outputs: list[dict[str, Any]] = []
    for i in range(len(snippets)):
        row_probs = {cls: round(float(probs[i, j]), 4) for j, cls in enumerate(class_names)}
        predicted_labels = [cls for j, cls in enumerate(class_names) if preds[i, j] == 1]
        max_prob = float(probs[i].max()) if len(class_names) > 0 else 0.0
        # Si no supera ningún umbral pero hay señal moderada (>= review_floor), marcar para revisión
        needs_review = len(predicted_labels) == 0 and max_prob >= review_floor
        outputs.append(
            {
                "predicted_labels": predicted_labels,
                "max_confidence": round(max_prob, 4),
                "needs_manual_review": needs_review,
                "probabilities": row_probs,
            }
        )
    return outputs
