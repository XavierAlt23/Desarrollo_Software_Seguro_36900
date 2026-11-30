"""Script reproducible de la Fase 4 (SEMMA — Model).

Verifica que los artefactos de Modify estén completos, entrena los clasificadores
supervisados multietiqueta (Regresión Logística y Random Forest One-vs-Rest) sobre
`X_train`/`y_train`, compara y selecciona el mejor modelo + umbrales EXCLUSIVAMENTE
sobre `X_val`/`y_val`, y serializa el modelo y metadatos para la CLI y Fase 5 (Assess).
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy import sparse

from vulnminer.ml.training import train_and_select_models

ROOT_DIR = Path(__file__).resolve().parents[1]
FEATURES_DIR = ROOT_DIR / "data" / "processed" / "features"
ARTIFACTS_DIR = ROOT_DIR / "artifacts"


def verify_modify_prerequisites() -> None:
    """Comprueba que todos los artefactos requeridos de la Fase 3: Modify existan."""
    required_features = [
        "X_train.npz",
        "X_val.npz",
        "y_train.npy",
        "y_val.npy",
        "modify_summary.json",
    ]
    for fname in required_features:
        if not (FEATURES_DIR / fname).exists():
            raise FileNotFoundError(f"Falta artefacto de Fase 3 Modify: {FEATURES_DIR / fname}")

    for aname in ("feature_pipeline.joblib", "label_binarizer.joblib"):
        if not (ARTIFACTS_DIR / aname).exists():
            raise FileNotFoundError(f"Falta artefacto serializado de Modify: {ARTIFACTS_DIR / aname}")


def run_model_training(random_state: int = 42) -> dict[str, object]:
    """Ejecuta entrenamiento, comparación en `val`, selección y serialización."""
    verify_modify_prerequisites()

    X_train = sparse.load_npz(FEATURES_DIR / "X_train.npz")
    X_val = sparse.load_npz(FEATURES_DIR / "X_val.npz")
    y_train = np.load(FEATURES_DIR / "y_train.npy")
    y_val = np.load(FEATURES_DIR / "y_val.npy")

    label_encoder = joblib.load(ARTIFACTS_DIR / "label_binarizer.joblib")
    class_names = list(label_encoder.classes_)

    results = train_and_select_models(
        X_train=X_train,
        y_train=y_train,
        X_val=X_val,
        y_val=y_val,
        class_names=class_names,
        random_state=random_state,
    )

    experiments = results["experiments"]
    best_est = results["best_estimator"]
    best_res = results["best_result"]
    per_class_val_df: pd.DataFrame = results["per_class_val_df"]

    # Exportar tabla comparativa de todos los experimentos en `val`
    comp_rows = []
    for exp in experiments:
        row = asdict(exp)
        row["hyperparams"] = json.dumps(row["hyperparams"], ensure_ascii=False)
        row.pop("thresholds", None)
        comp_rows.append(row)
    comp_df = pd.DataFrame(comp_rows).sort_values(
        ["f1_macro_opt", "f1_micro_opt"], ascending=False
    ).reset_index(drop=True)
    comp_df.to_csv(FEATURES_DIR / "model_comparison_val.csv", index=False, encoding="utf-8")
    per_class_val_df.to_csv(FEATURES_DIR / "per_class_metrics_val.csv", index=False, encoding="utf-8")

    # Serializar modelo seleccionado y metadatos para la CLI y Assess
    joblib.dump(best_est, ARTIFACTS_DIR / "model.joblib")

    metadata = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_state": random_state,
        "selected_model_name": best_res.model_name,
        "selected_algorithm": best_res.algorithm,
        "hyperparams": best_res.hyperparams,
        "uses_class_weight": best_res.uses_class_weight,
        "selection_criterion": "f1_macro_opt on val (tie-break: f1_micro_opt, -hamming_loss_opt)",
        "classes": class_names,
        "thresholds": best_res.thresholds,
        "val_metrics_default_05": {
            "precision_macro": best_res.precision_macro_05,
            "recall_macro": best_res.recall_macro_05,
            "f1_macro": best_res.f1_macro_05,
            "precision_micro": best_res.precision_micro_05,
            "recall_micro": best_res.recall_micro_05,
            "f1_micro": best_res.f1_micro_05,
            "hamming_loss": best_res.hamming_loss_05,
        },
        "val_metrics_optimized_thresholds": {
            "precision_macro": best_res.precision_macro_opt,
            "recall_macro": best_res.recall_macro_opt,
            "f1_macro": best_res.f1_macro_opt,
            "precision_micro": best_res.precision_micro_opt,
            "recall_micro": best_res.recall_micro_opt,
            "f1_micro": best_res.f1_micro_opt,
            "hamming_loss": best_res.hamming_loss_opt,
        },
        "artifacts": {
            "model": "artifacts/model.joblib",
            "feature_pipeline": "artifacts/feature_pipeline.joblib",
            "label_binarizer": "artifacts/label_binarizer.joblib",
        },
    }
    (ARTIFACTS_DIR / "model_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    metrics_payload = {
        "generated_at_utc": metadata["generated_at_utc"],
        "selected_model_name": best_res.model_name,
        "experiments": [asdict(e) for e in experiments],
        "per_class_val": per_class_val_df.to_dict(orient="records"),
    }
    (ARTIFACTS_DIR / "model_metrics_val.json").write_text(
        json.dumps(metrics_payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return metadata


if __name__ == "__main__":
    print(json.dumps(run_model_training(), indent=2, ensure_ascii=False))
