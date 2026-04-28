from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, f1_score, precision_score, recall_score, confusion_matrix
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier


@dataclass
class ModelArtifacts:
    xgb_model: XGBClassifier
    iso_model: IsolationForest
    metrics: dict[str, Any]
    test_frame: pd.DataFrame



def train_and_evaluate(df: pd.DataFrame, X_scaled, y_encoded, label_encoder) -> ModelArtifacts:
    X_train, X_test, y_train, y_test, idx_train, idx_test = train_test_split(
        X_scaled, y_encoded, df.index.values, test_size=0.20, random_state=42, stratify=y_encoded
    )

    xgb = XGBClassifier(
        n_estimators=300,
        max_depth=8,
        learning_rate=0.05,
        tree_method="hist",
        subsample=0.9,
        colsample_bytree=0.9,
        objective="multi:softprob",
        eval_metric="mlogloss",
        n_jobs=4,
        random_state=42,
    )
    xgb.fit(X_train, y_train)

    iso = IsolationForest(
        n_estimators=200,
        contamination=0.17,
        random_state=42,
        n_jobs=4,
    )
    iso.fit(X_train)

    xgb_pred = xgb.predict(X_test)
    xgb_labels = label_encoder.inverse_transform(xgb_pred)
    true_labels = label_encoder.inverse_transform(y_test)

    iso_anomaly = (iso.predict(X_test) == -1).astype(int)
    true_attack = (true_labels != "BENIGN").astype(int)
    xgb_attack = (xgb_labels != "BENIGN").astype(int)
    ensemble_attack = np.maximum(xgb_attack, iso_anomaly)

    xgb_fp = int(((xgb_attack == 1) & (true_attack == 0)).sum())
    ens_fp = int(((ensemble_attack == 1) & (true_attack == 0)).sum())
    fp_reduction_pct = ((xgb_fp - ens_fp) / xgb_fp * 100.0) if xgb_fp else 0.0

    report = classification_report(y_test, xgb_pred, output_dict=True, zero_division=0)
    xgb_macro_f1 = float(f1_score(y_test, xgb_pred, average="macro"))
    xgb_macro_precision = float(precision_score(y_test, xgb_pred, average="macro", zero_division=0))
    xgb_macro_recall = float(recall_score(y_test, xgb_pred, average="macro", zero_division=0))

    iso_f1 = float(f1_score(true_attack, iso_anomaly))
    iso_precision = float(precision_score(true_attack, iso_anomaly, zero_division=0))
    iso_recall = float(recall_score(true_attack, iso_anomaly, zero_division=0))

    ensemble_f1 = float(f1_score(true_attack, ensemble_attack))
    ensemble_precision = float(precision_score(true_attack, ensemble_attack, zero_division=0))
    ensemble_recall = float(recall_score(true_attack, ensemble_attack, zero_division=0))

    metrics = {
        "xgboost": {
            "f1_macro": round(xgb_macro_f1, 4),
            "precision_macro": round(xgb_macro_precision, 4),
            "recall_macro": round(xgb_macro_recall, 4),
        },
        "isolation_forest": {
            "f1_attack_detection": round(iso_f1, 4),
            "precision_attack_detection": round(iso_precision, 4),
            "recall_attack_detection": round(iso_recall, 4),
        },
        "ensemble": {
            "f1_attack_detection": round(ensemble_f1, 4),
            "precision_attack_detection": round(ensemble_precision, 4),
            "recall_attack_detection": round(ensemble_recall, 4),
            "false_positive_reduction_pct": round(fp_reduction_pct, 2),
        },
        "support": {
            "test_rows": int(len(y_test)),
            "attack_rows": int(true_attack.sum()),
            "benign_rows": int((true_attack == 0).sum()),
        },
        "classification_report": report,
    }

    test_frame = df.loc[idx_test].copy()
    test_frame["predicted_label"] = xgb_labels
    test_frame["if_anomaly"] = iso_anomaly
    test_frame["ensemble_flag"] = ensemble_attack
    anomaly_scores = -iso.score_samples(X_test)
    test_frame["if_anomaly_score"] = anomaly_scores

    return ModelArtifacts(xgb_model=xgb, iso_model=iso, metrics=metrics, test_frame=test_frame)


def export_metrics(metrics: dict, output_dir: str | Path) -> None:
    output_path = Path(output_dir) / "metrics.json"
    output_path.write_text(json.dumps(metrics, indent=2))
