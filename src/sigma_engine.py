from __future__ import annotations

import json
from pathlib import Path
import pandas as pd

from config import SIGMA_RULES


SEVERITY_BONUS = {"LOW": 0, "MEDIUM": 4, "HIGH": 8, "CRITICAL": 10}


def build_alerts(scored_frame: pd.DataFrame) -> pd.DataFrame:
    alerts = scored_frame[scored_frame["ensemble_flag"] == 1].copy()
    alerts["detected_attack_type"] = alerts["predicted_label"].where(alerts["predicted_label"] != "BENIGN", "Unknown/Zero-Day")

    def attach_rule(row: pd.Series) -> pd.Series:
        label = row["detected_attack_type"]
        meta = SIGMA_RULES.get(label)
        if meta is None:
            meta = {
                "rule_id": "SIGMA-NET-000",
                "severity": "HIGH",
                "tactic": "Discovery",
                "technique_id": "T1082",
                "technique": "System Information Discovery",
                "base_risk": 72,
            }
        risk = meta["base_risk"] + SEVERITY_BONUS.get(meta["severity"], 0)
        if int(row["if_anomaly"]) == 1:
            risk += 12
        risk += min(8, int(row["if_anomaly_score"] * 10))
        risk = max(25, min(100, risk))
        row["rule_id"] = meta["rule_id"]
        row["severity"] = meta["severity"]
        row["tactic"] = meta["tactic"]
        row["technique_id"] = meta["technique_id"]
        row["technique"] = meta["technique"]
        row["risk_score"] = int(risk)
        return row

    alerts = alerts.apply(attach_rule, axis=1)
    alerts = alerts.sort_values(["risk_score", "timestamp"], ascending=[False, False]).reset_index(drop=True)
    return alerts


def export_alert_summary(alerts: pd.DataFrame, output_dir: str | Path) -> None:
    summary = {
        "severity_counts": alerts["severity"].value_counts().to_dict(),
        "attack_counts": alerts["detected_attack_type"].value_counts().to_dict(),
        "top_100_alerts": alerts.head(100)[[
            "timestamp", "src_ip", "dst_ip", "detected_attack_type", "rule_id", "severity",
            "tactic", "technique_id", "technique", "risk_score"
        ]].assign(timestamp=lambda x: x["timestamp"].astype(str)).to_dict(orient="records"),
    }
    output_path = Path(output_dir) / "alert_summary.json"
    output_path.write_text(json.dumps(summary, indent=2))
