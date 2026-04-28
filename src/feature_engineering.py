from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler

from config import RAW_FEATURE_COLUMNS, ENGINEERED_FEATURE_COLUMNS


def _safe_divide(numerator: pd.Series, denominator: pd.Series, fill: float = 0.0) -> pd.Series:
    result = numerator / denominator.replace(0, np.nan)
    return result.replace([np.inf, -np.inf], np.nan).fillna(fill)


def add_behavioral_features(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    out["byte_ratio"] = _safe_divide(out["totlen_fwd_pkts"], out["totlen_bwd_pkts"] + 1.0, 0.0)
    out["packet_ratio"] = _safe_divide(out["tot_fwd_pkts"], out["tot_bwd_pkts"] + 1.0, 0.0)
    total_flags = out[["syn_flag_cnt", "ack_flag_cnt", "psh_flag_cnt", "urg_flag_cnt", "fin_flag_cnt", "rst_flag_cnt"]].sum(axis=1)
    out["flag_density"] = _safe_divide(total_flags, out["tot_fwd_pkts"] + out["tot_bwd_pkts"] + 1.0, 0.0)
    out["burst_score"] = out["flow_pkts_s"] * (out["syn_flag_cnt"] + 1.0)

    total_lengths = out["totlen_fwd_pkts"] + out["totlen_bwd_pkts"] + 1.0
    p_fwd = out["totlen_fwd_pkts"] / total_lengths
    p_bwd = out["totlen_bwd_pkts"] / total_lengths
    entropy = -(p_fwd * np.log2(np.clip(p_fwd, 1e-9, 1.0)) + p_bwd * np.log2(np.clip(p_bwd, 1e-9, 1.0)))
    out["packet_size_entropy"] = entropy
    out["size_asymmetry"] = np.abs(out["fwd_pkt_len_mean"] - out["bwd_pkt_len_mean"])
    return out


def build_feature_matrix(df: pd.DataFrame):
    X = df[RAW_FEATURE_COLUMNS + ENGINEERED_FEATURE_COLUMNS].copy()
    y = df["label"].copy()
    le = LabelEncoder()
    y_encoded = le.fit_transform(y)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    return X, X_scaled, y, y_encoded, scaler, le
