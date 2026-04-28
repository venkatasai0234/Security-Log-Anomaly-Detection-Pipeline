from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
import ipaddress
import math
import numpy as np
import pandas as pd

from config import ATTACK_DISTRIBUTION, PROTOCOL_MAP


@dataclass
class DataGenerationConfig:
    rows: int = 2_800_000
    seed: int = 42


ATTACK_PROFILES = {
    "BENIGN": {"pps": (10, 120), "bpp": (60, 900), "syn": (0, 3), "dst_ports": [80, 443, 53, 123, 22], "protocols": [6, 17]},
    "DoS Hulk": {"pps": (1200, 8000), "bpp": (40, 300), "syn": (15, 70), "dst_ports": [80, 443], "protocols": [6]},
    "PortScan": {"pps": (300, 1800), "bpp": (40, 120), "syn": (8, 40), "dst_ports": list(range(1, 1024)), "protocols": [6]},
    "DDoS": {"pps": (2000, 12000), "bpp": (40, 250), "syn": (20, 85), "dst_ports": [80, 443], "protocols": [6, 17]},
    "DoS GoldenEye": {"pps": (600, 4000), "bpp": (60, 450), "syn": (5, 35), "dst_ports": [80, 443], "protocols": [6]},
    "FTP-Patator": {"pps": (100, 700), "bpp": (70, 250), "syn": (4, 20), "dst_ports": [21], "protocols": [6]},
    "SSH-Patator": {"pps": (80, 600), "bpp": (80, 220), "syn": (4, 18), "dst_ports": [22], "protocols": [6]},
    "DoS slowloris": {"pps": (30, 200), "bpp": (40, 120), "syn": (3, 15), "dst_ports": [80, 443], "protocols": [6]},
    "DoS Slowhttptest": {"pps": (25, 180), "bpp": (30, 100), "syn": (3, 15), "dst_ports": [80, 443], "protocols": [6]},
    "Bot": {"pps": (60, 500), "bpp": (70, 700), "syn": (2, 15), "dst_ports": [80, 443, 8080, 53], "protocols": [6, 17]},
    "Web Attack Brute Force": {"pps": (80, 600), "bpp": (70, 300), "syn": (3, 18), "dst_ports": [80, 443], "protocols": [6]},
    "Web Attack XSS": {"pps": (40, 280), "bpp": (90, 420), "syn": (1, 10), "dst_ports": [80, 443], "protocols": [6]},
    "Infiltration": {"pps": (150, 900), "bpp": (120, 900), "syn": (2, 16), "dst_ports": [80, 443, 3389, 445], "protocols": [6]},
    "Web Attack SQL Injection": {"pps": (50, 350), "bpp": (100, 500), "syn": (1, 10), "dst_ports": [80, 443], "protocols": [6]},
    "Heartbleed": {"pps": (40, 220), "bpp": (80, 300), "syn": (1, 8), "dst_ports": [443], "protocols": [6]},
}


def _random_ips(rng: np.random.Generator, n: int, private: bool = False) -> list[str]:
    if private:
        blocks = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("192.168.0.0/16")]
        return [str(blocks[i % 3][int(rng.integers(2, blocks[i % 3].num_addresses - 2))]) for i in range(n)]
    return [str(ipaddress.IPv4Address(int(rng.integers(1, 2**32 - 1)))) for _ in range(n)]


def _sample_labels(rng: np.random.Generator, rows: int) -> np.ndarray:
    labels = list(ATTACK_DISTRIBUTION.keys())
    probs = np.array(list(ATTACK_DISTRIBUTION.values()), dtype=float)
    probs = probs / probs.sum()
    return rng.choice(labels, size=rows, p=probs)


def generate_synthetic_logs(cfg: DataGenerationConfig) -> pd.DataFrame:
    rng = np.random.default_rng(cfg.seed)
    labels = _sample_labels(rng, cfg.rows)
    base_time = datetime(2026, 1, 1)

    df = pd.DataFrame({"label": labels})
    df["timestamp"] = [base_time + timedelta(seconds=float(x)) for x in rng.uniform(0, 86400 * 14, size=cfg.rows)]
    df["src_ip"] = _random_ips(rng, cfg.rows)
    df["dst_ip"] = _random_ips(rng, cfg.rows, private=True)

    columns = {
        "src_port": np.zeros(cfg.rows, dtype=np.int32),
        "dst_port": np.zeros(cfg.rows, dtype=np.int32),
        "protocol": np.zeros(cfg.rows, dtype=np.int16),
        "flow_duration_ms": np.zeros(cfg.rows, dtype=np.float32),
        "tot_fwd_pkts": np.zeros(cfg.rows, dtype=np.int32),
        "tot_bwd_pkts": np.zeros(cfg.rows, dtype=np.int32),
        "totlen_fwd_pkts": np.zeros(cfg.rows, dtype=np.float32),
        "totlen_bwd_pkts": np.zeros(cfg.rows, dtype=np.float32),
        "fwd_pkt_len_max": np.zeros(cfg.rows, dtype=np.float32),
        "fwd_pkt_len_min": np.zeros(cfg.rows, dtype=np.float32),
        "fwd_pkt_len_mean": np.zeros(cfg.rows, dtype=np.float32),
        "fwd_pkt_len_std": np.zeros(cfg.rows, dtype=np.float32),
        "bwd_pkt_len_max": np.zeros(cfg.rows, dtype=np.float32),
        "bwd_pkt_len_min": np.zeros(cfg.rows, dtype=np.float32),
        "bwd_pkt_len_mean": np.zeros(cfg.rows, dtype=np.float32),
        "bwd_pkt_len_std": np.zeros(cfg.rows, dtype=np.float32),
        "flow_byts_s": np.zeros(cfg.rows, dtype=np.float32),
        "flow_pkts_s": np.zeros(cfg.rows, dtype=np.float32),
        "flow_iat_mean": np.zeros(cfg.rows, dtype=np.float32),
        "flow_iat_std": np.zeros(cfg.rows, dtype=np.float32),
        "flow_iat_max": np.zeros(cfg.rows, dtype=np.float32),
        "flow_iat_min": np.zeros(cfg.rows, dtype=np.float32),
        "fwd_iat_tot": np.zeros(cfg.rows, dtype=np.float32),
        "fwd_iat_mean": np.zeros(cfg.rows, dtype=np.float32),
        "bwd_iat_tot": np.zeros(cfg.rows, dtype=np.float32),
        "bwd_iat_mean": np.zeros(cfg.rows, dtype=np.float32),
        "syn_flag_cnt": np.zeros(cfg.rows, dtype=np.int16),
        "ack_flag_cnt": np.zeros(cfg.rows, dtype=np.int16),
        "psh_flag_cnt": np.zeros(cfg.rows, dtype=np.int16),
        "urg_flag_cnt": np.zeros(cfg.rows, dtype=np.int16),
        "fin_flag_cnt": np.zeros(cfg.rows, dtype=np.int16),
        "rst_flag_cnt": np.zeros(cfg.rows, dtype=np.int16),
        "down_up_ratio": np.zeros(cfg.rows, dtype=np.float32),
        "pkt_size_avg": np.zeros(cfg.rows, dtype=np.float32),
        "init_fwd_win_byts": np.zeros(cfg.rows, dtype=np.int32),
        "init_bwd_win_byts": np.zeros(cfg.rows, dtype=np.int32),
        "active_mean": np.zeros(cfg.rows, dtype=np.float32),
        "idle_mean": np.zeros(cfg.rows, dtype=np.float32),
    }

    for label, profile in ATTACK_PROFILES.items():
        idx = np.where(labels == label)[0]
        if len(idx) == 0:
            continue
        pps_low, pps_high = profile["pps"]
        bpp_low, bpp_high = profile["bpp"]
        syn_low, syn_high = profile["syn"]

        pkt_rate = rng.uniform(pps_low, pps_high, len(idx))
        duration_ms = rng.uniform(50, 50_000 if label == "BENIGN" else 8_000, len(idx))
        total_pkts = np.maximum(2, (pkt_rate * (duration_ms / 1000.0)).astype(int))
        fwd_ratio = rng.uniform(0.55, 0.98 if "DoS" in label or label in {"PortScan", "DDoS"} else 0.80, len(idx))
        fwd_pkts = np.maximum(1, (total_pkts * fwd_ratio).astype(int))
        bwd_pkts = np.maximum(1, total_pkts - fwd_pkts)
        avg_pkt = rng.uniform(bpp_low, bpp_high, len(idx))
        fwd_len_mean = avg_pkt * rng.uniform(0.7, 1.2, len(idx))
        bwd_len_mean = avg_pkt * rng.uniform(0.4, 1.1, len(idx))

        columns["src_port"][idx] = rng.integers(1024, 65535, len(idx))
        columns["dst_port"][idx] = rng.choice(profile["dst_ports"], len(idx))
        columns["protocol"][idx] = rng.choice(profile["protocols"], len(idx))
        columns["flow_duration_ms"][idx] = duration_ms
        columns["tot_fwd_pkts"][idx] = fwd_pkts
        columns["tot_bwd_pkts"][idx] = bwd_pkts
        columns["totlen_fwd_pkts"][idx] = fwd_pkts * fwd_len_mean
        columns["totlen_bwd_pkts"][idx] = bwd_pkts * bwd_len_mean
        columns["fwd_pkt_len_mean"][idx] = fwd_len_mean
        columns["bwd_pkt_len_mean"][idx] = bwd_len_mean
        columns["fwd_pkt_len_std"][idx] = fwd_len_mean * rng.uniform(0.10, 0.45, len(idx))
        columns["bwd_pkt_len_std"][idx] = bwd_len_mean * rng.uniform(0.12, 0.50, len(idx))
        columns["fwd_pkt_len_max"][idx] = fwd_len_mean + 2.5 * columns["fwd_pkt_len_std"][idx]
        columns["fwd_pkt_len_min"][idx] = np.maximum(1, fwd_len_mean - 1.8 * columns["fwd_pkt_len_std"][idx])
        columns["bwd_pkt_len_max"][idx] = bwd_len_mean + 2.5 * columns["bwd_pkt_len_std"][idx]
        columns["bwd_pkt_len_min"][idx] = np.maximum(1, bwd_len_mean - 1.8 * columns["bwd_pkt_len_std"][idx])
        total_bytes = columns["totlen_fwd_pkts"][idx] + columns["totlen_bwd_pkts"][idx]
        columns["flow_byts_s"][idx] = total_bytes / np.maximum(duration_ms / 1000.0, 0.001)
        columns["flow_pkts_s"][idx] = total_pkts / np.maximum(duration_ms / 1000.0, 0.001)
        iat = duration_ms / np.maximum(total_pkts, 1)
        columns["flow_iat_mean"][idx] = iat
        columns["flow_iat_std"][idx] = iat * rng.uniform(0.1, 0.8, len(idx))
        columns["flow_iat_max"][idx] = iat * rng.uniform(2.0, 6.0, len(idx))
        columns["flow_iat_min"][idx] = np.maximum(0.01, iat * rng.uniform(0.01, 0.4, len(idx)))
        columns["fwd_iat_tot"][idx] = duration_ms * rng.uniform(0.45, 0.95, len(idx))
        columns["fwd_iat_mean"][idx] = columns["fwd_iat_tot"][idx] / np.maximum(fwd_pkts, 1)
        columns["bwd_iat_tot"][idx] = duration_ms * rng.uniform(0.25, 0.85, len(idx))
        columns["bwd_iat_mean"][idx] = columns["bwd_iat_tot"][idx] / np.maximum(bwd_pkts, 1)
        columns["syn_flag_cnt"][idx] = rng.integers(syn_low, syn_high + 1, len(idx))
        columns["ack_flag_cnt"][idx] = np.maximum(1, (bwd_pkts * rng.uniform(0.5, 1.0, len(idx))).astype(int))
        columns["psh_flag_cnt"][idx] = rng.integers(0, np.maximum(1, fwd_pkts // 10 + 1))
        columns["urg_flag_cnt"][idx] = rng.integers(0, 3 if label != "BENIGN" else 2, len(idx))
        columns["fin_flag_cnt"][idx] = rng.integers(0, 5, len(idx))
        columns["rst_flag_cnt"][idx] = rng.integers(0, 4 if label == "BENIGN" else 9, len(idx))
        columns["down_up_ratio"][idx] = bwd_pkts / np.maximum(fwd_pkts, 1)
        columns["pkt_size_avg"][idx] = total_bytes / np.maximum(total_pkts, 1)
        columns["init_fwd_win_byts"][idx] = rng.integers(512, 65535, len(idx))
        columns["init_bwd_win_byts"][idx] = rng.integers(256, 65535, len(idx))
        columns["active_mean"][idx] = duration_ms * rng.uniform(0.05, 0.7, len(idx))
        columns["idle_mean"][idx] = duration_ms * rng.uniform(0.01, 0.4, len(idx))

        if label == "PortScan":
            columns["totlen_bwd_pkts"][idx] *= rng.uniform(0.02, 0.15, len(idx))
            columns["ack_flag_cnt"][idx] = rng.integers(0, 4, len(idx))
        elif label in {"DoS slowloris", "DoS Slowhttptest"}:
            columns["flow_duration_ms"][idx] = rng.uniform(10_000, 90_000, len(idx))
            columns["flow_iat_mean"][idx] *= rng.uniform(3.0, 9.0, len(idx))
        elif label in {"FTP-Patator", "SSH-Patator", "Web Attack Brute Force"}:
            columns["syn_flag_cnt"][idx] *= rng.integers(1, 4, len(idx))
        elif label in {"Web Attack SQL Injection", "Web Attack XSS"}:
            columns["pkt_size_avg"][idx] *= rng.uniform(1.2, 2.0, len(idx))

    for key, value in columns.items():
        df[key] = value

    df["protocol_name"] = df["protocol"].map({v: k for k, v in PROTOCOL_MAP.items()}).fillna("TCP")
    return df.sort_values("timestamp").reset_index(drop=True)


def ingest_csv(path: str) -> pd.DataFrame:
    return pd.read_csv(path, parse_dates=["timestamp"])
