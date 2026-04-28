from __future__ import annotations

ATTACK_DISTRIBUTION = {
    "BENIGN": 0.83,
    "DoS Hulk": 0.040,
    "PortScan": 0.028,
    "DDoS": 0.020,
    "DoS GoldenEye": 0.015,
    "FTP-Patator": 0.010,
    "SSH-Patator": 0.010,
    "DoS slowloris": 0.008,
    "DoS Slowhttptest": 0.007,
    "Bot": 0.007,
    "Web Attack Brute Force": 0.006,
    "Web Attack XSS": 0.005,
    "Infiltration": 0.005,
    "Web Attack SQL Injection": 0.004,
    "Heartbleed": 0.005,
}

PROTOCOL_MAP = {"TCP": 6, "UDP": 17, "ICMP": 1}

SIGMA_RULES = {
    "DoS Hulk": {
        "rule_id": "SIGMA-NET-001",
        "severity": "CRITICAL",
        "tactic": "Impact",
        "technique_id": "T1499",
        "technique": "Endpoint Denial of Service",
        "base_risk": 95,
    },
    "PortScan": {
        "rule_id": "SIGMA-NET-002",
        "severity": "MEDIUM",
        "tactic": "Reconnaissance",
        "technique_id": "T1046",
        "technique": "Network Service Discovery",
        "base_risk": 60,
    },
    "DDoS": {
        "rule_id": "SIGMA-NET-003",
        "severity": "CRITICAL",
        "tactic": "Impact",
        "technique_id": "T1498",
        "technique": "Network Denial of Service",
        "base_risk": 98,
    },
    "DoS GoldenEye": {
        "rule_id": "SIGMA-NET-004",
        "severity": "HIGH",
        "tactic": "Impact",
        "technique_id": "T1499",
        "technique": "Endpoint Denial of Service",
        "base_risk": 88,
    },
    "FTP-Patator": {
        "rule_id": "SIGMA-NET-005",
        "severity": "HIGH",
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique": "Brute Force",
        "base_risk": 82,
    },
    "SSH-Patator": {
        "rule_id": "SIGMA-NET-006",
        "severity": "HIGH",
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique": "Brute Force",
        "base_risk": 84,
    },
    "DoS slowloris": {
        "rule_id": "SIGMA-NET-007",
        "severity": "HIGH",
        "tactic": "Impact",
        "technique_id": "T1499",
        "technique": "Endpoint Denial of Service",
        "base_risk": 86,
    },
    "DoS Slowhttptest": {
        "rule_id": "SIGMA-NET-008",
        "severity": "HIGH",
        "tactic": "Impact",
        "technique_id": "T1499",
        "technique": "Endpoint Denial of Service",
        "base_risk": 85,
    },
    "Bot": {
        "rule_id": "SIGMA-NET-009",
        "severity": "HIGH",
        "tactic": "Command and Control",
        "technique_id": "T1071",
        "technique": "Application Layer Protocol",
        "base_risk": 80,
    },
    "Web Attack Brute Force": {
        "rule_id": "SIGMA-NET-010",
        "severity": "HIGH",
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique": "Brute Force",
        "base_risk": 78,
    },
    "Web Attack XSS": {
        "rule_id": "SIGMA-NET-011",
        "severity": "MEDIUM",
        "tactic": "Initial Access",
        "technique_id": "T1189",
        "technique": "Drive-by Compromise",
        "base_risk": 58,
    },
    "Infiltration": {
        "rule_id": "SIGMA-NET-012",
        "severity": "CRITICAL",
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique": "Exploit Public-Facing Application",
        "base_risk": 94,
    },
    "Web Attack SQL Injection": {
        "rule_id": "SIGMA-NET-013",
        "severity": "CRITICAL",
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique": "Exploit Public-Facing Application",
        "base_risk": 96,
    },
    "Heartbleed": {
        "rule_id": "SIGMA-NET-014",
        "severity": "CRITICAL",
        "tactic": "Credential Access",
        "technique_id": "T1557",
        "technique": "Adversary-in-the-Middle",
        "base_risk": 97,
    },
}

RAW_FEATURE_COLUMNS = [
    "src_port", "dst_port", "protocol", "flow_duration_ms", "tot_fwd_pkts", "tot_bwd_pkts",
    "totlen_fwd_pkts", "totlen_bwd_pkts", "fwd_pkt_len_max", "fwd_pkt_len_min", "fwd_pkt_len_mean",
    "fwd_pkt_len_std", "bwd_pkt_len_max", "bwd_pkt_len_min", "bwd_pkt_len_mean", "bwd_pkt_len_std",
    "flow_byts_s", "flow_pkts_s", "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min",
    "fwd_iat_tot", "fwd_iat_mean", "bwd_iat_tot", "bwd_iat_mean", "syn_flag_cnt", "ack_flag_cnt",
    "psh_flag_cnt", "urg_flag_cnt", "fin_flag_cnt", "rst_flag_cnt", "down_up_ratio", "pkt_size_avg",
    "init_fwd_win_byts", "init_bwd_win_byts", "active_mean", "idle_mean"
]

ENGINEERED_FEATURE_COLUMNS = [
    "byte_ratio", "packet_ratio", "flag_density", "burst_score", "packet_size_entropy", "size_asymmetry"
]
