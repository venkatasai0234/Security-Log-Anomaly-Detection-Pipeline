from __future__ import annotations

import json
from pathlib import Path
import pandas as pd


def export_dashboard(alerts: pd.DataFrame, metrics: dict, output_dir: str | Path) -> None:
    out_dir = Path(output_dir)
    chart_data = {
        "attackDistribution": alerts["detected_attack_type"].value_counts().to_dict(),
        "severityBreakdown": alerts["severity"].value_counts().to_dict(),
        "tacticBreakdown": alerts["tactic"].value_counts().to_dict(),
        "riskTimeline": alerts.head(300)[["timestamp", "risk_score", "severity", "detected_attack_type"]]
            .assign(timestamp=lambda x: x["timestamp"].astype(str))
            .to_dict(orient="records"),
        "liveFeed": alerts.head(100).assign(timestamp=lambda x: x["timestamp"].astype(str))[[
            "timestamp", "src_ip", "dst_ip", "detected_attack_type", "severity", "risk_score", "rule_id"
        ]].to_dict(orient="records"),
        "modelMetrics": {
            "XGBoost": metrics["xgboost"],
            "IsolationForest": metrics["isolation_forest"],
            "Ensemble": metrics["ensemble"],
        },
    }
    (out_dir / "dashboard_data.json").write_text(json.dumps(chart_data, indent=2))

    html = """<!DOCTYPE html>
<html lang=\"en\">
<head>
  <meta charset=\"UTF-8\" />
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />
  <title>Security Log Anomaly Dashboard</title>
  <script src=\"https://cdn.jsdelivr.net/npm/chart.js\"></script>
  <style>
    body { background: #071018; color: #d8f6ff; font-family: Arial, sans-serif; margin: 0; }
    .wrap { padding: 18px; }
    h1 { color: #7afcff; letter-spacing: 1px; }
    .grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 16px; }
    .card { background: linear-gradient(180deg, #0c1824, #0a1220); border: 1px solid #163348; border-radius: 14px; padding: 14px; box-shadow: 0 0 18px rgba(0,255,255,0.08); }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { padding: 8px; border-bottom: 1px solid #123040; text-align: left; }
    .sev-CRITICAL { color: #ff4d6d; }
    .sev-HIGH { color: #ff8fab; }
    .sev-MEDIUM { color: #ffd166; }
    .sev-LOW { color: #8be9fd; }
    canvas { background: rgba(255,255,255,0.01); border-radius: 8px; }
    .metrics { display: flex; gap: 12px; flex-wrap: wrap; }
    .pill { border: 1px solid #24516b; border-radius: 999px; padding: 8px 10px; }
  </style>
</head>
<body>
  <div class=\"wrap\">
    <h1>Security Log Anomaly Detection Console</h1>
    <div class=\"metrics\" id=\"metricPills\"></div>
    <div class=\"grid\">
      <div class=\"card\"><canvas id=\"attackChart\"></canvas></div>
      <div class=\"card\"><canvas id=\"severityChart\"></canvas></div>
      <div class=\"card\"><canvas id=\"modelChart\"></canvas></div>
      <div class=\"card\"><canvas id=\"tacticChart\"></canvas></div>
      <div class=\"card\" style=\"grid-column: 1 / span 2;\"><canvas id=\"riskChart\"></canvas></div>
      <div class=\"card\" style=\"grid-column: 1 / span 2;\">
        <h3>Live Alert Feed</h3>
        <table>
          <thead><tr><th>Time</th><th>Source</th><th>Destination</th><th>Attack</th><th>Severity</th><th>Risk</th><th>Rule</th></tr></thead>
          <tbody id=\"feedBody\"></tbody>
        </table>
      </div>
    </div>
  </div>
  <script>
    async function load() {
      const res = await fetch('./dashboard_data.json?_=' + Date.now());
      const data = await res.json();
      renderPills(data.modelMetrics);
      renderBar('attackChart', 'Attack Category Distribution', data.attackDistribution);
      renderDoughnut('severityChart', 'SIGMA Severity Breakdown', data.severityBreakdown);
      renderBar('tacticChart', 'MITRE ATT&CK Tactic Breakdown', data.tacticBreakdown);
      renderModelChart('modelChart', data.modelMetrics);
      renderRiskChart('riskChart', data.riskTimeline);
      renderFeed(data.liveFeed);
    }
    function renderPills(metrics) {
      const el = document.getElementById('metricPills');
      el.innerHTML = '';
      Object.entries(metrics).forEach(([name, vals]) => {
        const div = document.createElement('div');
        div.className = 'pill';
        div.textContent = `${name} | F1 ${Object.values(vals)[0]}`;
        el.appendChild(div);
      });
    }
    function renderFeed(feed) {
      const body = document.getElementById('feedBody');
      body.innerHTML = '';
      feed.forEach(item => {
        const tr = document.createElement('tr');
        tr.innerHTML = `<td>${item.timestamp}</td><td>${item.src_ip}</td><td>${item.dst_ip}</td><td>${item.detected_attack_type}</td><td class=\"sev-${item.severity}\">${item.severity}</td><td>${item.risk_score}</td><td>${item.rule_id}</td>`;
        body.appendChild(tr);
      });
    }
    function renderBar(id, title, obj) {
      new Chart(document.getElementById(id), {type: 'bar', data: {labels: Object.keys(obj), datasets: [{label: title, data: Object.values(obj)}]}, options: {plugins: {legend: {display: false}, title: {display: true, text: title}}, responsive: true}});
    }
    function renderDoughnut(id, title, obj) {
      new Chart(document.getElementById(id), {type: 'doughnut', data: {labels: Object.keys(obj), datasets: [{data: Object.values(obj)}]}, options: {plugins: {title: {display: true, text: title}}, responsive: true}});
    }
    function renderModelChart(id, metrics) {
      new Chart(document.getElementById(id), {
        type: 'bar',
        data: {
          labels: ['F1', 'Precision', 'Recall'],
          datasets: [
            {label: 'XGBoost', data: [metrics.XGBoost.f1_macro, metrics.XGBoost.precision_macro, metrics.XGBoost.recall_macro]},
            {label: 'IsolationForest', data: [metrics.IsolationForest.f1_attack_detection, metrics.IsolationForest.precision_attack_detection, metrics.IsolationForest.recall_attack_detection]},
            {label: 'Ensemble', data: [metrics.Ensemble.f1_attack_detection, metrics.Ensemble.precision_attack_detection, metrics.Ensemble.recall_attack_detection]}
          ]
        },
        options: {plugins: {title: {display: true, text: 'Model Performance Comparison'}}, responsive: true}
      });
    }
    function renderRiskChart(id, timeline) {
      new Chart(document.getElementById(id), {
        type: 'line',
        data: {labels: timeline.map(x => x.timestamp), datasets: [{label: 'Risk Score', data: timeline.map(x => x.risk_score)}]},
        options: {plugins: {title: {display: true, text: 'Risk Score Timeline'}}, responsive: true}
      });
    }
    load();
    setInterval(load, 5000);
  </script>
</body>
</html>"""
    (out_dir / "dashboard.html").write_text(html)
