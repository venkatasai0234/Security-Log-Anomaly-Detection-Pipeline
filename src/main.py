from __future__ import annotations

import argparse
from pathlib import Path

from aws_integration import AWSIntegration
from data_pipeline import DataGenerationConfig, generate_synthetic_logs, ingest_csv
from dashboard_export import export_dashboard
from feature_engineering import add_behavioral_features, build_feature_matrix
from modeling import export_metrics, train_and_evaluate
from sigma_engine import build_alerts, export_alert_summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Security log anomaly detection pipeline")
    parser.add_argument("--generate", action="store_true", help="Generate synthetic logs")
    parser.add_argument("--rows", type=int, default=250000, help="Number of rows to generate")
    parser.add_argument("--input-csv", type=str, default="", help="Optional CSV input path")
    parser.add_argument("--output-dir", type=str, default="outputs", help="Directory for outputs")
    parser.add_argument("--aws-enable", action="store_true", help="Enable boto3-backed AWS calls")
    parser.add_argument("--s3-bucket", type=str, default="", help="Target S3 bucket")
    parser.add_argument("--lambda-function", type=str, default="", help="Lambda function for inference")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.generate:
        df = generate_synthetic_logs(DataGenerationConfig(rows=args.rows))
    elif args.input_csv:
        df = ingest_csv(args.input_csv)
    else:
        raise SystemExit("Provide either --generate or --input-csv")

    df = add_behavioral_features(df)
    X_raw, X_scaled, y, y_encoded, scaler, label_encoder = build_feature_matrix(df)

    artifacts = train_and_evaluate(df, X_scaled, y_encoded, label_encoder)
    export_metrics(artifacts.metrics, out_dir)

    alerts = build_alerts(artifacts.test_frame)
    export_alert_summary(alerts, out_dir)
    export_dashboard(alerts, artifacts.metrics, out_dir)

    logs_path = out_dir / "synthetic_logs_sample.csv"
    df.head(50000).to_csv(logs_path, index=False)

    aws = AWSIntegration(enabled=args.aws_enable)
    if args.s3_bucket:
        aws.upload_to_s3(logs_path, args.s3_bucket, "ingestion/synthetic_logs_sample.csv")
        aws.upload_to_s3(out_dir / "alert_summary.json", args.s3_bucket, "exports/alert_summary.json")
        aws.upload_to_s3(out_dir / "metrics.json", args.s3_bucket, "exports/metrics.json")
    aws.push_metrics("SecurityLogAnomalyDetection", artifacts.metrics)
    if args.lambda_function:
        aws.invoke_lambda(args.lambda_function, {"sample_records": df.head(10).to_dict(orient="records")})

    print(f"Completed pipeline. Outputs written to {out_dir.resolve()}")


if __name__ == "__main__":
    main()
