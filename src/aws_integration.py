from __future__ import annotations

import json
from pathlib import Path
from typing import Any

try:
    import boto3
except Exception:  # pragma: no cover
    boto3 = None


class AWSIntegration:
    def __init__(self, enabled: bool = False, region_name: str = "us-east-1"):
        self.enabled = enabled and boto3 is not None
        self.region_name = region_name
        self.s3 = boto3.client("s3", region_name=region_name) if self.enabled else None
        self.cloudwatch = boto3.client("cloudwatch", region_name=region_name) if self.enabled else None
        self.lambda_client = boto3.client("lambda", region_name=region_name) if self.enabled else None

    def upload_to_s3(self, local_path: str | Path, bucket: str, key: str) -> None:
        if not self.enabled:
            print(f"[AWS STUB] Would upload {local_path} to s3://{bucket}/{key}")
            return
        self.s3.upload_file(str(local_path), bucket, key)

    def download_from_s3(self, bucket: str, key: str, local_path: str | Path) -> None:
        if not self.enabled:
            print(f"[AWS STUB] Would download s3://{bucket}/{key} to {local_path}")
            return
        self.s3.download_file(bucket, key, str(local_path))

    def push_metrics(self, namespace: str, metrics: dict[str, Any]) -> None:
        flattened = []
        for group, values in metrics.items():
            if not isinstance(values, dict):
                continue
            for name, value in values.items():
                if isinstance(value, (int, float)):
                    flattened.append({
                        "MetricName": f"{group}_{name}",
                        "Value": float(value),
                        "Unit": "None",
                    })
        if not self.enabled:
            print(f"[AWS STUB] Would push {len(flattened)} CloudWatch metrics to {namespace}")
            return
        if flattened:
            self.cloudwatch.put_metric_data(Namespace=namespace, MetricData=flattened[:20])

    def invoke_lambda(self, function_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled:
            print(f"[AWS STUB] Would invoke Lambda {function_name} with payload keys={list(payload.keys())}")
            return {"StatusCode": 202, "Stub": True}
        response = self.lambda_client.invoke(
            FunctionName=function_name,
            InvocationType="RequestResponse",
            Payload=json.dumps(payload).encode("utf-8"),
        )
        return {"StatusCode": response.get("StatusCode", 200)}
