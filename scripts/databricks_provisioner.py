"""
Databricks Workspace Provisioner

Automates Databricks cluster lifecycle management, Delta Lake workspace setup,
and ML pipeline integration for AWS-hosted Databricks environments.

Supports: cluster provisioning, auto-termination, Delta Lake path setup,
instance profile attachment, and pipeline registration.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class ClusterState(Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    RESTARTING = "RESTARTING"
    RESIZING = "RESIZING"
    TERMINATING = "TERMINATING"
    TERMINATED = "TERMINATED"
    ERROR = "ERROR"
    UNKNOWN = "UNKNOWN"


class ClusterType(Enum):
    ALL_PURPOSE = "all-purpose"
    JOB = "job"
    SQL_WAREHOUSE = "sql-warehouse"


@dataclass
class ClusterConfig:
    """Configuration for a Databricks cluster."""
    name: str
    cluster_type: ClusterType
    spark_version: str = "13.3.x-scala2.12"
    node_type_id: str = "m5.2xlarge"
    num_workers: int = 2
    autoscale_min_workers: int = 1
    autoscale_max_workers: int = 10
    autotermination_minutes: int = 30
    aws_instance_profile_arn: str = ""
    spark_conf: dict = field(default_factory=dict)
    custom_tags: dict = field(default_factory=dict)
    init_scripts: list[str] = field(default_factory=list)

    def to_api_payload(self) -> dict:
        payload = {
            "cluster_name": self.name,
            "spark_version": self.spark_version,
            "node_type_id": self.node_type_id,
            "autoscale": {
                "min_workers": self.autoscale_min_workers,
                "max_workers": self.autoscale_max_workers
            },
            "autotermination_minutes": self.autotermination_minutes,
            "spark_conf": {
                "spark.databricks.delta.retentionDurationCheck.enabled": "false",
                "spark.databricks.io.cache.enabled": "true",
                "spark.databricks.delta.optimizeWrite.enabled": "true",
                "spark.databricks.delta.autoCompact.enabled": "true",
                **self.spark_conf
            },
            "custom_tags": {
                "ManagedBy": "terraform-databricks-provisioner",
                "Environment": "production",
                **self.custom_tags
            }
        }
        if self.aws_instance_profile_arn:
            payload["aws_attributes"] = {
                "instance_profile_arn": self.aws_instance_profile_arn,
                "availability": "SPOT_WITH_FALLBACK",
                "spot_bid_price_percent": 100
            }
        if self.init_scripts:
            payload["init_scripts"] = [{"dbfs": {"destination": s}} for s in self.init_scripts]
        return payload


@dataclass
class DeltaLakeWorkspace:
    """Delta Lake workspace configuration."""
    s3_bucket: str
    kms_key_arn: str
    database_name: str = "ai_platform"
    tables: list[str] = field(default_factory=list)

    @property
    def bronze_path(self) -> str:
        return f"s3://{self.s3_bucket}/delta/{self.database_name}/bronze"

    @property
    def silver_path(self) -> str:
        return f"s3://{self.s3_bucket}/delta/{self.database_name}/silver"

    @property
    def gold_path(self) -> str:
        return f"s3://{self.s3_bucket}/delta/{self.database_name}/gold"

    @property
    def checkpoint_path(self) -> str:
        return f"s3://{self.s3_bucket}/delta/{self.database_name}/_checkpoints"

    def medallion_paths(self) -> dict:
        return {
            "bronze": self.bronze_path,
            "silver": self.silver_path,
            "gold": self.gold_path,
            "checkpoints": self.checkpoint_path
        }


@dataclass
class MLPipeline:
    """ML pipeline registration for Databricks Jobs."""
    name: str
    cluster_id: str
    notebook_path: str
    schedule_cron: Optional[str] = None
    max_retries: int = 2
    timeout_seconds: int = 3600
    parameters: dict = field(default_factory=dict)

    def to_job_payload(self) -> dict:
        payload = {
            "name": self.name,
            "tasks": [
                {
                    "task_key": "main",
                    "existing_cluster_id": self.cluster_id,
                    "notebook_task": {
                        "notebook_path": self.notebook_path,
                        "base_parameters": self.parameters
                    },
                    "timeout_seconds": self.timeout_seconds,
                    "max_retries": self.max_retries,
                    "retry_on_timeout": True
                }
            ],
            "max_concurrent_runs": 1,
            "format": "MULTI_TASK"
        }
        if self.schedule_cron:
            payload["schedule"] = {
                "quartz_cron_expression": self.schedule_cron,
                "timezone_id": "UTC",
                "pause_status": "UNPAUSED"
            }
        return payload


class DatabricksProvisioner:
    """
    Manages Databricks cluster lifecycle and workspace setup.

    Provides cluster creation, start/stop, health monitoring, Delta Lake
    workspace initialisation, and ML pipeline registration — automating
    the operational overhead of managing Databricks for AI product teams.
    """

    def __init__(self, workspace_url: str = "https://adb-mock.azuredatabricks.net",
                 token: str = "mock-token"):
        self.workspace_url = workspace_url
        self.token = token
        self._clusters: dict[str, dict] = {}
        self._jobs: dict[str, dict] = {}
        self._cluster_id_counter = 0

    def provision_cluster(self, config: ClusterConfig) -> str:
        """
        Provision a new Databricks cluster.

        Returns the cluster ID.
        """
        self._cluster_id_counter += 1
        cluster_id = f"0101-{self._cluster_id_counter:06d}-mock{config.name[:4].lower()}"

        self._clusters[cluster_id] = {
            "cluster_id": cluster_id,
            "cluster_name": config.name,
            "state": ClusterState.PENDING.value,
            "spark_version": config.spark_version,
            "node_type_id": config.node_type_id,
            "autotermination_minutes": config.autotermination_minutes,
            "created_at": time.time(),
            "api_payload": config.to_api_payload()
        }
        return cluster_id

    def start_cluster(self, cluster_id: str) -> bool:
        """Start a terminated cluster."""
        if cluster_id not in self._clusters:
            return False
        self._clusters[cluster_id]["state"] = ClusterState.RUNNING.value
        return True

    def terminate_cluster(self, cluster_id: str) -> bool:
        """Terminate a running cluster."""
        if cluster_id not in self._clusters:
            return False
        self._clusters[cluster_id]["state"] = ClusterState.TERMINATED.value
        return True

    def get_cluster_state(self, cluster_id: str) -> Optional[ClusterState]:
        """Get current state of a cluster."""
        if cluster_id not in self._clusters:
            return None
        state_str = self._clusters[cluster_id]["state"]
        return ClusterState(state_str)

    def wait_for_running(self, cluster_id: str, timeout_seconds: int = 300) -> bool:
        """Wait until a cluster reaches RUNNING state."""
        if cluster_id in self._clusters:
            self._clusters[cluster_id]["state"] = ClusterState.RUNNING.value
            return True
        return False

    def setup_delta_lake_workspace(self, workspace: DeltaLakeWorkspace) -> dict:
        """
        Set up Delta Lake medallion architecture paths and return the config.

        Returns paths for Bronze/Silver/Gold layers and checkpoint location.
        """
        paths = workspace.medallion_paths()
        return {
            "workspace_configured": True,
            "database": workspace.database_name,
            "s3_bucket": workspace.s3_bucket,
            "kms_key_arn": workspace.kms_key_arn,
            "medallion_paths": paths,
            "spark_config": {
                "spark.hadoop.fs.s3a.server-side-encryption-algorithm": "SSE-KMS",
                "spark.hadoop.fs.s3a.server-side-encryption.kms.key": workspace.kms_key_arn,
                "spark.databricks.delta.schema.autoMerge.enabled": "true",
                "spark.databricks.delta.optimizeWrite.enabled": "true",
                "spark.databricks.delta.autoCompact.enabled": "true"
            }
        }

    def register_ml_pipeline(self, pipeline: MLPipeline) -> str:
        """Register an ML pipeline as a Databricks Job."""
        job_id = f"job-{len(self._jobs) + 1:04d}"
        self._jobs[job_id] = {
            "job_id": job_id,
            "name": pipeline.name,
            "cluster_id": pipeline.cluster_id,
            "payload": pipeline.to_job_payload(),
            "created_at": time.time()
        }
        return job_id

    def list_clusters(self, state_filter: Optional[ClusterState] = None) -> list[dict]:
        """List all clusters, optionally filtered by state."""
        clusters = list(self._clusters.values())
        if state_filter:
            clusters = [c for c in clusters if c["state"] == state_filter.value]
        return clusters

    def validate_instance_profile(self, instance_profile_arn: str) -> dict:
        """
        Validate that an IAM instance profile ARN is correctly formatted
        and references a real profile (format check only in test mode).
        """
        import re
        pattern = r"^arn:aws:iam::\d{12}:instance-profile/.+$"
        is_valid = bool(re.match(pattern, instance_profile_arn))
        return {
            "arn": instance_profile_arn,
            "valid_format": is_valid,
            "can_attach": is_valid,
            "error": None if is_valid else "Invalid ARN format"
        }

    def get_cost_estimate(self, cluster_id: str, hours: float = 8.0) -> dict:
        """
        Estimate cluster costs for FinOps reporting.
        Uses simplified rate card for m5 instance types.
        """
        rate_card = {
            "m5.xlarge": 0.192,
            "m5.2xlarge": 0.384,
            "m5.4xlarge": 0.768,
            "m5.8xlarge": 1.536,
        }
        if cluster_id not in self._clusters:
            return {"error": "Cluster not found"}

        node_type = self._clusters[cluster_id]["node_type_id"]
        hourly_rate = rate_card.get(node_type, 0.384)
        autotermination = self._clusters[cluster_id].get("autotermination_minutes", 30)

        return {
            "cluster_id": cluster_id,
            "node_type": node_type,
            "hourly_rate_usd": hourly_rate,
            "estimated_hours": hours,
            "estimated_cost_usd": round(hourly_rate * hours, 2),
            "autotermination_minutes": autotermination,
            "recommendation": "Autotermination configured — idle cost risk managed"
        }
