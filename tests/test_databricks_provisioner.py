"""
Tests for Databricks Provisioner — cluster lifecycle and Delta Lake setup.
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scripts.databricks_provisioner import (
    DatabricksProvisioner,
    ClusterConfig,
    ClusterType,
    ClusterState,
    DeltaLakeWorkspace,
    MLPipeline,
)


@pytest.fixture
def provisioner():
    return DatabricksProvisioner()


@pytest.fixture
def all_purpose_config():
    return ClusterConfig(
        name="ai-model-serving",
        cluster_type=ClusterType.ALL_PURPOSE,
        spark_version="13.3.x-scala2.12",
        node_type_id="m5.2xlarge",
        num_workers=3,
        autotermination_minutes=30,
        aws_instance_profile_arn="arn:aws:iam::123456789012:instance-profile/databricks-instance-profile-prod"
    )


@pytest.fixture
def delta_workspace():
    return DeltaLakeWorkspace(
        s3_bucket="delta-lake-ai-platform-prod",
        kms_key_arn="arn:aws:kms:eu-west-2:123456789012:key/abc123",
        database_name="ai_platform"
    )


class TestClusterProvisioning:
    def test_provision_cluster_returns_id(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        assert cluster_id is not None
        assert len(cluster_id) > 0

    def test_provisioned_cluster_in_pending_state(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        state = provisioner.get_cluster_state(cluster_id)
        assert state == ClusterState.PENDING

    def test_multiple_clusters_get_unique_ids(self, provisioner, all_purpose_config):
        id1 = provisioner.provision_cluster(all_purpose_config)
        config2 = ClusterConfig(name="cluster2", cluster_type=ClusterType.JOB)
        id2 = provisioner.provision_cluster(config2)
        assert id1 != id2

    def test_cluster_config_stored(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        clusters = provisioner.list_clusters()
        assert any(c["cluster_id"] == cluster_id for c in clusters)

    def test_cluster_has_autotermination(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        clusters = provisioner.list_clusters()
        cluster = next(c for c in clusters if c["cluster_id"] == cluster_id)
        assert cluster["autotermination_minutes"] == 30


class TestClusterLifecycle:
    def test_start_cluster_changes_state_to_running(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        result = provisioner.start_cluster(cluster_id)
        assert result is True
        assert provisioner.get_cluster_state(cluster_id) == ClusterState.RUNNING

    def test_terminate_cluster_changes_state(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        provisioner.start_cluster(cluster_id)
        result = provisioner.terminate_cluster(cluster_id)
        assert result is True
        assert provisioner.get_cluster_state(cluster_id) == ClusterState.TERMINATED

    def test_start_nonexistent_cluster_returns_false(self, provisioner):
        result = provisioner.start_cluster("nonexistent-id")
        assert result is False

    def test_terminate_nonexistent_cluster_returns_false(self, provisioner):
        result = provisioner.terminate_cluster("nonexistent-id")
        assert result is False

    def test_wait_for_running_returns_true(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        result = provisioner.wait_for_running(cluster_id)
        assert result is True
        assert provisioner.get_cluster_state(cluster_id) == ClusterState.RUNNING

    def test_wait_for_running_unknown_cluster_false(self, provisioner):
        result = provisioner.wait_for_running("unknown")
        assert result is False


class TestClusterApiPayload:
    def test_payload_includes_cluster_name(self, all_purpose_config):
        payload = all_purpose_config.to_api_payload()
        assert payload["cluster_name"] == "ai-model-serving"

    def test_payload_includes_spark_version(self, all_purpose_config):
        payload = all_purpose_config.to_api_payload()
        assert payload["spark_version"] == "13.3.x-scala2.12"

    def test_payload_includes_autoscale(self, all_purpose_config):
        payload = all_purpose_config.to_api_payload()
        assert "autoscale" in payload
        assert payload["autoscale"]["max_workers"] == all_purpose_config.autoscale_max_workers

    def test_payload_includes_aws_attributes_with_profile(self, all_purpose_config):
        payload = all_purpose_config.to_api_payload()
        assert "aws_attributes" in payload
        assert "instance_profile_arn" in payload["aws_attributes"]

    def test_payload_without_profile_no_aws_attributes(self):
        config = ClusterConfig(name="test", cluster_type=ClusterType.JOB)
        payload = config.to_api_payload()
        assert "aws_attributes" not in payload

    def test_payload_has_delta_config(self, all_purpose_config):
        payload = all_purpose_config.to_api_payload()
        assert "spark.databricks.delta.optimizeWrite.enabled" in payload["spark_conf"]


class TestDeltaLakeWorkspace:
    def test_bronze_path_correct(self, delta_workspace):
        assert "bronze" in delta_workspace.bronze_path
        assert delta_workspace.s3_bucket in delta_workspace.bronze_path

    def test_silver_path_correct(self, delta_workspace):
        assert "silver" in delta_workspace.silver_path

    def test_gold_path_correct(self, delta_workspace):
        assert "gold" in delta_workspace.gold_path

    def test_checkpoint_path_correct(self, delta_workspace):
        assert "_checkpoints" in delta_workspace.checkpoint_path

    def test_medallion_paths_returns_all_layers(self, delta_workspace):
        paths = delta_workspace.medallion_paths()
        assert "bronze" in paths
        assert "silver" in paths
        assert "gold" in paths
        assert "checkpoints" in paths

    def test_setup_workspace_returns_config(self, provisioner, delta_workspace):
        result = provisioner.setup_delta_lake_workspace(delta_workspace)
        assert result["workspace_configured"] is True
        assert result["database"] == "ai_platform"

    def test_setup_workspace_includes_spark_config(self, provisioner, delta_workspace):
        result = provisioner.setup_delta_lake_workspace(delta_workspace)
        assert "spark_config" in result
        assert any("kms" in k.lower() for k in result["spark_config"])

    def test_setup_workspace_includes_medallion_paths(self, provisioner, delta_workspace):
        result = provisioner.setup_delta_lake_workspace(delta_workspace)
        assert "medallion_paths" in result
        assert "bronze" in result["medallion_paths"]


class TestMLPipelineRegistration:
    def test_register_pipeline_returns_job_id(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        pipeline = MLPipeline(
            name="llm-retraining",
            cluster_id=cluster_id,
            notebook_path="/notebooks/llm_retraining"
        )
        job_id = provisioner.register_ml_pipeline(pipeline)
        assert job_id is not None

    def test_pipeline_job_payload_has_correct_name(self):
        pipeline = MLPipeline(
            name="voice-model-training",
            cluster_id="cluster-001",
            notebook_path="/notebooks/voice_training"
        )
        payload = pipeline.to_job_payload()
        assert payload["name"] == "voice-model-training"

    def test_pipeline_payload_has_notebook_task(self):
        pipeline = MLPipeline(
            name="test-pipeline",
            cluster_id="cluster-001",
            notebook_path="/notebooks/test"
        )
        payload = pipeline.to_job_payload()
        task = payload["tasks"][0]
        assert "notebook_task" in task

    def test_pipeline_with_schedule(self):
        pipeline = MLPipeline(
            name="scheduled-pipeline",
            cluster_id="cluster-001",
            notebook_path="/notebooks/scheduled",
            schedule_cron="0 2 * * *"
        )
        payload = pipeline.to_job_payload()
        assert "schedule" in payload

    def test_pipeline_without_schedule_no_schedule_key(self):
        pipeline = MLPipeline(
            name="on-demand-pipeline",
            cluster_id="cluster-001",
            notebook_path="/notebooks/on_demand"
        )
        payload = pipeline.to_job_payload()
        assert "schedule" not in payload

    def test_pipeline_max_concurrent_runs_is_one(self):
        pipeline = MLPipeline(name="p", cluster_id="c", notebook_path="/n")
        payload = pipeline.to_job_payload()
        assert payload["max_concurrent_runs"] == 1


class TestInstanceProfileValidation:
    def test_valid_arn_passes(self, provisioner):
        result = provisioner.validate_instance_profile(
            "arn:aws:iam::123456789012:instance-profile/databricks-instance-profile-prod"
        )
        assert result["valid_format"] is True
        assert result["can_attach"] is True

    def test_invalid_arn_fails(self, provisioner):
        result = provisioner.validate_instance_profile("not-an-arn")
        assert result["valid_format"] is False
        assert result["can_attach"] is False

    def test_invalid_arn_has_error_message(self, provisioner):
        result = provisioner.validate_instance_profile("invalid")
        assert result["error"] is not None


class TestCostEstimation:
    def test_cost_estimate_for_known_cluster(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        estimate = provisioner.get_cost_estimate(cluster_id, hours=8.0)
        assert "estimated_cost_usd" in estimate
        assert estimate["estimated_cost_usd"] > 0

    def test_cost_estimate_scales_with_hours(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        cost_4h = provisioner.get_cost_estimate(cluster_id, hours=4.0)["estimated_cost_usd"]
        cost_8h = provisioner.get_cost_estimate(cluster_id, hours=8.0)["estimated_cost_usd"]
        assert cost_8h == pytest.approx(cost_4h * 2, rel=0.01)

    def test_cost_estimate_unknown_cluster(self, provisioner):
        result = provisioner.get_cost_estimate("unknown-id")
        assert "error" in result

    def test_cost_estimate_includes_recommendation(self, provisioner, all_purpose_config):
        cluster_id = provisioner.provision_cluster(all_purpose_config)
        estimate = provisioner.get_cost_estimate(cluster_id)
        assert "recommendation" in estimate
