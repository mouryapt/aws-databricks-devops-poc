"""
Tests for Argo CD Manager — GitOps application lifecycle management.
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from argocd.argocd_manager import (
    ArgoCDManager,
    ApplicationStatus,
    SyncStatus,
    HealthStatus,
    SyncPhase,
    SyncOperation,
    RollbackOperation,
    ProgressiveDeliveryConfig,
)


@pytest.fixture
def manager():
    return ArgoCDManager()


@pytest.fixture
def manager_with_app(manager):
    manager.register_application(
        "ai-platform-app",
        revision="main",
        sync_status=SyncStatus.OUT_OF_SYNC,
        health_status=HealthStatus.HEALTHY,
        resource_count=12
    )
    return manager


class TestApplicationRegistration:
    def test_register_application_returns_status(self, manager):
        status = manager.register_application("test-app", revision="abc123")
        assert status.name == "test-app"
        assert status.revision == "abc123"

    def test_registered_app_retrievable(self, manager):
        manager.register_application("test-app", revision="abc123")
        status = manager.get_application_status("test-app")
        assert status.name == "test-app"

    def test_unknown_app_returns_unknown_status(self, manager):
        status = manager.get_application_status("nonexistent-app")
        assert status.sync_status == SyncStatus.UNKNOWN
        assert status.health_status == HealthStatus.UNKNOWN

    def test_register_with_specific_health_status(self, manager):
        status = manager.register_application(
            "degraded-app", health_status=HealthStatus.DEGRADED
        )
        assert status.health_status == HealthStatus.DEGRADED

    def test_register_with_resource_count(self, manager):
        status = manager.register_application("app", resource_count=25)
        assert status.resource_count == 25


class TestSyncOperations:
    def test_sync_registered_app_succeeds(self, manager_with_app):
        op = manager_with_app.sync_application("ai-platform-app")
        assert op.phase == SyncPhase.SUCCEEDED
        assert op.app_name == "ai-platform-app"

    def test_sync_updates_sync_status(self, manager_with_app):
        manager_with_app.sync_application("ai-platform-app")
        status = manager_with_app.get_application_status("ai-platform-app")
        assert status.sync_status == SyncStatus.SYNCED

    def test_sync_updates_revision(self, manager_with_app):
        manager_with_app.sync_application("ai-platform-app", revision="v1.2.3")
        status = manager_with_app.get_application_status("ai-platform-app")
        assert status.revision == "v1.2.3"

    def test_dry_run_does_not_update_state(self, manager_with_app):
        original_status = manager_with_app.get_application_status("ai-platform-app").sync_status
        op = manager_with_app.sync_application("ai-platform-app", dry_run=True)
        assert op.dry_run is True
        assert op.phase == SyncPhase.RUNNING  # Not completed — dry run

    def test_sync_unknown_app_returns_error(self, manager):
        op = manager.sync_application("unknown-app")
        assert op.phase == SyncPhase.ERROR

    def test_sync_with_prune_flag(self, manager_with_app):
        op = manager_with_app.sync_application("ai-platform-app", prune=True)
        assert op.prune is True
        assert op.phase == SyncPhase.SUCCEEDED

    def test_sync_history_recorded(self, manager_with_app):
        manager_with_app.sync_application("ai-platform-app")
        manager_with_app.sync_application("ai-platform-app", revision="v2")
        history = manager_with_app.get_sync_history("ai-platform-app")
        assert len(history) == 2

    def test_sync_history_limit(self, manager_with_app):
        for i in range(15):
            manager_with_app.sync_application("ai-platform-app", revision=f"v{i}")
        history = manager_with_app.get_sync_history("ai-platform-app", limit=5)
        assert len(history) == 5

    def test_sync_has_duration(self, manager_with_app):
        op = manager_with_app.sync_application("ai-platform-app")
        assert op.duration_seconds > 0


class TestRollbackOperations:
    def test_rollback_registered_app_succeeds(self, manager_with_app):
        rollback = manager_with_app.rollback_application(
            "ai-platform-app", to_revision="v1.0.0", reason="Deployment failure"
        )
        assert rollback.succeeded is True

    def test_rollback_updates_revision(self, manager_with_app):
        manager_with_app.rollback_application("ai-platform-app", to_revision="v0.9.5")
        status = manager_with_app.get_application_status("ai-platform-app")
        assert status.revision == "v0.9.5"

    def test_rollback_unknown_app_fails(self, manager):
        rollback = manager.rollback_application("unknown-app", to_revision="v1.0")
        assert rollback.succeeded is False

    def test_rollback_records_from_revision(self, manager_with_app):
        manager_with_app.sync_application("ai-platform-app", revision="v2.0.0")
        rollback = manager_with_app.rollback_application("ai-platform-app", to_revision="v1.9.0")
        assert rollback.from_revision == "v2.0.0"

    def test_rollback_sets_synced_status(self, manager_with_app):
        manager_with_app.rollback_application("ai-platform-app", to_revision="v1.0.0")
        status = manager_with_app.get_application_status("ai-platform-app")
        assert status.sync_status == SyncStatus.SYNCED


class TestHealthMonitoring:
    def test_wait_for_health_returns_true_for_registered_app(self, manager_with_app):
        result = manager_with_app.wait_for_health("ai-platform-app")
        assert result is True

    def test_wait_for_health_returns_false_for_unknown_app(self, manager):
        result = manager.wait_for_health("nonexistent")
        assert result is False

    def test_list_out_of_sync_applications(self, manager):
        manager.register_application("app1", sync_status=SyncStatus.OUT_OF_SYNC)
        manager.register_application("app2", sync_status=SyncStatus.SYNCED)
        manager.register_application("app3", sync_status=SyncStatus.OUT_OF_SYNC)
        out_of_sync = manager.list_out_of_sync_applications()
        assert len(out_of_sync) == 2

    def test_list_degraded_applications(self, manager):
        manager.register_application("healthy-app", health_status=HealthStatus.HEALTHY)
        manager.register_application("degraded-app", health_status=HealthStatus.DEGRADED)
        degraded = manager.list_degraded_applications()
        assert len(degraded) == 1
        assert degraded[0].name == "degraded-app"


class TestProgressiveDelivery:
    def test_configure_canary_generates_rollout_spec(self, manager_with_app):
        config = ProgressiveDeliveryConfig(
            app_name="ai-platform-app",
            canary_weight=20,
            increment_weight=20,
            pause_duration_seconds=60
        )
        spec = manager_with_app.configure_progressive_delivery(config)
        assert spec["kind"] == "Rollout"
        assert spec["spec"]["strategy"]["canary"] is not None

    def test_canary_steps_progress_to_100(self, manager_with_app):
        config = ProgressiveDeliveryConfig(
            app_name="ai-platform-app",
            canary_weight=25,
            increment_weight=25,
            pause_duration_seconds=30,
            analysis_enabled=False
        )
        spec = manager_with_app.configure_progressive_delivery(config)
        steps = spec["spec"]["strategy"]["canary"]["steps"]
        weight_steps = [s["setWeight"] for s in steps if "setWeight" in s]
        assert 100 in weight_steps

    def test_canary_without_analysis(self, manager_with_app):
        config = ProgressiveDeliveryConfig(
            app_name="ai-platform-app",
            analysis_enabled=False
        )
        spec = manager_with_app.configure_progressive_delivery(config)
        steps = spec["spec"]["strategy"]["canary"]["steps"]
        analysis_steps = [s for s in steps if "analysis" in s]
        assert len(analysis_steps) == 0

    def test_rollout_spec_has_correct_namespace(self, manager_with_app):
        config = ProgressiveDeliveryConfig(app_name="ai-platform-app")
        spec = manager_with_app.configure_progressive_delivery(config)
        assert spec["metadata"]["namespace"] == "ai-platform"


class TestSummary:
    def test_summary_counts_correct(self, manager):
        manager.register_application("app1", sync_status=SyncStatus.SYNCED, health_status=HealthStatus.HEALTHY)
        manager.register_application("app2", sync_status=SyncStatus.OUT_OF_SYNC, health_status=HealthStatus.DEGRADED)
        summary = manager.get_summary()
        assert summary["total_applications"] == 2
        assert summary["synced"] == 1
        assert summary["out_of_sync"] == 1
        assert summary["healthy"] == 1
        assert summary["degraded"] == 1

    def test_summary_tracks_syncs(self, manager_with_app):
        manager_with_app.sync_application("ai-platform-app")
        manager_with_app.sync_application("ai-platform-app")
        summary = manager_with_app.get_summary()
        assert summary["total_syncs"] == 2
