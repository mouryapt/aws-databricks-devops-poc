"""
Tests for Incident Response Runbook Engine.
"""

import pytest
import sys
import os
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from incident_response.runbook_engine import (
    RunbookEngine,
    Severity,
    IncidentStatus,
    RunbookCategory,
    Incident,
    Runbook,
    EscalationPolicy,
)


@pytest.fixture
def engine():
    return RunbookEngine()


class TestIncidentCreation:
    def test_create_incident_returns_incident(self, engine):
        incident = engine.create_incident("EKS pod crash loop", Severity.P2)
        assert incident.id is not None
        assert incident.title == "EKS pod crash loop"
        assert incident.severity == Severity.P2

    def test_new_incident_has_triggered_status(self, engine):
        incident = engine.create_incident("Test incident", Severity.P3)
        assert incident.status == IncidentStatus.TRIGGERED

    def test_create_incident_with_runbook_category(self, engine):
        incident = engine.create_incident(
            "Pod failure", Severity.P2, category=RunbookCategory.EKS_POD_FAILURE
        )
        assert incident.runbook is not None
        assert incident.runbook.category == RunbookCategory.EKS_POD_FAILURE

    def test_create_incident_without_category_has_no_runbook(self, engine):
        incident = engine.create_incident("Unknown issue", Severity.P3)
        assert incident.runbook is None

    def test_incident_has_timeline(self, engine):
        incident = engine.create_incident("Test", Severity.P4)
        assert len(incident.timeline) >= 1

    def test_incident_has_created_at_timestamp(self, engine):
        before = time.time()
        incident = engine.create_incident("Test", Severity.P2)
        after = time.time()
        assert before <= incident.created_at <= after

    def test_create_incident_with_assignment(self, engine):
        incident = engine.create_incident("Test", Severity.P1, assigned_to="senior-devops")
        assert incident.assigned_to == "senior-devops"


class TestIncidentAcknowledgement:
    def test_acknowledge_existing_incident(self, engine):
        incident = engine.create_incident("Test", Severity.P2)
        result = engine.acknowledge_incident(incident.id, "devops-oncall")
        assert result is True

    def test_acknowledge_updates_status(self, engine):
        incident = engine.create_incident("Test", Severity.P2)
        engine.acknowledge_incident(incident.id, "devops-oncall")
        updated = engine._incidents[incident.id]
        assert updated.status == IncidentStatus.ACKNOWLEDGED

    def test_acknowledge_sets_acknowledged_at(self, engine):
        incident = engine.create_incident("Test", Severity.P2)
        engine.acknowledge_incident(incident.id, "devops-oncall")
        updated = engine._incidents[incident.id]
        assert updated.acknowledged_at is not None

    def test_acknowledge_nonexistent_incident_returns_false(self, engine):
        result = engine.acknowledge_incident("NONEXISTENT", "devops")
        assert result is False

    def test_time_to_acknowledge_computed(self, engine):
        incident = engine.create_incident("Test", Severity.P2)
        time.sleep(0.01)
        engine.acknowledge_incident(incident.id, "devops")
        updated = engine._incidents[incident.id]
        assert updated.time_to_acknowledge_seconds > 0


class TestIncidentResolution:
    def test_resolve_incident_succeeds(self, engine):
        incident = engine.create_incident("Test", Severity.P2)
        result = engine.resolve_incident(incident.id)
        assert result is True

    def test_resolve_updates_status(self, engine):
        incident = engine.create_incident("Test", Severity.P2)
        engine.resolve_incident(incident.id)
        updated = engine._incidents[incident.id]
        assert updated.status == IncidentStatus.RESOLVED

    def test_resolve_sets_resolved_at(self, engine):
        incident = engine.create_incident("Test", Severity.P2)
        engine.resolve_incident(incident.id)
        updated = engine._incidents[incident.id]
        assert updated.resolved_at is not None

    def test_mttr_computed_after_resolve(self, engine):
        incident = engine.create_incident("Test", Severity.P2)
        time.sleep(0.05)
        engine.resolve_incident(incident.id)
        updated = engine._incidents[incident.id]
        assert updated.mttr_seconds > 0
        assert updated.mttr_minutes > 0

    def test_resolve_nonexistent_returns_false(self, engine):
        result = engine.resolve_incident("NONEXISTENT")
        assert result is False


class TestMTTRStats:
    def test_empty_stats_returns_no_count(self, engine):
        stats = engine.get_mttr_stats()
        assert stats["resolved_count"] == 0

    def test_stats_after_single_resolution(self, engine):
        incident = engine.create_incident("Test", Severity.P2)
        engine.resolve_incident(incident.id)
        stats = engine.get_mttr_stats()
        assert stats["resolved_count"] == 1
        assert stats["avg_mttr_minutes"] is not None

    def test_stats_include_min_max(self, engine):
        for title in ["Inc1", "Inc2", "Inc3"]:
            inc = engine.create_incident(title, Severity.P3)
            time.sleep(0.01)
            engine.resolve_incident(inc.id)

        stats = engine.get_mttr_stats()
        assert stats["min_mttr_minutes"] <= stats["max_mttr_minutes"]

    def test_stats_include_p95(self, engine):
        for i in range(5):
            inc = engine.create_incident(f"Inc{i}", Severity.P2)
            engine.resolve_incident(inc.id)
        stats = engine.get_mttr_stats()
        assert "p95_mttr_minutes" in stats

    def test_stats_by_severity(self, engine):
        inc_p1 = engine.create_incident("P1 incident", Severity.P1)
        inc_p2 = engine.create_incident("P2 incident", Severity.P2)
        engine.resolve_incident(inc_p1.id)
        engine.resolve_incident(inc_p2.id)
        stats = engine.get_mttr_stats()
        assert "by_severity" in stats


class TestRunbookRetrieval:
    def test_get_eks_runbook(self, engine):
        runbook = engine.get_runbook(RunbookCategory.EKS_POD_FAILURE)
        assert runbook is not None
        assert runbook.category == RunbookCategory.EKS_POD_FAILURE

    def test_runbook_has_steps(self, engine):
        runbook = engine.get_runbook(RunbookCategory.EKS_POD_FAILURE)
        assert len(runbook.steps) > 0

    def test_databricks_runbook_exists(self, engine):
        runbook = engine.get_runbook(RunbookCategory.DATABRICKS_CLUSTER_FAILURE)
        assert runbook is not None

    def test_argocd_sync_runbook_exists(self, engine):
        runbook = engine.get_runbook(RunbookCategory.ARGOCD_SYNC_FAILURE)
        assert runbook is not None

    def test_guardduty_runbook_is_soc2_relevant(self, engine):
        runbook = engine.get_runbook(RunbookCategory.GUARDDUTY_FINDING)
        assert runbook.soc2_relevant is True
        assert runbook.iso27001_relevant is True

    def test_guardduty_runbook_is_p1(self, engine):
        runbook = engine.get_runbook(RunbookCategory.GUARDDUTY_FINDING)
        assert runbook.severity == Severity.P1

    def test_rds_failover_runbook_exists(self, engine):
        runbook = engine.get_runbook(RunbookCategory.AWS_RDS_FAILOVER)
        assert runbook is not None


class TestEscalationPolicies:
    def test_default_escalation_policy_exists(self, engine):
        policy = engine.get_escalation_policy("default")
        assert policy is not None

    def test_security_escalation_policy_exists(self, engine):
        policy = engine.get_escalation_policy("security")
        assert policy is not None

    def test_default_policy_has_multiple_levels(self, engine):
        policy = engine.get_escalation_policy("default")
        assert len(policy.levels) >= 2

    def test_security_policy_escalates_faster(self, engine):
        security = engine.get_escalation_policy("security")
        default = engine.get_escalation_policy("default")
        # Security policy should have shorter repeat interval
        assert security.repeat_interval_minutes <= default.repeat_interval_minutes


class TestOpenIncidents:
    def test_open_incidents_excludes_resolved(self, engine):
        inc1 = engine.create_incident("Open", Severity.P2)
        inc2 = engine.create_incident("Resolved", Severity.P3)
        engine.resolve_incident(inc2.id)
        open_incs = engine.get_open_incidents()
        ids = [inc.id for inc in open_incs]
        assert inc1.id in ids
        assert inc2.id not in ids

    def test_multiple_open_incidents(self, engine):
        for i in range(3):
            engine.create_incident(f"Incident {i}", Severity.P3)
        assert len(engine.get_open_incidents()) == 3

    def test_status_update_tracked_in_timeline(self, engine):
        incident = engine.create_incident("Test", Severity.P2)
        engine.update_incident_status(incident.id, IncidentStatus.INVESTIGATING, "Team investigating")
        updated = engine._incidents[incident.id]
        assert any("investigating" in event["event"] for event in updated.timeline)
