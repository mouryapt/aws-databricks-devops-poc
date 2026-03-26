"""
Incident Response Runbook Engine

Manages on-call runbooks, escalation policies, PagerDuty-compatible alerting,
and MTTR tracking for AWS platform and Kubernetes incidents.

Implements the operational process maturity required for an AI-product platform
with SOC 2 compliance obligations.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class Severity(Enum):
    P1 = "P1"   # Critical — production down
    P2 = "P2"   # Major — significant degradation
    P3 = "P3"   # Minor — partial impact
    P4 = "P4"   # Low — informational


class IncidentStatus(Enum):
    TRIGGERED = "triggered"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    MITIGATING = "mitigating"
    RESOLVED = "resolved"
    POST_MORTEM_PENDING = "post_mortem_pending"
    CLOSED = "closed"


class RunbookCategory(Enum):
    EKS_POD_FAILURE = "eks_pod_failure"
    AWS_RDS_FAILOVER = "aws_rds_failover"
    DATABRICKS_CLUSTER_FAILURE = "databricks_cluster_failure"
    ARGOCD_SYNC_FAILURE = "argocd_sync_failure"
    GUARDDUTY_FINDING = "guardduty_finding"
    HIGH_CPU_MEMORY = "high_cpu_memory"
    CERTIFICATE_EXPIRY = "certificate_expiry"
    S3_ACCESS_DENIED = "s3_access_denied"


@dataclass
class RunbookStep:
    """A single step in an incident runbook."""
    order: int
    description: str
    command: Optional[str] = None
    expected_output: Optional[str] = None
    escalate_if_failed: bool = False
    timeout_minutes: int = 5


@dataclass
class Runbook:
    """A complete incident response runbook."""
    category: RunbookCategory
    title: str
    severity: Severity
    description: str
    steps: list[RunbookStep] = field(default_factory=list)
    escalation_policy: str = "default"
    expected_mttr_minutes: int = 30
    soc2_relevant: bool = False
    iso27001_relevant: bool = False


@dataclass
class Incident:
    """An active or historical incident."""
    id: str
    title: str
    severity: Severity
    status: IncidentStatus
    created_at: float
    runbook: Optional[Runbook] = None
    acknowledged_at: Optional[float] = None
    resolved_at: Optional[float] = None
    assigned_to: Optional[str] = None
    timeline: list[dict] = field(default_factory=list)
    post_mortem_url: Optional[str] = None

    @property
    def time_to_acknowledge_seconds(self) -> Optional[float]:
        if self.acknowledged_at:
            return self.acknowledged_at - self.created_at
        return None

    @property
    def mttr_seconds(self) -> Optional[float]:
        if self.resolved_at:
            return self.resolved_at - self.created_at
        return None

    @property
    def mttr_minutes(self) -> Optional[float]:
        mttr = self.mttr_seconds
        return mttr / 60 if mttr is not None else None


@dataclass
class EscalationPolicy:
    """On-call escalation policy."""
    name: str
    levels: list[dict]
    repeat_enabled: bool = True
    repeat_interval_minutes: int = 30


class RunbookEngine:
    """
    Incident response runbook engine.

    Manages the full incident lifecycle: creation, runbook selection,
    escalation, resolution, and MTTR tracking for SOC 2 audit evidence.
    """

    def __init__(self):
        self._incidents: dict[str, Incident] = {}
        self._runbooks: dict[RunbookCategory, Runbook] = {}
        self._escalation_policies: dict[str, EscalationPolicy] = {}
        self._initialize_runbooks()
        self._initialize_escalation_policies()

    def _initialize_runbooks(self):
        """Pre-load standard runbooks for common platform incidents."""

        self._runbooks[RunbookCategory.EKS_POD_FAILURE] = Runbook(
            category=RunbookCategory.EKS_POD_FAILURE,
            title="EKS Pod Failure Recovery",
            severity=Severity.P2,
            description="Pod crash loop, OOMKilled, or failed scheduling on EKS cluster",
            steps=[
                RunbookStep(1, "Check pod status", "kubectl get pods -n ai-platform -o wide", "Identify failing pods"),
                RunbookStep(2, "Review pod logs", "kubectl logs <pod-name> --previous -n ai-platform", "Identify error"),
                RunbookStep(3, "Check node resources", "kubectl describe node <node-name>", "Verify CPU/memory"),
                RunbookStep(4, "Check events", "kubectl get events -n ai-platform --sort-by='.lastTimestamp'", "Find root cause"),
                RunbookStep(5, "Scale node group if resource exhaustion", "aws eks update-nodegroup-config ...", "Node group scaled", escalate_if_failed=True),
                RunbookStep(6, "Restart deployment if code issue", "kubectl rollout restart deployment/<name> -n ai-platform", "Deployment restarted"),
                RunbookStep(7, "Trigger Argo CD sync if config drift", "argocd app sync ai-platform-app", "Sync complete"),
            ],
            expected_mttr_minutes=25,
            soc2_relevant=True
        )

        self._runbooks[RunbookCategory.DATABRICKS_CLUSTER_FAILURE] = Runbook(
            category=RunbookCategory.DATABRICKS_CLUSTER_FAILURE,
            title="Databricks Cluster Failure",
            severity=Severity.P2,
            description="Databricks cluster failed to start, terminated unexpectedly, or ML pipeline halted",
            steps=[
                RunbookStep(1, "Check cluster state via Databricks API", "curl -H 'Authorization: Bearer $TOKEN' $DB_HOST/api/2.0/clusters/get?cluster_id=<id>", "Cluster state"),
                RunbookStep(2, "Review cluster event log for error", None, "Identify termination reason"),
                RunbookStep(3, "Verify Delta Lake S3 bucket accessibility", "aws s3 ls s3://delta-lake-prod/", "Bucket accessible"),
                RunbookStep(4, "Check IAM instance profile permissions", "aws iam simulate-principal-policy ...", "Permissions valid"),
                RunbookStep(5, "Restart cluster via API", "curl -X POST $DB_HOST/api/2.0/clusters/start -d '{\"cluster_id\": \"<id>\"}'", "Cluster starting"),
                RunbookStep(6, "Monitor cluster state until RUNNING", None, "Cluster RUNNING", escalate_if_failed=True),
                RunbookStep(7, "Resume paused ML pipelines", None, "Pipelines resumed"),
            ],
            expected_mttr_minutes=20,
            soc2_relevant=True
        )

        self._runbooks[RunbookCategory.ARGOCD_SYNC_FAILURE] = Runbook(
            category=RunbookCategory.ARGOCD_SYNC_FAILURE,
            title="Argo CD Sync Failure",
            severity=Severity.P2,
            description="Argo CD application sync failed — deployment blocked",
            steps=[
                RunbookStep(1, "Check application sync status", "argocd app get ai-platform-app", "Review sync error"),
                RunbookStep(2, "Review sync operation logs", "argocd app logs ai-platform-app", "Identify root cause"),
                RunbookStep(3, "Validate Kubernetes manifests", "kubectl apply --dry-run=server -f k8s/", "No validation errors"),
                RunbookStep(4, "Check resource quotas in namespace", "kubectl describe resourcequota -n ai-platform", "Quota not exceeded"),
                RunbookStep(5, "Force refresh application state", "argocd app get ai-platform-app --refresh", "State refreshed"),
                RunbookStep(6, "Re-trigger sync manually", "argocd app sync ai-platform-app --prune", "Sync triggered"),
                RunbookStep(7, "If persistent failure, rollback to last known good", "argocd app rollback ai-platform-app", "Rollback complete", escalate_if_failed=True),
            ],
            expected_mttr_minutes=15,
            soc2_relevant=False
        )

        self._runbooks[RunbookCategory.GUARDDUTY_FINDING] = Runbook(
            category=RunbookCategory.GUARDDUTY_FINDING,
            title="GuardDuty Security Finding Response",
            severity=Severity.P1,
            description="GuardDuty detected a security threat requiring immediate investigation",
            steps=[
                RunbookStep(1, "Review finding details in GuardDuty console", None, "Finding type and affected resources identified"),
                RunbookStep(2, "Isolate affected EC2/EKS node if compromised", "aws ec2 modify-instance-attribute --no-source-dest-check ...", "Node isolated"),
                RunbookStep(3, "Revoke suspicious IAM credentials immediately", "aws iam update-access-key --status Inactive ...", "Credentials revoked"),
                RunbookStep(4, "Review CloudTrail logs for unauthorized API calls", "aws cloudtrail lookup-events ...", "API call history reviewed"),
                RunbookStep(5, "Check S3 access logs for data exfiltration indicators", None, "No data exfiltration confirmed"),
                RunbookStep(6, "Notify security team and document finding", None, "Team notified", escalate_if_failed=True),
                RunbookStep(7, "Create ISO 27001 incident record", None, "Record created"),
                RunbookStep(8, "Run post-incident remediation and update Config rules", None, "Controls hardened"),
            ],
            expected_mttr_minutes=60,
            soc2_relevant=True,
            iso27001_relevant=True
        )

        self._runbooks[RunbookCategory.AWS_RDS_FAILOVER] = Runbook(
            category=RunbookCategory.AWS_RDS_FAILOVER,
            title="AWS RDS Failover Response",
            severity=Severity.P1,
            description="RDS primary instance failure — automatic or manual failover required",
            steps=[
                RunbookStep(1, "Check RDS instance status", "aws rds describe-db-instances", "Instance state"),
                RunbookStep(2, "Verify Multi-AZ failover in progress", None, "Failover status confirmed"),
                RunbookStep(3, "Monitor DNS propagation for endpoint", "nslookup <db-endpoint>", "Endpoint resolves to standby"),
                RunbookStep(4, "Verify application connectivity after failover", None, "App reconnected"),
                RunbookStep(5, "Check for transaction loss or data integrity issues", None, "Data integrity confirmed"),
                RunbookStep(6, "Review and restore any failed background jobs", None, "Jobs resumed"),
            ],
            expected_mttr_minutes=15,
            soc2_relevant=True
        )

    def _initialize_escalation_policies(self):
        """Initialize on-call escalation policies."""
        self._escalation_policies["default"] = EscalationPolicy(
            name="default",
            levels=[
                {"level": 1, "target": "on-call-engineer", "delay_minutes": 0},
                {"level": 2, "target": "senior-devops-engineer", "delay_minutes": 15},
                {"level": 3, "target": "engineering-manager", "delay_minutes": 30},
            ]
        )

        self._escalation_policies["security"] = EscalationPolicy(
            name="security",
            levels=[
                {"level": 1, "target": "security-lead", "delay_minutes": 0},
                {"level": 2, "target": "cto", "delay_minutes": 10},
            ],
            repeat_interval_minutes=10
        )

    def create_incident(self, title: str, severity: Severity,
                        category: Optional[RunbookCategory] = None,
                        assigned_to: Optional[str] = None) -> Incident:
        """Create a new incident and auto-assign runbook if available."""
        incident_id = str(uuid.uuid4())[:8].upper()
        runbook = self._runbooks.get(category) if category else None

        incident = Incident(
            id=incident_id,
            title=title,
            severity=severity,
            status=IncidentStatus.TRIGGERED,
            created_at=time.time(),
            runbook=runbook,
            assigned_to=assigned_to,
            timeline=[{
                "time": time.time(),
                "event": "incident_created",
                "detail": f"Incident {incident_id} created — severity {severity.value}"
            }]
        )

        self._incidents[incident_id] = incident
        return incident

    def acknowledge_incident(self, incident_id: str, acknowledger: str) -> bool:
        """Acknowledge an incident, starting the MTTR clock."""
        if incident_id not in self._incidents:
            return False

        incident = self._incidents[incident_id]
        incident.status = IncidentStatus.ACKNOWLEDGED
        incident.acknowledged_at = time.time()
        incident.assigned_to = acknowledger
        incident.timeline.append({
            "time": time.time(),
            "event": "acknowledged",
            "detail": f"Acknowledged by {acknowledger}"
        })
        return True

    def update_incident_status(self, incident_id: str,
                                status: IncidentStatus,
                                note: str = "") -> bool:
        """Update incident status with an optional timeline note."""
        if incident_id not in self._incidents:
            return False

        incident = self._incidents[incident_id]
        incident.status = status
        incident.timeline.append({
            "time": time.time(),
            "event": status.value,
            "detail": note or f"Status updated to {status.value}"
        })
        return True

    def resolve_incident(self, incident_id: str, resolution_summary: str = "") -> bool:
        """Mark an incident as resolved and record MTTR."""
        if incident_id not in self._incidents:
            return False

        incident = self._incidents[incident_id]
        incident.status = IncidentStatus.RESOLVED
        incident.resolved_at = time.time()
        incident.timeline.append({
            "time": time.time(),
            "event": "resolved",
            "detail": resolution_summary or "Incident resolved"
        })
        return True

    def get_mttr_stats(self) -> dict:
        """
        Calculate MTTR statistics across all resolved incidents.
        Used for SOC 2 audit evidence and operational reporting.
        """
        resolved = [inc for inc in self._incidents.values()
                    if inc.status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED)
                    and inc.mttr_minutes is not None]

        if not resolved:
            return {"resolved_count": 0, "avg_mttr_minutes": None,
                    "min_mttr_minutes": None, "max_mttr_minutes": None,
                    "p95_mttr_minutes": None}

        mttrs = sorted([inc.mttr_minutes for inc in resolved])
        avg = sum(mttrs) / len(mttrs)
        p95_idx = int(len(mttrs) * 0.95)

        by_severity = {}
        for sev in Severity:
            sev_mttrs = [inc.mttr_minutes for inc in resolved if inc.severity == sev]
            if sev_mttrs:
                by_severity[sev.value] = {
                    "count": len(sev_mttrs),
                    "avg_minutes": sum(sev_mttrs) / len(sev_mttrs)
                }

        return {
            "resolved_count": len(resolved),
            "avg_mttr_minutes": round(avg, 1),
            "min_mttr_minutes": round(mttrs[0], 1),
            "max_mttr_minutes": round(mttrs[-1], 1),
            "p95_mttr_minutes": round(mttrs[min(p95_idx, len(mttrs) - 1)], 1),
            "by_severity": by_severity
        }

    def get_open_incidents(self) -> list[Incident]:
        """Return all currently open incidents."""
        closed_statuses = {IncidentStatus.RESOLVED, IncidentStatus.CLOSED}
        return [inc for inc in self._incidents.values()
                if inc.status not in closed_statuses]

    def get_runbook(self, category: RunbookCategory) -> Optional[Runbook]:
        """Retrieve a runbook by category."""
        return self._runbooks.get(category)

    def get_escalation_policy(self, name: str) -> Optional[EscalationPolicy]:
        """Retrieve an escalation policy by name."""
        return self._escalation_policies.get(name)
