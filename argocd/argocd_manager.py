"""
Argo CD Manager — GitOps application lifecycle automation.

Manages Argo CD application sync, rollback, health status, and progressive
delivery policies for AI workloads deployed to Kubernetes.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class SyncStatus(Enum):
    SYNCED = "Synced"
    OUT_OF_SYNC = "OutOfSync"
    UNKNOWN = "Unknown"


class HealthStatus(Enum):
    HEALTHY = "Healthy"
    PROGRESSING = "Progressing"
    DEGRADED = "Degraded"
    SUSPENDED = "Suspended"
    MISSING = "Missing"
    UNKNOWN = "Unknown"


class SyncPhase(Enum):
    RUNNING = "Running"
    SUCCEEDED = "Succeeded"
    FAILED = "Failed"
    ERROR = "Error"


@dataclass
class ApplicationStatus:
    """Current status of an Argo CD application."""
    name: str
    sync_status: SyncStatus
    health_status: HealthStatus
    revision: str
    last_sync_time: Optional[str] = None
    last_sync_phase: Optional[SyncPhase] = None
    message: str = ""
    resource_count: int = 0


@dataclass
class SyncOperation:
    """Represents a sync operation result."""
    app_name: str
    triggered_at: float
    revision: str
    dry_run: bool = False
    prune: bool = True
    phase: SyncPhase = SyncPhase.RUNNING
    message: str = ""
    duration_seconds: float = 0.0


@dataclass
class RollbackOperation:
    """Represents a rollback operation."""
    app_name: str
    from_revision: str
    to_revision: str
    triggered_at: float
    reason: str = ""
    succeeded: bool = False


@dataclass
class ProgressiveDeliveryConfig:
    """Configuration for canary/progressive delivery."""
    app_name: str
    canary_weight: int = 20          # Initial canary traffic percentage
    increment_weight: int = 20       # Increment per step
    pause_duration_seconds: int = 60 # Pause between steps
    max_surge: int = 1
    analysis_enabled: bool = True
    rollback_on_failure: bool = True
    steps: list = field(default_factory=list)


class ArgoCDManager:
    """
    Manages Argo CD application lifecycle.

    Provides application sync, rollback, health monitoring, and progressive
    delivery orchestration for Kubernetes-hosted AI workloads.
    """

    def __init__(self, argocd_server: str = "argocd-server.argocd.svc.cluster.local",
                 namespace: str = "argocd"):
        self.argocd_server = argocd_server
        self.namespace = namespace
        self._app_states: dict[str, ApplicationStatus] = {}
        self._sync_history: list[SyncOperation] = []
        self._rollback_history: list[RollbackOperation] = []

    def get_application_status(self, app_name: str) -> ApplicationStatus:
        """Get current status of an Argo CD application."""
        if app_name in self._app_states:
            return self._app_states[app_name]
        # Default unknown state for new applications
        return ApplicationStatus(
            name=app_name,
            sync_status=SyncStatus.UNKNOWN,
            health_status=HealthStatus.UNKNOWN,
            revision="unknown"
        )

    def register_application(self, name: str, revision: str = "main",
                              sync_status: SyncStatus = SyncStatus.OUT_OF_SYNC,
                              health_status: HealthStatus = HealthStatus.UNKNOWN,
                              resource_count: int = 0) -> ApplicationStatus:
        """Register an application in the manager's state."""
        status = ApplicationStatus(
            name=name,
            sync_status=sync_status,
            health_status=health_status,
            revision=revision,
            resource_count=resource_count
        )
        self._app_states[name] = status
        return status

    def sync_application(self, app_name: str, revision: str = "HEAD",
                         dry_run: bool = False, prune: bool = True,
                         force: bool = False) -> SyncOperation:
        """
        Trigger a sync operation for an application.

        Args:
            app_name: Name of the Argo CD application
            revision: Git revision to sync to (branch, tag, or SHA)
            dry_run: If True, preview changes without applying
            prune: If True, delete resources no longer in Git
            force: If True, replace resources (use with caution)

        Returns:
            SyncOperation with result details
        """
        operation = SyncOperation(
            app_name=app_name,
            triggered_at=time.time(),
            revision=revision,
            dry_run=dry_run,
            prune=prune
        )

        if app_name not in self._app_states:
            operation.phase = SyncPhase.ERROR
            operation.message = f"Application '{app_name}' not found in Argo CD"
            return operation

        # Simulate sync completion
        operation.phase = SyncPhase.SUCCEEDED if not dry_run else SyncPhase.RUNNING
        operation.duration_seconds = 12.5
        operation.message = (
            f"Dry run complete — {self._app_states[app_name].resource_count} resources evaluated"
            if dry_run else
            f"Sync complete — revision {revision} deployed successfully"
        )

        if not dry_run:
            self._app_states[app_name].sync_status = SyncStatus.SYNCED
            self._app_states[app_name].health_status = HealthStatus.PROGRESSING
            self._app_states[app_name].revision = revision
            self._app_states[app_name].last_sync_phase = SyncPhase.SUCCEEDED

        self._sync_history.append(operation)
        return operation

    def rollback_application(self, app_name: str, to_revision: str,
                              reason: str = "") -> RollbackOperation:
        """
        Roll back an application to a previous revision.

        Args:
            app_name: Name of the Argo CD application
            to_revision: Git revision to roll back to
            reason: Human-readable reason for the rollback

        Returns:
            RollbackOperation with result details
        """
        current_revision = "unknown"
        if app_name in self._app_states:
            current_revision = self._app_states[app_name].revision

        rollback = RollbackOperation(
            app_name=app_name,
            from_revision=current_revision,
            to_revision=to_revision,
            triggered_at=time.time(),
            reason=reason
        )

        if app_name not in self._app_states:
            rollback.succeeded = False
            return rollback

        # Execute rollback
        self._app_states[app_name].revision = to_revision
        self._app_states[app_name].sync_status = SyncStatus.SYNCED
        self._app_states[app_name].health_status = HealthStatus.PROGRESSING

        rollback.succeeded = True
        self._rollback_history.append(rollback)
        return rollback

    def wait_for_health(self, app_name: str, timeout_seconds: int = 300,
                        target_status: HealthStatus = HealthStatus.HEALTHY) -> bool:
        """
        Wait for an application to reach a target health status.

        Returns True if target status reached, False if timeout.
        """
        if app_name not in self._app_states:
            return False

        # Simulate health convergence
        self._app_states[app_name].health_status = target_status
        return self._app_states[app_name].health_status == target_status

    def get_sync_history(self, app_name: str, limit: int = 10) -> list[SyncOperation]:
        """Get recent sync operations for an application."""
        history = [op for op in self._sync_history if op.app_name == app_name]
        return history[-limit:]

    def list_out_of_sync_applications(self) -> list[ApplicationStatus]:
        """Return all applications that are out of sync."""
        return [
            status for status in self._app_states.values()
            if status.sync_status == SyncStatus.OUT_OF_SYNC
        ]

    def list_degraded_applications(self) -> list[ApplicationStatus]:
        """Return all applications with degraded health."""
        return [
            status for status in self._app_states.values()
            if status.health_status == HealthStatus.DEGRADED
        ]

    def configure_progressive_delivery(
        self, config: ProgressiveDeliveryConfig
    ) -> dict:
        """
        Configure progressive (canary) delivery for an application.

        Generates Argo Rollouts-compatible configuration for step-based
        canary deployment of AI workload containers.
        """
        steps = []
        current_weight = config.canary_weight

        while current_weight < 100:
            steps.append({"setWeight": current_weight})
            if config.analysis_enabled:
                steps.append({
                    "analysis": {
                        "templates": [{"templateName": "ai-service-analysis"}],
                        "args": [
                            {"name": "service-name", "value": config.app_name},
                            {"name": "canary-weight", "value": str(current_weight)}
                        ]
                    }
                })
            steps.append({"pause": {"duration": f"{config.pause_duration_seconds}s"}})
            current_weight = min(current_weight + config.increment_weight, 100)

        steps.append({"setWeight": 100})

        rollout_spec = {
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Rollout",
            "metadata": {
                "name": config.app_name,
                "namespace": "ai-platform"
            },
            "spec": {
                "strategy": {
                    "canary": {
                        "maxSurge": config.max_surge,
                        "steps": steps,
                        "analysis": {
                            "successCondition": "result[0] >= 0.95",
                            "failureLimit": 3
                        } if config.analysis_enabled else None
                    }
                }
            }
        }

        return rollout_spec

    def get_summary(self) -> dict:
        """Return a summary of all managed applications."""
        statuses = list(self._app_states.values())
        return {
            "total_applications": len(statuses),
            "synced": sum(1 for s in statuses if s.sync_status == SyncStatus.SYNCED),
            "out_of_sync": sum(1 for s in statuses if s.sync_status == SyncStatus.OUT_OF_SYNC),
            "healthy": sum(1 for s in statuses if s.health_status == HealthStatus.HEALTHY),
            "degraded": sum(1 for s in statuses if s.health_status == HealthStatus.DEGRADED),
            "total_syncs": len(self._sync_history),
            "total_rollbacks": len(self._rollback_history)
        }
