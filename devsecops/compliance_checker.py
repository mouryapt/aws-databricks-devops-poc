"""
SOC 2 / ISO 27001 Compliance Checker

Automated compliance checking for AWS infrastructure. Validates Config rule
compliance, GuardDuty finding status, IAM policy health, encryption posture,
and generates audit evidence reports for SOC 2 and ISO 27001 programmes.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

import boto3
from moto import mock_aws


class ComplianceStatus(Enum):
    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


class ComplianceFramework(Enum):
    SOC2 = "SOC2"
    ISO27001 = "ISO27001"
    BOTH = "BOTH"


@dataclass
class ComplianceFinding:
    """A single compliance finding."""
    rule_id: str
    resource_id: str
    resource_type: str
    status: ComplianceStatus
    framework: ComplianceFramework
    description: str
    remediation: str = ""
    severity: str = "MEDIUM"
    detected_at: float = field(default_factory=time.time)


@dataclass
class ComplianceReport:
    """Aggregated compliance report for audit evidence."""
    generated_at: float
    account_id: str
    environment: str
    framework: ComplianceFramework
    total_rules: int
    compliant_rules: int
    non_compliant_rules: int
    findings: list[ComplianceFinding]
    compliance_percentage: float

    def to_dict(self) -> dict:
        return {
            "generated_at": self.generated_at,
            "account_id": self.account_id,
            "environment": self.environment,
            "framework": self.framework.value,
            "summary": {
                "total_rules": self.total_rules,
                "compliant": self.compliant_rules,
                "non_compliant": self.non_compliant_rules,
                "compliance_pct": round(self.compliance_percentage, 1)
            },
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "resource_id": f.resource_id,
                    "status": f.status.value,
                    "severity": f.severity,
                    "description": f.description,
                    "remediation": f.remediation
                }
                for f in self.findings
            ]
        }


class ComplianceChecker:
    """
    AWS compliance checker for SOC 2 and ISO 27001 controls.

    Wraps AWS Config, GuardDuty, IAM, S3, and EC2 APIs to assess
    compliance posture and generate audit-ready evidence reports.
    """

    SOC2_RULES = [
        "s3-bucket-public-access-prohibited",
        "encrypted-volumes",
        "iam-root-access-key-check",
        "cloudtrail-enabled",
        "eks-secrets-encrypted",
        "guardduty-enabled-centralized",
    ]

    ISO27001_RULES = [
        "mfa-enabled-for-iam-console-access",
        "iam-password-policy",
        "access-keys-rotated",
        "cloudtrail-enabled",
        "vpc-flow-logs-enabled",
        "s3-bucket-logging-enabled",
    ]

    def __init__(self, region: str = "eu-west-2", environment: str = "production"):
        self.region = region
        self.environment = environment
        self._findings: list[ComplianceFinding] = []

    def _get_public_access_block_safe(self, s3_client, bucket_name: str):
        """
        Get public access block configuration for a bucket.
        Returns (config_dict, is_missing) — is_missing=True if no config exists.
        """
        try:
            pab = s3_client.get_public_access_block(Bucket=bucket_name)
            return pab["PublicAccessBlockConfiguration"], False
        except Exception as exc:
            # Detect NoSuchPublicAccessBlockConfiguration from error code or message
            err_str = str(exc)
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "") if hasattr(exc, "response") else ""
            if "NoSuchPublicAccessBlock" in err_str or "NoSuchPublicAccessBlock" in code:
                return None, True
            raise

    def check_s3_public_access(self, s3_client) -> list[ComplianceFinding]:
        """Check all S3 buckets for public access configuration."""
        findings = []
        try:
            response = s3_client.list_buckets()
            for bucket in response.get("Buckets", []):
                bucket_name = bucket["Name"]
                config, is_missing = self._get_public_access_block_safe(s3_client, bucket_name)
                if is_missing or config is None:
                    findings.append(ComplianceFinding(
                        rule_id="s3-bucket-public-access-prohibited",
                        resource_id=bucket_name,
                        resource_type="AWS::S3::Bucket",
                        status=ComplianceStatus.NON_COMPLIANT,
                        framework=ComplianceFramework.SOC2,
                        description=f"S3 bucket {bucket_name} has no public access block configuration",
                        remediation="Apply public access block configuration to the bucket",
                        severity="HIGH"
                    ))
                else:
                    is_blocked = all([
                        config.get("BlockPublicAcls", False),
                        config.get("BlockPublicPolicy", False),
                        config.get("IgnorePublicAcls", False),
                        config.get("RestrictPublicBuckets", False),
                    ])
                    findings.append(ComplianceFinding(
                        rule_id="s3-bucket-public-access-prohibited",
                        resource_id=bucket_name,
                        resource_type="AWS::S3::Bucket",
                        status=ComplianceStatus.COMPLIANT if is_blocked else ComplianceStatus.NON_COMPLIANT,
                        framework=ComplianceFramework.SOC2,
                        description=f"S3 bucket {bucket_name} public access {'blocked' if is_blocked else 'NOT blocked'}",
                        remediation="" if is_blocked else "Enable all four public access block settings on the bucket",
                        severity="HIGH" if not is_blocked else "INFO"
                    ))
        except Exception as e:
            findings.append(ComplianceFinding(
                rule_id="s3-bucket-public-access-prohibited",
                resource_id="*",
                resource_type="AWS::S3::Bucket",
                status=ComplianceStatus.INSUFFICIENT_DATA,
                framework=ComplianceFramework.SOC2,
                description=f"Unable to check S3 buckets: {e}",
                remediation="Verify IAM permissions for s3:GetPublicAccessBlock",
                severity="MEDIUM"
            ))
        return findings

    def check_iam_root_no_access_keys(self, iam_client) -> list[ComplianceFinding]:
        """Check that the root account has no active access keys."""
        findings = []
        try:
            summary = iam_client.get_account_summary()
            root_key_count = summary["SummaryMap"].get("AccountAccessKeysPresent", 0)
            findings.append(ComplianceFinding(
                rule_id="iam-root-access-key-check",
                resource_id="root",
                resource_type="AWS::IAM::User",
                status=ComplianceStatus.COMPLIANT if root_key_count == 0 else ComplianceStatus.NON_COMPLIANT,
                framework=ComplianceFramework.SOC2,
                description=f"Root account has {root_key_count} active access key(s)",
                remediation="" if root_key_count == 0 else "Delete root account access keys immediately",
                severity="CRITICAL" if root_key_count > 0 else "INFO"
            ))
        except Exception as e:
            findings.append(ComplianceFinding(
                rule_id="iam-root-access-key-check",
                resource_id="root",
                resource_type="AWS::IAM::User",
                status=ComplianceStatus.INSUFFICIENT_DATA,
                framework=ComplianceFramework.SOC2,
                description=f"Unable to check root access keys: {e}",
                remediation="Verify IAM permissions",
                severity="MEDIUM"
            ))
        return findings

    def check_guardduty_enabled(self, guardduty_client) -> list[ComplianceFinding]:
        """Check that GuardDuty is enabled in the region."""
        findings = []
        try:
            detectors = guardduty_client.list_detectors()
            detector_ids = detectors.get("DetectorIds", [])
            if detector_ids:
                detector = guardduty_client.get_detector(DetectorId=detector_ids[0])
                is_enabled = detector.get("Status") == "ENABLED"
                findings.append(ComplianceFinding(
                    rule_id="guardduty-enabled-centralized",
                    resource_id=detector_ids[0],
                    resource_type="AWS::GuardDuty::Detector",
                    status=ComplianceStatus.COMPLIANT if is_enabled else ComplianceStatus.NON_COMPLIANT,
                    framework=ComplianceFramework.BOTH,
                    description=f"GuardDuty detector is {'ENABLED' if is_enabled else 'DISABLED'}",
                    remediation="" if is_enabled else "Enable GuardDuty detector",
                    severity="HIGH" if not is_enabled else "INFO"
                ))
            else:
                findings.append(ComplianceFinding(
                    rule_id="guardduty-enabled-centralized",
                    resource_id=self.region,
                    resource_type="AWS::GuardDuty::Detector",
                    status=ComplianceStatus.NON_COMPLIANT,
                    framework=ComplianceFramework.BOTH,
                    description="No GuardDuty detector found in region",
                    remediation="Enable GuardDuty in the region",
                    severity="HIGH"
                ))
        except Exception as e:
            findings.append(ComplianceFinding(
                rule_id="guardduty-enabled-centralized",
                resource_id=self.region,
                resource_type="AWS::GuardDuty::Detector",
                status=ComplianceStatus.INSUFFICIENT_DATA,
                framework=ComplianceFramework.BOTH,
                description=f"Unable to check GuardDuty: {e}",
                remediation="Verify IAM permissions for guardduty:ListDetectors",
                severity="MEDIUM"
            ))
        return findings

    def check_iam_mfa_enabled(self, iam_client) -> list[ComplianceFinding]:
        """Check that all IAM console users have MFA enabled."""
        findings = []
        try:
            users = iam_client.list_users()
            for user in users.get("Users", []):
                username = user["UserName"]
                mfa_devices = iam_client.list_mfa_devices(UserName=username)
                has_mfa = len(mfa_devices.get("MFADevices", [])) > 0

                # Only flag users with console access (login profile)
                try:
                    iam_client.get_login_profile(UserName=username)
                    has_console_access = True
                except iam_client.exceptions.NoSuchEntityException:
                    has_console_access = False

                if has_console_access:
                    findings.append(ComplianceFinding(
                        rule_id="mfa-enabled-for-iam-console-access",
                        resource_id=username,
                        resource_type="AWS::IAM::User",
                        status=ComplianceStatus.COMPLIANT if has_mfa else ComplianceStatus.NON_COMPLIANT,
                        framework=ComplianceFramework.ISO27001,
                        description=f"IAM user {username} {'has' if has_mfa else 'does NOT have'} MFA enabled",
                        remediation="" if has_mfa else f"Enable MFA for IAM user {username}",
                        severity="HIGH" if not has_mfa else "INFO"
                    ))
        except Exception as e:
            findings.append(ComplianceFinding(
                rule_id="mfa-enabled-for-iam-console-access",
                resource_id="*",
                resource_type="AWS::IAM::User",
                status=ComplianceStatus.INSUFFICIENT_DATA,
                framework=ComplianceFramework.ISO27001,
                description=f"Unable to check MFA status: {e}",
                remediation="Verify IAM permissions",
                severity="MEDIUM"
            ))
        return findings

    def generate_report(self, findings: list[ComplianceFinding],
                        framework: ComplianceFramework,
                        account_id: str = "123456789012") -> ComplianceReport:
        """Generate a compliance report for audit evidence submission."""
        relevant_findings = [
            f for f in findings
            if f.framework == framework or f.framework == ComplianceFramework.BOTH
        ]

        non_compliant = [f for f in relevant_findings
                         if f.status == ComplianceStatus.NON_COMPLIANT]
        compliant = [f for f in relevant_findings
                     if f.status == ComplianceStatus.COMPLIANT]

        total = len(compliant) + len(non_compliant)
        compliance_pct = (len(compliant) / total * 100) if total > 0 else 0.0

        return ComplianceReport(
            generated_at=time.time(),
            account_id=account_id,
            environment=self.environment,
            framework=framework,
            total_rules=total,
            compliant_rules=len(compliant),
            non_compliant_rules=len(non_compliant),
            findings=relevant_findings,
            compliance_percentage=compliance_pct
        )


class InfrastructureDriftDetector:
    """
    Detects Terraform state drift in AWS infrastructure.

    Compares live AWS resource state against Terraform state files
    to identify undocumented changes (infrastructure stabilisation use case).
    """

    def __init__(self):
        self._drift_findings: list[dict] = []

    def detect_security_group_drift(self, ec2_client, expected_rules: list[dict],
                                    security_group_id: str) -> list[dict]:
        """Detect unauthorised inbound rules added to a security group."""
        drift = []
        try:
            response = ec2_client.describe_security_groups(GroupIds=[security_group_id])
            sg = response["SecurityGroups"][0]

            actual_inbound = sg.get("IpPermissions", [])
            # Build a simple fingerprint for comparison
            actual_ports = {
                (perm.get("FromPort"), perm.get("ToPort"), perm.get("IpProtocol"))
                for perm in actual_inbound
            }
            expected_ports = {
                (rule.get("from_port"), rule.get("to_port"), rule.get("protocol"))
                for rule in expected_rules
            }

            unexpected = actual_ports - expected_ports
            for port_tuple in unexpected:
                drift.append({
                    "resource": security_group_id,
                    "drift_type": "unexpected_inbound_rule",
                    "detail": f"Unexpected inbound rule: port {port_tuple[0]}-{port_tuple[1]} protocol {port_tuple[2]}",
                    "severity": "HIGH",
                    "remediation": "Review and remove or document this security group rule in Terraform"
                })
        except Exception as e:
            drift.append({
                "resource": security_group_id,
                "drift_type": "check_failed",
                "detail": str(e),
                "severity": "MEDIUM",
                "remediation": "Verify IAM permissions"
            })
        return drift

    def detect_s3_encryption_drift(self, s3_client, bucket_name: str,
                                    expected_algorithm: str = "aws:kms") -> dict:
        """Detect if S3 bucket encryption has been changed from Terraform configuration."""
        try:
            enc = s3_client.get_bucket_encryption(Bucket=bucket_name)
            rules = enc["ServerSideEncryptionConfiguration"]["Rules"]
            actual_algorithm = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]

            if actual_algorithm != expected_algorithm:
                return {
                    "resource": bucket_name,
                    "drift_type": "encryption_algorithm_drift",
                    "expected": expected_algorithm,
                    "actual": actual_algorithm,
                    "severity": "HIGH",
                    "remediation": f"Restore bucket encryption to {expected_algorithm} via Terraform apply"
                }
            return {
                "resource": bucket_name,
                "drift_type": "none",
                "detail": "Encryption configuration matches Terraform state"
            }
        except Exception as e:
            return {
                "resource": bucket_name,
                "drift_type": "check_failed",
                "detail": str(e),
                "severity": "MEDIUM"
            }

    def summarise_drift(self, drift_items: list[dict]) -> dict:
        """Summarise drift findings for a stabilisation report."""
        high = [d for d in drift_items if d.get("severity") == "HIGH"]
        medium = [d for d in drift_items if d.get("severity") == "MEDIUM"]
        return {
            "total_drift_items": len(drift_items),
            "high_severity": len(high),
            "medium_severity": len(medium),
            "requires_immediate_action": len(high) > 0,
            "items": drift_items
        }
