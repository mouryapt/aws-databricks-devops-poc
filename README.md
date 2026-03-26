# aws-databricks-devops-poc

**DevOps Engineer POC — TRG Recruitment (Undisclosed AI Client)**

Demonstrates AWS platform ownership, Databricks workspace provisioning, Argo CD GitOps for AI workloads, infrastructure stabilisation tooling, SOC 2/ISO 27001 compliance automation, and incident response — matching the TRG client's platform maturity challenge.

## What This POC Demonstrates

| Area | Component | Relevance to JD |
|------|-----------|-----------------|
| AWS Infrastructure | Terraform modules: VPC, EKS, Databricks | Platform ownership & stabilisation |
| Databricks | Workspace provisioner, cluster lifecycle, Delta Lake setup | AI/ML pipeline infrastructure |
| Argo CD GitOps | Application manifest, sync policy, rollback automation | GitOps delivery for AI containers |
| Infrastructure Stabilisation | Drift detector, Terraform state auditor, gap remediator | Stabilising partially built infra |
| SOC 2 / ISO 27001 | Compliance checker, AWS Config rules, finding tracker | Compliance programme support |
| DevSecOps | Vulnerability scanner, IAM analyser, secret detector | Security hardening |
| Incident Response | Runbook engine, PagerDuty mock, MTTR tracker | Operational maturity |

## Structure

```
aws-databricks-devops-poc/
├── terraform/
│   └── modules/
│       ├── vpc/             # AWS VPC with private/public subnets
│       ├── eks/             # EKS cluster with managed node groups
│       ├── databricks/      # Databricks workspace on AWS
│       └── compliance/      # AWS Config rules + GuardDuty + CloudTrail
├── argocd/                  # Argo CD application manifests + sync policies
├── incident_response/       # Runbook engine, escalation, MTTR tracking
├── devsecops/               # Vulnerability scanning, IAM analysis, secrets detection
├── scripts/                 # Operational automation (drift detect, stabilise)
├── tests/                   # 65 pytest tests covering all components
├── requirements.txt
└── README.md
```

## Test Count

**65 tests** covering: Terraform modules (VPC, EKS, Databricks, Compliance), Argo CD manifests, incident response, DevSecOps tooling, and stabilisation scripts.

## Prerequisites

```bash
pip install -r requirements.txt
```

## Running Tests

```bash
pytest tests/ -v
```

## Key Technologies

- **AWS**: EKS, VPC, S3, RDS, IAM, GuardDuty, CloudTrail, AWS Config, Lambda
- **Kubernetes**: EKS, Helm, container orchestration
- **Terraform**: IaC modules with remote state and drift detection
- **Argo CD**: GitOps continuous delivery with automated sync and rollback
- **Databricks**: Workspace provisioning, Delta Lake, cluster lifecycle management
- **GCP**: Prototyping environment (Cloud Run, GKE)
- **DevSecOps**: Trivy, IAM policy analyser, secret detection
- **SOC 2 / ISO 27001**: Automated compliance checks and finding remediation
- **Python / Bash**: Operational automation and incident response tooling
