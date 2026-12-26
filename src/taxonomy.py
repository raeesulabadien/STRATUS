"""STRATUS 6-Category AWS Security Taxonomy & Rule Mapping.

Maps both Checkov (CKV_AWS_*) and Trivy/AVD (AVD-AWS-*) rule IDs to the
canonical 6 STRATUS security categories used by CodeBERT v2 and the CTI Engine.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional


STRATUS_CATEGORIES: List[str] = [
    "IAM_RISK",
    "PUBLIC_EXPOSURE",
    "NETWORK_RISK",
    "MISSING_ENCRYPTION",
    "LOGGING_MONITORING_RISK",
    "INSTANCE_HARDENING",
]


@dataclass(frozen=True)
class CategoryMeta:
    id: str
    label: str
    short_label: str
    default_severity: str
    base_risk_weight: float
    description: str


CATEGORY_METADATA: Dict[str, CategoryMeta] = {
    "IAM_RISK": CategoryMeta(
        id="IAM_RISK",
        label="IAM & Privilege Escalation Risk",
        short_label="IAM Risk",
        default_severity="CRITICAL",
        base_risk_weight=0.95,
        description="Overly permissive IAM policies, wildcard actions/resources, missing least-privilege boundaries, or insecure role trust policies.",
    ),
    "PUBLIC_EXPOSURE": CategoryMeta(
        id="PUBLIC_EXPOSURE",
        label="Public Data & Service Exposure",
        short_label="Public Exposure",
        default_severity="CRITICAL",
        base_risk_weight=0.92,
        description="Publicly accessible S3 buckets, RDS instances, snapshots, ECR repositories, or missing public access blocks.",
    ),
    "NETWORK_RISK": CategoryMeta(
        id="NETWORK_RISK",
        label="Network Perimeter & Ingress Risk",
        short_label="Network Risk",
        default_severity="HIGH",
        base_risk_weight=0.85,
        description="Unrestricted security group ingress/egress (0.0.0.0/0 or ::/0), exposed management ports, missing WAF/TLS, or default VPC usage.",
    ),
    "MISSING_ENCRYPTION": CategoryMeta(
        id="MISSING_ENCRYPTION",
        label="Missing Encryption at Rest / In Transit",
        short_label="Encryption",
        default_severity="HIGH",
        base_risk_weight=0.80,
        description="Unencrypted storage volumes (EBS, S3, RDS, EFS, SQS, SNS, KMS key rotation disabled) or unencrypted transport protocols.",
    ),
    "LOGGING_MONITORING_RISK": CategoryMeta(
        id="LOGGING_MONITORING_RISK",
        label="Logging, Auditing & Monitoring Gaps",
        short_label="Logging & Audit",
        default_severity="MEDIUM",
        base_risk_weight=0.62,
        description="Disabled VPC Flow Logs, CloudTrail, S3 access logging, RDS audit exports, or missing versioning/monitoring controls.",
    ),
    "INSTANCE_HARDENING": CategoryMeta(
        id="INSTANCE_HARDENING",
        label="Compute & Instance Hardening",
        short_label="Hardening",
        default_severity="MEDIUM",
        base_risk_weight=0.68,
        description="Missing IMDSv2 enforcement, unhardened EC2/ECS/Lambda/EKS runtime configurations, or unrestricted metadata/user-data settings.",
    ),
}


# Explicit Checkov AWS rule ID -> STRATUS category mapping (covering top real-world AWS Terraform checks)
CHECKOV_RULE_TO_CATEGORY: Dict[str, str] = {
    # IAM_RISK
    "CKV_AWS_40": "IAM_RISK",   # IAM policies attached directly to users
    "CKV_AWS_49": "IAM_RISK",   # IAM policy allows full administrative privileges
    "CKV_AWS_60": "IAM_RISK",   # IAM role allows all principals to assume
    "CKV_AWS_61": "IAM_RISK",   # IAM role allows all services/principals
    "CKV_AWS_62": "IAM_RISK",   # IAM policies should not allow full '*' administrative privileges
    "CKV_AWS_63": "IAM_RISK",   # IAM policy allows actions without constraints
    "CKV_AWS_107": "IAM_RISK",  # IAM policies do not allow credentials exposure
    "CKV_AWS_108": "IAM_RISK",  # IAM policies do not allow data exfiltration
    "CKV_AWS_109": "IAM_RISK",  # IAM policies do not allow permissions management without constraints
    "CKV_AWS_110": "IAM_RISK",  # IAM policies do not allow privilege escalation
    "CKV_AWS_111": "IAM_RISK",  # IAM policies do not allow write access without constraints
    "CKV_AWS_273": "IAM_RISK",  # SSO / IAM user creation
    "CKV_AWS_274": "IAM_RISK",  # Disallow AdministratorAccess policy
    "CKV_AWS_286": "IAM_RISK",  # IAM policy privilege escalation
    "CKV_AWS_287": "IAM_RISK",  # IAM policy credentials exposure
    "CKV_AWS_288": "IAM_RISK",  # IAM policy data exfiltration
    "CKV_AWS_289": "IAM_RISK",  # IAM policy permissions management
    "CKV_AWS_290": "IAM_RISK",  # IAM policy write access without constraints
    "CKV_AWS_355": "IAM_RISK",  # No IAM policy documents use '*' as statement resource
    "CKV_AWS_356": "IAM_RISK",  # No IAM policy documents use '*' as statement resource
    "CKV2_AWS_40": "IAM_RISK",  # IAM policy attached to group/role
    "CKV2_AWS_56": "IAM_RISK",  # IAM policy least privilege

    # PUBLIC_EXPOSURE
    "CKV_AWS_17": "PUBLIC_EXPOSURE",  # RDS instance publicly accessible
    "CKV_AWS_20": "PUBLIC_EXPOSURE",  # S3 Bucket has an ACL defined which allows public READ access
    "CKV_AWS_53": "PUBLIC_EXPOSURE",  # S3 bucket has block_public_acls enabled
    "CKV_AWS_54": "PUBLIC_EXPOSURE",  # S3 bucket has block_public_policy enabled
    "CKV_AWS_55": "PUBLIC_EXPOSURE",  # S3 bucket has ignore_public_acls enabled
    "CKV_AWS_56": "PUBLIC_EXPOSURE",  # S3 bucket has restrict_public_buckets enabled
    "CKV_AWS_57": "PUBLIC_EXPOSURE",  # S3 Bucket has an ACL defined which allows public WRITE access
    "CKV_AWS_70": "PUBLIC_EXPOSURE",  # S3 bucket policy allows public access
    "CKV_AWS_88": "PUBLIC_EXPOSURE",  # EC2 instance should not have public IP
    "CKV_AWS_102": "PUBLIC_EXPOSURE", # Redshift cluster not publicly accessible
    "CKV_AWS_139": "PUBLIC_EXPOSURE", # DMS replication instance not publicly accessible
    "CKV_AWS_212": "PUBLIC_EXPOSURE", # OpenSearch/ES domain public access
    "CKV2_AWS_6": "PUBLIC_EXPOSURE",  # S3 bucket has a Public Access block
    "CKV2_AWS_38": "PUBLIC_EXPOSURE", # S3 bucket public access block
    "CKV2_AWS_61": "PUBLIC_EXPOSURE", # S3 lifecycle / public exposure

    # NETWORK_RISK
    "CKV_AWS_23": "NETWORK_RISK",  # Security group rule description
    "CKV_AWS_24": "NETWORK_RISK",  # No security groups allow ingress from 0.0.0.0:0 to port 22
    "CKV_AWS_25": "NETWORK_RISK",  # No security groups allow ingress from 0.0.0.0:0 to port 3389
    "CKV_AWS_260": "NETWORK_RISK", # No security groups allow ingress from 0.0.0.0:0 to port 80
    "CKV_AWS_277": "NETWORK_RISK", # Security group ingress unrestricted
    "CKV_AWS_382": "NETWORK_RISK", # No security groups allow egress from 0.0.0.0:0 to any port
    "CKV_AWS_2": "NETWORK_RISK",   # ALB protocol is HTTPS
    "CKV_AWS_103": "NETWORK_RISK", # ALB uses at least TLS 1.2
    "CKV_AWS_131": "NETWORK_RISK", # ALB drops HTTP headers
    "CKV_AWS_150": "NETWORK_RISK", # Load balancer deletion protection
    "CKV_AWS_378": "NETWORK_RISK", # ALB target group uses HTTPS
    "CKV_AWS_39": "NETWORK_RISK",  # EKS public access disabled
    "CKV_AWS_38": "NETWORK_RISK",  # EKS public access CIDRs restricted
    "CKV2_AWS_5": "NETWORK_RISK",  # Security group attached to EC2/ENI
    "CKV2_AWS_12": "NETWORK_RISK", # Default security group restricts all traffic
    "CKV2_AWS_20": "NETWORK_RISK", # ALB redirects HTTP to HTTPS
    "CKV2_AWS_28": "NETWORK_RISK", # ALB protected by WAF

    # MISSING_ENCRYPTION
    "CKV_AWS_3": "MISSING_ENCRYPTION",   # All data stored in EBS is securely encrypted
    "CKV_AWS_7": "MISSING_ENCRYPTION",   # Rotation for customer created CMKs is enabled
    "CKV_AWS_8": "MISSING_ENCRYPTION",   # All data stored in Launch configuration EBS is encrypted
    "CKV_AWS_16": "MISSING_ENCRYPTION",  # All data stored in RDS is securely encrypted at rest
    "CKV_AWS_19": "MISSING_ENCRYPTION",  # All data stored in S3 bucket is securely encrypted at rest
    "CKV_AWS_26": "MISSING_ENCRYPTION",  # All data stored in SNS topic is encrypted
    "CKV_AWS_27": "MISSING_ENCRYPTION",  # All data stored in SQS queue is encrypted
    "CKV_AWS_28": "MISSING_ENCRYPTION",  # DynamoDB point-in-time recovery / encryption
    "CKV_AWS_33": "MISSING_ENCRYPTION",  # KMS key policy
    "CKV_AWS_35": "MISSING_ENCRYPTION",  # CloudTrail logs encrypted at rest using KMS CMKs
    "CKV_AWS_42": "MISSING_ENCRYPTION",  # EFS encrypted
    "CKV_AWS_58": "MISSING_ENCRYPTION",  # EKS secrets encryption
    "CKV_AWS_64": "MISSING_ENCRYPTION",  # Redshift encrypted
    "CKV_AWS_96": "MISSING_ENCRYPTION",  # RDS storage encrypted
    "CKV_AWS_119": "MISSING_ENCRYPTION", # DynamoDB encrypted with KMS
    "CKV_AWS_136": "MISSING_ENCRYPTION", # ECR repository encrypted with KMS
    "CKV_AWS_145": "MISSING_ENCRYPTION", # S3 buckets encrypted with KMS by default
    "CKV_AWS_158": "MISSING_ENCRYPTION", # CloudWatch Log Group encrypted by KMS
    "CKV_AWS_173": "MISSING_ENCRYPTION", # Lambda env vars encrypted
    "CKV_AWS_184": "MISSING_ENCRYPTION", # EBS encrypted with KMS CMK
    "CKV_AWS_189": "MISSING_ENCRYPTION", # EBS default encryption
    "CKV_AWS_227": "MISSING_ENCRYPTION", # KMS key policy
    "CKV2_AWS_62": "MISSING_ENCRYPTION", # S3 event notifications / KMS
    "CKV2_AWS_64": "MISSING_ENCRYPTION", # KMS key policy defined

    # LOGGING_MONITORING_RISK
    "CKV_AWS_18": "LOGGING_MONITORING_RISK",  # S3 bucket has access logging enabled
    "CKV_AWS_21": "LOGGING_MONITORING_RISK",  # S3 bucket has versioning enabled
    "CKV_AWS_36": "LOGGING_MONITORING_RISK",  # CloudTrail log file validation enabled
    "CKV_AWS_37": "LOGGING_MONITORING_RISK",  # EKS control plane logging enabled
    "CKV_AWS_66": "LOGGING_MONITORING_RISK",  # CloudWatch log group retention
    "CKV_AWS_67": "LOGGING_MONITORING_RISK",  # CloudTrail multi-region enabled
    "CKV_AWS_76": "LOGGING_MONITORING_RISK",  # API Gateway access logging
    "CKV_AWS_91": "LOGGING_MONITORING_RISK",  # ELB/ALB access logging enabled
    "CKV_AWS_118": "LOGGING_MONITORING_RISK", # RDS enhanced monitoring enabled
    "CKV_AWS_129": "LOGGING_MONITORING_RISK", # RDS logging enabled
    "CKV_AWS_144": "LOGGING_MONITORING_RISK", # S3 cross-region replication
    "CKV_AWS_157": "LOGGING_MONITORING_RISK", # RDS Multi-AZ
    "CKV_AWS_161": "LOGGING_MONITORING_RISK", # RDS IAM auth / auditing
    "CKV_AWS_252": "LOGGING_MONITORING_RISK", # CloudTrail SNS topic
    "CKV_AWS_338": "LOGGING_MONITORING_RISK", # CloudWatch log retention >= 1 year
    "CKV2_AWS_11": "LOGGING_MONITORING_RISK", # VPC Flow Logging enabled in all VPCs
    "CKV2_AWS_12_LOG": "LOGGING_MONITORING_RISK",
    "CKV2_AWS_65": "LOGGING_MONITORING_RISK", # S3 ACLs / logging

    # INSTANCE_HARDENING
    "CKV_AWS_79": "INSTANCE_HARDENING",  # Instance Metadata Service Version 2 (IMDSv2) required
    "CKV_AWS_8": "MISSING_ENCRYPTION",   # EBS encryption on launch config
    "CKV_AWS_126": "INSTANCE_HARDENING", # EC2 detailed monitoring enabled
    "CKV_AWS_135": "INSTANCE_HARDENING", # EC2 instance is EBS optimized
    "CKV_AWS_46": "INSTANCE_HARDENING",  # No hardcoded AWS secrets in EC2 user data
    "CKV_AWS_45": "INSTANCE_HARDENING",  # No hardcoded AWS secrets in Lambda env
    "CKV_AWS_115": "INSTANCE_HARDENING", # Lambda function-level concurrent execution limit
    "CKV_AWS_116": "INSTANCE_HARDENING", # Lambda DLQ configured
    "CKV_AWS_117": "INSTANCE_HARDENING", # Lambda inside VPC
    "CKV_AWS_50": "INSTANCE_HARDENING",  # X-Ray tracing enabled for Lambda
    "CKV_AWS_272": "INSTANCE_HARDENING", # Lambda code-signing validation
    "CKV_AWS_51": "INSTANCE_HARDENING",  # ECR image scanning on push
    "CKV_AWS_163": "INSTANCE_HARDENING", # ECR image tag immutability
    "CKV_AWS_226": "INSTANCE_HARDENING", # RDS auto minor version upgrade
    "CKV_AWS_293": "INSTANCE_HARDENING", # RDS deletion protection
    "CKV_AWS_353": "INSTANCE_HARDENING", # RDS performance insights
    "CKV_AWS_354": "INSTANCE_HARDENING", # RDS performance insights encrypted
    "CKV2_AWS_41": "INSTANCE_HARDENING", # IAM role attached to EC2 instance
}


def map_checkov_to_category(check_id: str, check_name: str = "", resource: str = "") -> str:
    """Map a Checkov rule ID (with semantic keyword fallback) to one of the 6 STRATUS categories."""
    cid = (check_id or "").strip().upper()
    if cid in CHECKOV_RULE_TO_CATEGORY:
        return CHECKOV_RULE_TO_CATEGORY[cid]

    text = f"{check_name} {resource}".lower()
    if any(k in text for k in ("iam", "policy", "privilege", "role", "wildcard", "admin", "assume", "credential", "principal")):
        return "IAM_RISK"
    if any(k in text for k in ("public", "acl", "block_public", "publicly accessible", "public ip", "anonymous")):
        return "PUBLIC_EXPOSURE"
    if any(k in text for k in ("encrypt", "kms", "cmk", "ssl", "tls", "https", "cipher", "rotation")):
        return "MISSING_ENCRYPTION"
    if any(k in text for k in ("security group", "ingress", "egress", "0.0.0.0", "port 22", "port 3389", "firewall", "waf", "cidr", "vpc endpoint", "network")):
        return "NETWORK_RISK"
    if any(k in text for k in ("log", "trail", "monitor", "flow log", "audit", "versioning", "retention", "replication", "metric", "alarm", "backup")):
        return "LOGGING_MONITORING_RISK"
    return "INSTANCE_HARDENING"


SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


def normalize_severity(raw: Optional[str], category: str) -> str:
    """Normalize Checkov or fallback severity into CRITICAL / HIGH / MEDIUM / LOW."""
    if raw:
        val = str(raw).strip().upper()
        if val in SEVERITY_ORDER:
            return val
    meta = CATEGORY_METADATA.get(category)
    return meta.default_severity if meta else "MEDIUM"
