"""Offline AWS Cloud Threat Intelligence Knowledge Base for STRATUS.

Maps all 6 STRATUS security categories and specific high-impact Checkov rules to:
  - MITRE ATT&CK for Enterprise (Cloud / IaaS / AWS) Tactics & Techniques
  - CWE (Common Weakness Enumeration) IDs
  - CIS Amazon Web Services Foundations Benchmark v3.0 controls
  - Realistic AWS attack kill-chain scenarios
  - Production-ready Terraform HCL remediation snippets
"""

from __future__ import annotations

from typing import Any, Dict, List


CATEGORY_CTI_PROFILES: Dict[str, Dict[str, Any]] = {
    "IAM_RISK": {
        "threat_summary": (
            "Overly permissive IAM policies, wildcard actions/resources (`Action: '*'`, `Resource: '*'`), "
            "or overly broad role trust policies allow compromised principals to escalate privileges, "
            "pivot across AWS services, create backdoor access keys, and take over the AWS account."
        ),
        "mitre_attack": [
            {
                "technique_id": "T1078.004",
                "name": "Valid Accounts: Cloud Accounts",
                "tactic": "Initial Access / Persistence / Privilege Escalation",
                "description": "Adversaries abuse over-privileged IAM users or roles to access AWS APIs without triggering anomalous service alerts.",
            },
            {
                "technique_id": "T1098.001",
                "name": "Account Manipulation: Additional Cloud Credentials",
                "tactic": "Persistence / Privilege Escalation",
                "description": "Broad IAM permissions allow attackers to attach AdministratorAccess policies or mint persistent IAM access keys.",
            },
            {
                "technique_id": "T1548",
                "name": "Abuse Elevation Control Mechanism",
                "tactic": "Privilege Escalation",
                "description": "Wildcard `iam:PassRole` or `sts:AssumeRole` grants enable lateral elevation to administrative roles.",
            },
        ],
        "cwe": [
            {"id": "CWE-269", "name": "Improper Privilege Management"},
            {"id": "CWE-732", "name": "Incorrect Permission Assignment for Critical Resource"},
            {"id": "CWE-250", "name": "Execution with Unnecessary Privileges"},
        ],
        "cis_aws": [
            {"control": "CIS 1.16", "title": "Ensure IAM policies that allow full '*:*' administrative privileges are not attached"},
            {"control": "CIS 1.15", "title": "Ensure IAM users receive permissions only through groups or roles"},
        ],
        "attack_scenario": (
            "1. Reconnaissance: Attacker compromises a workload or leaked CI/CD token attached to the permissive IAM policy. "
            "2. Enumeration: Calls `iam:ListRoles` and `sts:GetCallerIdentity` to confirm wildcard permissions. "
            "3. Escalation & Persistence: Invokes `iam:CreateAccessKey` or `iam:AttachRolePolicy` to establish durable admin control. "
            "4. Impact: Exfiltrates Secrets Manager/S3 data or provisions unauthorized compute across regions."
        ),
        "remediation_summary": (
            "Enforce least-privilege IAM policies by replacing wildcard `*` actions and resources with explicit service actions "
            "and scoped ARNs. Attach permissions via IAM roles with condition keys (`aws:PrincipalOrgID`, `aws:SourceAccount`) "
            "and apply IAM Permission Boundaries."
        ),
        "remediation_hcl": """resource "aws_iam_policy" "least_privilege_s3_read" {
  name        = "scoped-app-s3-read"
  description = "Least-privilege read access to a specific S3 prefix"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ScopedObjectRead"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:ListBucket"]
        Resource = [
          aws_s3_bucket.app_data.arn,
          "${aws_s3_bucket.app_data.arn}/exports/*"
        ]
      }
    ]
  })
}""",
    },
    "PUBLIC_EXPOSURE": {
        "threat_summary": (
            "Publicly exposed S3 buckets, RDS databases, snapshots, or public IP bindings expose sensitive "
            "corporate data and internal services directly to internet-wide automated scanning and mass exploitation."
        ),
        "mitre_attack": [
            {
                "technique_id": "T1530",
                "name": "Data from Cloud Storage",
                "tactic": "Collection",
                "description": "Adversaries continuously scan public S3 bucket namespaces and unauthenticated endpoints to harvest stored objects.",
            },
            {
                "technique_id": "T1190",
                "name": "Exploit Public-Facing Application",
                "tactic": "Initial Access",
                "description": "Publicly accessible RDS instances or compute endpoints expose database/service attack surfaces directly to the internet.",
            },
            {
                "technique_id": "T1537",
                "name": "Transfer Data to Cloud Account",
                "tactic": "Exfiltration",
                "description": "Unrestricted bucket policies allow external AWS accounts to sync or copy entire datasets directly.",
            },
        ],
        "cwe": [
            {"id": "CWE-284", "name": "Improper Access Control"},
            {"id": "CWE-200", "name": "Exposure of Sensitive Information to an Unauthorized Actor"},
            {"id": "CWE-668", "name": "Exposure of Resource to Wrong Sphere"},
        ],
        "cis_aws": [
            {"control": "CIS 2.1.4", "title": "Ensure S3 buckets are configured with 'Block Public Access'"},
            {"control": "CIS 2.3.3", "title": "Ensure that public access is not given to RDS instances"},
        ],
        "attack_scenario": (
            "1. Discovery: Automated internet scanners enumerate predictable S3 bucket names or Shodan-indexed public RDS endpoints. "
            "2. Collection: Unauthenticated `s3:ListBucket` / `s3:GetObject` requests download backups, PII, or `.env` secrets. "
            "3. Credential Reuse: Extracted credentials or database dumps enable deeper compromise into production AWS accounts."
        ),
        "remediation_summary": (
            "Attach `aws_s3_bucket_public_access_block` with all four flags enabled (`true`), remove public ACLs (`public-read` / "
            "`public-read-write`), set `publicly_accessible = false` on RDS instances, and place data stores in private subnets."
        ),
        "remediation_hcl": """resource "aws_s3_bucket_public_access_block" "block_all_public" {
  bucket                  = aws_s3_bucket.app_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_db_instance" "private_db" {
  # ...
  publicly_accessible = false
}""",
    },
    "NETWORK_RISK": {
        "threat_summary": (
            "Unrestricted Security Group ingress (`0.0.0.0/0` or `::/0`) on administrative ports (SSH 22, RDP 3389) "
            "or all ports, unencrypted HTTP listeners, or unrestricted egress allows external brute-force, lateral movement, "
            "and command-and-control (C2) channels."
        ),
        "mitre_attack": [
            {
                "technique_id": "T1133",
                "name": "External Remote Services",
                "tactic": "Initial Access / Persistence",
                "description": "Internet-exposed SSH (22) or RDP (3389) ports invite automated credential stuffing and brute-force attacks.",
            },
            {
                "technique_id": "T1021.004",
                "name": "Remote Services: SSH",
                "tactic": "Lateral Movement",
                "description": "Permissive VPC security group rules allow attackers to pivot laterally between subnets and hosts.",
            },
            {
                "technique_id": "T1040",
                "name": "Network Sniffing",
                "tactic": "Credential Access / Discovery",
                "description": "Cleartext HTTP listeners without TLS 1.2+ expose session tokens and API payloads in transit.",
            },
        ],
        "cwe": [
            {"id": "CWE-284", "name": "Improper Access Control"},
            {"id": "CWE-1327", "name": "Binding to an Unrestricted IP Address"},
            {"id": "CWE-319", "name": "Cleartext Transmission of Sensitive Information"},
        ],
        "cis_aws": [
            {"control": "CIS 5.2", "title": "Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports"},
            {"control": "CIS 5.3", "title": "Ensure no security groups allow ingress from ::/0 to remote server administration ports"},
            {"control": "CIS 5.4", "title": "Ensure the default security group of every VPC restricts all traffic"},
        ],
        "attack_scenario": (
            "1. Scanning: Botnets detect port 22/3389 open to `0.0.0.0/0` within minutes of deployment. "
            "2. Initial Access: Credential stuffing or weak SSH keys grant interactive shell access on the EC2 instance. "
            "3. Pivoting & C2: Unrestricted egress (`0.0.0.0/0`) lets malware download payloads and exfiltrate internal VPC data."
        ),
        "remediation_summary": (
            "Eliminate `0.0.0.0/0` ingress on management ports; restrict CIDR blocks to corporate VPN/bastion ranges or migrate "
            "to AWS Systems Manager (SSM) Session Manager. Enforce HTTPS/TLS 1.2+ on load balancers and scope egress rules."
        ),
        "remediation_hcl": """resource "aws_security_group" "app_sg" {
  name        = "restricted-app-sg"
  description = "Restrict ingress to internal ALB only"
  vpc_id      = aws_vpc.main.id

  ingress {
    description     = "HTTPS from internal ALB"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = [aws_security_group.alb_sg.id]
  }

  egress {
    description = "HTTPS egress to VPC endpoints"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.main.cidr_block]
  }
}""",
    },
    "MISSING_ENCRYPTION": {
        "threat_summary": (
            "Unencrypted EBS volumes, S3 buckets, RDS instances, EFS shares, SQS/SNS queues, or KMS keys without rotation "
            "leave sensitive data exposed in plaintext across snapshots, backups, and storage tiers."
        ),
        "mitre_attack": [
            {
                "technique_id": "T1530",
                "name": "Data from Cloud Storage",
                "tactic": "Collection",
                "description": "Unencrypted S3 objects and storage snapshots can be read directly without KMS decrypt permissions.",
            },
            {
                "technique_id": "T1578.001",
                "name": "Modify Cloud Compute Infrastructure: Create Snapshot",
                "tactic": "Defense Evasion / Collection",
                "description": "Attackers with snapshot permissions can copy unencrypted EBS/RDS snapshots to an external AWS account.",
            },
        ],
        "cwe": [
            {"id": "CWE-311", "name": "Missing Encryption of Sensitive Data"},
            {"id": "CWE-312", "name": "Cleartext Storage of Sensitive Information"},
            {"id": "CWE-320", "name": "Key Management Errors"},
        ],
        "cis_aws": [
            {"control": "CIS 2.2.1", "title": "Ensure EBS Volume Encryption is Enabled in all Regions"},
            {"control": "CIS 2.3.1", "title": "Ensure that encryption-at-rest is enabled for RDS Instances"},
            {"control": "CIS 3.6", "title": "Ensure rotation for customer-created symmetric CMKs is enabled"},
        ],
        "attack_scenario": (
            "1. Privilege Abuse: Compromised operator or CI role creates a snapshot of an unencrypted EBS volume or RDS DB. "
            "2. Sharing: Because no KMS CMK policy restricts decryption, the snapshot is shared to an attacker-controlled AWS account. "
            "3. Data Theft: Attacker mounts the volume externally and extracts database files and application secrets."
        ),
        "remediation_summary": (
            "Enable encryption at rest using customer-managed AWS KMS keys (CMKs) with automatic annual key rotation enabled "
            "across all S3 buckets, EBS volumes, RDS instances, CloudWatch log groups, and messaging queues."
        ),
        "remediation_hcl": """resource "aws_kms_key" "data_cmk" {
  description             = "CMK for storage encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_ebs_volume" "encrypted_vol" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = true
  kms_key_id        = aws_kms_key.data_cmk.arn
}

resource "aws_s3_bucket_server_side_encryption_configuration" "sse" {
  bucket = aws_s3_bucket.app_data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data_cmk.arn
    }
  }
}""",
    },
    "LOGGING_MONITORING_RISK": {
        "threat_summary": (
            "Disabled VPC Flow Logs, CloudTrail, S3 access logging, versioning, or CloudWatch log retention creates "
            "forensic blind spots that allow adversaries to operate undetected and destroy incident evidence."
        ),
        "mitre_attack": [
            {
                "technique_id": "T1562.008",
                "name": "Impair Defenses: Disable or Modify Cloud Logs",
                "tactic": "Defense Evasion",
                "description": "Missing or unvalidated logs eliminate audit trails for unauthorized API calls and lateral movement.",
            },
            {
                "technique_id": "T1070",
                "name": "Indicator Removal",
                "tactic": "Defense Evasion",
                "description": "Without S3 versioning and CloudTrail log file validation, adversaries can erase or tamper with artifacts.",
            },
        ],
        "cwe": [
            {"id": "CWE-778", "name": "Insufficient Logging"},
            {"id": "CWE-223", "name": "Omission of Security-relevant Information"},
        ],
        "cis_aws": [
            {"control": "CIS 3.1", "title": "Ensure CloudTrail is enabled in all regions"},
            {"control": "CIS 3.2", "title": "Ensure CloudTrail log file validation is enabled"},
            {"control": "CIS 3.9", "title": "Ensure VPC flow logging is enabled in all VPCs"},
        ],
        "attack_scenario": (
            "1. Intrusion: Attacker gains foothold in a VPC without Flow Logs or accesses an S3 bucket without access logging. "
            "2. Dwell Time: Lateral scanning and staged data exfiltration proceed without triggering SIEM or GuardDuty alerts. "
            "3. Forensics Failure: During incident response, defenders cannot determine scope, patient zero, or exfiltrated objects."
        ),
        "remediation_summary": (
            "Enable VPC Flow Logs to CloudWatch/S3, configure multi-region CloudTrail with log file validation, enable S3 "
            "server access logging + versioning, and set CloudWatch log retention to at least 365 days."
        ),
        "remediation_hcl": """resource "aws_flow_log" "vpc_flow_logs" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow.arn
  iam_role_arn         = aws_iam_role.flow_log_role.arn
}

resource "aws_s3_bucket_versioning" "enabled" {
  bucket = aws_s3_bucket.app_data.id
  versioning_configuration {
    status = "Enabled"
  }
}""",
    },
    "INSTANCE_HARDENING": {
        "threat_summary": (
            "Compute workloads lacking IMDSv2 enforcement, containing secrets in user-data/environment variables, or "
            "running without runtime hardening (VPC isolation, image scanning, deletion protection) expose instance "
            "credentials to SSRF and container/runtime escape."
        ),
        "mitre_attack": [
            {
                "technique_id": "T1552.005",
                "name": "Unsecured Credentials: Cloud Instance Metadata API",
                "tactic": "Credential Access",
                "description": "IMDSv1 allows any SSRF vulnerability to query 169.254.169.254 and steal temporary IAM role credentials.",
            },
            {
                "technique_id": "T1552.001",
                "name": "Unsecured Credentials: Credentials In Files",
                "tactic": "Credential Access",
                "description": "Hardcoded secrets in EC2 user_data or Lambda environment variables are readable via AWS describe APIs.",
            },
            {
                "technique_id": "T1496",
                "name": "Resource Hijacking",
                "tactic": "Impact",
                "description": "Unhardened compute instances or unconstrained Lambda functions can be abused for cryptojacking or DoS.",
            },
        ],
        "cwe": [
            {"id": "CWE-918", "name": "Server-Side Request Forgery (SSRF) Credential Exposure"},
            {"id": "CWE-798", "name": "Use of Hard-coded Credentials"},
            {"id": "CWE-16", "name": "Configuration Hardening Weakness"},
        ],
        "cis_aws": [
            {"control": "CIS 5.6", "title": "Ensure that EC2 Metadata Service only allows IMDSv2"},
            {"control": "CIS 5.1", "title": "Ensure compute workloads follow hardened baseline configurations"},
        ],
        "attack_scenario": (
            "1. SSRF Exploitation: Attacker exploits a web application SSRF bug on an EC2 instance running IMDSv1 (`http_tokens = 'optional'`). "
            "2. Credential Theft: Requests `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` to steal STS tokens. "
            "3. Cloud Pivot: Uses stolen temporary AWS credentials from outside the VPC to access S3, RDS, or IAM APIs."
        ),
        "remediation_summary": (
            "Enforce IMDSv2 (`http_tokens = \"required\"` and `http_put_response_hop_limit = 1`) on all EC2 instances and launch "
            "templates, move secrets to AWS Secrets Manager, enable ECR image scanning, and configure EBS optimization & monitoring."
        ),
        "remediation_hcl": """resource "aws_instance" "hardened_ec2" {
  ami           = var.hardened_ami_id
  instance_type = "t3.micro"
  ebs_optimized = true
  monitoring    = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # Enforces IMDSv2
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted = true
  }
}""",
    },
}


# Targeted rule-specific HCL remediations for top Checkov rules (overrides generic snippet when matched)
RULE_SPECIFIC_REMEDIATION: Dict[str, str] = {
    "CKV_AWS_24": """# Replace 0.0.0.0/0 SSH ingress with corporate VPN CIDR or AWS SSM Session Manager
ingress {
  description = "SSH restricted to bastion/VPN CIDR"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/16"]
}""",
    "CKV_AWS_25": """# Restrict RDP (3389) ingress to private management CIDR
ingress {
  description = "RDP restricted to management subnet"
  from_port   = 3389
  to_port     = 3389
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/16"]
}""",
    "CKV_AWS_79": """# Enforce IMDSv2 on aws_instance / aws_launch_template
metadata_options {
  http_endpoint               = "enabled"
  http_tokens                 = "required"
  http_put_response_hop_limit = 1
}""",
    "CKV_AWS_20": """# Remove public-read ACL and attach S3 Public Access Block
resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.this.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}""",
    "CKV_AWS_19": """# Enable KMS Server-Side Encryption on S3 bucket
resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.this.arn
    }
  }
}""",
    "CKV_AWS_3": """# Enable EBS volume encryption
resource "aws_ebs_volume" "this" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = true
  kms_key_id        = aws_kms_key.this.arn
}""",
    "CKV_AWS_17": """# Disable public accessibility on RDS instance
resource "aws_db_instance" "this" {
  # ...
  publicly_accessible = false
  storage_encrypted   = true
}""",
    "CKV2_AWS_11": """# Attach VPC Flow Logs to every VPC
resource "aws_flow_log" "this" {
  vpc_id               = aws_vpc.this.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow.arn
  iam_role_arn         = aws_iam_role.flow_log_role.arn
}""",
}


def get_category_profile(category: str) -> Dict[str, Any]:
    """Return the offline CTI profile for a STRATUS category."""
    return CATEGORY_CTI_PROFILES.get(category, CATEGORY_CTI_PROFILES["INSTANCE_HARDENING"])


def get_remediation_hcl(category: str, check_id: str | None = None) -> str:
    """Return rule-specific HCL remediation if available, otherwise category remediation."""
    if check_id and check_id.upper() in RULE_SPECIFIC_REMEDIATION:
        return RULE_SPECIFIC_REMEDIATION[check_id.upper()]
    return get_category_profile(category)["remediation_hcl"]
