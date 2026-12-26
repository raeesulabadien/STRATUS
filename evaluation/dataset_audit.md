# STRATUS v2 Full Dataset Audit Report

## Dataset Overview (`galcan/terraform_sec`)
- **Total Projects Processed:** 124,812
- **Scan Errors Excluded:** 10,486
- **Non-AWS Projects Excluded:** 51,610
- **AWS Projects Identified:** 62,716
  - **Scanner-Clean (Secure) AWS Projects:** 33,858
  - **Insecure AWS Projects:** 28,858

## AWS Findings Statistics
- **Total `AVD-AWS-*` Findings:** 335,990
- **Unique `AVD-AWS-*` Rules:** 119
- **Non-AWS Rules Ignored in Multi-Cloud Repos:** 2,324

### Severity Distribution (AWS Only)
- **HIGH:** 143,444
- **LOW:** 85,720
- **CRITICAL:** 64,810
- **MEDIUM:** 42,016

### Top 25 AWS Rules (With Actual Dataset Descriptions)
| Rank | Rule ID | Count | Severity | Dataset Issue Description |
|---:|---|---:|---|---|
| 1 | `AVD-AWS-0124` | 51,788 | LOW | Security group rule does not have a description. |
| 2 | `AVD-AWS-0057` | 32,344 | HIGH | IAM policy document uses sensitive action 'logs:CreateLogGroup' on wildcarded resource '*' |
| 3 | `AVD-AWS-0107` | 28,624 | CRITICAL | Security group rule allows ingress from public internet. |
| 4 | `AVD-AWS-0104` | 25,324 | CRITICAL | Security group rule allows egress to multiple public internet addresses. |
| 5 | `AVD-AWS-0131` | 15,336 | HIGH | Root block device is not encrypted. |
| 6 | `AVD-AWS-0028` | 15,226 | HIGH | Instance does not require IMDS access to require a token |
| 7 | `AVD-AWS-0178` | 10,974 | MEDIUM | VPC Flow Logs is not enabled for VPC |
| 8 | `AVD-AWS-0164` | 8,750 | HIGH | Subnet associates public IP address. |
| 9 | `AVD-AWS-0089` | 8,550 | MEDIUM | Bucket does not have logging enabled |
| 10 | `AVD-AWS-0132` | 8,274 | HIGH | Bucket does not encrypt data with a customer managed key. |
| 11 | `AVD-AWS-0099` | 7,744 | LOW | Security group explicitly uses the default description. |
| 12 | `AVD-AWS-0093` | 7,504 | HIGH | No public access block so not restricting public buckets |
| 13 | `AVD-AWS-0091` | 7,462 | HIGH | No public access block so not ignoring public acls |
| 14 | `AVD-AWS-0087` | 7,456 | HIGH | No public access block so not blocking public policies |
| 15 | `AVD-AWS-0086` | 7,420 | HIGH | No public access block so not blocking public acls |
| 16 | `AVD-AWS-0090` | 7,072 | MEDIUM | Bucket does not have versioning enabled |
| 17 | `AVD-AWS-0094` | 7,070 | LOW | Bucket does not have a corresponding public access block. |
| 18 | `AVD-AWS-0088` | 7,046 | HIGH | Bucket does not have encryption enabled |
| 19 | `AVD-AWS-0038` | 5,478 | MEDIUM | Control plane scheduler logging is not enabled. |
| 20 | `AVD-AWS-0017` | 4,588 | LOW | Log group is not encrypted. |
| 21 | `AVD-AWS-0066` | 4,236 | LOW | Function does not have tracing enabled. |
| 22 | `AVD-AWS-0053` | 3,560 | HIGH | Load balancer is exposed publicly. |
| 23 | `AVD-AWS-0130` | 2,962 | HIGH | Launch configuration does not require IMDS access to require a token |
| 24 | `AVD-AWS-0052` | 2,684 | HIGH | Application load balancer is not set to drop invalid headers. |
| 25 | `AVD-AWS-0054` | 2,046 | CRITICAL | Listener for application load balancer does not use HTTPS. |
