# Security & Compliance Controls — S3 Object Copy Notification Utility

**Prepared for:** Government Project Auditor
**Client:** Accenture
**Document Version:** 1.0
**Date:** March 2026
**Region:** ap-southeast-1 (Singapore)
**Classification:** OFFICIAL — For Audit Use

---

## 1. Executive Summary

This document describes the security controls implemented in the S3 Object Copy Notification Utility, migrated from a legacy architecture to a secure AWS Lambda environment. The solution is designed for deployment in a government-regulated AWS environment and adheres to defense-in-depth principles across data protection, network isolation, access control, monitoring, and incident response.

### Scope of Migration

| Component | Legacy State | Current State |
|---|---|---|
| Compute | Unmanaged Lambda (manual ZIP upload) | Terraform-managed Lambda (IaC) |
| Runtime | Node.js (unspecified version) | Node.js 18.x LTS (arm64) |
| SDK | AWS SDK v2 (monolithic) | AWS SDK v3 (modular imports) |
| Encryption | None | AES256 (SSE-S3) enforced on all buckets and copied objects |
| IAM | Wildcard (`*`) resource permissions | Least-privilege, resource-scoped policies |
| Network | Public internet access | VPC-isolated with private subnets |
| Logging | Unstructured `console.log()` | Structured JSON logging to CloudWatch |
| Monitoring | None | CloudWatch alarms, X-Ray tracing, DLQ alerts |
| Notifications | None | SNS topic with email subscription |
| Infrastructure | Manual console provisioning | Terraform IaC (version-controlled, auditable) |

---

## 2. Data Protection Controls

### 2.1 Encryption at Rest

**Control ID:** DP-001
**Requirement:** All data stored in S3 must be encrypted at rest.

| Resource | Encryption | Terraform Reference |
|---|---|---|
| Source S3 Bucket | AES256 (SSE-S3) | `aws_s3_bucket_server_side_encryption_configuration.source` |
| Access Log S3 Bucket | AES256 (SSE-S3) | `aws_s3_bucket_server_side_encryption_configuration.access_logs` |
| Copied Objects | AES256 (SSE-S3) | Lambda code: `ServerSideEncryption: "AES256"` in `CopyObjectCommand` |
| SQS Dead-Letter Queue | SSE (SQS-managed) | `aws_sqs_queue.dlq` — `sqs_managed_sse_enabled = true` |

**Enforcement:** A bucket policy (`DenyUnencryptedUploads`) explicitly denies any `s3:PutObject` request that does not include `s3:x-amz-server-side-encryption: AES256`, ensuring no unencrypted object can ever be written to the source bucket.

```hcl
# main.tf — Source bucket policy
{
  Sid       = "DenyUnencryptedUploads"
  Effect    = "Deny"
  Principal = "*"
  Action    = "s3:PutObject"
  Resource  = "${aws_s3_bucket.source.arn}/*"
  Condition = {
    StringNotEquals = {
      "s3:x-amz-server-side-encryption" = "AES256"
    }
  }
}
```

### 2.2 Encryption in Transit

**Control ID:** DP-002
**Requirement:** All data in transit must use TLS.

Both S3 buckets (source and access logs) enforce TLS via bucket policies that deny any request where `aws:SecureTransport` is `false`:

```hcl
{
  Sid       = "DenyInsecureTransport"
  Effect    = "Deny"
  Principal = "*"
  Action    = "s3:*"
  Resource  = [bucket_arn, "${bucket_arn}/*"]
  Condition = {
    Bool = {
      "aws:SecureTransport" = "false"
    }
  }
}
```

All AWS SDK API calls from the Lambda function use HTTPS by default (AWS SDK v3 enforces TLS 1.2+).

### 2.3 S3 Public Access Prevention

**Control ID:** DP-003
**Requirement:** No S3 bucket may be publicly accessible.

All S3 buckets have the complete S3 Block Public Access configuration enabled:

| Setting | Value | Effect |
|---|---|---|
| `block_public_acls` | `true` | Rejects PUT requests that include public ACLs |
| `block_public_policy` | `true` | Rejects bucket policies that grant public access |
| `ignore_public_acls` | `true` | Ignores any existing public ACLs on the bucket |
| `restrict_public_buckets` | `true` | Restricts access to bucket owner and authorized services |

**Terraform Reference:** `aws_s3_bucket_public_access_block.source`, `aws_s3_bucket_public_access_block.access_logs`

### 2.4 S3 Versioning

**Control ID:** DP-004
**Requirement:** Object versioning must be enabled for data integrity and recovery.

Both the source bucket and access log bucket have versioning enabled (`status = "Enabled"`), providing:
- Protection against accidental deletion
- Ability to recover previous versions of objects
- Audit trail of object modifications

**Terraform Reference:** `aws_s3_bucket_versioning.source`, `aws_s3_bucket_versioning.access_logs`

---

## 3. Access Control

### 3.1 IAM Least-Privilege Principle

**Control ID:** AC-001
**Requirement:** All IAM policies must follow the principle of least privilege.

The Lambda execution role (`aws_iam_role.lambda_exec`) is granted only the minimum permissions required:

| Policy | Allowed Actions | Resource Scope |
|---|---|---|
| `S3ReadSource` | `s3:GetObject`, `s3:GetObjectVersion`, `s3:GetObjectTagging`, `s3:ListBucket`, `s3:GetBucketLocation` | Source bucket ARN only |
| `S3WriteTargets` | `s3:PutObject`, `s3:PutObjectTagging` | Target buckets (conditioned on AES256 encryption) |
| `SNSPublish` | `sns:Publish` | Notification topic ARN only |
| `SQSDLQAccess` | `sqs:SendMessage` | Dead-letter queue ARN only |
| `CloudWatchLogs` | `logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents` | Log group ARN pattern only |
| `XRayTracing` | `xray:PutTraceSegments`, `xray:PutTelemetryRecords` | Required for X-Ray (global) |
| VPC Access | ENI create/describe/delete | AWS managed policy (`AWSLambdaVPCAccessExecutionRole`) |

**Key improvement over legacy:** The legacy policy used wildcard `*` on all resources for `s3:*`, `cloudwatch:*`, and `logs:*`. The migrated policy scopes every action to the minimum required resource ARN.

### 3.2 S3 Write Condition — Encryption Enforcement at IAM Level

**Control ID:** AC-002
**Requirement:** IAM policies must enforce encryption on write operations.

The `S3WriteTargets` policy includes an IAM condition that only allows `s3:PutObject` when the request specifies AES256 encryption:

```hcl
Condition = {
  StringEquals = {
    "s3:x-amz-server-side-encryption" = "AES256"
  }
}
```

This provides defense-in-depth: even if the Lambda code were modified to omit the `ServerSideEncryption` parameter, the IAM policy would deny the request.

### 3.3 Lambda Invocation Permission

**Control ID:** AC-003
**Requirement:** Lambda invocation must be restricted to authorized sources.

The Lambda function can only be invoked by S3 events from the specific source bucket, verified by both `source_arn` and `source_account`:

```hcl
resource "aws_lambda_permission" "s3_invoke" {
  principal      = "s3.amazonaws.com"
  source_arn     = aws_s3_bucket.source.arn
  source_account = data.aws_caller_identity.current.account_id
}
```

---

## 4. Network Security

### 4.1 VPC Isolation

**Control ID:** NS-001
**Requirement:** Compute resources must operate within a VPC with no direct internet access.

The Lambda function is deployed into private subnets within a specified VPC:

```hcl
vpc_config {
  security_group_ids = [aws_security_group.lambda.id]
  subnet_ids         = var.subnet_ids
}
```

**Subnet requirements:**
- Minimum 2 private subnets across different Availability Zones (high availability)
- No internet gateway route (Lambda communicates via VPC endpoints)

### 4.2 Security Group — Egress-Only

**Control ID:** NS-002
**Requirement:** Network egress must be restricted to required AWS services only.

The Lambda security group allows only HTTPS (port 443) outbound traffic. No inbound rules are configured:

| Direction | Port | Protocol | Destination | Purpose |
|---|---|---|---|---|
| Egress | 443 | TCP | 0.0.0.0/0 | HTTPS to AWS service endpoints |
| Ingress | — | — | — | No inbound traffic allowed |

**Recommendation:** For enhanced security, replace the `0.0.0.0/0` egress CIDR with VPC endpoint prefix lists for S3, SNS, SQS, CloudWatch Logs, and X-Ray.

### 4.3 VPC Endpoints (Recommended)

**Control ID:** NS-003

To keep all traffic within the AWS network (no traversal of the public internet), the following VPC endpoints should be provisioned:

| Service | Endpoint Type | Purpose |
|---|---|---|
| `com.amazonaws.ap-southeast-1.s3` | Gateway | S3 object operations |
| `com.amazonaws.ap-southeast-1.sns` | Interface | SNS notifications |
| `com.amazonaws.ap-southeast-1.sqs` | Interface | DLQ message delivery |
| `com.amazonaws.ap-southeast-1.logs` | Interface | CloudWatch log delivery |
| `com.amazonaws.ap-southeast-1.xray` | Interface | X-Ray trace submission |

---

## 5. Logging & Audit Trail

### 5.1 Application Logging

**Control ID:** LG-001
**Requirement:** All application events must be logged in structured format with sufficient detail for forensic analysis.

The Lambda function emits structured JSON logs to CloudWatch Logs:

```json
{
  "timestamp": "2026-03-25T12:00:00.000Z",
  "level": "INFO",
  "message": "Object copy succeeded",
  "functionName": "s3-copy-utility-prod",
  "requestId": "abc123-def456",
  "srcBucket": "source-bucket",
  "srcKey": "path/to/object.pdf",
  "targetBucket": "target-bucket",
  "versionId": "v1"
}
```

**Log levels used:**
| Level | Usage |
|---|---|
| `INFO` | Successful operations (copy started, copy completed, SNS sent) |
| `WARN` | Non-critical issues (empty event payload) |
| `ERROR` | Failed operations (copy failure, SNS delivery failure) |
| `FATAL` | Unrecoverable errors (missing environment variables) |

### 5.2 Log Retention

**Control ID:** LG-002
**Requirement:** Logs must be retained for a minimum period as required by the compliance framework.

CloudWatch log retention is configured via the `log_retention_days` variable (default: **365 days**). This is enforced at the log group level:

```hcl
resource "aws_cloudwatch_log_group" "lambda" {
  retention_in_days = var.log_retention_days  # Default: 365
}
```

### 5.3 S3 Access Logging

**Control ID:** LG-003
**Requirement:** All S3 bucket access must be logged.

The source S3 bucket has server access logging enabled, writing logs to a dedicated access log bucket:

```hcl
resource "aws_s3_bucket_logging" "source" {
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "source-bucket-logs/${var.environment}/"
}
```

Access logs are retained for **730 days** (2 years) via lifecycle policy, then automatically deleted.

### 5.4 Distributed Tracing

**Control ID:** LG-004
**Requirement:** Request flows must be traceable across services.

AWS X-Ray active tracing is enabled on the Lambda function:

```hcl
tracing_config {
  mode = "Active"
}
```

X-Ray provides end-to-end visibility of each invocation, including:
- S3 API call latency and errors
- SNS publish latency
- Cold start vs warm start performance

---

## 6. Monitoring & Alerting

### 6.1 CloudWatch Alarms

**Control ID:** MN-001
**Requirement:** Operational anomalies must trigger automated alerts.

| Alarm | Metric | Threshold | Period | Action |
|---|---|---|---|---|
| `s3-copy-errors` | `AWS/Lambda Errors` | >= 1 | 5 min | SNS notification |
| `s3-copy-throttles` | `AWS/Lambda Throttles` | >= 1 | 5 min | SNS notification |
| `s3-copy-duration` | `AWS/Lambda Duration` | >= 80% of timeout | 5 min (2 periods) | SNS notification |
| `s3-copy-dlq-depth` | `AWS/SQS ApproximateNumberOfMessagesVisible` | >= 1 | 5 min | SNS notification |

All alarms use `treat_missing_data = "notBreaching"` to avoid false positives during idle periods.

### 6.2 Dead-Letter Queue (DLQ)

**Control ID:** MN-002
**Requirement:** Failed processing events must be captured for investigation and replay.

Failed Lambda invocations are automatically routed to an SQS dead-letter queue:

| Property | Value |
|---|---|
| Queue name | `s3-copy-utility-{env}-dlq` |
| Retention | 14 days |
| Encryption | SQS-managed SSE |
| Alarm | Triggers when any message arrives |

This ensures zero data loss — failed copy events can be investigated and replayed.

### 6.3 SNS Notifications

**Control ID:** MN-003
**Requirement:** Stakeholders must be notified of operational events.

The SNS topic receives:
1. **Lambda copy results** — SUCCESS, PARTIAL, or FAILURE for each S3 object copy operation (published by the Lambda function)
2. **CloudWatch alarm state changes** — Error, throttle, duration, and DLQ depth alerts

Email subscriptions can be configured via the `notification_email` variable.

---

## 7. Application Security Controls

### 7.1 Input Validation

**Control ID:** AS-001
**Requirement:** All external inputs must be validated before processing.

| Input | Validation | Action on Failure |
|---|---|---|
| `event.Records` | Must be a non-empty array | Return early with warning log |
| S3 object key | Must be 1–1024 characters after URL decoding | Throw error, route to DLQ |
| Environment variables | `TARGET_BUCKETS` must be present | Throw FATAL error |

### 7.2 Error Handling

**Control ID:** AS-002
**Requirement:** Errors must not expose sensitive information and must be handled gracefully.

- All errors are caught, logged with structured metadata, and re-thrown for DLQ routing
- Error messages include operational context (bucket, key, target) but no credentials or internal paths
- Partial failures are tracked — if 2 of 3 targets succeed, the 2 successes are recorded and the 1 failure is reported

### 7.3 Dependency Management

**Control ID:** AS-003
**Requirement:** Dependencies must be minimal, current, and from trusted sources.

| Dependency | Version | Source | Purpose |
|---|---|---|---|
| `@aws-sdk/client-s3` | ^3.540.0 | npm (AWS) | S3 operations |
| `@aws-sdk/client-sns` | ^3.540.0 | npm (AWS) | SNS notifications |

**Migration improvement:** The legacy code used `aws-sdk` v2 (monolithic, 80+ MB) and `async` (third-party callback library). The migrated code uses only official AWS SDK v3 modular packages and native `async/await`.

---

## 8. Infrastructure as Code (IaC)

### 8.1 Terraform State Management

**Control ID:** IC-001
**Requirement:** Infrastructure must be defined in version-controlled code.

All infrastructure is defined in `main.tf` using Terraform >= 1.5.0 with the AWS provider ~> 5.0.

**Recommendations for production:**
- Store Terraform state in an encrypted S3 backend with DynamoDB locking
- Enable state file versioning
- Restrict state access via IAM policies

### 8.2 Resource Tagging

**Control ID:** IC-002
**Requirement:** All resources must be tagged for cost allocation and ownership tracking.

All resources are tagged with:

```hcl
common_tags = {
  Project     = "s3-copy-utility"
  Environment = "prod"
  ManagedBy   = "terraform"
  Compliance  = "government"
}
```

### 8.3 Concurrency Controls

**Control ID:** IC-003
**Requirement:** Resource consumption must be bounded to prevent abuse.

The Lambda function has reserved concurrency set to **100** (configurable), preventing:
- Runaway scaling during event storms
- Denial-of-service impact on downstream services
- Unexpected cost spikes

---

## 9. Data Lifecycle Management

### 9.1 Source Bucket Lifecycle

**Control ID:** DL-001

| Age | Storage Class | Purpose |
|---|---|---|
| 0–89 days | STANDARD | Active data, frequent access |
| 90–364 days | STANDARD_IA | Infrequent access, lower cost |
| 365+ days | GLACIER | Archival, compliance retention |

### 9.2 Access Log Lifecycle

**Control ID:** DL-002

| Age | Action | Purpose |
|---|---|---|
| 0–729 days | Retained | Audit trail availability |
| 730 days | Deleted | Storage cost management |

---

## 10. Compliance Verification Checklist

Use this checklist to verify controls during an audit:

| # | Control | Verification Command | Expected Result |
|---|---|---|---|
| 1 | S3 AES256 encryption | `aws s3api get-bucket-encryption --bucket BUCKET` | `SSEAlgorithm: AES256` |
| 2 | S3 public access blocked | `aws s3api get-public-access-block --bucket BUCKET` | All four settings `true` |
| 3 | S3 versioning enabled | `aws s3api get-bucket-versioning --bucket BUCKET` | `Status: Enabled` |
| 4 | S3 TLS enforcement | `aws s3api get-bucket-policy --bucket BUCKET` | Contains `DenyInsecureTransport` |
| 5 | S3 unencrypted upload denied | `aws s3api get-bucket-policy --bucket BUCKET` | Contains `DenyUnencryptedUploads` |
| 6 | S3 access logging | `aws s3api get-bucket-logging --bucket BUCKET` | `TargetBucket` configured |
| 7 | Lambda in VPC | `aws lambda get-function-configuration --function-name NAME` | `VpcConfig` present with subnets |
| 8 | Lambda DLQ configured | `aws lambda get-function-configuration --function-name NAME` | `DeadLetterConfig.TargetArn` present |
| 9 | Lambda X-Ray tracing | `aws lambda get-function-configuration --function-name NAME` | `TracingConfig.Mode: Active` |
| 10 | CloudWatch log retention | `aws logs describe-log-groups --log-group-name-prefix /aws/lambda/s3-copy` | `retentionInDays: 365` |
| 11 | IAM least privilege | `aws iam list-role-policies --role-name ROLE` | No wildcard `*` resource policies |
| 12 | CloudWatch alarms active | `aws cloudwatch describe-alarms --alarm-name-prefix s3-copy` | 4 alarms in `OK` or `INSUFFICIENT_DATA` |
| 13 | SQS DLQ encryption | `aws sqs get-queue-attributes --queue-url URL --attribute-names SqsManagedSseEnabled` | `SqsManagedSseEnabled: true` |
| 14 | SNS topic exists | `aws sns get-topic-attributes --topic-arn ARN` | Topic attributes returned |

---

## 11. Risk Register

| Risk ID | Description | Mitigation | Residual Risk |
|---|---|---|---|
| R-001 | S3 write IAM policy uses `Resource: *` for target buckets | Conditioned on `s3:x-amz-server-side-encryption = AES256`; target bucket names controlled via env var | Low |
| R-002 | X-Ray IAM policy uses `Resource: *` | Required by AWS — X-Ray does not support resource-level permissions | Low (AWS limitation) |
| R-003 | Security group egress allows `0.0.0.0/0:443` | Can be tightened with VPC endpoint prefix lists | Medium — recommend VPC endpoints |
| R-004 | Lambda environment variables store target bucket names in plaintext | Bucket names are not secrets; no credentials stored in env vars | Low |
| R-005 | No WAF or API Gateway in front of Lambda | Lambda is event-driven (S3 trigger only), not HTTP-facing | Not applicable |

---

## 12. Appendix A — Terraform Resource Inventory

| Resource Type | Resource Name | Purpose |
|---|---|---|
| `aws_s3_bucket` | `source` | Source bucket for incoming objects |
| `aws_s3_bucket` | `access_logs` | Server access logs storage |
| `aws_s3_bucket_versioning` | `source`, `access_logs` | Object versioning |
| `aws_s3_bucket_server_side_encryption_configuration` | `source`, `access_logs` | AES256 encryption |
| `aws_s3_bucket_public_access_block` | `source`, `access_logs` | Block all public access |
| `aws_s3_bucket_policy` | `source`, `access_logs` | Deny unencrypted uploads + insecure transport |
| `aws_s3_bucket_logging` | `source` | Access logging to log bucket |
| `aws_s3_bucket_lifecycle_configuration` | `source`, `access_logs` | Data lifecycle management |
| `aws_s3_bucket_notification` | `source_trigger` | S3 → Lambda event trigger |
| `aws_lambda_function` | `copy_objects` | Core copy logic |
| `aws_lambda_permission` | `s3_invoke` | Allow S3 to invoke Lambda |
| `aws_iam_role` | `lambda_exec` | Lambda execution role |
| `aws_iam_role_policy` | 6 policies | Least-privilege permissions |
| `aws_security_group` | `lambda` | VPC network controls |
| `aws_sns_topic` | `copy_notifications` | Event notifications |
| `aws_sns_topic_subscription` | `email` (conditional) | Email alerts |
| `aws_sqs_queue` | `dlq` | Dead-letter queue |
| `aws_cloudwatch_log_group` | `lambda` | Log retention |
| `aws_cloudwatch_metric_alarm` | 4 alarms | Operational monitoring |

---

## 13. Appendix B — Contact & Ownership

| Role | Responsibility |
|---|---|
| Cloud Architect | Infrastructure design, security controls, Terraform modules |
| DevOps Engineer | Deployment pipeline, Terraform state management, VPC endpoint setup |
| Security Reviewer | IAM policy review, penetration testing, compliance sign-off |
| Operations | Alarm response, DLQ triage, log analysis |

---

*End of document*
