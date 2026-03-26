# Secure S3 Object Copy Notification Utility — Migration Demo

> Migrated from legacy S3-based notification utility to a secure AWS Lambda environment for government-project compliance.

**Original legacy repo:** [eleven41/aws-lambda-copy-s3-objects](https://github.com/eleven41/aws-lambda-copy-s3-objects)

## Architecture Overview

```
┌──────────────┐    S3 Event     ┌────────────────────┐    Copy     ┌──────────────────┐
│ Source Bucket │ ──────────────► │   Lambda Function  │ ─────────► │  Target Bucket(s)│
│  (AES256)    │  ObjectCreated  │  (VPC-isolated)    │  (AES256)  │    (AES256)      │
└──────────────┘                 └────────┬───────────┘            └──────────────────┘
       │                                  │
       │                         ┌────────┼────────┐
       ▼                         ▼        ▼        ▼
┌──────────────┐          ┌──────────┐ ┌─────┐ ┌─────┐
│ Access Logs  │          │   SNS    │ │ DLQ │ │X-Ray│
│   Bucket     │          │  Topic   │ │(SQS)│ │     │
│  (AES256)    │          └────┬─────┘ └─────┘ └─────┘
└──────────────┘               │
                          ┌────┴─────┐
                          │  Email   │
                          │Subscriber│
                          └──────────┘
```

## Security Controls

| Control | Implementation |
|---|---|
| Encryption at rest | AES256 (SSE-S3) on all S3 buckets |
| Encryption in transit | Bucket policies deny `aws:SecureTransport=false` |
| Public access | Blocked on all buckets (all 4 settings enabled) |
| IAM | Least-privilege, scoped to specific resources |
| Network | Lambda runs inside VPC with private subnets |
| Logging | CloudWatch Logs with configurable retention (default 365 days) |
| Access logging | S3 server access logs to dedicated bucket |
| Tracing | AWS X-Ray active tracing |
| Versioning | Enabled on all S3 buckets |
| Dead-letter queue | SQS DLQ captures failed Lambda invocations |
| Monitoring | CloudWatch alarms for errors, throttles, duration, DLQ depth |
| Notifications | SNS topic for copy results + alarm notifications |

## Migration Changes from Legacy

| Aspect | Legacy | Migrated |
|---|---|---|
| Runtime | Node.js (unspecified) | Node.js 18.x (arm64) |
| AWS SDK | v2 (`aws-sdk`) | v3 (modular `@aws-sdk/client-s3`, `@aws-sdk/client-sns`) |
| Encryption | None | AES256 on all objects and buckets |
| IAM policy | Wildcard `*` resources, `cloudwatch:*`, `logs:*` | Least-privilege, resource-scoped |
| Configuration | S3 bucket tags | Environment variables |
| Error handling | `context.fail()`/`context.succeed()` | async/await with structured error propagation |
| Logging | `console.log()` strings | Structured JSON logging |
| Notifications | None | SNS notifications on success/failure |
| Failure handling | Silent | DLQ + CloudWatch alarms |
| Networking | Public | VPC-isolated with private subnets |
| IaC | None | Terraform (`main.tf`) |
| Tracing | None | AWS X-Ray |

## Prerequisites

- [Terraform](https://www.terraform.io/downloads) >= 1.5.0
- [Node.js](https://nodejs.org/) >= 18.x
- AWS CLI configured with appropriate credentials
- An existing VPC with at least 2 private subnets
- VPC endpoints for S3 and CloudWatch Logs (recommended)

## Deployment

### 1. Install Lambda dependencies

```bash
npm install
```

### 2. Configure Terraform variables

```bash
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your values
```

### 3. Deploy infrastructure

```bash
terraform init
terraform plan -out=tfplan
terraform apply tfplan
```

### 4. Verify deployment

```bash
# Check Lambda function
aws lambda get-function --function-name s3-copy-utility-prod --region ap-southeast-1

# Check S3 bucket encryption
aws s3api get-bucket-encryption --bucket YOUR_SOURCE_BUCKET --region ap-southeast-1

# Check public access block
aws s3api get-public-access-block --bucket YOUR_SOURCE_BUCKET --region ap-southeast-1
```

## Configuration

All configuration is via Terraform variables (see `terraform.tfvars.example`):

| Variable | Required | Description |
|---|---|---|
| `source_bucket_name` | Yes | Source S3 bucket name |
| `target_buckets` | Yes | Space-separated target buckets (e.g. `bucket1 bucket2@ap-southeast-1`) |
| `vpc_id` | Yes | VPC ID for Lambda isolation |
| `subnet_ids` | Yes | Private subnet IDs (minimum 2) |
| `notification_email` | No | Email for SNS notifications |
| `environment` | No | `dev`, `staging`, or `prod` (default: `prod`) |
| `log_retention_days` | No | CloudWatch log retention (default: 365) |

## Project Structure

```
.
├── main.tf                    # Terraform infrastructure definition
├── terraform.tfvars.example   # Example variable values
├── compliance_readme.md       # Security controls doc for government auditor
├── src/
│   └── index.mjs              # Lambda function (ESM, AWS SDK v3)
├── package.json               # Node.js dependencies
├── index.js                   # Legacy Lambda function (deprecated)
├── policy.json                # Legacy IAM policy (deprecated)
└── README.md
```

## Compliance

See [`compliance_readme.md`](compliance_readme.md) for the full security controls documentation prepared for government auditor review, including:
- Control IDs and Terraform cross-references
- 14-item verification checklist with AWS CLI commands
- Risk register
- Complete resource inventory

## License

MIT  
