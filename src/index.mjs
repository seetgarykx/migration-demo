/**
 * Secure S3 Object Copy Lambda Function
 *
 * Migrated for secure government-project deployment (ap-southeast-1):
 * - AWS SDK v3 (modular imports, Node.js 18+)
 * - Server-side encryption (AES256) on all copied objects
 * - Structured JSON logging for CloudTrail/CloudWatch integration
 * - SNS notifications on copy success/failure
 * - Input validation and sanitization
 * - Dead-letter queue support via Lambda configuration
 * - Environment-variable-driven configuration (no bucket-tag lookups)
 */

import { S3Client, CopyObjectCommand } from "@aws-sdk/client-s3";
import { SNSClient, PublishCommand } from "@aws-sdk/client-sns";

const REQUIRED_ENV_VARS = ["TARGET_BUCKETS"];

/**
 * Validate that all required environment variables are set.
 */
function validateEnvironment() {
  const missing = REQUIRED_ENV_VARS.filter((v) => !process.env[v]);
  if (missing.length > 0) {
    throw new Error(`Missing required environment variables: ${missing.join(", ")}`);
  }
}

/**
 * Parse TARGET_BUCKETS env var into structured target list.
 * Format: "bucket1 bucket2@ap-southeast-1 bucket3@us-east-1"
 */
function parseTargetBuckets(envValue) {
  return envValue
    .split(/\s+/)
    .filter((s) => s.length > 0)
    .map((spec) => {
      const [bucketName, regionName] = spec.split("@");
      return { bucketName, regionName: regionName || undefined };
    });
}

/**
 * Sanitize and validate an S3 object key.
 */
function sanitizeKey(rawKey) {
  const decoded = decodeURIComponent(rawKey.replace(/\+/g, " "));
  if (decoded.length === 0 || decoded.length > 1024) {
    throw new Error(`Invalid S3 object key length: ${decoded.length}`);
  }
  return decoded;
}

/**
 * Build a structured log entry for consistent CloudWatch ingestion.
 */
function structuredLog(level, message, metadata = {}) {
  const entry = {
    timestamp: new Date().toISOString(),
    level,
    message,
    functionName: process.env.AWS_LAMBDA_FUNCTION_NAME || "unknown",
    requestId: metadata.requestId || "unknown",
    ...metadata,
  };
  console.log(JSON.stringify(entry));
}

/**
 * Create an S3 client scoped to a specific region (or default).
 */
function createS3Client(regionName) {
  const config = {};
  if (regionName) {
    config.region = regionName;
  }
  return new S3Client(config);
}

/**
 * Copy a single object to a target bucket with AES256 encryption.
 */
async function copyObject({ srcBucket, srcKey, targetBucket, regionName, requestId }) {
  const s3 = createS3Client(regionName);
  const targetLabel = regionName ? `${targetBucket}@${regionName}` : targetBucket;

  structuredLog("INFO", "Initiating object copy", {
    requestId,
    srcBucket,
    srcKey,
    targetBucket: targetLabel,
  });

  const copySource = `${srcBucket}/${srcKey}`;

  const command = new CopyObjectCommand({
    Bucket: targetBucket,
    Key: srcKey,
    CopySource: copySource,
    MetadataDirective: "COPY",
    ServerSideEncryption: "AES256",
  });

  const result = await s3.send(command);

  structuredLog("INFO", "Object copy succeeded", {
    requestId,
    srcBucket,
    srcKey,
    targetBucket: targetLabel,
    versionId: result.VersionId || "none",
  });

  return { targetBucket: targetLabel, success: true };
}

/**
 * Publish a notification to SNS (if configured).
 */
async function publishNotification({ topicArn, subject, message, requestId }) {
  if (!topicArn) return;

  const sns = new SNSClient({});
  const command = new PublishCommand({
    TopicArn: topicArn,
    Subject: subject.substring(0, 100),
    Message: JSON.stringify(message, null, 2),
    MessageAttributes: {
      EventType: { DataType: "String", StringValue: message.eventType || "S3Copy" },
      Status: { DataType: "String", StringValue: message.status || "UNKNOWN" },
    },
  });

  try {
    await sns.send(command);
    structuredLog("INFO", "SNS notification sent", { requestId, topicArn });
  } catch (err) {
    structuredLog("ERROR", "Failed to send SNS notification", {
      requestId,
      topicArn,
      error: err.message,
    });
  }
}

/**
 * Process a single S3 event record.
 */
async function processRecord(record, { targets, snsTopicArn, requestId }) {
  const srcBucket = record.s3.bucket.name;
  const srcKey = sanitizeKey(record.s3.object.key);
  const objectSize = record.s3.object.size || 0;

  structuredLog("INFO", "Processing S3 event record", {
    requestId,
    srcBucket,
    srcKey,
    objectSize,
    eventName: record.eventName,
  });

  const results = [];
  const errors = [];

  for (const target of targets) {
    try {
      const result = await copyObject({
        srcBucket,
        srcKey,
        targetBucket: target.bucketName,
        regionName: target.regionName,
        requestId,
      });
      results.push(result);
    } catch (err) {
      const targetLabel = target.regionName
        ? `${target.bucketName}@${target.regionName}`
        : target.bucketName;

      structuredLog("ERROR", "Object copy failed", {
        requestId,
        srcBucket,
        srcKey,
        targetBucket: targetLabel,
        error: err.message,
        errorCode: err.name,
      });

      errors.push({ targetBucket: targetLabel, error: err.message });
    }
  }

  // Send SNS notification with copy results
  const status = errors.length === 0 ? "SUCCESS" : errors.length === targets.length ? "FAILURE" : "PARTIAL";

  await publishNotification({
    topicArn: snsTopicArn,
    subject: `S3 Copy ${status}: ${srcKey}`,
    message: {
      eventType: "S3ObjectCopy",
      status,
      srcBucket,
      srcKey,
      objectSize,
      timestamp: new Date().toISOString(),
      successCount: results.length,
      failureCount: errors.length,
      results,
      errors,
    },
    requestId,
  });

  if (errors.length > 0) {
    throw new Error(
      `Failed to copy '${srcKey}' to ${errors.length} target(s): ${errors.map((e) => e.targetBucket).join(", ")}`
    );
  }
}

/**
 * Lambda handler entry point.
 */
export const handler = async (event, context) => {
  const requestId = context.awsRequestId;

  structuredLog("INFO", "Lambda invocation started", {
    requestId,
    recordCount: event.Records ? event.Records.length : 0,
  });

  try {
    validateEnvironment();
  } catch (err) {
    structuredLog("FATAL", "Environment validation failed", {
      requestId,
      error: err.message,
    });
    throw err;
  }

  if (!event.Records || !Array.isArray(event.Records) || event.Records.length === 0) {
    structuredLog("WARN", "No records in event payload", { requestId });
    return { statusCode: 200, body: "No records to process" };
  }

  const targets = parseTargetBuckets(process.env.TARGET_BUCKETS);
  const snsTopicArn = process.env.SNS_TOPIC_ARN || "";

  const errors = [];

  for (const record of event.Records) {
    try {
      await processRecord(record, { targets, snsTopicArn, requestId });
    } catch (err) {
      errors.push(err.message);
    }
  }

  if (errors.length > 0) {
    const errorMsg = `${errors.length} of ${event.Records.length} record(s) failed processing`;
    structuredLog("ERROR", errorMsg, { requestId, errors });
    throw new Error(errorMsg);
  }

  structuredLog("INFO", "Lambda invocation completed successfully", {
    requestId,
    processedRecords: event.Records.length,
  });

  return {
    statusCode: 200,
    body: `Successfully processed ${event.Records.length} record(s)`,
  };
};
