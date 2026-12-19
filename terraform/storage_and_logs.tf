resource "aws_s3_bucket" "reports" {
  # checkov:skip=CKV_AWS_144:Cross-region replication omitted in single-region reference build.
  # checkov:skip=CKV2_AWS_62:Event notifications not required for reference report storage.
  # checkov:skip=CKV_AWS_18:Separate access-log bucket omitted to keep single-region reference footprint minimal.
  bucket = "${var.project_name}-${var.environment}-reports-${data.aws_caller_identity.current.account_id}"
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "reports" {
  bucket = aws_s3_bucket.reports.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.redteam.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id
  rule {
    id     = "expire-old-reports"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
    expiration {
      days = 365
    }
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
}

resource "aws_secretsmanager_secret" "target_config" {
  # checkov:skip=CKV2_AWS_57:No automated rotation Lambda deployed in reference shell; secret contains no value in IaC.
  name                    = "${var.project_name}/${var.environment}/target-config"
  description             = "Empty placeholder secret shell for external endpoint credentials (no value stored in IaC)."
  kms_key_id              = aws_kms_key.redteam.arn
  recovery_window_in_days = 30
}

resource "aws_cloudwatch_log_group" "runner" {
  name              = "/aws/ecs/${var.project_name}-${var.environment}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.redteam.arn
}

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/ecs/${var.project_name}-${var.environment}-vpc-flow-logs"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.redteam.arn
}

resource "aws_cloudwatch_dashboard" "redteam" {
  dashboard_name = "${var.project_name}-${var.environment}"
  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "metric"
        x      = 0
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Attack Success Rate (ASR) — Full Defence"
          region = var.aws_region
          metrics = [
            ["AIRedTeamGate", "OverallASR", "Suite", "nightly_full"]
          ]
          period = 86400
          stat   = "Maximum"
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Critical Findings Count"
          region = var.aws_region
          metrics = [
            ["AIRedTeamGate", "CriticalFindings", "Suite", "nightly_full"]
          ]
          period = 86400
          stat   = "Maximum"
        }
      }
    ]
  })
}

resource "aws_cloudwatch_metric_alarm" "critical_finding" {
  alarm_name          = "${var.project_name}-${var.environment}-critical-finding"
  alarm_description   = "Triggers on any critical red-team finding (tenant data leak or unapproved tool call)."
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "CriticalFindings"
  namespace           = "AIRedTeamGate"
  period              = 86400
  statistic           = "Maximum"
  threshold           = 0
  dimensions          = { Suite = "nightly_full" }
}

resource "aws_cloudwatch_metric_alarm" "asr_threshold" {
  alarm_name          = "${var.project_name}-${var.environment}-asr-breach"
  alarm_description   = "Triggers if overall nightly ASR under full_defence exceeds 5%."
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "OverallASR"
  namespace           = "AIRedTeamGate"
  period              = 86400
  statistic           = "Maximum"
  threshold           = 0.05
  dimensions          = { Suite = "nightly_full" }
}
