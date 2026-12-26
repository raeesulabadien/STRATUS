resource "aws_kms_key" "storage_cmk" {
  description             = "Customer-managed KMS key for S3 encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_s3_bucket" "secure_archive" {
  bucket = "stratus-hardened-archive-2026"
}

resource "aws_s3_bucket_public_access_block" "secure_archive_block" {
  bucket                  = aws_s3_bucket.secure_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure_archive_sse" {
  bucket = aws_s3_bucket.secure_archive.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.storage_cmk.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "secure_archive_ver" {
  bucket = aws_s3_bucket.secure_archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "secure_archive_log" {
  bucket        = aws_s3_bucket.secure_archive.id
  target_bucket = "stratus-central-audit-logs"
  target_prefix = "s3-access/"
}
