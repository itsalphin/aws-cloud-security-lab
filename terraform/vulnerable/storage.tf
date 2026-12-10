locals {
  public_bucket = "cloudlab-public-${local.account_id}"
  acl_bucket    = "cloudlab-acl-${local.account_id}"
  trail_bucket  = "cloudlab-cloudtrail-${local.account_id}"
  demo_bucket   = "cloudlab-demo-${local.account_id}"
}

# ------------------------------------------------------------------- public policy
resource "aws_s3_bucket" "public" {
  bucket        = local.public_bucket
  force_destroy = true
  tags          = local.planted_tags
}

# PLANTED GT-05: bucket-level Block Public Access off.
resource "aws_s3_bucket_public_access_block" "public" {
  bucket                  = aws_s3_bucket.public.id
  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_ownership_controls" "public" {
  bucket = aws_s3_bucket.public.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# PLANTED GT-04: anyone on the internet can read every object.
resource "aws_s3_bucket_policy" "public" {
  count  = var.existing_account_mode ? 0 : 1
  bucket = aws_s3_bucket.public.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PlantedPublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.public.arn}/*"
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.public, aws_s3_account_public_access_block.planted]
}

resource "aws_s3_object" "public_readme" {
  bucket       = aws_s3_bucket.public.id
  key          = "readme.txt"
  content      = local.dummy_text
  content_type = "text/plain"
}

# ---------------------------------------------------------------------- public ACL
resource "aws_s3_bucket" "acl" {
  bucket        = local.acl_bucket
  force_destroy = true
  tags          = local.planted_tags
}

# PLANTED GT-25: Block Public Access off, so ACLs can make objects public.
resource "aws_s3_bucket_public_access_block" "acl" {
  bucket                  = aws_s3_bucket.acl.id
  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_ownership_controls" "acl" {
  bucket = aws_s3_bucket.acl.id
  rule {
    object_ownership = "ObjectWriter" # ACLs enabled (legacy behaviour)
  }
}

# PLANTED GT-06: one object readable by everyone through its ACL.
resource "aws_s3_object" "acl_public" {
  count        = var.existing_account_mode ? 0 : 1
  bucket       = aws_s3_bucket.acl.id
  key          = "shared/report.txt"
  content      = local.dummy_text
  content_type = "text/plain"
  acl          = "public-read"
  depends_on   = [aws_s3_bucket_ownership_controls.acl, aws_s3_bucket_public_access_block.acl, aws_s3_account_public_access_block.planted]
}

# ------------------------------------------------------------- CloudTrail log bucket
# NEGATIVE NEG-02: private, TLS-only, versioned. PLANTED GT-24: no access logging.
resource "aws_s3_bucket" "trail" {
  bucket        = local.trail_bucket
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "trail" {
  bucket = aws_s3_bucket.trail.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "trail" {
  bucket = aws_s3_bucket.trail.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail.arn}/AWSLogs/${local.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "aws:SourceArn" = local.trail_arn
          }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.trail.arn, "${aws_s3_bucket.trail.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.trail]
}

# --------------------------------------------------------------------- demo bucket
# DEMO target and NEGATIVE NEG-01: starts private. simulate_attacks.py makes it public
# and the remediator must revert it. Its policy includes a Principal "*" statement that
# is pinned to a VPC endpoint: a correct scanner must NOT call that public.
resource "aws_s3_bucket" "demo" {
  bucket        = local.demo_bucket
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "demo" {
  bucket                  = aws_s3_bucket.demo.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "demo" {
  bucket = aws_s3_bucket.demo.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "demo" {
  bucket = aws_s3_bucket.demo.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_policy" "demo" {
  bucket = aws_s3_bucket.demo.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.demo.arn, "${aws_s3_bucket.demo.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "ReadOnlyThroughLabEndpoint"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.demo.arn}/*"
        Condition = { StringEquals = { "aws:SourceVpce" = "vpce-00000000000000000" } }
      },
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.demo]
}

resource "aws_s3_object" "demo_readme" {
  bucket       = aws_s3_bucket.demo.id
  key          = "readme.txt"
  content      = local.dummy_text
  content_type = "text/plain"
}
