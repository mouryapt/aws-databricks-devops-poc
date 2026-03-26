terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "environment" {
  description = "Deployment environment"
  type        = string
}

variable "vpc_id" {
  description = "VPC ID for Databricks workspace"
  type        = string
}

variable "private_subnet_ids" {
  description = "Private subnet IDs for Databricks nodes"
  type        = list(string)
}

variable "databricks_security_group_id" {
  description = "Security group for Databricks nodes"
  type        = string
}

variable "workspace_name" {
  description = "Name of the Databricks workspace"
  type        = string
  default     = "ai-platform-databricks"
}

variable "delta_lake_bucket" {
  description = "S3 bucket name for Delta Lake storage"
  type        = string
}

# S3 bucket for Delta Lake storage
resource "aws_s3_bucket" "delta_lake" {
  bucket = var.delta_lake_bucket

  tags = {
    Name        = "delta-lake-${var.environment}"
    Environment = var.environment
    Purpose     = "databricks-delta-lake"
    ManagedBy   = "terraform"
  }
}

resource "aws_s3_bucket_versioning" "delta_lake" {
  bucket = aws_s3_bucket.delta_lake.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "delta_lake" {
  bucket = aws_s3_bucket.delta_lake.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.delta_lake.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "delta_lake" {
  bucket = aws_s3_bucket.delta_lake.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_kms_key" "delta_lake" {
  description             = "KMS key for Delta Lake S3 encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  tags = {
    Name        = "delta-lake-kms-${var.environment}"
    Environment = var.environment
  }
}

# IAM role for Databricks EC2 nodes (instance profile)
resource "aws_iam_role" "databricks_instance" {
  name = "databricks-instance-role-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
      }
    ]
  })

  tags = {
    Name        = "databricks-instance-role-${var.environment}"
    Environment = var.environment
    ManagedBy   = "terraform"
  }
}

resource "aws_iam_role_policy" "databricks_s3_access" {
  name = "databricks-s3-delta-lake-access"
  role = aws_iam_role.databricks_instance.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:DeleteObject",
          "s3:ListBucket",
          "s3:GetBucketLocation"
        ]
        Resource = [
          aws_s3_bucket.delta_lake.arn,
          "${aws_s3_bucket.delta_lake.arn}/*"
        ]
      },
      {
        Effect = "Allow"
        Action = [
          "kms:Decrypt",
          "kms:GenerateDataKey",
          "kms:DescribeKey"
        ]
        Resource = aws_kms_key.delta_lake.arn
      }
    ]
  })
}

resource "aws_iam_instance_profile" "databricks" {
  name = "databricks-instance-profile-${var.environment}"
  role = aws_iam_role.databricks_instance.name
}

# Cross-account role for Databricks control plane
resource "aws_iam_role" "databricks_cross_account" {
  name = "databricks-cross-account-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::414351767826:root"
        }
        Condition = {
          StringEquals = {
            "sts:ExternalId" = "databricks-${var.environment}-external-id"
          }
        }
      }
    ]
  })

  tags = {
    Name        = "databricks-cross-account-${var.environment}"
    Environment = var.environment
    ManagedBy   = "terraform"
  }
}

resource "aws_iam_role_policy" "databricks_cross_account" {
  name = "databricks-cross-account-policy"
  role = aws_iam_role.databricks_cross_account.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "ec2:AllocateAddress",
          "ec2:AssignPrivateIpAddresses",
          "ec2:AttachInternetGateway",
          "ec2:AuthorizeSecurityGroupEgress",
          "ec2:AuthorizeSecurityGroupIngress",
          "ec2:CreateInternetGateway",
          "ec2:CreateNatGateway",
          "ec2:CreateRoute",
          "ec2:CreateSecurityGroup",
          "ec2:CreateSubnet",
          "ec2:CreateTags",
          "ec2:CreateVpc",
          "ec2:DescribeAvailabilityZones",
          "ec2:DescribeInstances",
          "ec2:DescribeInternetGateways",
          "ec2:DescribeNatGateways",
          "ec2:DescribeNetworkInterfaces",
          "ec2:DescribePrefixLists",
          "ec2:DescribeRouteTables",
          "ec2:DescribeSecurityGroups",
          "ec2:DescribeSubnets",
          "ec2:DescribeVpcs",
          "ec2:RunInstances",
          "ec2:TerminateInstances"
        ]
        Resource = "*"
      }
    ]
  })
}

# Lifecycle automation: S3 lifecycle rules for Delta Lake cost management
resource "aws_s3_bucket_lifecycle_configuration" "delta_lake" {
  bucket = aws_s3_bucket.delta_lake.id

  rule {
    id     = "delta-log-cleanup"
    status = "Enabled"

    filter {
      prefix = "_delta_log/"
    }

    expiration {
      days = 90
    }
  }

  rule {
    id     = "old-versions-cleanup"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

output "delta_lake_bucket_name" {
  value = aws_s3_bucket.delta_lake.bucket
}

output "delta_lake_bucket_arn" {
  value = aws_s3_bucket.delta_lake.arn
}

output "databricks_instance_profile_arn" {
  value = aws_iam_instance_profile.databricks.arn
}

output "databricks_cross_account_role_arn" {
  value = aws_iam_role.databricks_cross_account.arn
}

output "delta_lake_kms_key_arn" {
  value = aws_kms_key.delta_lake.arn
}
