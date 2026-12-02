# One-time bootstrap, applied ONCE by an admin. Creates a scoped deployer role so every later
# `tofu apply` of ../ runs without admin. The deployer can only touch resources named ${var.name}-*.
terraform {
  required_version = ">= 1.8"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

variable "name" {
  type    = string
  default = "ergo-roaster"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "owner" {
  type = string
}

variable "trusted_principal_arns" {
  type        = list(string)
  description = "Who may assume the deployer (e.g. your SSO role ARN). Empty = any principal in this account with sts:AssumeRole on it."
  default     = []
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = var.name, Owner = var.owner, CostCenter = "reinvent-2026-hackathon", ManagedBy = "opentofu" }
  }
}

data "aws_caller_identity" "me" {}
data "aws_partition" "p" {}

locals {
  acct = data.aws_caller_identity.me.account_id
  part = data.aws_partition.p.partition
  arn  = "arn:${local.part}"
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = length(var.trusted_principal_arns) > 0 ? var.trusted_principal_arns : ["${local.arn}:iam::${local.acct}:root"]
    }
  }
}

resource "aws_iam_role" "deployer" {
  name                 = "${var.name}-deployer"
  description          = "Scoped deploy role for ${var.name}; can only manage ${var.name}-* resources"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "deployer" {
  statement {
    sid = "LambdaScoped"
    actions = [
      "lambda:CreateFunction", "lambda:DeleteFunction", "lambda:GetFunction", "lambda:GetFunctionConfiguration",
      "lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration", "lambda:ListVersionsByFunction",
      "lambda:GetFunctionCodeSigningConfig", "lambda:GetPolicy", "lambda:AddPermission", "lambda:RemovePermission",
      "lambda:CreateFunctionUrlConfig", "lambda:UpdateFunctionUrlConfig", "lambda:DeleteFunctionUrlConfig",
      "lambda:GetFunctionUrlConfig", "lambda:TagResource", "lambda:UntagResource", "lambda:ListTags",
      "lambda:GetRuntimeManagementConfig", "lambda:GetFunctionRecursionConfig", "lambda:GetFunctionConcurrency",
      "lambda:PutFunctionConcurrency", "lambda:DeleteFunctionConcurrency",
    ]
    resources = ["${local.arn}:lambda:${var.region}:${local.acct}:function:${var.name}-*"]
  }
  statement {
    sid = "IamRoleScoped"
    actions = ["iam:CreateRole", "iam:DeleteRole", "iam:GetRole", "iam:TagRole", "iam:UntagRole", "iam:UpdateAssumeRolePolicy",
      "iam:PutRolePolicy", "iam:GetRolePolicy", "iam:DeleteRolePolicy", "iam:ListRolePolicies",
    "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:UpdateRole"]
    resources = ["${local.arn}:iam::${local.acct}:role/${var.name}-*"]
  }
  statement {
    sid       = "AttachOnlyKnownPolicies"
    actions   = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
    resources = ["${local.arn}:iam::${local.acct}:role/${var.name}-*"]
    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = ["${local.arn}:iam::aws:policy/SecurityAudit", "${local.arn}:iam::${local.acct}:policy/${var.name}-*"]
    }
  }
  statement {
    sid = "ManagedPolicyScoped"
    actions = ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions",
    "iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:TagPolicy", "iam:UntagPolicy", "iam:ListEntitiesForPolicy"]
    resources = ["${local.arn}:iam::${local.acct}:policy/${var.name}-*"]
  }
  statement {
    sid       = "PassRoleToLambdaOnly"
    actions   = ["iam:PassRole"]
    resources = ["${local.arn}:iam::${local.acct}:role/${var.name}-*"]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["lambda.amazonaws.com"]
    }
  }
  statement {
    sid = "LogsScoped"
    actions = ["logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:PutRetentionPolicy", "logs:DeleteRetentionPolicy",
    "logs:TagResource", "logs:UntagResource", "logs:ListTagsForResource", "logs:TagLogGroup", "logs:ListTagsLogGroup"]
    resources = ["${local.arn}:logs:${var.region}:${local.acct}:log-group:/aws/lambda/${var.name}-*"]
  }
  statement {
    sid = "SsmScoped"
    actions = ["ssm:PutParameter", "ssm:GetParameter", "ssm:GetParameters", "ssm:DeleteParameter",
    "ssm:AddTagsToResource", "ssm:RemoveTagsFromResource", "ssm:ListTagsForResource"]
    resources = ["${local.arn}:ssm:${var.region}:${local.acct}:parameter/${var.name}/*"]
  }
  statement {
    sid = "DynamoScoped"
    actions = ["dynamodb:CreateTable", "dynamodb:DeleteTable", "dynamodb:DescribeTable", "dynamodb:UpdateTable",
      "dynamodb:DescribeTimeToLive", "dynamodb:UpdateTimeToLive", "dynamodb:DescribeContinuousBackups",
    "dynamodb:UpdateContinuousBackups", "dynamodb:TagResource", "dynamodb:UntagResource", "dynamodb:ListTagsOfResource"]
    resources = ["${local.arn}:dynamodb:${var.region}:${local.acct}:table/${var.name}-*"]
  }
  statement {
    sid = "GuardrailsInAccountRegion" # guardrail ids are random, so scope is account+region, not name
    actions = ["bedrock:CreateGuardrail", "bedrock:GetGuardrail", "bedrock:UpdateGuardrail", "bedrock:DeleteGuardrail",
      "bedrock:CreateGuardrailVersion", "bedrock:ListGuardrails", "bedrock:TagResource", "bedrock:UntagResource",
    "bedrock:ListTagsForResource"]
    resources = ["${local.arn}:bedrock:${var.region}:${local.acct}:guardrail/*"]
  }
  statement {
    sid = "AlarmsScoped"
    actions = ["cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms", "cloudwatch:TagResource",
    "cloudwatch:UntagResource", "cloudwatch:ListTagsForResource"]
    resources = ["${local.arn}:cloudwatch:${var.region}:${local.acct}:alarm:${var.name}-*"]
  }
  statement {
    sid = "ReadOnlyDescribes" # list/describe APIs that don't support resource-level permissions
    actions = ["logs:DescribeLogGroups", "ssm:DescribeParameters", "cloudwatch:DescribeAlarms",
    "iam:GetPolicy", "iam:GetPolicyVersion", "sts:GetCallerIdentity", "lambda:ListFunctions"]
    resources = ["*"]
  }
}

# Customer-managed (the org SCP denies inline iam:PutRolePolicy).
resource "aws_iam_policy" "deployer" {
  name   = "${var.name}-deployer"
  policy = data.aws_iam_policy_document.deployer.json
}

resource "aws_iam_role_policy_attachment" "deployer" {
  role       = aws_iam_role.deployer.name
  policy_arn = aws_iam_policy.deployer.arn
}

output "deployer_role_arn" {
  value = aws_iam_role.deployer.arn
}
