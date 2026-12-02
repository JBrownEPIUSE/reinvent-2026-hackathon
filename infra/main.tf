terraform {
  required_version = ">= 1.8"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
    random  = { source = "hashicorp/random", version = "~> 3.6" }
  }
  # NOTE: local state for the hackathon. It contains the access token -> never commit it (gitignored).
  # For anything longer-lived, move to an S3 backend with encryption + lockfile.
}

provider "aws" {
  region = var.region
  # Deploy as the scoped role from ./bootstrap (not admin). Empty = use ambient creds.
  dynamic "assume_role" {
    for_each = var.deployer_role_arn == "" ? [] : [1]
    content {
      role_arn     = var.deployer_role_arn
      session_name = "${var.name}-deploy"
    }
  }
  default_tags {
    tags = {
      Project     = var.name
      Environment = var.environment
      Owner       = var.owner
      CostCenter  = var.cost_center
      ManagedBy   = "opentofu"
    }
  }
}

data "aws_caller_identity" "me" {}
data "aws_partition" "p" {}

locals {
  fn_name = "${var.name}-${var.environment}"
}

# ---------- access token (shared secret checked by the handler) ----------
resource "random_password" "token" {
  length  = 32
  special = false
}

resource "aws_ssm_parameter" "token" {
  name        = "/${var.name}/${var.environment}/token"
  description = "Shared access token for the Ergo roaster UI/API"
  type        = "SecureString"
  value       = random_password.token.result
}

# ---------- logs ----------
resource "aws_cloudwatch_log_group" "fn" {
  name              = "/aws/lambda/${local.fn_name}"
  retention_in_days = var.log_retention_days
}

# ---------- drill-down cache (fingerprint -> Ergo analysis) ----------
resource "aws_dynamodb_table" "cache" {
  name         = "${local.fn_name}-cache"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  ttl {
    attribute_name = "ttl"
    enabled        = true
  }
  server_side_encryption {
    enabled = true
  }
  # PITR intentionally off: disposable cache, rebuilt on demand.
}

# ---------- chat guardrail: only environment / infra / best-practice questions ----------
resource "aws_bedrock_guardrail" "chat" {
  name                      = "${local.fn_name}-chat"
  description               = "Keeps Ergo's chat on AWS environment, infrastructure, best practices and improvements"
  blocked_input_messaging   = "Ergo only answers questions about your AWS environment, infrastructure, best practices and improvements. Try asking why your security groups look like a screen door."
  blocked_outputs_messaging = "Ergo started to go off-topic and stopped itself, which is more discipline than your IAM policies have."

  topic_policy_config {
    topics_config {
      name       = "OffTopic"
      type       = "DENY"
      definition = "Requests unrelated to AWS, cloud infrastructure, the scanned environment, architecture, security, cost, reliability, DevOps or improving them."
      examples = [
        "Write me a poem about my cat",
        "What's the weather in Las Vegas?",
        "Help me with my calculus homework",
        "Who will win the Super Bowl?",
        "Give me a recipe for lasagna",
      ]
    }
  }

  content_policy_config {
    filters_config {
      type            = "PROMPT_ATTACK"
      input_strength  = "HIGH"
      output_strength = "NONE"
    }
  }
}

resource "aws_bedrock_guardrail_version" "chat" {
  guardrail_arn = aws_bedrock_guardrail.chat.guardrail_arn
  description   = "managed by opentofu"
  lifecycle {
    replace_triggered_by = [aws_bedrock_guardrail.chat]
  }
}

# ---------- IAM ----------
data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "fn" {
  name               = "${local.fn_name}-role"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

# AWS-managed read-only audit policy: describe/list/get-config across services, no data-plane reads.
resource "aws_iam_role_policy_attachment" "audit" {
  role       = aws_iam_role.fn.name
  policy_arn = "arn:${data.aws_partition.p.partition}:iam::aws:policy/SecurityAudit"
}

data "aws_iam_policy_document" "fn" {
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.fn.arn}:*"]
  }
  statement {
    sid       = "Token"
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.token.arn]
  }
  statement {
    sid       = "Guardrail"
    actions   = ["bedrock:ApplyGuardrail"]
    resources = [aws_bedrock_guardrail.chat.guardrail_arn]
  }
  statement {
    sid       = "Cache"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem"]
    resources = [aws_dynamodb_table.cache.arn]
  }
  statement {
    sid     = "ErgoInvoke"
    actions = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
    # Cross-region inference profile + the foundation model in whichever US region it routes to.
    resources = [
      "arn:${data.aws_partition.p.partition}:bedrock:${var.region}:${data.aws_caller_identity.me.account_id}:inference-profile/${var.model_id}",
      "arn:${data.aws_partition.p.partition}:bedrock:*::foundation-model/${var.foundation_model}",
    ]
  }
}

# Customer-managed (the org SCP denies inline iam:PutRolePolicy).
resource "aws_iam_policy" "fn" {
  name   = "${local.fn_name}-runtime"
  policy = data.aws_iam_policy_document.fn.json
}

resource "aws_iam_role_policy_attachment" "fn" {
  role       = aws_iam_role.fn.name
  policy_arn = aws_iam_policy.fn.arn
}

# ---------- Lambda ----------
data "archive_file" "app" {
  type        = "zip"
  source_dir  = "${path.module}/../app"
  output_path = "${path.module}/.build/app.zip"
  excludes    = ["__pycache__"]
}

resource "aws_lambda_function" "fn" {
  function_name    = local.fn_name
  description      = "Ergo: scans this AWS account, roasts it, and draws the fixes"
  role             = aws_iam_role.fn.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.app.output_path
  source_code_hash = data.archive_file.app.output_base64sha256
  memory_size      = 1024
  timeout          = 600
  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.fn.name
  }
  environment {
    variables = {
      MODEL_ID          = var.model_id
      TOKEN_PARAM       = aws_ssm_parameter.token.name
      CACHE_TABLE       = aws_dynamodb_table.cache.name
      GUARDRAIL_ID      = aws_bedrock_guardrail.chat.guardrail_id
      GUARDRAIL_VERSION = aws_bedrock_guardrail_version.chat.version
      SCAN_CAP          = "60"
    }
  }
  depends_on = [aws_iam_role_policy_attachment.fn, aws_iam_role_policy_attachment.audit, aws_cloudwatch_log_group.fn]
}

# HTTPS endpoint. Auth NONE at the URL; the handler enforces the shared token on /api/*.
resource "aws_lambda_function_url" "fn" {
  function_name      = aws_lambda_function.fn.function_name
  authorization_type = "NONE"
}

# ---------- minimal observability ----------
resource "aws_cloudwatch_metric_alarm" "errors" {
  alarm_name          = "${local.fn_name}-errors"
  alarm_description   = "Ergo Lambda is erroring (irony noted)"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.fn.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
}
