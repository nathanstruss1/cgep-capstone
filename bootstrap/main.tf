######################################################################
# One-time setup, applied by a person with admin rights in the sandbox:
# remote state, and the two roles GitHub Actions uses instead of keys.
######################################################################

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project   = "acme-health-intake"
      ManagedBy = "terraform"
      Component = "grc-bootstrap"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id  = data.aws_caller_identity.current.account_id
  name_prefix = "acme-health-intake"
  oidc_host   = "token.actions.githubusercontent.com"
  oidc_arn    = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : "arn:aws:iam::${local.account_id}:oidc-provider/${local.oidc_host}"

  # Repositories created after 15 July 2026 send numeric ids in the subject.
  subject = var.immutable_subject ? "repo:${var.github_owner}@${var.github_owner_id}/${var.github_repo}@${var.github_repo_id}" : "repo:${var.github_owner}/${var.github_repo}"
}

######################################################################
# Remote state
######################################################################

resource "aws_kms_key" "state" {
  #checkov:skip=CKV2_AWS_64:The default key policy delegates to IAM, which is intended
  description             = "Acme Health intake: Terraform state"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_s3_bucket" "state" {
  #checkov:skip=CKV2_AWS_62:No consumer for object events; CloudTrail covers detection
  #checkov:skip=CKV_AWS_144:Single-region by design; listed as an open gap in WRITEUP.md
  #checkov:skip=CKV_AWS_18:Only two pipeline roles and account admins can read state
  #checkov:skip=CKV2_AWS_61:Old state versions are kept for recovery
  bucket = "${local.name_prefix}-tfstate-${local.account_id}"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.state.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "state_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = data.aws_iam_policy_document.state_bucket.json

  depends_on = [aws_s3_bucket_public_access_block.state]
}

######################################################################
# GitHub Actions identity
######################################################################

resource "aws_iam_openid_connect_provider" "github" {
  count          = var.create_oidc_provider ? 1 : 0
  url            = "https://${local.oidc_host}"
  client_id_list = ["sts.amazonaws.com"]
}

data "aws_iam_policy_document" "trust" {
  # plan: pull requests and the scheduled drift check.
  # apply: code already merged to main, nothing else.
  for_each = {
    plan  = ["${local.subject}:pull_request", "${local.subject}:ref:refs/heads/main"]
    apply = ["${local.subject}:ref:refs/heads/main"]
  }

  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [local.oidc_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:sub"
      values   = each.value
    }
  }
}

resource "aws_iam_role" "github" {
  for_each             = data.aws_iam_policy_document.trust
  name                 = "${local.name_prefix}-github-${each.key}"
  assume_role_policy   = each.value.json
  max_session_duration = 3600
}

# Both roles need to read configuration to refresh state.
resource "aws_iam_role_policy_attachment" "read" {
  for_each   = aws_iam_role.github
  role       = each.value.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# ReadOnlyAccess can read data as well as settings. Neither pipeline role may
# read a patient record, and neither may shorten or bypass an evidence lock.
data "aws_iam_policy_document" "guardrails" {
  statement {
    sid    = "NeverReadPatientData"
    effect = "Deny"
    actions = [
      "dynamodb:BatchGetItem",
      "dynamodb:GetItem",
      "dynamodb:GetRecords",
      "dynamodb:PartiQLSelect",
      "dynamodb:Query",
      "dynamodb:Scan",
      "s3:GetObject",
      "s3:GetObjectVersion",
      "sqs:ReceiveMessage",
    ]
    resources = [
      "arn:aws:dynamodb:*:${local.account_id}:table/${local.name_prefix}-*",
      "arn:aws:s3:::${local.name_prefix}-uploads-*/*",
      "arn:aws:sqs:*:${local.account_id}:${local.name_prefix}-*",
    ]
  }

  statement {
    sid    = "NeverWeakenEvidence"
    effect = "Deny"
    actions = [
      "s3:BypassGovernanceRetention",
      "s3:DeleteObjectVersion",
      "s3:PutObjectRetention",
    ]
    resources = ["arn:aws:s3:::${local.name_prefix}-evidence-*/*"]
  }
}

resource "aws_iam_role_policy" "guardrails" {
  for_each = aws_iam_role.github
  name     = "guardrails"
  role     = each.value.id
  policy   = data.aws_iam_policy_document.guardrails.json
}

data "aws_iam_policy_document" "state_read" {
  statement {
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
  }

  statement {
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.state.arn]
  }
}

resource "aws_iam_role_policy" "state_read" {
  name   = "read-state"
  role   = aws_iam_role.github["plan"].id
  policy = data.aws_iam_policy_document.state_read.json
}

data "aws_iam_policy_document" "deploy" {
  #checkov:skip=CKV_AWS_109:EC2, API Gateway and KMS assign random ids, so these cannot be limited by name; see WRITEUP.md
  #checkov:skip=CKV_AWS_111:EC2, API Gateway and KMS assign random ids, so these cannot be limited by name; see WRITEUP.md
  #checkov:skip=CKV_AWS_356:EC2, API Gateway and KMS assign random ids, so these cannot be limited by name; see WRITEUP.md
  statement {
    sid       = "State"
    actions   = ["s3:DeleteObject", "s3:GetObject", "s3:ListBucket", "s3:PutObject"]
    resources = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
  }

  # Services whose resources can be limited to this project's names.
  statement {
    sid = "ManageNamedResources"
    actions = [
      "cloudtrail:*",
      "cloudwatch:*",
      "dynamodb:*",
      "lambda:*",
      "logs:*",
      "s3:*",
      "sns:*",
      "sqs:*",
    ]
    resources = [
      "arn:aws:cloudtrail:*:${local.account_id}:trail/${local.name_prefix}-*",
      "arn:aws:cloudwatch:*:${local.account_id}:alarm:${local.name_prefix}-*",
      "arn:aws:dynamodb:*:${local.account_id}:table/${local.name_prefix}-*",
      "arn:aws:lambda:*:${local.account_id}:function:${local.name_prefix}-*",
      "arn:aws:logs:*:${local.account_id}:log-group:/acme-health/*",
      "arn:aws:logs:*:${local.account_id}:log-group:/aws/lambda/${local.name_prefix}-*",
      "arn:aws:s3:::${local.name_prefix}-evidence-*",
      "arn:aws:s3:::${local.name_prefix}-trail-*",
      "arn:aws:s3:::${local.name_prefix}-uploads-*",
      "arn:aws:sns:*:${local.account_id}:${local.name_prefix}-*",
      "arn:aws:sqs:*:${local.account_id}:${local.name_prefix}-*",
    ]
  }

  # Services that assign random ids, so names cannot be used as a limit.
  statement {
    sid = "ManageUnnamedResources"
    actions = [
      "apigateway:DELETE",
      "apigateway:GET",
      "apigateway:PATCH",
      "apigateway:POST",
      "apigateway:PUT",
      "apigateway:TagResource",
      "ec2:AssociateRouteTable",
      "ec2:AttachInternetGateway",
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:CreateFlowLogs",
      "ec2:CreateInternetGateway",
      "ec2:CreateRoute",
      "ec2:CreateRouteTable",
      "ec2:CreateSecurityGroup",
      "ec2:CreateSubnet",
      "ec2:CreateTags",
      "ec2:CreateVpc",
      "ec2:CreateVpcEndpoint",
      "ec2:DeleteFlowLogs",
      "ec2:DeleteInternetGateway",
      "ec2:DeleteNetworkInterface",
      "ec2:DeleteRoute",
      "ec2:DeleteRouteTable",
      "ec2:DeleteSecurityGroup",
      "ec2:DeleteSubnet",
      "ec2:DeleteTags",
      "ec2:DeleteVpc",
      "ec2:DeleteVpcEndpoints",
      "ec2:DetachInternetGateway",
      "ec2:DisassociateRouteTable",
      "ec2:ModifySecurityGroupRules",
      "ec2:ModifySubnetAttribute",
      "ec2:ModifyVpcAttribute",
      "ec2:ModifyVpcEndpoint",
      "ec2:RevokeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:UpdateSecurityGroupRuleDescriptionsEgress",
      "kms:CreateAlias",
      "kms:CreateGrant",
      "kms:CreateKey",
      "kms:Decrypt",
      "kms:DeleteAlias",
      "kms:EnableKeyRotation",
      "kms:Encrypt",
      "kms:GenerateDataKey",
      "kms:PutKeyPolicy",
      "kms:ScheduleKeyDeletion",
      "kms:TagResource",
      "kms:UntagResource",
      "kms:UpdateAlias",
      "kms:UpdateKeyDescription",
      "logs:CreateLogDelivery",
      "logs:DeleteLogDelivery",
      "logs:DescribeResourcePolicies",
      "logs:PutResourcePolicy",
      "logs:UpdateLogDelivery",
      "lambda:GetAccountSettings",
    ]
    resources = ["*"]
  }

  statement {
    sid = "ManageProjectRoles"
    actions = [
      "iam:CreateRole",
      "iam:DeleteRole",
      "iam:DeleteRolePolicy",
      "iam:PutRolePolicy",
      "iam:TagRole",
      "iam:UntagRole",
      "iam:UpdateAssumeRolePolicy",
    ]
    resources = local.workload_roles
  }

  statement {
    sid       = "ApiGatewayServiceRole"
    actions   = ["iam:CreateServiceLinkedRole"]
    resources = ["arn:aws:iam::${local.account_id}:role/aws-service-role/ops.apigateway.amazonaws.com/*"]
  }

  statement {
    sid       = "AttachOnlyTheVpcExecutionPolicy"
    actions   = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
    resources = local.workload_roles

    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = ["arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"]
    }
  }

  statement {
    sid       = "PassRolesToTheirServices"
    actions   = ["iam:PassRole"]
    resources = local.workload_roles

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values = [
        "cloudtrail.amazonaws.com",
        "lambda.amazonaws.com",
        "vpc-flow-logs.amazonaws.com",
      ]
    }
  }
}

locals {
  # Leaves out the two github roles, so the pipeline cannot edit itself.
  workload_roles = [
    "arn:aws:iam::${local.account_id}:role/${local.name_prefix}-flow-*",
    "arn:aws:iam::${local.account_id}:role/${local.name_prefix}-lambda-*",
    "arn:aws:iam::${local.account_id}:role/${local.name_prefix}-trail-*",
  ]
}

resource "aws_iam_role_policy" "deploy" {
  name   = "deploy"
  role   = aws_iam_role.github["apply"].id
  policy = data.aws_iam_policy_document.deploy.json
}
