# Planted IAM issues. None of these users has an access key, and the one console
# password (GT-13) is random, never stored and never shown, so no planted identity can
# actually be used by anyone.

# PLANTED GT-13: console access without MFA (CIS 1.10). The login profile is added by
# `scripts/plant.py plant` with a throwaway random password; force_destroy removes it.
resource "aws_iam_user" "console_nomfa" {
  name          = "cloudlab-console-user"
  force_destroy = true
  tags          = local.planted_tags
}

# PLANTED GT-14: permissions attached directly to a user (CIS 1.15), and
# PLANTED GT-18: privilege escalation - can create a Lambda function and pass it any
# cloudlab-* role, including the admin role below.
resource "aws_iam_user" "deployer" {
  name          = "cloudlab-ci-deployer"
  force_destroy = true
  tags          = local.planted_tags
}

resource "aws_iam_policy" "deployer" {
  name        = "cloudlab-ci-deployer"
  description = "PLANTED: create Lambda functions and pass any cloudlab role to them"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ManageFunctions"
        Effect   = "Allow"
        Action   = ["lambda:CreateFunction", "lambda:UpdateFunctionCode", "lambda:InvokeFunction", "lambda:GetFunction"]
        Resource = "arn:${local.partition}:lambda:${var.region}:${local.account_id}:function:*"
      },
      {
        Sid      = "PassAnyLabRole"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = "arn:${local.partition}:iam::${local.account_id}:role/cloudlab-*"
      },
    ]
  })
}

resource "aws_iam_user_policy_attachment" "deployer" {
  user       = aws_iam_user.deployer.name
  policy_arn = aws_iam_policy.deployer.arn
}

# PLANTED GT-16: an inline policy granting full "*:*" admin (CIS 1.16).
resource "aws_iam_user" "legacy_admin" {
  name          = "cloudlab-legacy-admin"
  force_destroy = true
  tags          = local.planted_tags
}

resource "aws_iam_user_policy" "legacy_admin" {
  name = "legacy-full-access"
  user = aws_iam_user.legacy_admin.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "PlantedFullAdmin", Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

# PLANTED GT-15: customer managed policy with full "*:*" admin (CIS 1.16), attached to
# a group that has no members.
resource "aws_iam_policy" "full_admin" {
  name        = "cloudlab-full-admin"
  description = "PLANTED: customer managed full-admin policy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "PlantedFullAdmin", Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_group" "legacy_admins" {
  name = "cloudlab-legacy-admins"
}

resource "aws_iam_group_policy_attachment" "legacy_admins" {
  group      = aws_iam_group.legacy_admins.name
  policy_arn = aws_iam_policy.full_admin.arn
}

# PLANTED GT-17: any AWS principal in any account can assume this role. Its only
# policy is an explicit deny-all, so a session obtained this way can do nothing.
resource "aws_iam_role" "wildcard_trust" {
  name                 = "cloudlab-partner-access"
  description          = "PLANTED: trust policy allows any AWS principal (role has deny-all)"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PlantedAnyPrincipal"
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.planted_tags
}

resource "aws_iam_role_policy" "wildcard_trust_deny_all" {
  name = "deny-everything"
  role = aws_iam_role.wildcard_trust.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "DenyAll", Effect = "Deny", Action = "*", Resource = "*" }]
  })
}

# NEGATIVE NEG-06: permissions come through a group, and iam:PassRole is limited to
# EC2. This user can call lambda:CreateFunction but cannot hand a function any role,
# so it is NOT a privilege-escalation path. A precise scanner must pass it.
resource "aws_iam_group" "ops" {
  name = "cloudlab-ops"
}

resource "aws_iam_policy" "ops" {
  name        = "cloudlab-ops"
  description = "NEGATIVE CONTROL: Lambda create, but PassRole only to EC2"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Functions"
        Effect   = "Allow"
        Action   = ["lambda:CreateFunction", "lambda:InvokeFunction"]
        Resource = "arn:${local.partition}:lambda:${var.region}:${local.account_id}:function:*"
      },
      {
        Sid       = "PassRoleToEc2Only"
        Effect    = "Allow"
        Action    = "iam:PassRole"
        Resource  = "arn:${local.partition}:iam::${local.account_id}:role/cloudlab-*"
        Condition = { StringEquals = { "iam:PassedToService" = "ec2.amazonaws.com" } }
      },
    ]
  })
}

resource "aws_iam_group_policy_attachment" "ops" {
  group      = aws_iam_group.ops.name
  policy_arn = aws_iam_policy.ops.arn
}

resource "aws_iam_user" "ops" {
  name          = "cloudlab-ops-user"
  force_destroy = true
}

resource "aws_iam_user_group_membership" "ops" {
  user   = aws_iam_user.ops.name
  groups = [aws_iam_group.ops.name]
}

# DEMO target for scripts/simulate_attacks.py (CreateAccessKey, AttachUserPolicy).
# No permissions and no credentials until the simulation adds them; the simulation
# deletes whatever it created before it exits, remediated or not.
resource "aws_iam_user" "demo" {
  name          = "cloudlab-demo-user"
  force_destroy = true
}
