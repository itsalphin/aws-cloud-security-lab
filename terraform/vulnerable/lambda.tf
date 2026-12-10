# PLANTED GT-19: a Lambda function whose execution role is a full administrator.
resource "aws_iam_role" "lambda_admin" {
  name        = "cloudlab-lambda-admin"
  description = "PLANTED: Lambda execution role with AdministratorAccess"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.planted_tags
}

resource "aws_iam_role_policy_attachment" "lambda_admin" {
  role       = aws_iam_role.lambda_admin.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AdministratorAccess"
}

data "archive_file" "legacy_fn" {
  type        = "zip"
  output_path = "${path.module}/.build/legacy-fn.zip"

  source {
    filename = "app.py"
    content  = "def handler(event, context):\n    return {\"ok\": True}\n"
  }
}

resource "aws_cloudwatch_log_group" "legacy_fn" {
  name              = "/aws/lambda/cloudlab-legacy-fn"
  retention_in_days = 1
}

# PLANTED GT-20: a credential-looking literal in an environment variable. The value
# is a dummy string; the scanner reports the variable NAME, never the value.
# The function has no trigger, no URL and is never invoked.
resource "aws_lambda_function" "legacy" {
  function_name    = "cloudlab-legacy-fn"
  description      = "PLANTED: admin role + secret-looking env var (never invoked)"
  role             = aws_iam_role.lambda_admin.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "app.handler"
  filename         = data.archive_file.legacy_fn.output_path
  source_code_hash = data.archive_file.legacy_fn.output_base64sha256
  memory_size      = 128
  timeout          = 3

  environment {
    variables = {
      APP_ENV     = "lab"
      DB_PASSWORD = "planted-dummy-value-not-real"
    }
  }

  tags       = local.planted_tags
  depends_on = [aws_cloudwatch_log_group.legacy_fn, aws_iam_role_policy_attachment.lambda_admin]
}
