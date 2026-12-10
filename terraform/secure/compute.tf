# Fixes GT-09/10: IMDSv2 required, KMS-encrypted root volume, no public IP, an
# instance profile instead of keys on the box.

data "aws_ssm_parameter" "al2023_minimal" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-minimal-kernel-default-${startswith(var.instance_type, "t4g") ? "arm64" : "x86_64"}"
}

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

# No policies: an identity for the instance; grant permissions per workload.
resource "aws_iam_role" "app" {
  name               = "cloudlab-secure-app"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_instance_profile" "app" {
  name = "cloudlab-secure-app"
  role = aws_iam_role.app.name
}

resource "aws_instance" "app" {
  #checkov:skip=CKV_AWS_126:Detailed (1-minute) monitoring is billed per metric; basic 5-minute monitoring is enough for a stopped lab instance.
  ami                         = data.aws_ssm_parameter.al2023_minimal.insecure_value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.private.id
  vpc_security_group_ids      = [aws_security_group.app.id]
  associate_public_ip_address = false
  iam_instance_profile        = aws_iam_instance_profile.app.name
  ebs_optimized               = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    encrypted             = true
    kms_key_id            = aws_kms_key.lab.arn
    delete_on_termination = true
  }

  tags = { Name = "cloudlab-secure-app" }
}

resource "aws_ec2_instance_state" "app" {
  instance_id = aws_instance.app.id
  state       = "stopped"
}
