# Both instances are STOPPED right after creation (aws_ec2_instance_state): no services
# run, no public IP exists, and only the small EBS volumes accrue cost. IMDS settings
# can still be changed on a stopped instance, which is all the demo needs.

data "aws_ssm_parameter" "al2023_minimal" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-minimal-kernel-default-${local.arch}"
}

resource "aws_instance" "legacy" {
  ami                         = data.aws_ssm_parameter.al2023_minimal.insecure_value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.private.id
  vpc_security_group_ids      = [aws_security_group.open_admin.id]
  associate_public_ip_address = false

  # PLANTED GT-09: IMDSv1 allowed (CIS 5.6).
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  # PLANTED GT-10: unencrypted root volume (CIS 2.2.1).
  root_block_device {
    volume_type           = "gp3"
    encrypted             = false
    delete_on_termination = true
    tags                  = merge(local.planted_tags, { Name = "cloudlab-legacy-app-root" })
  }

  tags = merge(local.planted_tags, { Name = "cloudlab-legacy-app" })

  # While EBS encryption by default is on (make down turns it back on), AWS encrypts every
  # new volume whatever `encrypted` says. Wait until GT-03 has turned it off.
  depends_on = [aws_ebs_encryption_by_default.off]
}

resource "aws_ec2_instance_state" "legacy" {
  instance_id = aws_instance.legacy.id
  state       = "stopped"
}

# DEMO target: starts compliant (IMDSv2 required, encrypted). simulate_attacks.py flips
# it to IMDSv1 and the remediator must flip it back. Also NEG-07 / NEG-08.
resource "aws_instance" "demo" {
  ami                         = data.aws_ssm_parameter.al2023_minimal.insecure_value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.private.id
  vpc_security_group_ids      = [aws_security_group.demo.id]
  associate_public_ip_address = false

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }

  root_block_device {
    volume_type           = "gp3"
    encrypted             = true # AWS-managed aws/ebs key: no monthly key fee
    delete_on_termination = true
    tags                  = { Name = "cloudlab-demo-instance-root" }
  }

  tags = { Name = "cloudlab-demo-instance" }
}

resource "aws_ec2_instance_state" "demo" {
  instance_id = aws_instance.demo.id
  state       = "stopped"
}

# A 1 GiB empty volume, only so there is something to snapshot.
# INCIDENTAL GT-45: unencrypted (public snapshots cannot be encrypted).
resource "aws_ebs_volume" "snapshot_source" {
  availability_zone = local.az
  size              = 1
  type              = "gp3"
  encrypted         = false
  tags              = merge(local.planted_tags, { Name = "cloudlab-snapshot-source" })

  # Same reason as aws_instance.legacy. In the second session (2026-12-10) CloudTrail shows
  # this volume created in the same second encryption by default was turned off; it came
  # out encrypted, and its snapshot could not be made public (GT-11). Results §8.6.
  depends_on = [aws_ebs_encryption_by_default.off]
}

# PLANTED GT-11: made PUBLIC by `scripts/plant.py plant` (Terraform cannot share a
# snapshot with "all"). It holds an empty volume: no data at all.
resource "aws_ebs_snapshot" "public" {
  volume_id   = aws_ebs_volume.snapshot_source.id
  description = "cloudlab planted public snapshot (empty volume)"
  tags        = merge(local.planted_tags, { Name = "cloudlab-public-snapshot" })
}
