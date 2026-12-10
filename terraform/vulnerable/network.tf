# One VPC with one private subnet and NO internet gateway or NAT: nothing in here is
# reachable from the internet, even where a security group says 0.0.0.0/0.

resource "aws_vpc" "lab" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = false

  # PLANTED GT-12: no flow logs on this VPC (CIS 3.7).
  tags = merge(local.planted_tags, { Name = "cloudlab-vpc" })
}

resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.42.1.0/24"
  availability_zone       = local.az
  map_public_ip_on_launch = false

  tags = { Name = "cloudlab-private" }
}

# NEGATIVE NEG-04: the lab VPC's default security group has no rules (CIS 5.4).
resource "aws_default_security_group" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "cloudlab-default-sg" }
}

# PLANTED GT-07: SSH and RDP open to the world (CIS 5.2, 5.3). Attached only to a
# STOPPED instance in a subnet without an internet route.
resource "aws_security_group" "open_admin" {
  name        = "cloudlab-open-admin"
  description = "PLANTED: admin ports open to the internet (lab only, nothing listens)"
  vpc_id      = aws_vpc.lab.id
  tags        = local.planted_tags
}

resource "aws_vpc_security_group_ingress_rule" "ssh_world" {
  security_group_id = aws_security_group.open_admin.id
  description       = "PLANTED: SSH from anywhere"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

resource "aws_vpc_security_group_ingress_rule" "rdp_world" {
  security_group_id = aws_security_group.open_admin.id
  description       = "PLANTED: RDP from anywhere"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
}

# PLANTED GT-08: MySQL open to the world. Not attached to anything.
resource "aws_security_group" "open_db" {
  name        = "cloudlab-open-db"
  description = "PLANTED: database port open to the internet (unattached)"
  vpc_id      = aws_vpc.lab.id
  tags        = local.planted_tags
}

resource "aws_vpc_security_group_ingress_rule" "mysql_world" {
  security_group_id = aws_security_group.open_db.id
  description       = "PLANTED: MySQL from anywhere"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 3306
  to_port           = 3306
}

# NEGATIVE NEG-05: HTTPS from inside the VPC only. Must not be flagged.
resource "aws_security_group" "private_app" {
  name        = "cloudlab-private-app"
  description = "NEGATIVE CONTROL: HTTPS from the VPC only"
  vpc_id      = aws_vpc.lab.id
}

resource "aws_vpc_security_group_ingress_rule" "https_vpc" {
  security_group_id = aws_security_group.private_app.id
  description       = "HTTPS from inside the VPC"
  cidr_ipv4         = aws_vpc.lab.cidr_block
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# DEMO target for scripts/simulate_attacks.py: starts with no ingress at all.
resource "aws_security_group" "demo" {
  name        = "cloudlab-demo-sg"
  description = "DEMO: attack target; the remediator must revert world-open rules"
  vpc_id      = aws_vpc.lab.id
}
