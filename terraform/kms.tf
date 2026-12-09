resource "aws_kms_key" "phi" {
  description             = "Customer-managed KMS key for Acme Health PHI"
  enable_key_rotation     = true
  deletion_window_in_days = 7

  tags = {
    Name      = "acme-health-phi-key"
    Purpose   = "PHI encryption"
    Framework = "HIPAA"
  }
}

resource "aws_kms_alias" "phi" {
  name          = "alias/acme-health-phi"
  target_key_id = aws_kms_key.phi.key_id
}
