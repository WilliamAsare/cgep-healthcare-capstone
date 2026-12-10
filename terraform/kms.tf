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

# Separate CMK for the evidence vault. Evidence is not PHI, and keeping the
# keys apart means a change to the PHI key policy cannot touch the audit
# trail. Deleting this key would make every locked evidence object
# unreadable, so it gets the maximum deletion window and prevent_destroy.
resource "aws_kms_key" "evidence" {
  description             = "Customer-managed KMS key for the GRC evidence vault"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  tags = {
    Name      = "acme-health-evidence-key"
    Purpose   = "Evidence vault encryption"
    Framework = "HIPAA"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "evidence" {
  name          = "alias/acme-health-evidence"
  target_key_id = aws_kms_key.evidence.key_id
}
