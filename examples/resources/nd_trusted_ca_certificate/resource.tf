variable "issuer_der_sha256" {
  type        = string
  description = "Independently verified SHA-256 fingerprint (lowercase hex)."
}

resource "nd_trusted_ca_certificate" "issuer" {
  name            = "general-purpose-issuer.pem"
  certificate_pem = file("${path.module}/issuer.pem")
  sha256          = var.issuer_der_sha256
}
