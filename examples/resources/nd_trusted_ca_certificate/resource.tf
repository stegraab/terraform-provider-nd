resource "nd_trusted_ca_certificate" "issuer" {
  name            = "general-purpose-issuer.pem"
  certificate_pem = file("${path.module}/issuer.pem")
}
