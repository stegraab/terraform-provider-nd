---
page_title: "nd_trusted_ca_certificate Resource"
description: |-
  Manage a pinned public CA in the Nexus Dashboard cluster trust store.
---

# nd_trusted_ca_certificate

Uploads one public CA to the cluster-wide trust store through the Nexus Dashboard 4.3 infrastructure API. The provider connection must already use trusted HTTPS. This resource does not change the runner's TLS trust, install a web certificate, or configure switch features.

```terraform
resource "nd_trusted_ca_certificate" "issuer" {
  name            = "general-purpose-issuer.pem"
  certificate_pem = file("${path.module}/issuer.pem")
  sha256          = var.verified_issuer_der_sha256
}
```

`name`, `certificate_pem` and `sha256` are required. Supply a currently valid CA certificate with signing capability and its independently verified DER SHA-256 fingerprint (lowercase hex, no separators). For issuer rotation use a new inventory name. Destroy relinquishes management; removal of shared trust is a separate administrative action. Use an explicit Terraform dependency when the web certificate is signed by this CA.

## Import and drift

The inventory API returns metadata, not the stored PEM or fingerprint. Create refuses to adopt an existing name. Verify the existing CA independently, then import using `terraform import nd_trusted_ca_certificate.issuer 'filename.pem@<64 lowercase hex digits>'` with the matching PEM and fingerprint in configuration. The next apply records the configured PEM without uploading it again. Refresh detects missing entries and, when the dashboard supplies an inventory version, refuses to accept unexpected version changes. It cannot detect a same-name, same-version substitution.
