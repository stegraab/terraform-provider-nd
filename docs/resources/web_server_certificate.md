---
page_title: "nd_web_server_certificate Resource"
description: |-
  Manage the active Nexus Dashboard HTTPS server certificate.
---

# nd_web_server_certificate (Resource)

Manages one cluster's `webServer` system certificate through the Nexus Dashboard 4.3 infrastructure API. Configure at most one instance per cluster. The provider URL must use HTTPS and identify one management endpoint directly (not a TLS-terminating proxy). Its currently served certificate and replacement must both be trusted and valid for that endpoint. Do not use `insecure = true`. Install issuer trust on Nexus Dashboard separately.

```terraform
variable "private_key_pem" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "nd_web_server_certificate" "dashboard" {
  certificate_pem    = file("${path.module}/dashboard.pem")
  private_key_pem_wo = var.private_key_pem
}
```

- `certificate_pem` (required string): one PEM leaf certificate. A new certificate triggers rotation.
- `private_key_pem_wo` (required, sensitive, write-only string): the matching unencrypted private key; Terraform 1.11 or newer. The provider encrypts the key for upload without storing the key or transport passphrase in state.

Refresh compares the leaf served by the configured endpoint; TLS or connection failures are errors, not evidence of drift. Apply adopts an already-serving matching certificate. Destroy relinquishes management without detaching or deleting any certificate. Older system certificates remain available for rollback. This resource does not configure DNS or verify other nodes behind a shared name.

New system inventory filenames use `dashboard-https-<UTC expiry date>-<first 16 SHA-256 hex digits>.pem`. This label does not change the certificate subject or SANs. Existing `tf-<full fingerprint>.pem` entries can be reused; the provider does not rename or detach them for display. TLS verification compares the complete fingerprint.

### Management gateway activation (ND 4.3.1)

Attaching the inventory certificate to `webServer` does not always change the HTTPS listener. During rotation this resource also updates the default v4 gateway specification over verified HTTPS using session-cookie authentication. The gateway accepts the matching key as **PEM text**, not a second layer of base64; the inventory upload still uses encrypted PKCS#8. Neither value is logged or written to Terraform state. An already-serving certificate can still be adopted without a write.

For same-issuer renewals the existing gateway root and intermediate are reused. To switch issuers, set `gateway_root_ca_pem` and, unless the leaf is signed directly by that root, `gateway_intermediate_ca_pem` to the public PEM chain. These settings do not add CAs to the shared inventory. The resource verifies the requested chain before uploading, preserves the current non-certificate gateway spec, checks for concurrent changes before the single PUT, and checks both the configured and served certificate afterward. Unrelated settings are compared after activation; a difference is reported, not automatically rolled back. Expect a brief management HTTPS interruption during activation.
