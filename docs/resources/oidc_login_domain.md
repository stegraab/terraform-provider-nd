---
page_title: "nd_oidc_login_domain Resource"
description: |-
  Manage an additional Nexus Dashboard OIDC login domain.
---

# nd_oidc_login_domain

Uses the Nexus Dashboard 4.3 infrastructure API. It does not change the default login domain or provision local users, group mappings, or permissions. Keep a tested local recovery account. The provider requires trusted HTTPS to the dashboard. Register exact HTTPS `/oidccallback` redirects at the identity provider for the origins the appliance actually uses.

```terraform
variable "oidc_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "nd_oidc_login_domain" "pilot" {
  name                  = "staff-sso"
  description           = "Staff OIDC sign-in"
  issuer                = "https://idp.example.org/realms/staff"
  client_id             = "dashboard"
  client_secret_wo      = var.oidc_client_secret
  client_secret_version = 1
  scopes                = ["openid", "profile"]
  auth_type             = "Localuser"
  username_attribute    = "preferred_username"
  use_proxy             = false
}
```

All example attributes are required. Supply the raw client secret (not base64) through a write-only input on Terraform 1.11 or later. Increment `client_secret_version` when rotating it; refresh cannot detect secret drift. `issuer` is the HTTPS issuer identifier rather than the discovery document URL. `scopes` must include `openid`. `auth_type` selects `Localuser`, `Groups`, or `CiscoAVPair`; these modes depend on the corresponding user/claim/authorization setup. Do not assume that successful authentication grants a role.

Import an existing OIDC login domain by its name: `terraform import nd_oidc_login_domain.pilot staff-sso`. Supply the write-only secret and rotation marker in configuration before applying. Renaming creates a replacement. Destroy refuses to delete the active default domain and fails closed if the default cannot be verified.
