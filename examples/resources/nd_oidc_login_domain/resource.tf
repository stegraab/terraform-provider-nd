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
