resource "nd_dns_forwarding_rule" "internal" {
  domain  = "corp.example"
  servers = ["192.0.2.53", "192.0.2.54"]
  policy  = "sequential"
}
