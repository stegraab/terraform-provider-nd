---
page_title: "nd_dns_forwarding_rule Resource"
description: |-
  Manage one conditional DNS forwarding rule on a Nexus Dashboard cluster.
---

# nd_dns_forwarding_rule

Manages one suffix in `coredns.forwardList` using the [cluster configuration API](https://developer.cisco.com/docs/nexus-dashboard/latest/update-cluster-config/). Matching queries use the specified resolvers; existing default upstreams, search domains and unrelated rules are not owned by this resource. New suffixes are inserted before a matching parent or catch-all. Destroy removes only the managed suffix.

```terraform
resource "nd_dns_forwarding_rule" "internal" {
  domain  = "corp.example"
  servers = ["192.0.2.53", "192.0.2.54"]
  policy  = "sequential"
}
```

`domain` is a required lowercase DNS suffix without a trailing dot; changing it replaces the resource. The root zone is not supported. `servers` is an ordered list of 1–15 distinct IPv4 or IPv6 addresses. `policy` is `random` (default), `round_robin`, or `sequential`.

Import existing rules by canonical suffix: `terraform import nd_dns_forwarding_rule.internal corp.example`.

The appliance exposes cluster configuration as a shared GET/PUT document. Use verified HTTPS and a single writer; do not edit cluster settings concurrently from another Terraform process or the dashboard. The provider refuses changes for unknown top-level settings, authenticated proxies, or configured NTP keys that cannot safely be round-tripped. A successful read-back verifies configuration, not DNS reachability from the cluster.
