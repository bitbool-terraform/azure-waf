locals {

  # Use policy-specific IPs if provided.
  # Otherwise inherit the module-level IPs.

  trusted_ips = {
    for name, policy in var.policies :
    name => coalesce(policy.trusted_ips, var.trusted_ips)
  }

  client_ips = {
    for name, policy in var.policies :
    name => coalesce(policy.client_ips, var.client_ips)
  }

  # IPs permitted to access a private application.

  allowed_ips = {
    for name, policy in var.policies :

    name => distinct(concat(
      local.trusted_ips[name],
      policy.access_level == "client" ? local.client_ips[name] : []
    ))
  }

  # IPs that bypass managed WAF inspection.

  bypass_ips = {
    for name, policy in var.policies :

    name => distinct(concat(
      policy.bypass.trusted ? local.trusted_ips[name] : [],

      policy.access_level != "trusted" && policy.bypass.client
      ? local.client_ips[name] : []
    ))
  }
}