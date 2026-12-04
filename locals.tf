locals {
  allowed_ips = {
    for name, policy in var.policies :

    name => distinct(concat(
      var.trusted_ips,
      policy.access_level == "client" ? var.client_ips : []
    ))
  }

  bypass_ips = {
    for name, policy in var.policies :

    name => distinct(concat(
      policy.bypass.trusted ? var.trusted_ips : [],

      policy.access_level == "client" && policy.bypass.client
      ? var.client_ips : []
    ))
  }
}