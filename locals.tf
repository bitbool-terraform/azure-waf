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

  geo_exempt_ips = {
    for key, policy in var.policies :
    key => distinct(concat(
      local.trusted_ips[key],
      local.client_ips[key]
    ))
  }

  geo_exemption_conditions = {
    for key, policy in var.policies :
    key => [
      for ips in [local.geo_exempt_ips[key]] : {
        operator           = "IPMatch"
        negation_condition = true
        match_values       = ips

        match_variables = [{
          variable_name = "RemoteAddr"
        }]
      }
      if policy.geo_exempt_known_ips && length(ips) > 0
    ]
  }

  geo_rules = {
    for key, policy in var.policies :
    key => {
      for priority, rule in {
        "9" = {
          name   = "BlockUnknownGeo"
          action = "Block"

          match_conditions = concat(
            [{
              operator           = "GeoMatch"
              negation_condition = false
              match_values       = ["ZZ"]

              match_variables = [{
                variable_name = "RemoteAddr"
              }]
            }],
            local.geo_exemption_conditions[key]
          )
        }

        "10" = {
          name   = "BlockUnauthorizedCountries"
          action = "Block"

          match_conditions = concat(
            [{
              operator           = "GeoMatch"
              negation_condition = true
              match_values       = distinct(policy.geo_allowed_countries)

              match_variables = [{
                variable_name = "RemoteAddr"
              }]
            }],
            local.geo_exemption_conditions[key]
          )
        }
      } : priority => rule
      if policy.access_level == "georestricted"
    }
  }  
}