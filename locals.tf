locals {
  trusted_ips = coalesce(
    var.policy.trusted_ips,
    var.trusted_ips
  )

  client_ips = coalesce(
    var.policy.client_ips,
    var.client_ips
  )

  allowed_ips = distinct(concat(
    local.trusted_ips,
    var.policy.access_level == "client"
    ? local.client_ips : []
  ))

  bypass_ips = distinct(concat(
    var.policy.bypass.trusted
    ? local.trusted_ips : [],

    var.policy.access_level != "trusted" &&
    var.policy.bypass.client
    ? local.client_ips : []
  ))

  geo_exempt_ips = distinct(concat(
    local.trusted_ips,
    local.client_ips
  ))

  geo_exemption_conditions = [
    for ips in [local.geo_exempt_ips] : {
      operator           = "IPMatch"
      negation_condition = true
      match_values       = ips

      match_variables = [{
        variable_name = "RemoteAddr"
      }]
    }
    if var.policy.geo_exempt_known_ips && length(ips) > 0
  ]

  geo_rules = {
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
          local.geo_exemption_conditions
        )
      }

      "10" = {
        name   = "BlockUnauthorizedCountries"
        action = "Block"

        match_conditions = concat(
          [{
            operator           = "GeoMatch"
            negation_condition = true
            match_values       = distinct(var.policy.geo_allowed_countries)

            match_variables = [{
              variable_name = "RemoteAddr"
            }]
          }],
          local.geo_exemption_conditions
        )
      }
    } : priority => rule
    if var.policy.access_level == "georestricted"
  }
}