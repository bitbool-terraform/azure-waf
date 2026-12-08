resource "azurerm_web_application_firewall_policy" "waf" {
  for_each = var.policies

  name                = "${var.name_prefix}-WAF-${each.key}"
  resource_group_name = var.resource_group
  location            = var.location

  tags                = var.tags

  # Access control
  dynamic "custom_rules" {

    for_each = contains(["trusted", "client"], each.value.access_level)? [1] : []

    content {
      name      = "BlockUnauthorizedIPs"
      priority  = 10
      rule_type = "MatchRule"
      action    = "Block"

      match_conditions {
        match_variables {
          variable_name = "RemoteAddr"
        }

        operator           = "IPMatch"
        negation_condition = true
        match_values       = local.allowed_ips[each.key]
      }
    }
  }

  # Geo access control
  dynamic "custom_rules" {
    for_each = local.geo_rules[each.key]
    iterator = geo_rule

    content {
      name      = geo_rule.value.name
      priority  = tonumber(geo_rule.key)
      rule_type = "MatchRule"
      action    = geo_rule.value.action
      enabled   = true

      dynamic "match_conditions" {
        for_each = geo_rule.value.match_conditions
        iterator = geo_condition

        content {
          operator           = geo_condition.value.operator
          match_values       = geo_condition.value.match_values
          negation_condition = geo_condition.value.negation_condition

          dynamic "match_variables" {
            for_each = geo_condition.value.match_variables
            iterator = geo_variable

            content {
              variable_name = geo_variable.value.variable_name
            }
          }
        }
      }
    }
  }


  # Optional WAF bypass
  dynamic "custom_rules" {
    for_each = length(local.bypass_ips[each.key]) > 0 ? [1] : []

    content {
      name      = "BypassWafForIPs"
      priority  = 20
      rule_type = "MatchRule"
      action    = "Allow"

      match_conditions {
        match_variables {
          variable_name = "RemoteAddr"
        }

        operator           = "IPMatch"
        negation_condition = false
        match_values       = local.bypass_ips[each.key]
      }
    }
  }

  # User-defined custom rules
  dynamic "custom_rules" {
    for_each = each.value.custom_rules
    iterator = rule

    content {
      name      = rule.value.name
      priority  = tonumber(rule.key)
      rule_type = "MatchRule"
      action    = rule.value.action
      enabled   = rule.value.enabled

      dynamic "match_conditions" {
        for_each = rule.value.match_conditions
        iterator = condition

        content {
          operator           = condition.value.operator
          match_values       = condition.value.match_values
          negation_condition = condition.value.negation_condition
          transforms         = condition.value.transforms

          dynamic "match_variables" {
            for_each = condition.value.match_variables
            iterator = variable

            content {
              variable_name = variable.value.variable_name
              selector      = variable.value.selector
            }
          }
        }
      }
    }
  }

  # WAF settings
  policy_settings {
    enabled                          = true
    mode                             = "Prevention"

    request_body_check               = true
    request_body_enforcement         = true
    request_body_inspect_limit_in_kb = 128
    max_request_body_size_in_kb      = 128

    file_upload_limit_in_mb          = 100
    file_upload_enforcement          = true
  }

  managed_rules {
    managed_rule_set {
      type    = "OWASP"
      version = "3.2"
    }
  }

  lifecycle {
    precondition {
      condition = (!contains(["trusted", "client"], each.value.access_level) || length(local.allowed_ips[each.key]) > 0 )
      error_message = "Policy '${each.key}' has no authorized IPs."
    }
  }
}