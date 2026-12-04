```hcl
module "azure-waf" {
  source = "../modules/azure-waf"

  name_prefix         = var.name_prefix
  resource_group_name = var.resource_group_name
  location            = var.location

  trusted_ips = var.trusted_ips
  client_ips  = var.hospital_ips

  policies = {

    superset = {
      access_level = "client"

      bypass = {
        trusted = true
        client  = false
      }

      custom_rules = {

        50 = {
          name   = "BypassDashboardFilters"
          action = "Allow"

          match_conditions = [
            {
              operator     = "Equal"
              match_values = ["/api/v1/chart/data"]

              match_variables = [{
                variable_name = "RequestUri"
              }]
            },
            {
              operator     = "Equal"
              match_values = ["POST"]

              match_variables = [{
                variable_name = "RequestMethod"
              }]
            }
          ]
        }
      }
    }

    grafana = {
      access_level = "trusted"

      bypass = {
        trusted = true
      }
    }
  }
}
```