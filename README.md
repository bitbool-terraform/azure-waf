# Access Modes

|access_level	| Admission policy |
| -------- | ------- |
| `trusted`	| Only trusted IPs| 
| `client`	| Trusted + client IPs| 
| `georestricted`	| Requests originating from explicitly permitted countries| 
| `public`	| No automatic source restriction| 

# Hierarchy

| rules	| description |
| -------- | ------- |
|09|Georestricted only|
|10|IP whitelist or permitted countries|
|11–19|Optional additional restrictions or exceptions|
|20|Trusted/client bypass|
|21–100|project custom rules|


**Azure documents that unknown geographic classifications may otherwise be admitted to avoid false positives. Explicit ZZ blocking rule implements our stricter security policy**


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

```hcl
app1 = {
  access_level = "georestricted"

  geo_allowed_countries = ["GR"]
  geo_exempt_known_ips  = true

  bypass = {
    trusted = false
    client  = false
  }
}
```