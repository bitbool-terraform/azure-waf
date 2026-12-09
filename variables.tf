variable "name" {
  type = string
}

variable "resource_group" {
  type = string
}

variable "location" {
  type = string
}

variable "tags" {
  default = {}
}

variable "trusted_ips" {
  type    = list(string)
  default = []
}

variable "client_ips" {
  type    = list(string)
  default = []
}

variable "policy" {
  type = object({
    access_level = string

    geo_allowed_countries = optional(list(string), [])
    geo_exempt_known_ips  = optional(bool, false)

    trusted_ips = optional(list(string))
    client_ips  = optional(list(string))

    bypass = optional(object({
      trusted = optional(bool, false)
      client  = optional(bool, false)
    }), {})

    allow_acme_http_challenge = optional(bool, false)

    custom_rules = optional(map(object({
      name    = string
      action  = string
      enabled = optional(bool, true)

      match_conditions = list(object({
        operator           = string
        match_values       = optional(list(string), [])
        negation_condition = optional(bool, false)
        transforms         = optional(list(string), [])

        match_variables = list(object({
          variable_name = string
          selector      = optional(string)
        }))
      }))
    })), {})
  })

  validation {
    condition = contains(
      ["trusted", "client", "georestricted", "public"],
      var.policy.access_level
    )

    error_message = "Access level must be trusted, client, georestricted or public."
  }

  validation {
    condition = alltrue([
      for priority in keys(var.policy.custom_rules) :
      can(regex("^(1[1-9]|2[1-9]|[3-9][0-9]|100)$", priority))
    ])

    error_message = "Custom priorities must be 11-19 or 21-100."
  }

  validation {
    condition = (
      var.policy.access_level != "georestricted" ||
      (
        length(var.policy.geo_allowed_countries) > 0 &&
        alltrue([
          for country in var.policy.geo_allowed_countries :
          can(regex("^[A-Z]{2}$", country)) && country != "ZZ"
        ])
      )
    )

    error_message = "Georestricted policies require uppercase country codes, excluding ZZ."
  }
}