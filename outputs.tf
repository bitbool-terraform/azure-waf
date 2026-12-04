output "policy_ids" {
  description = "Map of WAF policy names to their Azure resource IDs."

  value = {
    for name, policy in azurerm_web_application_firewall_policy.waf :
    name => policy.id
  }
}