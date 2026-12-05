output "policy_ids" {
  description = "Object IDs of the baseline Conditional Access policies, keyed by policy key."
  value       = { for key, policy in azuread_conditional_access_policy.baseline : key => policy.id }
}

output "break_glass_group_object_id" {
  description = "Object ID of CA-BreakGlass-Exclusions. Add emergency accounts as members in the test tenant."
  value       = azuread_group.baseline["break_glass"].object_id
}

output "named_location_object_ids" {
  description = "Object IDs of baseline named locations, keyed by location key."
  value       = { for key, location in azuread_named_location.baseline : key => location.object_id }
}

output "drift_bindings" {
  description = "Bindings for ca-drift. Write them with: terraform output -json drift_bindings > ../bindings.json"
  value = {
    policyStates            = { for key, policy in azuread_conditional_access_policy.baseline : key => policy.state }
    groups                  = { for key, group in azuread_group.baseline : key => group.object_id }
    namedLocations          = { for key, location in azuread_named_location.baseline : key => location.object_id }
    breakGlassUserObjectIds = var.break_glass_user_object_ids
  }
}
