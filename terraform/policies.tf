resource "azuread_conditional_access_policy" "baseline" {
  for_each = local.policies_by_key

  display_name = each.value.displayName
  state        = lookup(var.policy_state_overrides, each.key, var.policy_state)

  conditions {
    client_app_types = each.value.conditions.clientAppTypes
    # Empty risk lists are omitted. Graph requires the properties, and an empty
    # list is how "no risk filter" is stored, but the password-change control
    # rejects a sign-in risk condition. Omitting the argument keeps CA006
    # inside that rule.
    sign_in_risk_levels = length(each.value.conditions.signInRiskLevels) == 0 ? null : each.value.conditions.signInRiskLevels
    user_risk_levels    = length(each.value.conditions.userRiskLevels) == 0 ? null : each.value.conditions.userRiskLevels

    applications {
      included_applications = flatten([
        for ref in each.value.conditions.applications.includeApplications :
        ref == "apps:sensitive" ? local.sensitive_application_ids : [ref]
      ])
      excluded_applications = length(each.value.conditions.applications.excludeApplications) == 0 ? null : each.value.conditions.applications.excludeApplications
    }

    users {
      included_users = each.value.conditions.users.scope == "allUsers" ? ["All"] : null
      included_roles = each.value.conditions.users.scope == "privilegedRoles" ? local.privileged_role_ids : null
      excluded_groups = distinct(concat(
        [azuread_group.baseline["break_glass"].object_id],
        [
          for ref in each.value.conditions.users.excludeGroups :
          startswith(ref, "group:") ? azuread_group.baseline[trimprefix(ref, "group:")].object_id : ref
        ],
      ))
      excluded_users = length(local.excluded_user_ids[each.key]) == 0 ? null : local.excluded_user_ids[each.key]
    }

    dynamic "locations" {
      for_each = each.value.conditions.locations == null ? [] : [each.value.conditions.locations]
      content {
        included_locations = [
          for ref in locations.value.includeLocations :
          startswith(ref, "location:") ? azuread_named_location.baseline[trimprefix(ref, "location:")].object_id : ref
        ]
        excluded_locations = length(locations.value.excludeLocations) == 0 ? null : [
          for ref in locations.value.excludeLocations :
          startswith(ref, "location:") ? azuread_named_location.baseline[trimprefix(ref, "location:")].object_id : ref
        ]
      }
    }
  }

  grant_controls {
    operator          = each.value.grantControls.operator
    built_in_controls = each.value.grantControls.builtInControls
    # The provider requires a hard-coded strength id to be prefixed.
    # https://registry.terraform.io/providers/hashicorp/azuread/3.10.0/docs/resources/conditional_access_policy
    authentication_strength_policy_id = each.value.grantControls.authenticationStrength == null ? null : format(
      "/policies/authenticationStrengthPolicies/%s",
      local.baseline.authenticationStrengths[each.value.grantControls.authenticationStrength].id,
    )
  }

  dynamic "session_controls" {
    for_each = each.value.sessionControls == null ? [] : [each.value.sessionControls]
    content {
      sign_in_frequency        = session_controls.value.signInFrequency
      sign_in_frequency_period = session_controls.value.signInFrequencyPeriod
    }
  }

  # Conditional Access create/update calls are limited to about one request
  # per second. Keep parallelism low on apply. See the README.
  timeouts {
    create = "5m"
    update = "15m"
    read   = "5m"
    delete = "5m"
  }
}
