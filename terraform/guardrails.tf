resource "terraform_data" "baseline_guardrails" {
  input = {
    policy_state    = var.policy_state
    overrides       = var.policy_state_overrides
    break_glass_ids = var.break_glass_user_object_ids
    policy_keys     = keys(local.policies_by_key)
  }

  lifecycle {
    precondition {
      condition = (
        var.policy_state != "enabled" &&
        !contains(values(var.policy_state_overrides), "enabled")
      ) || length(var.break_glass_user_object_ids) >= 2
      error_message = "Refusing to enable a policy until break_glass_user_object_ids contains at least two emergency-access account object IDs. Leave policies in report-only mode until those accounts exist."
    }

    precondition {
      condition = alltrue([
        for key in keys(var.policy_state_overrides) :
        contains(keys(local.policies_by_key), key)
      ])
      error_message = "policy_state_overrides contains a key that is not a policy key in policies/baseline.json."
    }

    precondition {
      condition = alltrue([
        for policy in local.baseline.policies :
        contains(["allUsers", "privilegedRoles"], policy.conditions.users.scope)
      ])
      error_message = "users.scope must be allUsers or privilegedRoles."
    }

    precondition {
      condition = alltrue([
        for policy in local.baseline.policies :
        contains(policy.conditions.users.excludeGroups, "group:break_glass") &&
        contains(policy.conditions.users.excludeUsers, "users:break_glass")
      ])
      error_message = "Every policy must exclude group:break_glass and users:break_glass."
    }

    precondition {
      condition = alltrue([
        for policy in local.baseline.policies :
        policy.state == "enabledForReportingButNotEnforced" &&
        startswith(policy.displayName, local.baseline.managedPrefixes.policies)
      ])
      error_message = "policies/baseline.json must keep every policy in report-only mode and use the CA0 display-name prefix. Enforcement belongs in policy_state or policy_state_overrides."
    }

    precondition {
      condition = alltrue([
        for policy in local.baseline.policies :
        policy.grantControls.authenticationStrength != null || length(coalesce(policy.grantControls.builtInControls, [])) > 0
      ])
      error_message = "Each policy needs an authentication strength or at least one built-in grant control."
    }

    precondition {
      condition = alltrue([
        for policy in local.baseline.policies :
        policy.grantControls.authenticationStrength == null || contains(keys(local.baseline.authenticationStrengths), policy.grantControls.authenticationStrength)
      ])
      error_message = "authenticationStrength must be null or a key of authenticationStrengths."
    }

    precondition {
      condition = alltrue([
        for policy in local.baseline.policies :
        !(
          policy.grantControls.authenticationStrength != null &&
          contains(coalesce(policy.grantControls.builtInControls, []), "mfa")
        )
      ])
      error_message = "Do not combine the mfa built-in grant with an authentication strength. Entra rejects that pair because the built-in multifactor strength is the same control."
    }

    precondition {
      condition = alltrue([
        for policy in local.baseline.policies :
        !contains(coalesce(policy.grantControls.builtInControls, []), "passwordChange") || (
          policy.grantControls.operator == "AND" &&
          contains(policy.grantControls.builtInControls, "mfa") &&
          length(policy.conditions.userRiskLevels) > 0 &&
          policy.conditions.locations == null &&
          policy.conditions.applications.includeApplications == ["All"] &&
          length(policy.conditions.applications.excludeApplications) == 0 &&
          length(policy.conditions.signInRiskLevels) == 0
        )
      ])
      error_message = "passwordChange must use operator AND together with mfa, target every application, set a user risk level, and must not set locations or sign-in risk. See conditionalAccessGrantControls."
    }

    precondition {
      condition = alltrue([
        for location in local.baseline.namedLocations :
        (location.type == "ip" && length(location.ipRanges) > 0) ||
        (location.type == "country" && length(location.countriesAndRegions) > 0)
      ])
      error_message = "Each named location must be an ip location with ranges or a country location with ISO codes, and not both."
    }
  }
}
