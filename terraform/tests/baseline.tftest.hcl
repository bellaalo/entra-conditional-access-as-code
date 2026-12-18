mock_provider "azuread" {}

variables {
  break_glass_user_object_ids = []
  policy_state                = "enabledForReportingButNotEnforced"
}

run "report_only_baseline" {
  command = apply

  assert {
    condition = alltrue([
      for policy in values(azuread_conditional_access_policy.baseline) :
      policy.state == "enabledForReportingButNotEnforced"
    ])
    error_message = "Every baseline policy must plan in report-only mode."
  }

  assert {
    condition = alltrue([
      for policy in values(azuread_conditional_access_policy.baseline) :
      contains(policy.conditions[0].users[0].excluded_groups, azuread_group.baseline["break_glass"].object_id)
    ])
    error_message = "Every policy must exclude the break-glass group."
  }

  assert {
    condition = (
      azuread_conditional_access_policy.baseline["require_phishing_resistant_mfa_for_admins"].grant_controls[0].authentication_strength_policy_id
      == "/policies/authenticationStrengthPolicies/00000000-0000-0000-0000-000000000004"
      && azuread_conditional_access_policy.baseline["require_phishing_resistant_mfa_for_admins"].grant_controls[0].built_in_controls == null
      && length(azuread_conditional_access_policy.baseline["require_phishing_resistant_mfa_for_admins"].conditions[0].users[0].included_roles) == 14
    )
    error_message = "CA001 must target the 14 privileged roles with the built-in phishing-resistant strength and without the mfa built-in control."
  }

  assert {
    condition = (
      toset(azuread_conditional_access_policy.baseline["block_legacy_authentication"].conditions[0].client_app_types)
      == toset(["exchangeActiveSync", "other"])
      && azuread_conditional_access_policy.baseline["block_legacy_authentication"].grant_controls[0].built_in_controls == tolist(["block"])
    )
    error_message = "CA002 must block Exchange ActiveSync and other legacy clients."
  }

  assert {
    condition = (
      toset(azuread_conditional_access_policy.baseline["require_compliant_device_for_sensitive_apps"].conditions[0].applications[0].included_applications)
      == toset([
        "797f4846-ba00-4fd7-ba43-dac1f8f63013",
        "00000002-0000-0ff1-ce00-000000000000",
        "00000003-0000-0ff1-ce00-000000000000",
      ])
      && contains(
        azuread_conditional_access_policy.baseline["require_compliant_device_for_sensitive_apps"].grant_controls[0].built_in_controls,
        "compliantDevice",
      )
    )
    error_message = "CA003 must require a compliant device for the sensitive application set."
  }

  assert {
    condition = (
      azuread_conditional_access_policy.baseline["require_phishing_resistant_mfa_for_high_sign_in_risk"].conditions[0].sign_in_risk_levels == tolist(["high"])
      && azuread_conditional_access_policy.baseline["require_phishing_resistant_mfa_for_high_sign_in_risk"].grant_controls[0].authentication_strength_policy_id
      == "/policies/authenticationStrengthPolicies/00000000-0000-0000-0000-000000000004"
      && azuread_conditional_access_policy.baseline["require_phishing_resistant_mfa_for_high_sign_in_risk"].session_controls[0].sign_in_frequency == 1
      && azuread_conditional_access_policy.baseline["require_phishing_resistant_mfa_for_high_sign_in_risk"].session_controls[0].sign_in_frequency_period == "hours"
    )
    error_message = "CA004 must require phishing-resistant MFA and a one-hour sign-in frequency for high sign-in risk."
  }

  assert {
    condition = (
      azuread_conditional_access_policy.baseline["require_mfa_for_medium_sign_in_risk"].conditions[0].sign_in_risk_levels == tolist(["medium"])
      && azuread_conditional_access_policy.baseline["require_mfa_for_medium_sign_in_risk"].grant_controls[0].authentication_strength_policy_id
      == "/policies/authenticationStrengthPolicies/00000000-0000-0000-0000-000000000002"
    )
    error_message = "CA005 must require the built-in multifactor authentication strength for medium sign-in risk."
  }

  assert {
    condition = (
      azuread_conditional_access_policy.baseline["require_password_change_for_high_user_risk"].grant_controls[0].operator == "AND"
      && toset(azuread_conditional_access_policy.baseline["require_password_change_for_high_user_risk"].grant_controls[0].built_in_controls) == toset(["mfa", "passwordChange"])
      && azuread_conditional_access_policy.baseline["require_password_change_for_high_user_risk"].conditions[0].user_risk_levels == tolist(["high"])
      && (
        azuread_conditional_access_policy.baseline["require_password_change_for_high_user_risk"].conditions[0].sign_in_risk_levels == null
        || length(azuread_conditional_access_policy.baseline["require_password_change_for_high_user_risk"].conditions[0].sign_in_risk_levels) == 0
      )
      && length(azuread_conditional_access_policy.baseline["require_password_change_for_high_user_risk"].conditions[0].locations) == 0
      && azuread_conditional_access_policy.baseline["require_password_change_for_high_user_risk"].grant_controls[0].authentication_strength_policy_id == null
    )
    error_message = "CA006 must require password change AND mfa for high user risk, with no location or authentication-strength grant."
  }

  assert {
    condition = (
      length(azuread_conditional_access_policy.baseline["require_compliant_device_on_untrusted_networks"].conditions[0].locations) == 1
      && azuread_named_location.baseline["corporate_egress"].ip[0].trusted == true
      && azuread_named_location.baseline["guest_wifi"].ip[0].trusted == false
      && azuread_named_location.baseline["example_country"].country[0].countries_and_regions == tolist(["AQ"])
    )
    error_message = "CA007 must be location-scoped, corporate egress must be trusted, guest Wi-Fi must not, and the country example must stay on AQ."
  }
}

run "exclude_break_glass_users_when_provided" {
  command = apply

  variables {
    break_glass_user_object_ids = [
      "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
      "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
    ]
  }

  assert {
    condition = alltrue([
      for policy in values(azuread_conditional_access_policy.baseline) :
      contains(policy.conditions[0].users[0].excluded_users, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
      && contains(policy.conditions[0].users[0].excluded_users, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
    ])
    error_message = "Configured break-glass accounts must be excluded from every policy."
  }
}

run "staged_enable_one_policy" {
  command = apply

  variables {
    break_glass_user_object_ids = [
      "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
      "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
    ]
    policy_state_overrides = {
      block_legacy_authentication = "enabled"
    }
  }

  assert {
    condition     = azuread_conditional_access_policy.baseline["block_legacy_authentication"].state == "enabled"
    error_message = "The legacy-authentication override should enable only that policy."
  }

  assert {
    condition     = azuread_conditional_access_policy.baseline["require_phishing_resistant_mfa_for_admins"].state == "enabledForReportingButNotEnforced"
    error_message = "Policies without an override must stay report-only."
  }
}

run "refuse_enforce_without_break_glass" {
  command = plan

  variables {
    policy_state = "enabled"
  }

  expect_failures = [
    terraform_data.baseline_guardrails,
  ]
}
