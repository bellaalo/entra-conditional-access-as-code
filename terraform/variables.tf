variable "tenant_id" {
  type        = string
  default     = null
  description = "Directory (tenant) ID of the test tenant. Leave null to use ARM_TENANT_ID or the Azure CLI session."

  validation {
    condition     = var.tenant_id == null || can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.tenant_id))
    error_message = "tenant_id must be an Entra directory ID GUID."
  }
}

variable "policy_state" {
  type        = string
  default     = "enabledForReportingButNotEnforced"
  description = "State applied to every baseline policy that has no entry in policy_state_overrides. The default is report-only."

  validation {
    condition     = contains(["enabled", "disabled", "enabledForReportingButNotEnforced"], var.policy_state)
    error_message = "policy_state must be enabled, disabled, or enabledForReportingButNotEnforced."
  }
}

variable "policy_state_overrides" {
  type        = map(string)
  default     = {}
  description = "Per-policy state keyed by the policy key in policies/baseline.json. Use this to enforce one policy after report-only review. Unknown keys are rejected at plan time."

  validation {
    condition = alltrue([
      for state in values(var.policy_state_overrides) :
      contains(["enabled", "disabled", "enabledForReportingButNotEnforced"], state)
    ])
    error_message = "Every policy_state_overrides value must be enabled, disabled, or enabledForReportingButNotEnforced."
  }
}

variable "break_glass_user_object_ids" {
  type        = list(string)
  default     = []
  description = "Object IDs of emergency access accounts. They are excluded from every policy. At least two are required before any policy can be set to enabled. Membership of CA-BreakGlass-Exclusions is not managed here."

  validation {
    condition = alltrue([
      for object_id in var.break_glass_user_object_ids :
      can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", object_id))
    ])
    error_message = "break_glass_user_object_ids must be Entra object ID GUIDs."
  }
}
