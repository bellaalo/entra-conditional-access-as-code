locals {
  baseline         = jsondecode(file("${path.module}/../policies/baseline.json"))
  policies_by_key  = { for policy in local.baseline.policies : policy.key => policy }
  groups_by_key    = { for group in local.baseline.groups : group.key => group }
  locations_by_key = { for location in local.baseline.namedLocations : location.key => location }

  privileged_role_ids       = [for role in local.baseline.privilegedRoles : role.templateId]
  sensitive_application_ids = [for app in local.baseline.sensitiveApplications : app.appId]

  excluded_user_ids = {
    for key, policy in local.policies_by_key : key => distinct(concat(
      contains(policy.conditions.users.excludeUsers, "users:break_glass") ? var.break_glass_user_object_ids : [],
      [for ref in policy.conditions.users.excludeUsers : ref if ref != "users:break_glass"],
    ))
  }
}
