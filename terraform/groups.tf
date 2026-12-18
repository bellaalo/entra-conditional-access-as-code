resource "azuread_group" "baseline" {
  for_each = local.groups_by_key

  display_name            = each.value.displayName
  description             = each.value.description
  security_enabled        = true
  mail_enabled            = false
  prevent_duplicate_names = true

  # Members are intentionally unmanaged. An authoritative members list would
  # remove emergency accounts whenever this variable was empty.
}
