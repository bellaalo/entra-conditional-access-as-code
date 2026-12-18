resource "azuread_named_location" "baseline" {
  for_each = local.locations_by_key

  display_name = each.value.displayName

  dynamic "ip" {
    for_each = each.value.type == "ip" ? [each.value] : []
    content {
      ip_ranges = ip.value.ipRanges
      trusted   = ip.value.trusted
    }
  }

  dynamic "country" {
    for_each = each.value.type == "country" ? [each.value] : []
    content {
      countries_and_regions                 = country.value.countriesAndRegions
      include_unknown_countries_and_regions = country.value.includeUnknownCountriesAndRegions
    }
  }
}
