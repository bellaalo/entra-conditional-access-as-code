provider "azuread" {
  # Null lets ARM_TENANT_ID, ARM_USE_OIDC, or the Azure CLI supply the tenant.
  # Do not set a client secret here. See docs/oidc-workload-identity.md.
  tenant_id = var.tenant_id
}
