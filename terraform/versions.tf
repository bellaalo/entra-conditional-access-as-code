terraform {
  required_version = ">= 1.7.0"

  required_providers {
    # Pinned to the release whose resource schema was checked against the
    # registry docs on 2026-12-05 (published 2026-09-24).
    # https://registry.terraform.io/providers/hashicorp/azuread/3.10.0/docs
    azuread = {
      source  = "hashicorp/azuread"
      version = "3.10.0"
    }
  }
}
