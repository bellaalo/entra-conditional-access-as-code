# Conditional Access as code

Reference configuration for managing a Microsoft Entra ID Conditional Access baseline with Terraform and for detecting drift with Microsoft Graph.

**This is a demo for a test tenant.** The policies default to report-only. The named locations use RFC 5737 documentation prefixes, so they do not match a real network. Do not point this stack at a production directory, and do not enforce the policies until you have replaced those placeholders and read the report-only sign-in results.

## What it deploys

`policies/baseline.json` is the source of truth. Terraform (hashicorp/azuread 3.10.0) creates:

- **CA001** requires the built-in phishing-resistant MFA authentication strength for 14 privileged directory roles.
- **CA002** blocks legacy authentication (Exchange ActiveSync and other clients).
- **CA003** requires a compliant device for Microsoft Azure Management, Exchange Online, and SharePoint Online.
- **CA004** requires phishing-resistant MFA and a one-hour sign-in frequency when sign-in risk is high.
- **CA005** requires the built-in multifactor authentication strength when sign-in risk is medium.
- **CA006** requires a password change and MFA when user risk is high.
- **CA007** requires a compliant device from the untrusted guest named location.
- A break-glass security group, excluded from every policy, plus direct exclusion of emergency-account object IDs when you supply them.
- Trusted and untrusted IP named locations, and a country named location that no policy references.

Every policy is `enabledForReportingButNotEnforced` unless you override one. Terraform will not plan an `enabled` policy until `break_glass_user_object_ids` contains at least two object IDs.

The design, including the NIST SP 800-53 Rev. 5 and NIST SP 800-207 mapping, is in [docs/policy-design.md](docs/policy-design.md).

```mermaid
flowchart LR
  baseline["policies/baseline.json"]
  terraform["Terraform azuread 3.10.0"]
  entra["Test tenant"]
  graph["Microsoft Graph v1.0"]
  drift["ca-drift"]
  baseline --> terraform
  terraform -->|"OIDC, report-only by default"| entra
  entra --> graph
  graph --> drift
  baseline --> drift
  drift --> report["Drift report, exit 2 on difference"]
```

## Layout

| Path | Purpose |
| --- | --- |
| `policies/baseline.json` | Policies, roles, strengths, groups, and named locations |
| `terraform/` | azuread resources, plan-time guardrails, and `terraform test` |
| `src/ca_drift/` | Graph export and drift comparison |
| `tests/` | Pytest coverage for drift, pagination, and the baseline invariants |
| `docs/policy-design.md` | Control mapping and evaluation model |
| `docs/oidc-workload-identity.md` | Federated credentials, no secrets in the repo |
| `.github/workflows/ci.yml` | fmt, validate, mocked plan tests, pytest, optional OIDC plan |

## Prerequisites

Use a test tenant you can lock yourself out of without affecting production.

| Requirement | Needed for |
| --- | --- |
| Entra ID P1 | Conditional Access evaluation |
| Entra ID P2 | CA004, CA005, and CA006 (ID Protection risk) |
| Intune and a compliance policy | CA003 and CA007 actually have a device state to require |
| Terraform 1.7 or newer | This repo is tested on 1.17.3 |
| Python 3.11 or newer | `ca-drift` and pytest |
| Conditional Access Administrator, or the app roles below | Plan and apply |

Phishing-resistant methods (FIDO2, Windows Hello for Business, or multifactor certificate-based authentication) have to be registered for administrators before CA001 is enforced. Report-only is safe to apply before that registration is finished. Enforcement is not.

## Setup

Fork or clone the repository. Nothing in the committed files is a tenant secret. `terraform.tfvars`, state, live exports, and `bindings.json` are gitignored.

```bash
cd terraform
terraform init -backend=false
terraform test
terraform plan
```

`terraform test` does not call Entra. It applies the configuration to a mocked provider and checks the baseline. A real plan needs a sign-in.

For a local plan against the test tenant:

```bash
az login --tenant "<test-tenant-id>"
cp terraform.tfvars.example terraform.tfvars
# Set tenant_id. Leave policy_state at the default.
terraform plan -out=tfplan
terraform apply -parallelism=1 tfplan
```

`-parallelism=1` matters. The provider documents a Conditional Access write limit of about one request per second.

GitHub Actions plan uses workload identity federation. The setup, the federated-credential subject, and the application permissions are in [docs/oidc-workload-identity.md](docs/oidc-workload-identity.md). Do not create a client secret for that pipeline.

Remote state is optional. [`terraform/backend.tf.example`](terraform/backend.tf.example) uses OIDC and Azure AD auth to the storage account, not an account key. CI uses local init with `-backend=false` so it does not need that account.

## Rollout

Stay in report-only until each of these is true.

1. Two emergency access accounts exist. They are not used for daily administration. Phishing-resistant methods are registered on them, the passwords are stored offline, and every sign-in raises an alert. Their object IDs go in `break_glass_user_object_ids` before any policy is set to `enabled`.
2. After the first apply, both accounts are members of `CA-BreakGlass-Exclusions`. Terraform creates the group and does not manage its members, so an empty member list cannot remove them.
3. You have read sign-in logs for each policy name and the report-only result is the one you expect. In the Entra admin center that is Conditional Access, then Sign-in logs, then the Report-only column. Legacy authentication shows up as the client app on those logs. That review is what tells you whether CA002 will break a mailbox or a device.
4. Administrators in the CA001 roles can sign in with a phishing-resistant method. A report-only failure here means enforcement would lock that administrator out.
5. Intune is reporting compliance before you enforce CA003 or CA007. Risk policies wait until ID Protection is producing high and medium signals you have sampled.
6. Documentation CIDRs in `policies/baseline.json` have been replaced in a private copy if you intend CA007 to match a real guest network. The committed values are TEST-NET prefixes on purpose.

Promote one policy at a time. `policy_state` applies to every policy that has no override. Prefer an override so the rest of the set stays in report-only:

```hcl
break_glass_user_object_ids = [
  "00000000-0000-0000-0000-000000000000",
  "00000000-0000-0000-0000-000000000000",
]

policy_state_overrides = {
  block_legacy_authentication = "enabled"
}
```

CA002 is the usual first policy to enforce, after the legacy-auth log review. CA001 comes after authenticator registration. Do not set `policy_state = "enabled"` for the whole set in one apply.

There is no apply job in GitHub Actions. Apply from a reviewed workstation or from a workflow you add later, still with OIDC, still against the test tenant.

## Drift

`ca-drift` reads `GET /identity/conditionalAccess/policies` and `GET /identity/conditionalAccess/namedLocations` on Microsoft Graph v1.0. Both calls need `Policy.Read.All`. It compares display name, state, conditions, grant controls, and the sign-in frequency CA004 sets. Ordering and GUID case are ignored. Objects whose names do not use the managed prefixes (`CA0` for policies, `CA-NL-` for named locations, `CA-BreakGlass` for groups) are reported as ignored rather than as drift.

```bash
python -m pip install -e ".[dev]"
cd terraform
terraform output -json drift_bindings > ../bindings.json
cd ..
ca-drift export --output live-policies.json
ca-drift check --live live-policies.json --bindings bindings.json
```

Without an editable install:

```bash
PYTHONPATH=src python -m pytest -q
PYTHONPATH=src python -m ca_drift check --help
```

Exit 0 means the managed objects match. Exit 2 means drift. Exit 1 means the command or Graph failed. A sample bindings document is [`examples/drift-bindings.example.json`](examples/drift-bindings.example.json). Those GUIDs are placeholders.

If you omit bindings, group and break-glass user exclusions are not compared and the tool says so. Pass the Terraform output before you treat a clean result as complete. `--include-groups` also checks that `CA-BreakGlass-Exclusions` exists. That call needs `Group.Read.All`.

National clouds: `--cloud usgovernment`, `usgovernment_dod`, or `china`.

## CI

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on pull requests and on pushes to `main`.

- Format, init, validate, and `terraform test` use Terraform 1.17.3 and the locked azuread 3.10.0 provider.
- Pytest runs the drift suite with no Graph traffic.
- `terraform plan` runs only for same-repository workflows, and only when `AZURE_CLIENT_ID` and `AZURE_TENANT_ID` are set. The job requests an OIDC token and does not read a secret. Fork pull requests skip that job.

## Safety

- Report-only is the committed state. Enforcement is a plan-time override with a two-account guardrail.
- No client secret, certificate, or storage key is committed. Do not add one to a workflow.
- Do not commit `terraform.tfstate`, `bindings.json`, or a live export from a real tenant.
- The break-glass path is an exclusion plus monitoring, not an account that skips authentication.
- Corporate egress is marked trusted and is not used to bypass MFA or device compliance.

## License

[MIT](LICENSE).
