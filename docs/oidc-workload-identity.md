# Workload identity for Terraform and drift checks

No client secret, certificate, or storage key belongs in this repository or in GitHub Actions secrets for the plan path. The azuread provider authenticates with OpenID Connect. The workflow in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) requests a GitHub token only when repository variables name the test tenant, and it never runs `terraform apply`.

The provider guide for this flow is [Authenticating via a Service Principal and OpenID Connect](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/guides/service_principal_oidc).

## What CI runs without a tenant

On every push and pull request:

- `terraform fmt -check`
- `terraform init -backend=false` and `terraform validate`
- `terraform test`, which plans and applies against a mocked azuread provider and asserts the report-only baseline, the break-glass exclusion, and the refusal to enforce without two emergency accounts
- `pytest` for the drift tool, using recorded Graph payloads and no network

## What CI runs when a test tenant is connected

The `terraform plan` job requests `id-token: write` and runs `terraform plan` only when both are true:

- The workflow is a push, or a pull request whose head is in this repository. Fork pull requests do not receive a federated token. A fork can change the workflow before the token is issued.
- Repository variables `AZURE_CLIENT_ID` and `AZURE_TENANT_ID` are set. These are identifiers, not secrets. Store them as Actions variables.

The plan step sets:

```text
ARM_CLIENT_ID=$AZURE_CLIENT_ID
ARM_TENANT_ID=$AZURE_TENANT_ID
ARM_USE_OIDC=true
```

The provider exchanges the GitHub Actions OIDC token itself. Do not add `ARM_CLIENT_SECRET`.

If the variables are unset, the job prints a skip line and succeeds. The mocked `terraform test` run is the plan coverage that does not need a tenant.

## App registration

Create the application in the **test tenant**. Give the resulting service principal only the access this stack uses.

Graph application permissions, with admin consent:

| Permission | Why |
| --- | --- |
| `Policy.ReadWrite.ConditionalAccess` | Create and update policies and named locations. The provider requires this together with `Policy.Read.All`. |
| `Policy.Read.All` | Read policies, named locations, and authentication strengths. |
| `Group.Create` | Create `CA-BreakGlass-Exclusions`. |
| `Group.ReadWrite.All` | Update that group after the first create. |
| `Directory.Read.All` or `Application.Read.All` | The provider requires one of these when the creating principal is recorded as a group owner. Prefer the narrower role that your tenant accepts. `Directory.Read.All` is broader. |

If Graph returns `Authorization_RequestDenied` after those permissions are consented, assign the service principal the directory roles **Conditional Access Administrator** and **Groups Administrator** as well. Application permissions and directory roles are enforced separately, and some tenants require both.

Use a second application for `ca-drift` if the drift job should not be able to change policy. That application needs only `Policy.Read.All` (and a directory role such as Security Reader or Global Reader). Add `Group.Read.All` only if you pass `--include-groups`.

## Federated credential

On the Terraform application, add a federated credential:

| Field | Value |
| --- | --- |
| Issuer | `https://token.actions.githubusercontent.com` |
| Audience | `api://AzureADTokenExchange` |
| Subject for main | `repo:ORG/REPO:ref:refs/heads/main` |
| Subject for pull requests | `repo:ORG/REPO:pull_request` |

Replace `ORG/REPO`. The audience value is the one the azuread provider requests. A subject of `repo:ORG/REPO:pull_request` lets same-repository pull requests plan. It does not let fork pull requests plan, because the workflow skips those before requesting a token. Do not use a subject of `repo:ORG/REPO:ref:refs/heads/*` unless you intend every branch to plan against the tenant.

Environment protection rules are appropriate before anyone adds an apply workflow. This repository does not ship one. Apply from a workstation or a separate reviewed workflow, still with OIDC, after report-only results have been read.

## Local plan

For a local plan against the test tenant, `az login` as a Conditional Access Administrator is enough. The provider uses the Azure CLI when `ARM_USE_OIDC` is unset. Leave `tenant_id` null or set it in `terraform.tfvars` (gitignored). Example variables are in [`terraform/terraform.tfvars.example`](../terraform/terraform.tfvars.example).

```bash
cd terraform
terraform init -backend=false
terraform plan -out=tfplan
# Apply only in the test tenant, and keep parallelism at 1.
# Conditional Access writes are limited to about one request per second.
terraform apply -parallelism=1 tfplan
terraform output -json drift_bindings > ../bindings.json
```

## Remote state

Local state is the default so CI can init without a storage account. [`terraform/backend.tf.example`](../terraform/backend.tf.example) shows an `azurerm` backend that uses the same OIDC token (`use_oidc = true`) and Azure AD data-plane auth (`use_azuread_auth = true`). Do not switch that backend to an account key. The identity needs **Storage Blob Data Contributor** on the state container. That is an Azure RBAC role, separate from the Entra directory roles above.

Copy the example to `backend.tf` only after the container exists, then run `terraform init` again. Do not commit `terraform.tfstate`. It contains object IDs of the test tenant.

## Drift token

`ca-drift` reads a token in this order:

1. `GRAPH_ACCESS_TOKEN`, if you already have a bearer token for Graph.
2. `AZURE_FEDERATED_TOKEN_FILE` with `AZURE_TENANT_ID` and `AZURE_CLIENT_ID`. The file contents are the GitHub OIDC assertion. The client posts `client_credentials` with `client_assertion_type` of `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
3. `AZURE_CLIENT_SECRET` with the same tenant and client IDs. The secret is read from the environment, sent only in the token request body, and omitted from error text. Prefer the federated file. Do not pass the secret as a command-line argument.

The token scope is `https://<graph-host>/.default` for the selected cloud (`public`, `usgovernment`, `usgovernment_dod`, or `china`).

```bash
export AZURE_TENANT_ID="<test-tenant-id>"
export AZURE_CLIENT_ID="<drift-reader-app-id>"
export AZURE_FEDERATED_TOKEN_FILE="$RUNNER_TEMP/github-oidc.jwt"
PYTHONPATH=src python -m ca_drift export --output live-policies.json
PYTHONPATH=src python -m ca_drift check --live live-policies.json --bindings bindings.json
```

`check` calls Graph itself when `--live` is omitted. Exit code 0 means the managed objects match. Exit code 2 means drift. Exit code 1 means the command or Graph call failed.
