# Conditional Access baseline design

This is a reference design for a **test tenant**. It is not a control catalog, an authority to operate, or a baseline to enforce in production without a local review. The policies are created in report-only mode (`enabledForReportingButNotEnforced`). Report-only evaluates and logs the decision. It does not grant or block access.

The machine-readable source is [`policies/baseline.json`](../policies/baseline.json). Terraform and `ca-drift` both read that file.

## How Entra combines policies

Conditional Access does not stop at the first matching policy. Every matching policy contributes a result. A block from any applicable policy denies access. Otherwise the caller must satisfy the grant controls of every applicable policy. Exclusions are per policy: a break-glass account excluded from one policy is still subject to the others unless every policy excludes it. This baseline excludes the break-glass group and the break-glass user object IDs from every policy.

```mermaid
flowchart TD
  request[Sign-in reaches Conditional Access]
  request --> match[Evaluate every report-only or enabled policy whose conditions match]
  match --> excluded{Break-glass user or group excluded on that policy?}
  excluded -->|yes| skip[That policy does not contribute a decision]
  excluded -->|no| hit[Policy contributes block or its grant controls]
  skip --> combine[Combine every contributing policy]
  hit --> combine
  combine --> blocked{Any contributing policy is Block?}
  blocked -->|yes| deny[Access would be blocked]
  blocked -->|no| grants[Require every grant from the contributing policies]
  grants --> allow[Access continues only if all grants succeed]
```

While the policies stay in report-only, the same evaluation is written to the sign-in log and access is not changed. Read those results before promoting any policy with `policy_state_overrides`.

## Policy set

| Key | Name | Who | When | Grant |
| --- | --- | --- | --- | --- |
| `require_phishing_resistant_mfa_for_admins` | CA001 | 14 privileged directory roles | All applications, all client types | Built-in phishing-resistant MFA strength |
| `block_legacy_authentication` | CA002 | All users | Exchange ActiveSync and other legacy clients, all applications | Block |
| `require_compliant_device_for_sensitive_apps` | CA003 | All users | Browser and modern desktop clients to Azure management, Exchange Online, and SharePoint Online | Compliant device |
| `require_phishing_resistant_mfa_for_high_sign_in_risk` | CA004 | All users | Sign-in risk high, all applications | Phishing-resistant MFA strength, and sign-in frequency of 1 hour |
| `require_mfa_for_medium_sign_in_risk` | CA005 | All users | Sign-in risk medium, all applications | Built-in multifactor authentication strength |
| `require_password_change_for_high_user_risk` | CA006 | All users | User risk high, all applications, no location and no sign-in risk filter | `passwordChange` AND `mfa` |
| `require_compliant_device_on_untrusted_networks` | CA007 | All users | Browser and modern clients from the untrusted guest named location | Compliant device |

CA001 follows the directory roles in [Require phishing-resistant multifactor authentication for Microsoft Entra administrator roles](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa). Conditional Access applies to built-in roles. It does not apply to custom roles or to roles scoped only to an administrative unit. Template IDs are the values published in [Microsoft Entra built-in roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference).

Phishing-resistant MFA here means the built-in authentication strength `00000000-0000-0000-0000-000000000004` ("Phishing resistant MFA"): Windows Hello for Business or a platform credential, a FIDO2 security key, or multifactor certificate-based authentication. The multifactor strength used by CA005 is `00000000-0000-0000-0000-000000000002`. These IDs are the built-in policies returned by [List authenticationStrengthPolicies](https://learn.microsoft.com/en-us/graph/api/authenticationstrengthroot-list-policies?view=graph-rest-1.0).

The `mfa` built-in grant and an authentication strength are not combined. Microsoft documents them as the same control, and Entra rejects the pair. CA005 therefore uses the multifactor *strength*, not `built_in_controls = ["mfa"]`.

CA006 follows the [grant-control rules for `passwordChange`](https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessgrantcontrols?view=graph-rest-1.0): `passwordChange` is paired with `mfa` under `AND`, the policy targets all applications, it sets a user risk level, and it does not add a location or sign-in risk filter. `clientAppTypes` is `all` because the condition set requires that property. Terraform omits empty risk lists so the sign-in risk condition is not sent.

CA004 uses a one-hour time-based sign-in frequency (`signInFrequency.value = 1`, `type = hours`, which the provider maps to `sign_in_frequency` and `sign_in_frequency_period`). That shape is the v1.0 [`signInFrequencySessionControl`](https://learn.microsoft.com/en-us/graph/api/resources/signinfrequencysessioncontrol?view=graph-rest-1.0). `everyTime` is documented, including for risky sign-ins, and is intentionally not used here. Older provider releases had to send it in a way that marked the policy as beta.

## Control mapping

This is an engineering crosswalk to NIST SP 800-53 Rev. 5 and to the principles in NIST SP 800-207. It is not an inheritance claim and it does not by itself satisfy an assessment. Compensating controls that live outside the policy (alert routing, Intune compliance rules, authenticator registration) are named where the policy depends on them.

| Policy | NIST SP 800-53 Rev. 5 | Zero Trust principle |
| --- | --- | --- |
| CA001 Privileged phishing-resistant MFA | **IA-2** Identification and Authentication (Organizational Users). **IA-2(1)** Multifactor Authentication to Privileged Accounts. **IA-2(8)** Access to Accounts — Replay Resistant, because the allowed methods resist real-time phishing relays. **AC-6** Least Privilege, by making the privileged path stronger than the general user path. | NIST SP 800-207: authentication and authorization are enforced before access, and the decision is per request. Identity is verified with a phishing-resistant authenticator rather than with network location. |
| CA002 Block legacy authentication | **IA-2**, because legacy protocols cannot complete multifactor authentication. **CM-7** Least Functionality, by disabling protocols the organization does not need. **AC-17** Remote Access, by refusing remote protocols that cannot meet the authentication policy. | A client that cannot be strongly authenticated is not trusted. Microsoft's legacy-authentication guidance is the operational source for this control. |
| CA003 Compliant device for sensitive apps | **IA-3** Device Identification and Authentication. **CM-2** Baseline Configuration and **CM-6** Configuration Settings, which are what an Intune compliance policy actually measures. **AC-3** Access Enforcement. **AC-19** Access Control for Mobile Devices, where the clients are mobile or desktop apps. | SP 800-207: the enterprise measures the integrity and security posture of owned and associated devices, and uses that posture in the access decision. Device health is required for specific resources, not inferred from the network. |
| CA004 High sign-in risk | **IA-10** Adaptive Authentication. **IA-11** Re-authentication, via the one-hour sign-in frequency. **SI-4** System Monitoring and **AC-2(12)** Account Monitoring for Atypical Usage, because the decision consumes Entra ID Protection risk. | SP 800-207: access is determined by dynamic policy, including observed behavior of the identity. The grant tightens as the sign-in looks less trustworthy. |
| CA005 Medium sign-in risk | **IA-10** Adaptive Authentication. **IA-2(2)** Multifactor Authentication to Non-privileged Accounts. **SI-4** System Monitoring. | The same dynamic-policy principle as CA004, with a lower authenticator bar for medium risk so the control can be promoted without requiring phishing-resistant methods for every medium-risk sign-in. |
| CA006 High user risk | **IA-5** Authenticator Management and **IA-5(1)** Password-Based Authentication, because the user must replace the password. **IA-10** Adaptive Authentication. The paired `mfa` grant stops a silent password change by someone who only holds the password. | Assume breach of the authenticator. Continued access requires the user to replace it under a fresh multifactor authentication, which is the self-remediation path Entra documents for user risk. |
| CA007 Compliant device on an untrusted network | **IA-3** Device Identification and Authentication. **AC-17** Remote Access. **SC-7** Boundary Protection, used here only as a signal that selects a stronger grant. The corporate network is not excluded from CA001, CA003, or the risk policies. | SP 800-207: all communication is protected regardless of network location, and network location is not the trust decision. The guest network adds a device requirement. It does not relax MFA for people on the corporate range. |
| Break-glass exclusions | **CP-2** Contingency Planning, so a bad policy cannot remove the last administrative path. **AC-2** Account Management, for two dedicated emergency accounts. **AU-6** Audit Record Review and **SI-4** System Monitoring are the compensating controls: exclusion is not an unmonitored bypass. | Recovery access exists, and it is an explicit, monitored exception rather than a shared privileged account that skips policy by accident. |

## Break-glass accounts

Microsoft's policy articles tell operators to exclude at least one emergency access account from every policy before enforcement, so a misconfiguration cannot lock every administrator out. This baseline requires **two** object IDs before Terraform will plan any policy as `enabled`. Two accounts avoid a single lost credential becoming another lockout.

The accounts are excluded in two places:

- directly, by object ID, through `break_glass_user_object_ids`
- by membership in `CA-BreakGlass-Exclusions`

Terraform creates the group and does not manage its members. An authoritative member list would remove the accounts whenever the list was empty. Add the two users to the group in the test tenant after apply. Keep their day-to-day role assignments empty. Register phishing-resistant methods on them anyway, store the passwords offline, and alert on every sign-in. Exclusion removes Conditional Access as a lockout cause. It is not permission to use a weak authenticator.

The plan-time guardrail is `terraform_data.baseline_guardrails`. Report-only plans succeed with an empty object-ID list. An `enabled` state, or an override that sets any policy to `enabled`, fails the plan until two GUIDs are set.

## Named locations

| Key | Type | Committed value | Used by |
| --- | --- | --- | --- |
| `corporate_egress` | Trusted IP | `203.0.113.0/24` (RFC 5737 TEST-NET-3) | Defined, not used to skip MFA or device checks |
| `guest_wifi` | Untrusted IP | `198.51.100.0/24` (RFC 5737 TEST-NET-2) | CA007 |
| `example_country` | Country | `AQ` | Not referenced by a policy |

The committed ranges are documentation prefixes. They do not describe a real network, so applying this repository as-is and later enforcing CA007 cannot match production clients. Replace them in a private overlay, not by publishing real egress ranges in a fork you intend to keep public. Tests reject a committed baseline that leaves those prefixes.

The country location exists so the `country` block of `azuread_named_location` is part of the tested configuration. `AQ` is a placeholder, not a recommendation about any country. Do not point a block control at it until the list is a decision you have written down.

Marking corporate egress as trusted does not make the network a trust boundary. No policy excludes that location from MFA, device compliance, or risk grants.

## Sensitive applications

CA003 targets three first-party applications that exist in every tenant:

| Application | App ID |
| --- | --- |
| Microsoft Azure Management | `797f4846-ba00-4fd7-ba43-dac1f8f63013` |
| Office 365 Exchange Online | `00000002-0000-0ff1-ce00-000000000000` |
| Office 365 SharePoint Online | `00000003-0000-0ff1-ce00-000000000000` |

Azure management is the usual portal and Azure Resource Manager audience. Exchange and SharePoint are the mail and file workloads most organizations treat as sensitive. Replace or extend the list before enforcement. Requiring a compliant device for Exchange affects mail clients, which is why the policy starts in report-only. Current Microsoft documentation says the compliant-device grant does not block Intune enrollment or the Intune web company portal, so this baseline does not exclude those applications.

## What this baseline does not do

- It does not assign directory roles, create users, or register authenticators.
- It does not cover guest and external-user policies, workload-identity Conditional Access, authentication context, or terms of use.
- It does not deploy Intune compliance policies. CA003 and CA007 have nothing to satisfy until those policies exist and devices report compliance.
- It does not enable Entra ID Protection. CA004, CA005, and CA006 need ID Protection risk signals, which require Entra ID P2.
- It does not treat report-only as free of license requirements. Evaluation uses the same licenses as enforcement.

## Sources checked on 2026-12-05

Provider schema is hashicorp/azuread **3.10.0** (registry publication date 2026-09-24):

- [`azuread_conditional_access_policy`](https://registry.terraform.io/providers/hashicorp/azuread/3.10.0/docs/resources/conditional_access_policy)
- [`azuread_named_location`](https://registry.terraform.io/providers/hashicorp/azuread/3.10.0/docs/resources/named_location)
- [`azuread_group`](https://registry.terraform.io/providers/hashicorp/azuread/3.10.0/docs/resources/group)
- [`azuread_authentication_strength_policy`](https://registry.terraform.io/providers/hashicorp/azuread/3.10.0/docs/resources/authentication_strength_policy), consulted for the strength resource. This stack references the built-in strengths by ID instead of creating a custom strength.

Graph v1.0:

- [List conditionalAccessPolicy](https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0) — `GET /identity/conditionalAccess/policies`, permission `Policy.Read.All`
- [List namedLocation](https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-namedlocations?view=graph-rest-1.0) — `GET /identity/conditionalAccess/namedLocations`, permission `Policy.Read.All`
- [conditionalAccessGrantControls](https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessgrantcontrols?view=graph-rest-1.0)
- [conditionalAccessSessionControls](https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccesssessioncontrols?view=graph-rest-1.0) and [signInFrequencySessionControl](https://learn.microsoft.com/en-us/graph/api/resources/signinfrequencysessioncontrol?view=graph-rest-1.0)
- [List authenticationStrengthPolicies](https://learn.microsoft.com/en-us/graph/api/authenticationstrengthroot-list-policies?view=graph-rest-1.0)

Entra product guidance:

- [Phishing-resistant MFA for administrator roles](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa)
- [Block legacy authentication](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication)
- [Require a compliant, Microsoft Entra hybrid joined device, or MFA](https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-conditional-access-policy-compliant-device)
- [Authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths)

The provider documents a Conditional Access request limit of about one request per second. Apply with `-parallelism=1` when you create or update the set.
