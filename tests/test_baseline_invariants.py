import ipaddress

from ca_drift.baseline import load_baseline

DOCUMENTATION_PREFIXES = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]

PRIVILEGED_ROLES = {
    "Global Administrator": "62e90394-69f5-4237-9190-012177145e10",
    "Application Administrator": "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",
    "Authentication Administrator": "c4e39bd9-1100-46d3-8c65-fb160da0071f",
    "Billing Administrator": "b0f54661-2d74-4c50-afa3-1ec803f12efe",
    "Cloud Application Administrator": "158c047a-c907-4556-b7ef-446551a6b5f7",
    "Conditional Access Administrator": "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9",
    "Exchange Administrator": "29232cdf-9323-42fd-ade2-1d097af3e4de",
    "Helpdesk Administrator": "729827e3-9c14-49f7-bb1b-9608f156bbb8",
    "Password Administrator": "966707d0-3269-4727-9be2-8c3a10f19b9d",
    "Privileged Authentication Administrator": "7be44c8a-adaf-4e2a-84d6-ab2649e08a13",
    "Privileged Role Administrator": "e8611ab8-c189-46e8-94e1-60213ab1f814",
    "Security Administrator": "194ae4cb-b126-40b2-bd5b-6091b380977d",
    "SharePoint Administrator": "f28a1f50-f6e7-4571-818b-6a12f2af6b6c",
    "User Administrator": "fe930be7-5e62-47db-91af-98c3a49a38b1",
}

STRENGTHS = {
    "multifactorAuthentication": "00000000-0000-0000-0000-000000000002",
    "passwordlessMfa": "00000000-0000-0000-0000-000000000003",
    "phishingResistantMfa": "00000000-0000-0000-0000-000000000004",
}

SENSITIVE_APPS = {
    "Microsoft Azure Management": "797f4846-ba00-4fd7-ba43-dac1f8f63013",
    "Office 365 Exchange Online": "00000002-0000-0ff1-ce00-000000000000",
    "Office 365 SharePoint Online": "00000003-0000-0ff1-ce00-000000000000",
}


def baseline():
    return load_baseline()


def test_documented_role_and_strength_ids_match_microsoft_learn():
    loaded = baseline()
    assert {role["displayName"]: role["templateId"] for role in loaded["privilegedRoles"]} == PRIVILEGED_ROLES
    assert {key: value["id"] for key, value in loaded["authenticationStrengths"].items()} == STRENGTHS
    assert {app["displayName"]: app["appId"] for app in loaded["sensitiveApplications"]} == SENSITIVE_APPS


def test_every_policy_is_report_only_and_excludes_break_glass():
    policies = baseline()["policies"]
    assert len(policies) == 7
    names = [policy["displayName"] for policy in policies]
    assert len(names) == len(set(names))
    for policy in policies:
        assert policy["state"] == "enabledForReportingButNotEnforced"
        assert policy["displayName"].startswith("CA0")
        assert "group:break_glass" in policy["conditions"]["users"]["excludeGroups"]
        assert "users:break_glass" in policy["conditions"]["users"]["excludeUsers"]
        strength = policy["grantControls"]["authenticationStrength"]
        controls = policy["grantControls"]["builtInControls"] or []
        assert not (strength and "mfa" in controls)


def test_control_choices_match_the_published_grant_rules():
    by_key = {policy["key"]: policy for policy in baseline()["policies"]}

    admin = by_key["require_phishing_resistant_mfa_for_admins"]
    assert admin["conditions"]["users"]["scope"] == "privilegedRoles"
    assert admin["grantControls"]["authenticationStrength"] == "phishingResistantMfa"
    assert admin["grantControls"]["builtInControls"] is None

    legacy = by_key["block_legacy_authentication"]
    assert legacy["conditions"]["clientAppTypes"] == ["exchangeActiveSync", "other"]
    assert legacy["grantControls"]["builtInControls"] == ["block"]

    device = by_key["require_compliant_device_for_sensitive_apps"]
    assert device["conditions"]["applications"]["includeApplications"] == ["apps:sensitive"]
    assert device["grantControls"]["builtInControls"] == ["compliantDevice"]

    high = by_key["require_phishing_resistant_mfa_for_high_sign_in_risk"]
    assert high["conditions"]["signInRiskLevels"] == ["high"]
    assert high["sessionControls"]["signInFrequency"] == 1
    assert high["sessionControls"]["signInFrequencyPeriod"] == "hours"

    medium = by_key["require_mfa_for_medium_sign_in_risk"]
    assert medium["conditions"]["signInRiskLevels"] == ["medium"]
    assert medium["grantControls"]["authenticationStrength"] == "multifactorAuthentication"

    user_risk = by_key["require_password_change_for_high_user_risk"]
    assert user_risk["grantControls"]["operator"] == "AND"
    assert user_risk["grantControls"]["builtInControls"] == ["mfa", "passwordChange"]
    assert user_risk["conditions"]["userRiskLevels"] == ["high"]
    assert user_risk["conditions"]["signInRiskLevels"] == []
    assert user_risk["conditions"]["locations"] is None
    assert user_risk["conditions"]["applications"]["includeApplications"] == ["All"]

    network = by_key["require_compliant_device_on_untrusted_networks"]
    assert network["conditions"]["locations"]["includeLocations"] == ["location:guest_wifi"]


def test_committed_networks_stay_on_documentation_prefixes():
    for location in baseline()["namedLocations"]:
        if location["type"] != "ip":
            assert location["countriesAndRegions"] == ["AQ"]
            continue
        for cidr in location["ipRanges"]:
            network = ipaddress.ip_network(cidr)
            assert any(network.subnet_of(prefix) for prefix in DOCUMENTATION_PREFIXES), cidr
