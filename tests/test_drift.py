import copy

from ca_drift.baseline import load_baseline, materialize_policy, resolve_references
from ca_drift.drift import check_drift

BINDINGS = {
    "groups": {"break_glass": "11111111-1111-1111-1111-111111111111"},
    "namedLocations": {
        "corporate_egress": "22222222-2222-2222-2222-222222222222",
        "guest_wifi": "33333333-3333-3333-3333-333333333333",
        "example_country": "44444444-4444-4444-4444-444444444444",
    },
    "breakGlassUserObjectIds": [
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
    ],
}


def _graph_policy(materialized: dict) -> dict:
    policy = copy.deepcopy(materialized)
    policy.pop("_compareExcludedUsers", None)
    policy.pop("_compareExcludedGroups", None)
    policy.pop("_key", None)
    policy["id"] = "99999999-9999-9999-9999-999999999999"
    policy["createdDateTime"] = "2026-01-01T00:00:00Z"
    policy["modifiedDateTime"] = "2026-01-02T00:00:00Z"
    users = policy["conditions"]["users"]
    users["excludeGroups"] = [value.upper() for value in users["excludeGroups"]]
    users["includeRoles"] = list(reversed(users["includeRoles"]))
    session = policy.get("sessionControls")
    if isinstance(session, dict) and isinstance(session.get("signInFrequency"), int):
        policy["sessionControls"] = {
            "disableResilienceDefaults": False,
            "applicationEnforcedRestrictions": None,
            "signInFrequency": {
                "isEnabled": True,
                "value": session["signInFrequency"],
                "type": session["signInFrequencyPeriod"],
                "frequencyInterval": "timeBased",
                "authenticationType": "primaryAndSecondaryAuthentication",
            },
        }
    strength = policy["grantControls"].get("authenticationStrength")
    if isinstance(strength, dict):
        policy["grantControls"]["authenticationStrength"] = {
            "id": strength["id"].upper(),
            "displayName": "ignored by comparison",
            "allowedCombinations": ["fido2"],
        }
    policy["conditions"]["applications"]["includeAuthenticationContextClassReferences"] = []
    return policy


def live_matching(bindings=None, include_groups=False):
    bindings = BINDINGS if bindings is None else bindings
    baseline = load_baseline()
    refs = resolve_references(baseline, {"namedLocations": [], "policies": []}, bindings)
    policies = []
    for policy in baseline["policies"]:
        materialized, warnings = materialize_policy(policy, baseline, refs)
        assert warnings == []
        policies.append(_graph_policy(materialized))
    locations = []
    for location in baseline["namedLocations"]:
        if location["type"] == "ip":
            locations.append(
                {
                    "@odata.type": "#microsoft.graph.ipNamedLocation",
                    "id": bindings["namedLocations"][location["key"]].upper(),
                    "displayName": location["displayName"],
                    "isTrusted": location["trusted"],
                    "createdDateTime": "2026-01-01T00:00:00Z",
                    "ipRanges": [
                        {"@odata.type": "#microsoft.graph.iPv4CidrRange", "cidrAddress": cidr}
                        for cidr in reversed(location["ipRanges"])
                    ],
                }
            )
        else:
            locations.append(
                {
                    "@odata.type": "#microsoft.graph.countryNamedLocation",
                    "id": bindings["namedLocations"][location["key"]],
                    "displayName": location["displayName"],
                    "countriesAndRegions": list(reversed(location["countriesAndRegions"])),
                    "includeUnknownCountriesAndRegions": False,
                }
            )
    payload = {"policies": policies, "namedLocations": locations}
    if include_groups:
        payload["groups"] = [
            {
                "id": bindings["groups"]["break_glass"],
                "displayName": "CA-BreakGlass-Exclusions",
                "securityEnabled": True,
            }
        ]
    return payload


def _finding(report, display_name):
    matches = [finding for finding in report.findings if finding.display_name == display_name]
    assert len(matches) == 1
    return matches[0]


def test_matching_graph_payload_is_in_sync_despite_order_and_case():
    report = check_drift(load_baseline(), live_matching(), BINDINGS)
    assert report.in_sync
    assert report.warnings == []
    assert report.matched == 7 + 3


def test_report_only_state_drift_is_detected():
    live = live_matching()
    live["policies"][0]["state"] = "enabled"
    report = check_drift(load_baseline(), live, BINDINGS)
    finding = _finding(report, live["policies"][0]["displayName"])
    assert finding.kind == "changed"
    assert finding.diffs == [
        {
            "path": "state",
            "expected": "enabledForReportingButNotEnforced",
            "actual": "enabled",
        }
    ]


def test_bindings_policy_state_is_the_expected_enforced_state():
    live = live_matching()
    legacy = next(policy for policy in live["policies"] if policy["displayName"].startswith("CA002"))
    legacy["state"] = "enabled"
    bindings = copy.deepcopy(BINDINGS)
    bindings["policyStates"] = {"block_legacy_authentication": "enabled"}
    report = check_drift(load_baseline(), live, bindings)
    assert report.in_sync


def test_missing_and_unexpected_managed_policies():
    live = live_matching()
    removed = live["policies"].pop(1)
    live["policies"].append({"displayName": "CA099 - Hand-edited block", "state": "enabled"})
    live["policies"].append({"displayName": "Portal policy outside the baseline", "state": "enabled"})
    report = check_drift(load_baseline(), live, BINDINGS)
    assert _finding(report, removed["displayName"]).kind == "missing"
    assert _finding(report, "CA099 - Hand-edited block").kind == "unexpected"
    assert report.ignored == [
        {"objectType": "conditionalAccessPolicy", "displayName": "Portal policy outside the baseline"}
    ]


def test_removed_break_glass_exclusion_is_drift():
    live = live_matching()
    admin = next(policy for policy in live["policies"] if policy["displayName"].startswith("CA001"))
    admin["conditions"]["users"]["excludeGroups"] = []
    report = check_drift(load_baseline(), live, BINDINGS)
    finding = _finding(report, admin["displayName"])
    assert any(change["path"] == "conditions.users.excludeGroups" for change in finding.diffs)


def test_authentication_strength_substitution_is_drift():
    live = live_matching()
    admin = next(policy for policy in live["policies"] if policy["displayName"].startswith("CA001"))
    admin["grantControls"]["authenticationStrength"] = {"id": "00000000-0000-0000-0000-000000000002"}
    admin["grantControls"]["builtInControls"] = ["mfa"]
    report = check_drift(load_baseline(), live, BINDINGS)
    finding = _finding(report, admin["displayName"])
    paths = {change["path"] for change in finding.diffs}
    assert "grantControls.authenticationStrengthId" in paths
    assert "grantControls.builtInControls" in paths


def test_legacy_client_app_types_are_compared_as_a_set():
    live = live_matching()
    legacy = next(policy for policy in live["policies"] if policy["displayName"].startswith("CA002"))
    legacy["conditions"]["clientAppTypes"] = ["other", "browser"]
    report = check_drift(load_baseline(), live, BINDINGS)
    finding = _finding(report, legacy["displayName"])
    assert finding.diffs[0]["path"] == "conditions.clientAppTypes"


def test_user_risk_grant_operator_drift():
    live = live_matching()
    user_risk = next(policy for policy in live["policies"] if policy["displayName"].startswith("CA006"))
    user_risk["grantControls"]["operator"] = "OR"
    report = check_drift(load_baseline(), live, BINDINGS)
    finding = _finding(report, user_risk["displayName"])
    assert finding.diffs == [{"path": "grantControls.operator", "expected": "AND", "actual": "OR"}]


def test_named_location_cidr_drift_and_unmanaged_location_is_ignored():
    live = live_matching()
    guest = next(location for location in live["namedLocations"] if location["displayName"].endswith("Guest-Network"))
    guest["ipRanges"][0]["cidrAddress"] = "198.51.100.0/25"
    live["namedLocations"].append(
        {
            "@odata.type": "#microsoft.graph.ipNamedLocation",
            "id": "55555555-5555-5555-5555-555555555555",
            "displayName": "Branch office",
            "isTrusted": False,
            "ipRanges": [{"@odata.type": "#microsoft.graph.iPv4CidrRange", "cidrAddress": "203.0.113.10/32"}],
        }
    )
    report = check_drift(load_baseline(), live, BINDINGS)
    finding = _finding(report, guest["displayName"])
    assert finding.kind == "changed"
    assert finding.diffs[0]["path"] == "ipRanges"
    assert {"objectType": "namedLocation", "displayName": "Branch office"} in report.ignored


def test_without_bindings_group_and_user_exclusions_are_warned_not_false_drift():
    live = live_matching()
    for policy in live["policies"]:
        policy["conditions"]["users"]["excludeGroups"] = []
        policy["conditions"]["users"]["excludeUsers"] = []
    report = check_drift(load_baseline(), live, {})
    assert report.in_sync
    assert len(report.warnings) == 2
    assert all("will not be compared" in warning for warning in report.warnings)


def test_group_export_detects_a_missing_break_glass_group():
    live = live_matching(include_groups=True)
    live["groups"] = []
    report = check_drift(load_baseline(), live, BINDINGS)
    assert _finding(report, "CA-BreakGlass-Exclusions").kind == "missing"


def test_sensitive_app_id_drift():
    live = live_matching()
    device = next(policy for policy in live["policies"] if policy["displayName"].startswith("CA003"))
    device["conditions"]["applications"]["includeApplications"] = ["797f4846-ba00-4fd7-ba43-dac1f8f63013"]
    report = check_drift(load_baseline(), live, BINDINGS)
    finding = _finding(report, device["displayName"])
    assert finding.diffs[0]["path"] == "conditions.applications.includeApplications"
