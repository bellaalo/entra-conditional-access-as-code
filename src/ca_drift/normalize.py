"""Normalize baseline and Graph objects so comparison ignores order and read-only fields."""

from __future__ import annotations

import re

_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SENTINELS = {
    "all": "All",
    "none": "None",
    "alltrusted": "AllTrusted",
    "guestsorexternalusers": "GuestsOrExternalUsers",
    "office365": "Office365",
}


def canonical_id(value: str) -> str:
    text = value.strip()
    sentinel = _SENTINELS.get(text.lower())
    if sentinel:
        return sentinel
    if _GUID.fullmatch(text):
        return text.lower()
    return text


def _sorted_ids(values: object) -> list[str]:
    if not isinstance(values, list):
        return []
    return sorted(canonical_id(str(item)) for item in values if item is not None and str(item) != "")


def strength_id(value: object) -> str | None:
    if isinstance(value, dict):
        value = value.get("id")
    if not isinstance(value, str) or not value.strip():
        return None
    return canonical_id(value.rstrip("/").split("/")[-1])


def normalize_session(session: object) -> dict | None:
    if not isinstance(session, dict):
        return None
    raw = session.get("signInFrequency")
    if isinstance(raw, dict):
        if raw.get("isEnabled") is False:
            return None
        value = raw.get("value")
        period = raw.get("type")
        interval = raw.get("frequencyInterval") or "timeBased"
    elif isinstance(raw, int) or (isinstance(session.get("signInFrequency"), int)):
        value = session.get("signInFrequency")
        period = session.get("signInFrequencyPeriod")
        interval = session.get("signInFrequencyInterval") or "timeBased"
    else:
        return None
    if not isinstance(value, int) or not isinstance(period, str):
        return None
    return {
        "signInFrequency": {
            "value": value,
            "type": period,
            "frequencyInterval": interval,
        }
    }


def normalize_policy(
    policy: dict,
    *,
    compare_excluded_users: bool = True,
    compare_excluded_groups: bool = True,
) -> dict:
    conditions = policy.get("conditions") or {}
    if not isinstance(conditions, dict):
        conditions = {}
    users = conditions.get("users") or {}
    applications = conditions.get("applications") or {}
    if not isinstance(users, dict):
        users = {}
    if not isinstance(applications, dict):
        applications = {}
    grant = policy.get("grantControls") or {}
    if not isinstance(grant, dict):
        grant = {}

    normalized_conditions: dict = {
        "clientAppTypes": sorted(str(item) for item in (conditions.get("clientAppTypes") or []) if item is not None),
        "applications": {
            "includeApplications": _sorted_ids(applications.get("includeApplications")),
            "excludeApplications": _sorted_ids(applications.get("excludeApplications")),
        },
        "users": {
            "includeUsers": _sorted_ids(users.get("includeUsers")),
            "includeRoles": _sorted_ids(users.get("includeRoles")),
            "includeGroups": _sorted_ids(users.get("includeGroups")),
            "excludeRoles": _sorted_ids(users.get("excludeRoles")),
        },
        "signInRiskLevels": sorted(str(item) for item in (conditions.get("signInRiskLevels") or []) if item),
        "userRiskLevels": sorted(str(item) for item in (conditions.get("userRiskLevels") or []) if item),
    }
    if compare_excluded_groups:
        normalized_conditions["users"]["excludeGroups"] = _sorted_ids(users.get("excludeGroups"))
    if compare_excluded_users:
        normalized_conditions["users"]["excludeUsers"] = _sorted_ids(users.get("excludeUsers"))

    locations = conditions.get("locations")
    if isinstance(locations, dict):
        included = _sorted_ids(locations.get("includeLocations"))
        excluded = _sorted_ids(locations.get("excludeLocations"))
        if included or excluded:
            normalized_conditions["locations"] = {
                "includeLocations": included,
                "excludeLocations": excluded,
            }

    normalized: dict = {
        "displayName": policy.get("displayName"),
        "state": policy.get("state"),
        "conditions": normalized_conditions,
        "grantControls": {
            "operator": grant.get("operator"),
            "builtInControls": sorted(str(item) for item in (grant.get("builtInControls") or []) if item),
            "authenticationStrengthId": strength_id(grant.get("authenticationStrength")),
        },
    }
    session = normalize_session(policy.get("sessionControls"))
    if session:
        normalized["sessionControls"] = session
    return normalized


def normalize_named_location(location: dict) -> dict:
    odata_type = str(location.get("@odata.type") or "")
    kind = location.get("type")
    is_ip = (
        kind == "ip"
        or "ipNamedLocation" in odata_type
        or (isinstance(location.get("ipRanges"), list) and "countryNamedLocation" not in odata_type and kind != "country")
    )
    if is_ip:
        ranges: list[str] = []
        for entry in location.get("ipRanges") or []:
            if isinstance(entry, str):
                ranges.append(entry.strip())
            elif isinstance(entry, dict) and entry.get("cidrAddress"):
                ranges.append(str(entry["cidrAddress"]).strip())
        trusted = location.get("trusted")
        if trusted is None:
            trusted = location.get("isTrusted")
        return {
            "displayName": location.get("displayName"),
            "type": "ip",
            "trusted": bool(trusted),
            "ipRanges": sorted(ranges),
        }
    countries = location.get("countriesAndRegions") or []
    include_unknown = location.get("includeUnknownCountriesAndRegions")
    return {
        "displayName": location.get("displayName"),
        "type": "country",
        "countriesAndRegions": sorted(str(code) for code in countries),
        "includeUnknownCountriesAndRegions": bool(include_unknown),
    }


def diff_values(expected: object, actual: object, prefix: str = "") -> list[dict]:
    if isinstance(expected, dict) and isinstance(actual, dict):
        diffs: list[dict] = []
        for key in sorted(set(expected) | set(actual)):
            path = f"{prefix}.{key}" if prefix else key
            diffs.extend(diff_values(expected.get(key), actual.get(key), path))
        return diffs
    if expected != actual:
        return [{"path": prefix or "$", "expected": expected, "actual": actual}]
    return []
