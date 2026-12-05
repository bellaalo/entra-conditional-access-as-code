"""Load policies/baseline.json and materialize it into Graph-shaped objects."""

from __future__ import annotations

import json
from pathlib import Path

from ca_drift.normalize import canonical_id


class BaselineError(ValueError):
    """The baseline file or bindings cannot be materialized."""


def default_baseline_path() -> Path:
    cwd_candidate = Path.cwd() / "policies" / "baseline.json"
    if cwd_candidate.is_file():
        return cwd_candidate
    packaged = Path(__file__).resolve().parents[2] / "policies" / "baseline.json"
    return packaged


def load_baseline(path: Path | None = None) -> dict:
    baseline_path = path or default_baseline_path()
    try:
        payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BaselineError(f"Baseline file not found: {baseline_path}") from exc
    except json.JSONDecodeError as exc:
        raise BaselineError(f"Baseline file is not valid JSON: {baseline_path}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("policies"), list):
        raise BaselineError("Baseline file must be an object with a policies array.")
    return payload


def load_bindings(path: Path | None) -> dict:
    if path is None:
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BaselineError(f"Bindings file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise BaselineError(f"Bindings file is not valid JSON: {path}") from exc
    if not isinstance(payload, dict):
        raise BaselineError("Bindings file must be a JSON object.")
    return payload


def _index(items: object) -> dict[str, dict]:
    if not isinstance(items, list):
        return {}
    indexed: dict[str, dict] = {}
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("displayName"), str):
            indexed[item["displayName"]] = item
    return indexed


def _binding_map(bindings: dict, key: str) -> dict[str, str]:
    raw = bindings.get(key) or {}
    if not isinstance(raw, dict):
        raise BaselineError(f"bindings.{key} must be an object of key to object ID.")
    mapped: dict[str, str] = {}
    for name, value in raw.items():
        if not isinstance(value, str) or not value.strip():
            raise BaselineError(f"bindings.{key}.{name} must be an object ID string.")
        mapped[str(name)] = canonical_id(value)
    return mapped


def _break_glass_ids(bindings: dict) -> list[str]:
    raw = bindings.get("breakGlassUserObjectIds") or []
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise BaselineError("bindings.breakGlassUserObjectIds must be a list of object ID strings.")
    return [canonical_id(item) for item in raw]


def resolve_references(baseline: dict, live: dict, bindings: dict | None = None) -> dict:
    """Resolve group, location, and break-glass references to directory object IDs.

    Explicit bindings win. Otherwise an object that already exists in the live
    export is matched by the display name declared in the baseline.
    """

    bindings = bindings or {}
    group_ids = _binding_map(bindings, "groups")
    location_ids = _binding_map(bindings, "namedLocations")
    for group in baseline.get("groups") or []:
        if group["key"] in group_ids:
            continue
        live_group = _index(live.get("groups")).get(group["displayName"])
        if live_group and live_group.get("id"):
            group_ids[group["key"]] = canonical_id(str(live_group["id"]))
    for location in baseline.get("namedLocations") or []:
        if location["key"] in location_ids:
            continue
        live_location = _index(live.get("namedLocations")).get(location["displayName"])
        if live_location and live_location.get("id"):
            location_ids[location["key"]] = canonical_id(str(live_location["id"]))
    return {
        "groups": group_ids,
        "namedLocations": location_ids,
        "breakGlassUserObjectIds": _break_glass_ids(bindings),
        "policyStates": bindings.get("policyStates") if isinstance(bindings.get("policyStates"), dict) else {},
    }


def _resolve_token(token: str, refs: dict, kind: str) -> str:
    prefix = f"{kind}:"
    if not token.startswith(prefix):
        return canonical_id(token)
    key = token[len(prefix) :]
    bucket = refs["groups"] if kind == "group" else refs["namedLocations"]
    resolved = bucket.get(key)
    if not resolved:
        raise BaselineError(f"Could not resolve {token}. Pass bindings or export the live object first.")
    return resolved


def materialize_policy(policy: dict, baseline: dict, refs: dict) -> tuple[dict, list[str]]:
    """Return a Graph-shaped policy and a list of comparison warnings."""

    warnings: list[str] = []
    users = policy["conditions"]["users"]
    scope = users["scope"]
    if scope == "allUsers":
        include_users = ["All"]
        include_roles: list[str] = []
    elif scope == "privilegedRoles":
        include_users = []
        include_roles = [role["templateId"] for role in baseline["privilegedRoles"]]
    else:
        raise BaselineError(f"Policy {policy['key']} has unsupported users.scope {scope!r}.")

    exclude_groups: list[str] = []
    compare_groups = True
    for ref in users.get("excludeGroups") or []:
        try:
            exclude_groups.append(_resolve_token(ref, refs, "group"))
        except BaselineError:
            compare_groups = False
            warnings.append(
                f"Reference {ref} is not in the bindings or the live group export. "
                "Group exclusions will not be compared. Re-run with --bindings or --include-groups."
            )
            break
    exclude_users: list[str] = []
    compare_users = True
    for ref in users.get("excludeUsers") or []:
        if ref == "users:break_glass":
            ids = refs["breakGlassUserObjectIds"]
            if not ids:
                compare_users = False
                warnings.append(
                    "users:break_glass is set but no break-glass object IDs were supplied. "
                    "User exclusions will not be compared. Pass bindings.breakGlassUserObjectIds."
                )
            else:
                exclude_users.extend(ids)
        else:
            exclude_users.append(canonical_id(ref))

    included_apps: list[str] = []
    for ref in policy["conditions"]["applications"]["includeApplications"]:
        if ref == "apps:sensitive":
            included_apps.extend(app["appId"] for app in baseline["sensitiveApplications"])
        else:
            included_apps.append(ref)

    locations = policy["conditions"].get("locations")
    graph_locations = None
    if isinstance(locations, dict):
        graph_locations = {
            "includeLocations": [_resolve_token(ref, refs, "location") for ref in locations.get("includeLocations") or []],
            "excludeLocations": [_resolve_token(ref, refs, "location") for ref in locations.get("excludeLocations") or []],
        }

    state = refs["policyStates"].get(policy["key"], policy["state"])
    grant = policy["grantControls"]
    strength_key = grant.get("authenticationStrength")
    strength = None
    if strength_key:
        defined = baseline["authenticationStrengths"].get(strength_key)
        if not isinstance(defined, dict) or "id" not in defined:
            raise BaselineError(f"Unknown authentication strength {strength_key!r} on {policy['key']}.")
        strength = {"id": defined["id"]}

    materialized = {
        "displayName": policy["displayName"],
        "state": state,
        "conditions": {
            "clientAppTypes": list(policy["conditions"]["clientAppTypes"]),
            "applications": {
                "includeApplications": included_apps,
                "excludeApplications": list(policy["conditions"]["applications"].get("excludeApplications") or []),
            },
            "users": {
                "includeUsers": include_users,
                "excludeUsers": exclude_users,
                "includeRoles": include_roles,
                "excludeGroups": exclude_groups,
                "includeGroups": [],
                "excludeRoles": [],
            },
            "signInRiskLevels": list(policy["conditions"].get("signInRiskLevels") or []),
            "userRiskLevels": list(policy["conditions"].get("userRiskLevels") or []),
            "locations": graph_locations,
        },
        "grantControls": {
            "operator": grant["operator"],
            "builtInControls": list(grant["builtInControls"] or []),
            "authenticationStrength": strength,
        },
        "sessionControls": policy.get("sessionControls"),
        "_compareExcludedUsers": compare_users,
        "_compareExcludedGroups": compare_groups,
        "_key": policy["key"],
    }
    return materialized, warnings
