"""Diff a live Entra export against policies/baseline.json."""

from __future__ import annotations

from dataclasses import dataclass, field

from ca_drift.baseline import BaselineError, materialize_policy, resolve_references
from ca_drift.normalize import diff_values, normalize_named_location, normalize_policy


@dataclass
class Finding:
    kind: str
    object_type: str
    display_name: str
    diffs: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        payload = {
            "kind": self.kind,
            "objectType": self.object_type,
            "displayName": self.display_name,
        }
        if self.diffs:
            payload["diffs"] = self.diffs
        return payload


@dataclass
class DriftReport:
    findings: list[Finding]
    warnings: list[str]
    ignored: list[dict]
    matched: int

    @property
    def in_sync(self) -> bool:
        return not self.findings

    def to_dict(self) -> dict:
        counts = {"matched": self.matched, "changed": 0, "missing": 0, "unexpected": 0, "ignored": len(self.ignored)}
        for finding in self.findings:
            counts[finding.kind] = counts.get(finding.kind, 0) + 1
        return {
            "inSync": self.in_sync,
            "counts": counts,
            "findings": [finding.to_dict() for finding in self.findings],
            "warnings": self.warnings,
            "ignored": self.ignored,
        }


def _managed(display_name: str, prefix: str) -> bool:
    return isinstance(display_name, str) and display_name.startswith(prefix)


def check_drift(baseline: dict, live: dict, bindings: dict | None = None) -> DriftReport:
    if not isinstance(live, dict):
        raise BaselineError("Live export must be a JSON object.")
    warnings: list[str] = []
    findings: list[Finding] = []
    ignored: list[dict] = []
    matched = 0

    refs = resolve_references(baseline, live, bindings)

    prefixes = baseline.get("managedPrefixes") or {}
    policy_prefix = str(prefixes.get("policies") or "CA0")
    location_prefix = str(prefixes.get("namedLocations") or "CA-NL-")
    group_prefix = str(prefixes.get("groups") or "CA-BreakGlass")

    live_locations = [item for item in (live.get("namedLocations") or []) if isinstance(item, dict)]
    desired_locations = {item["displayName"]: item for item in baseline.get("namedLocations") or []}
    seen_locations: set[str] = set()
    for item in live_locations:
        name = item.get("displayName")
        if name not in desired_locations:
            if _managed(name, location_prefix):
                findings.append(Finding("unexpected", "namedLocation", str(name)))
            else:
                ignored.append({"objectType": "namedLocation", "displayName": name})
            continue
        seen_locations.add(name)
        diffs = diff_values(normalize_named_location(desired_locations[name]), normalize_named_location(item))
        if diffs:
            findings.append(Finding("changed", "namedLocation", name, diffs))
        else:
            matched += 1
    for name in sorted(set(desired_locations) - seen_locations):
        findings.append(Finding("missing", "namedLocation", name))

    if isinstance(live.get("groups"), list):
        desired_groups = {item["displayName"]: item for item in baseline.get("groups") or []}
        seen_groups: set[str] = set()
        for item in live["groups"]:
            if not isinstance(item, dict):
                continue
            name = item.get("displayName")
            if name not in desired_groups:
                if _managed(name, group_prefix):
                    findings.append(Finding("unexpected", "group", str(name)))
                else:
                    ignored.append({"objectType": "group", "displayName": name})
                continue
            seen_groups.add(name)
            security_enabled = item.get("securityEnabled")
            if security_enabled is False:
                findings.append(
                    Finding(
                        "changed",
                        "group",
                        name,
                        [{"path": "securityEnabled", "expected": True, "actual": False}],
                    )
                )
            else:
                matched += 1
        for name in sorted(set(desired_groups) - seen_groups):
            findings.append(Finding("missing", "group", name))

    live_policies = [item for item in (live.get("policies") or []) if isinstance(item, dict)]
    desired_by_name: dict[str, dict] = {}
    for policy in baseline["policies"]:
        try:
            materialized, policy_warnings = materialize_policy(policy, baseline, refs)
        except BaselineError as exc:
            # A missing directory object still matters when the policy itself exists.
            # Absence of the whole policy is reported below without a hard failure.
            materialized = None
            policy_warnings = []
            desired_by_name[policy["displayName"]] = {"_error": str(exc), "_key": policy["key"]}
            warnings.extend(policy_warnings)
            continue
        warnings.extend(policy_warnings)
        desired_by_name[policy["displayName"]] = materialized

    seen_policies: set[str] = set()
    for item in live_policies:
        name = item.get("displayName")
        desired = desired_by_name.get(name)
        if desired is None:
            if _managed(name, policy_prefix):
                findings.append(Finding("unexpected", "conditionalAccessPolicy", str(name)))
            else:
                ignored.append({"objectType": "conditionalAccessPolicy", "displayName": name})
            continue
        seen_policies.add(name)
        if "_error" in desired:
            findings.append(
                Finding(
                    "changed",
                    "conditionalAccessPolicy",
                    name,
                    [{"path": "$", "expected": "resolvable baseline policy", "actual": desired["_error"]}],
                )
            )
            continue
        compare_users = bool(desired.get("_compareExcludedUsers", True))
        compare_groups = bool(desired.get("_compareExcludedGroups", True))
        diffs = diff_values(
            normalize_policy(
                desired,
                compare_excluded_users=compare_users,
                compare_excluded_groups=compare_groups,
            ),
            normalize_policy(
                item,
                compare_excluded_users=compare_users,
                compare_excluded_groups=compare_groups,
            ),
        )
        if diffs:
            findings.append(Finding("changed", "conditionalAccessPolicy", name, diffs))
        else:
            matched += 1

    for policy in baseline["policies"]:
        if policy["displayName"] not in seen_policies:
            findings.append(Finding("missing", "conditionalAccessPolicy", policy["displayName"]))

    findings.sort(key=lambda finding: (finding.object_type, finding.display_name, finding.kind))
    return DriftReport(findings=findings, warnings=_unique(warnings), ignored=ignored, matched=matched)


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def render_text(report: DriftReport) -> str:
    lines: list[str] = []
    if report.in_sync:
        lines.append(f"IN SYNC  {report.matched} managed objects match the baseline.")
    else:
        lines.append(f"DRIFT  {len(report.findings)} finding(s), {report.matched} object(s) in sync.")
    for finding in report.findings:
        lines.append(f"{finding.kind.upper():12} {finding.object_type}  {finding.display_name}")
        for change in finding.diffs:
            lines.append(f"  {change['path']}: expected {change['expected']!r}, actual {change['actual']!r}")
    if report.ignored:
        lines.append(f"IGNORED  {len(report.ignored)} live object(s) outside the managed prefixes.")
    for warning in report.warnings:
        lines.append(f"WARNING  {warning}")
    return "\n".join(lines) + "\n"
