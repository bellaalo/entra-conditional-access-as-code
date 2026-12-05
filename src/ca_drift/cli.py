"""Command line entry point for ca-drift.

Exit codes: 0 when the tenant matches the baseline, 2 when drift is detected,
1 when the invocation or a Graph call fails.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ca_drift.baseline import BaselineError, default_baseline_path, load_baseline, load_bindings
from ca_drift.drift import check_drift, render_text
from ca_drift.graph import CLOUDS, GraphClient, GraphError, acquire_token


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ca-drift",
        description=(
            "Export Conditional Access policies from Microsoft Graph and compare them "
            "with policies/baseline.json. This is a read-only tool for a test tenant."
        ),
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--cloud", default="public", choices=sorted(CLOUDS), help="Microsoft Graph national cloud.")
    subcommands = parser.add_subparsers(dest="command", required=True)

    export_parser = subcommands.add_parser(
        "export",
        parents=[common],
        help="Write live policies and named locations to a JSON file.",
    )
    export_parser.add_argument("--output", required=True, type=Path, help="Destination JSON file.")
    export_parser.add_argument(
        "--include-groups",
        action="store_true",
        help="Also read baseline groups. Requires Group.Read.All in addition to Policy.Read.All.",
    )

    check_parser = subcommands.add_parser(
        "check",
        parents=[common],
        help="Exit 2 when live policies differ from the baseline.",
    )
    check_parser.add_argument("--baseline", type=Path, default=None, help="Path to policies/baseline.json.")
    check_parser.add_argument("--live", type=Path, default=None, help="Use a previously exported JSON file instead of Graph.")
    check_parser.add_argument(
        "--bindings",
        type=Path,
        default=None,
        help="terraform output -json drift_bindings file. Supplies object IDs and enforced states.",
    )
    check_parser.add_argument("--output", type=Path, default=None, help="Optional JSON report path.")
    check_parser.add_argument("--include-groups", action="store_true", help="Compare break-glass groups. Implies a Graph read when --live is omitted.")
    return parser


def _client_from_env(cloud_name: str) -> GraphClient:
    cloud = CLOUDS[cloud_name]
    token = acquire_token(cloud)
    return GraphClient(cloud, token)


def export_live(client: GraphClient, baseline: dict, include_groups: bool) -> dict:
    payload = {
        "graphBaseUrl": client.cloud.graph_base,
        "policies": client.list_policies(),
        "namedLocations": client.list_named_locations(),
    }
    if include_groups:
        names = [group["displayName"] for group in baseline.get("groups") or []]
        payload["groups"] = client.list_groups_by_display_name(names)
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        baseline = load_baseline(args.baseline) if args.command == "check" else load_baseline(default_baseline_path())
        if args.command == "export":
            client = _client_from_env(args.cloud)
            payload = export_live(client, baseline, args.include_groups)
            args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            print(f"Wrote {len(payload['policies'])} policies and {len(payload['namedLocations'])} named locations to {args.output}.")
            return 0

        bindings = load_bindings(args.bindings)
        if args.live is not None:
            live = json.loads(args.live.read_text(encoding="utf-8"))
        else:
            client = _client_from_env(args.cloud)
            live = export_live(client, baseline, args.include_groups)
        report = check_drift(baseline, live, bindings)
    except (BaselineError, GraphError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR  {exc}", file=sys.stderr)
        return 1

    text = render_text(report)
    sys.stdout.write(text)
    if args.output is not None:
        args.output.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    return 0 if report.in_sync else 2
