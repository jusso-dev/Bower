#!/usr/bin/env python3
"""Delete everything one lab run created, then prove it is gone.

Deletes only the resource groups and application registrations recorded in the run's state file,
and only when each resource group still carries that run's RunId tag. Dry run unless --confirm.

Usage: cleanup.py --state-dir <dir> [--confirm] [--check]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from prepare import STACK, VARIANTS, Graph, az  # noqa: E402


def deleted_gateways(subscription: str, state: dict) -> list[dict]:
    """Soft-deleted API Management services that came from this run's resource groups."""
    groups = [f"/resourcegroups/{name}/".lower() for name in state["resourceGroups"].values()]
    return [s for s in az(subscription, "apim", "deletedservice", "list") if any(g in (s.get("serviceId") or "").lower() for g in groups)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", required=True, type=pathlib.Path)
    parser.add_argument("--confirm", action="store_true", help="delete; without it only list")
    parser.add_argument("--check", action="store_true", help="report what still exists and write cleanup.json")
    options = parser.parse_args()
    directory = options.state_dir.expanduser()
    state = json.loads((directory / "state.json").read_text(encoding="utf-8"))
    subscription, run = state["subscriptionId"], state["runId"]
    graph = Graph(subscription, state["tenantId"])

    groups = {g["name"]: g for g in az(subscription, "group", "list") if g["name"] in state["resourceGroups"].values()}
    for name, group in groups.items():
        if (group.get("tags") or {}).get("RunId") != run:
            raise SystemExit(f"{name} does not carry RunId={run}; refusing to touch it.")
    active = {key: bool(graph.call("GET", f"/applications?$filter=appId%20eq%20'{app['clientId']}'&$select=id")["value"]) for key, app in state["apps"].items()}

    if options.check:
        vaults = [v["name"] for v in az(subscription, "keyvault", "list-deleted") if any(p["prefix"] in v["name"] for p in VARIANTS.values())]
        gateways = [s["name"] for s in deleted_gateways(subscription, state)]
        report = {"resourceGroupsRemaining": sorted(groups), "applicationsRemaining": sorted(k for k, v in active.items() if v),
                  "softDeletedGateways": gateways,
                  # Purge protection is a requirement of the stack, so these expire by themselves after 90 days at no charge.
                  "softDeletedKeyVaultsAwaitingExpiry": len(vaults)}
        report["clean"] = not (report["resourceGroupsRemaining"] or report["applicationsRemaining"] or gateways)
        (directory / "cleanup.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        return 0 if report["clean"] else 1

    print("resource groups:", *sorted(groups), sep="\n  ")
    print("applications:", *sorted(k for k, v in active.items() if v), sep="\n  ")
    if not options.confirm:
        print("Dry run. Add --confirm to delete.")
        return 0
    for key, app in state["apps"].items():
        if active[key]:
            graph.call("DELETE", f"/applications/{app['objectId']}")
            graph.call("DELETE", f"/directory/deletedItems/{app['objectId']}", retry_on=(404,))
    for name in groups:
        az(subscription, "group", "delete", "--name", name, "--yes", "--no-wait")
    for gateway in deleted_gateways(subscription, state):
        az(subscription, "apim", "deletedservice", "purge", "--service-name", gateway["name"], "--location", gateway["location"])
    for variant in VARIANTS:
        (STACK / f"parameters.lab-{variant}.local.bicepparam").unlink(missing_ok=True)
    print("Deletion started. Once the groups are gone, run --confirm again to purge deleted gateways, then --check until it reports clean.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
