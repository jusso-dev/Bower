#!/usr/bin/env python3
"""Delete everything one lab run created, then prove it is gone.

Deletes only the resource groups and application registrations recorded in the run's state file,
and only when each resource group still carries that run's RunId tag. Dry run unless --confirm.

Usage: cleanup.py --state-dir <dir> [--confirm [--wait]] [--check]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from prepare import VARIANTS, Graph, az, group_names, parameter_file  # noqa: E402


def deleted_gateways(subscription: str, state: dict) -> list[dict]:
    """Soft-deleted API Management services that came from this run's resource groups."""
    groups = [f"/resourcegroups/{name}/".lower() for name in {*state["resourceGroups"].values(), *group_names(state["runId"]).values()}]
    return [s for s in az(subscription, "apim", "deletedservice", "list") if any(g in (s.get("serviceId") or "").lower() for g in groups)]


def clear_plan_record(subscription: str, group: str) -> None:
    """Azure can list a hosting plan that its own service no longer has, which blocks the group for good.
    Recreating the empty plan, which costs nothing, brings the two records back together so it can be deleted."""
    left = subprocess.run(["az", "resource", "list", "--subscription", subscription, "-g", group, "--query", "[].{id:id,type:type,location:location}", "-o", "json"],
                          capture_output=True, text=True, timeout=120, check=False)
    resources = json.loads(left.stdout) if left.returncode == 0 and left.stdout.strip() else []
    if len(resources) != 1 or resources[0]["type"].lower() != "microsoft.web/serverfarms":
        return
    url = f"https://management.azure.com{resources[0]['id']}?api-version=2024-04-01"
    plan = {"location": resources[0]["location"], "kind": "functionapp", "sku": {"tier": "FlexConsumption", "name": "FC1"}, "properties": {"reserved": True}}
    for extra in (["--method", "put", "--body", json.dumps(plan)], ["--method", "delete"]):
        # Refused while the group itself is being deleted; the next pass tries again.
        subprocess.run(["az", "rest", "--subscription", subscription, "--url", url, *extra], capture_output=True, timeout=120, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", required=True, type=pathlib.Path)
    parser.add_argument("--confirm", action="store_true", help="delete; without it only list")
    parser.add_argument("--wait", action="store_true", help="with --confirm: wait up to an hour, retrying refused deletions")
    parser.add_argument("--check", action="store_true", help="report what still exists and write cleanup.json")
    options = parser.parse_args()
    directory = options.state_dir.expanduser()
    state = json.loads((directory / "state.json").read_text(encoding="utf-8"))
    subscription, run = state["subscriptionId"], state["runId"]
    graph = Graph(subscription, state["tenantId"])

    # By name as well as by record: setup can be stopped between creating a group and saving it.
    names = {*state["resourceGroups"].values(), *group_names(run).values()}
    groups = {g["name"]: g for g in az(subscription, "group", "list") if g["name"] in names}
    for name, group in groups.items():
        if (group.get("tags") or {}).get("RunId") != run:
            raise SystemExit(f"{name} does not carry RunId={run}; refusing to touch it.")
    # By tag and name, not only by the state file: an interrupted setup can create an application it never recorded.
    active, binned = graph.lab_applications(run), graph.deleted_lab_applications(run)

    if options.check:
        vaults = [v["name"] for v in az(subscription, "keyvault", "list-deleted") if any(p["prefix"] in v["name"] for p in VARIANTS.values())]
        gateways = [s["name"] for s in deleted_gateways(subscription, state)]
        report = {"resourceGroupsRemaining": sorted(groups), "applicationsRemaining": sorted(a["displayName"] for a in active),
                  "applicationsInRecycleBin": sorted(a["displayName"] for a in binned),
                  "softDeletedGateways": gateways,
                  # Purge protection is a requirement of the stack, so these expire by themselves after 90 days at no charge.
                  "softDeletedKeyVaultsAwaitingExpiry": len(vaults)}
        report["clean"] = not (report["resourceGroupsRemaining"] or report["applicationsRemaining"] or binned or gateways)
        (directory / "cleanup.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        return 0 if report["clean"] else 1

    print("resource groups:", *sorted(groups), sep="\n  ")
    print("applications:", *sorted(a["displayName"] for a in [*active, *binned]), sep="\n  ")
    if not options.confirm:
        print("Dry run. Add --confirm to delete.")
        return 0
    for app in active:
        graph.call("DELETE", f"/applications/{app['id']}")
    for app in [*active, *binned]:
        # Just-deleted applications take a moment to reach the recycle bin; ones already purged are done.
        for _ in range(12):
            if graph.exists(f"/directory/deletedItems/{app['id']}"):
                graph.call("DELETE", f"/directory/deletedItems/{app['id']}")
                break
            time.sleep(5)
    for name in groups:
        # Remove the app, then its plan, before the group. Deleted together, Azure can keep a plan record that blocks the group.
        for kind in ("Microsoft.Web/sites", "Microsoft.Web/serverFarms"):
            for resource in az(subscription, "resource", "list", "-g", name, "--resource-type", kind) or []:
                az(subscription, "resource", "delete", "--ids", resource["id"])
    deadline = time.monotonic() + (3600 if options.wait else 0)
    while True:
        # Azure can refuse a group while private endpoints detach, then roll the deletion back, so ask again.
        for name, group in groups.items():
            if group["properties"]["provisioningState"] != "Deleting":
                az(subscription, "group", "delete", "--name", name, "--yes", "--no-wait")
        if not groups or time.monotonic() >= deadline:
            break
        time.sleep(30)
        for name in groups:
            clear_plan_record(subscription, name)
        groups = {g["name"]: g for g in az(subscription, "group", "list") if g["name"] in names}
    for gateway in deleted_gateways(subscription, state):
        # `az apim deletedservice purge` waits for longer than it takes and cannot be told not to; this request returns at once.
        az(subscription, "rest", "--method", "delete", "--url", f"https://management.azure.com/subscriptions/{subscription}/providers/Microsoft.ApiManagement"
           f"/locations/{gateway['location'].replace(' ', '').lower()}/deletedservices/{gateway['name']}?api-version=2024-05-01")
    for variant in VARIANTS:
        parameter_file(run, variant).unlink(missing_ok=True)
    print("Deletion requested. Run --check: only a clean report means everything is gone.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
