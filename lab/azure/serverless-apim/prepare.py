#!/usr/bin/env python3
"""Create the disposable identities, certificates and parameter files for a live run of
deploy/azure-serverless (Azure Functions collector behind API Management).

Standard library, Azure CLI and openssl only. Secrets are written to an owner-only state
directory outside the repository and are never printed. Every Graph and ARM call is pinned
to the tenant and subscription named on the command line, never the Azure CLI default.

Usage:
  prepare.py --run-id 20261224-1 --subscription <id> --state-dir ~/.local/state/bower-lab/<run>
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import pathlib
import ssl
import subprocess
import sys
import time
import uuid
from collections.abc import Callable

REPO = pathlib.Path(__file__).resolve().parents[3]
STACK = REPO / "deploy" / "azure-serverless"
PRODUCER_ROLE_ID = "12859e27-8403-42a7-b3e4-66cc808de79f"  # stable Bower.Producer contract ID
LOCATION = "australiaeast"
VARIANTS = {
    "simple": {"prefix": "bwsim", "apimSku": "BasicV2", "serviceBusSku": "Standard", "private": "false"},
    "private": {"prefix": "bwprv", "apimSku": "StandardV2", "serviceBusSku": "Premium", "private": "true"},
}


def az(subscription: str, *args: str) -> object:
    result = subprocess.run(
        ["az", *args, "--subscription", subscription, "-o", "json", "--only-show-errors"],
        capture_output=True, text=True, timeout=300, check=False)
    if result.returncode != 0:
        raise SystemExit(f"az {' '.join(args[:3])} failed: {result.stderr.strip()[:600]}")
    return json.loads(result.stdout) if result.stdout.strip() else None


APPLICATIONS = ("ingest", "operatorApi", "producer", "operator", "verifier")


def application_name(key: str, run: str) -> str:
    return f"bower-lab-{key}-{run}"


def group_names(run: str) -> dict[str, str]:
    return {"identity": f"rg-bower-lab-id-{run}", **{variant: f"rg-bower-lab-{variant}-{run}" for variant in VARIANTS}}


class Graph:
    """Direct Microsoft Graph client: `az ad` follows the CLI default tenant, this does not."""

    def __init__(self, subscription: str, tenant: str) -> None:
        self._subscription = subscription
        self._token = az(subscription, "account", "get-access-token", "--resource-type", "ms-graph")["accessToken"]
        actual = self.call("GET", "/organization?$select=id")["value"][0]["id"]
        if actual.lower() != tenant.lower():
            raise SystemExit("Graph token belongs to a different tenant; refusing to create applications.")

    def call(self, method: str, path: str, body: object = None, retry_on: tuple[int, ...] = ()) -> dict:
        for attempt in range(12):
            connection = http.client.HTTPSConnection("graph.microsoft.com", timeout=30, context=ssl.create_default_context())
            connection.request(method, "/v1.0" + path, None if body is None else json.dumps(body),
                               {"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"})
            response = connection.getresponse()
            payload = response.read()
            connection.close()
            if response.status < 300:
                return json.loads(payload) if payload else {}
            # New directory objects take a few seconds to replicate.
            if response.status in (*retry_on, 429, 503) and attempt < 11:
                time.sleep(5)
                continue
            code = json.loads(payload or b"{}").get("error", {})
            raise SystemExit(f"Graph {method} {path.split('?')[0]} -> {response.status} {code.get('code')}: {code.get('message', '')[:300]}")
        raise SystemExit("unreachable")

    def exists(self, path: str) -> bool:
        try:
            self.call("GET", path)
            return True
        except SystemExit as error:
            if " -> 404 " in str(error):
                return False
            raise

    def pages(self, path: str) -> list[dict]:
        found: list[dict] = []
        while path:
            page = self.call("GET", path)
            found += page["value"]
            path = page.get("@odata.nextLink", "").removeprefix("https://graph.microsoft.com/v1.0")
        return found

    def owner(self, run: str) -> str:
        """Marks what one run in one subscription owns. The directory is shared by every subscription of the tenant, so a
        run ID alone could match, and purge, somebody else's applications."""
        return "bower-lab-owner-" + hashlib.sha256(f"{self._subscription}/{run}".lower().encode()).hexdigest()[:24]

    def _owned(self, found: list[dict], run: str) -> list[dict]:
        names = {application_name(key, run) for key in APPLICATIONS}
        return [app for app in found if self.owner(run) in (app.get("tags") or []) and app["displayName"] in names]

    def lab_applications(self, run: str) -> list[dict]:
        """Every application of one run, whether or not its state file ever recorded it."""
        return self._owned(self.pages(f"/applications?$filter=tags/any(t:t%20eq%20'{self.owner(run)}')&$select=id,appId,displayName,tags&$top=100"), run)

    def deleted_lab_applications(self, run: str) -> list[dict]:
        """Applications of one run that still wait in the directory's 30-day recycle bin."""
        return self._owned(self.pages("/directory/deletedItems/microsoft.graph.application?$select=id,displayName,tags&$top=100"), run)

    def application(self, record: dict, save: Callable[[], None], name: str, tag: str, roles: list[dict] | None = None) -> None:
        """Create or finish one application. Each step is saved, and an unrecorded one is adopted, so a rerun never duplicates it."""
        if "objectId" not in record:
            app = next((a for a in self.lab_applications(tag) if a["displayName"] == name), None) or self.call("POST", "/applications", {
                "displayName": name, "signInAudience": "AzureADMyOrg", "tags": ["bower-lab", tag, self.owner(tag)],
                "api": {"requestedAccessTokenVersion": 2}, "appRoles": roles or []})
            record.update(objectId=app["id"], clientId=app["appId"])
            save()
        if "principalId" not in record:
            if roles:
                self.call("PATCH", f"/applications/{record['objectId']}", {"identifierUris": [f"api://{record['clientId']}"]}, retry_on=(404,))
            existing = self.call("GET", f"/servicePrincipals?$filter=appId%20eq%20'{record['clientId']}'&$select=id")["value"]
            principal = existing[0] if existing else self.call("POST", "/servicePrincipals", {"appId": record["clientId"], "tags": ["bower-lab", tag]}, retry_on=(400, 404))
            record["principalId"] = principal["id"]
            save()

    def secret(self, app: dict) -> str:
        end = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3 * 86400))
        return self.call("POST", f"/applications/{app['objectId']}/addPassword",
                         {"passwordCredential": {"displayName": "lab", "endDateTime": end}}, retry_on=(404,))["secretText"]

    def assign(self, principal: str, resource: dict, role: str) -> None:
        # Graph refuses to grant the same role twice, which would stop a rerun before it reached the missing grants.
        granted = self.call("GET", f"/servicePrincipals/{resource['principalId']}/appRoleAssignedTo?$top=999", retry_on=(404,))["value"]
        if any(g["principalId"] == principal and g["appRoleId"] == role for g in granted):
            return
        self.call("POST", f"/servicePrincipals/{resource['principalId']}/appRoleAssignedTo",
                  {"principalId": principal, "resourceId": resource["principalId"], "appRoleId": role}, retry_on=(400, 404))


def role(value: str, identifier: str) -> dict:
    return {"allowedMemberTypes": ["Application"], "description": f"Bower lab {value}", "displayName": value,
            "id": identifier, "isEnabled": True, "value": value}


def certificate(directory: pathlib.Path, name: str) -> str:
    key, cert = directory / f"{name}.key", directory / f"{name}.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3", "-subj", f"/CN={name}.invalid",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True, timeout=60)
    key.chmod(0o600)
    line = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha1"],
                          check=True, capture_output=True, text=True, timeout=30).stdout
    return line.split("=", 1)[1].strip().replace(":", "")


def egress_ip() -> str:
    # A direct connection, as the test client uses: a TLS-terminating proxy would strip the client certificate.
    connection = http.client.HTTPSConnection("checkip.amazonaws.com", timeout=15, context=ssl.create_default_context())
    connection.request("GET", "/")
    return connection.getresponse().read().decode().strip()


def parameter_file(run_id: str, variant: str) -> pathlib.Path:
    return STACK / f"parameters.lab-{variant}-{run_id}.local.bicepparam"


def parameters(variant: str, state: dict, publisher: str) -> str:
    spec = VARIANTS[variant]
    scopes = [
        {"producer": state["apps"]["producer"]["principalId"], "application": {"name": "lab-internal-app", "environment": "production"}},
        *({"producer": state["partners"][p]["principalId"], "application": {"name": f"lab-{p}-gateway", "environment": "production"}}
          for p in ("partner-a", "partner-b")),
    ]
    partners = []
    for name, ips, limit in (("partner-a", [state["egressIp"]], 30), ("partner-b", ["203.0.113.10"], 120)):
        partner = state["partners"][name]
        partners.append(
            "  {\n" f"    id: '{name}'\n    displayName: 'Lab {name}'\n    uamiResourceId: '{partner['resourceId']}'\n"
            f"    uamiClientId: '{partner['clientId']}'\n    certThumbprint: '{partner['thumbprint']}'\n"
            f"    allowedIps: [{' '.join(repr(ip) for ip in ips)}]\n    rateLimitCalls: {limit}\n    rateLimitRenewalSeconds: 60\n  }}\n")
    return f"""// Generated by lab/azure/serverless-apim/prepare.py for run {state['runId']}. Git-ignored; never commit.
using './main.bicep'

param location = '{LOCATION}'
param namePrefix = '{spec['prefix']}'
param environmentName = 'lab'
param entraTenantId = '{state['tenantId']}'
param entraAudience = '{state['apps']['ingest']['clientId']}'
param operatorAudience = '{state['apps']['operatorApi']['clientId']}'
param producerScopesJson = '{json.dumps(scopes, separators=(',', ':'))}'
param logRetentionInDays = 90
param enableSentinelOnboarding = true
param enableDurableQueue = true
param serviceBusSku = '{spec['serviceBusSku']}'
param maxDeliveryCount = 5
param enableApim = true
param apimSku = '{spec['apimSku']}'
param publisherName = 'Bower Lab'
param publisherEmail = '{publisher}'
param partners = [
{''.join(partners)}]
param enablePrivateNetworking = {spec['private']}
param operatorSourceAddressPrefixes = [{' '.join(repr(p) for p in state.get('operatorPrefixes', []))}]
param alertActionGroupResourceIds = [{' '.join(repr(g) for g in state.get('actionGroups', []))}]
param internalRateLimitCalls = {state.get('internalRateLimitCalls', 6000)}
param tags = {{
  Project: 'bower-lab'
  RunId: '{state['runId']}'
  Purpose: 'serverless-apim-qualification'
}}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--subscription", required=True)
    parser.add_argument("--state-dir", required=True, type=pathlib.Path)
    parser.add_argument("--publisher-email", default="security-ops@example.com")
    parser.add_argument("--variants", nargs="+", choices=tuple(VARIANTS), default=list(VARIANTS))
    parser.add_argument("--alert-email", help="address that receives the lab's Azure Monitor alerts")
    options = parser.parse_args()

    os.umask(0o077)
    directory: pathlib.Path = options.state_dir.expanduser()
    if REPO in (directory.resolve(), *directory.resolve().parents):
        raise SystemExit("--state-dir must be outside the repository: it holds client secrets.")
    directory.mkdir(parents=True, exist_ok=True)

    account = az(options.subscription, "account", "show")
    saved = directory / "state.json"
    # Resumable: every completed step is recorded, so a rerun continues instead of duplicating identities.
    state: dict = json.loads(saved.read_text(encoding="utf-8")) if saved.exists() else {"runId": options.run_id, "subscriptionId": account["id"], "tenantId": account["tenantId"],
                   "egressIp": egress_ip(), "apps": {}, "partners": {}, "resourceGroups": {}}

    if (state["runId"], state["subscriptionId"]) != (options.run_id, account["id"]):
        raise SystemExit("Saved state belongs to a different run or subscription.")

    def save() -> None:
        # Saved after every creation so a failed run can still be cleaned up completely.
        (directory / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")

    graph = Graph(account["id"], account["tenantId"])
    operator_role = state.setdefault("operatorRoleId", str(uuid.uuid4()))
    for key, roles in (("ingest", [role("Bower.Producer", PRODUCER_ROLE_ID)]), ("operatorApi", [role("Bower.Operator", operator_role)]),
                       ("producer", None), ("operator", None), ("verifier", None)):
        graph.application(state["apps"].setdefault(key, {}), save, application_name(key, options.run_id), options.run_id, roles)
    for key in ("producer", "operator", "verifier"):
        if "secret" in state["apps"][key]:
            continue
        state["apps"][key]["secret"] = graph.secret(state["apps"][key])
        save()
    if not state.get("rolesAssigned"):
        graph.assign(state["apps"]["producer"]["principalId"], state["apps"]["ingest"], PRODUCER_ROLE_ID)
        graph.assign(state["apps"]["operator"]["principalId"], state["apps"]["operatorApi"], operator_role)
        state["rolesAssigned"] = True
        save()
    print("identities: 5 applications created, roles assigned")

    tags = ["Project=bower-lab", f"RunId={options.run_id}", "Purpose=serverless-apim-qualification"]
    groups = {key: name for key, name in group_names(options.run_id).items() if key == "identity" or key in options.variants}
    for key, group in groups.items():
        az(options.subscription, "group", "create", "--name", group, "--location", LOCATION, "--tags", *tags)
        state["resourceGroups"][key] = group
        save()
    for name in ("partner-a", "partner-b"):
        if name in state["partners"]:
            continue
        identity = az(options.subscription, "identity", "create", "-g", groups["identity"], "-n", f"uami-{name}", "-l", LOCATION, "--tags", *tags)
        graph.assign(identity["principalId"], state["apps"]["ingest"], PRODUCER_ROLE_ID)
        state["partners"][name] = {"resourceId": identity["id"], "clientId": identity["clientId"],
                                   "principalId": identity["principalId"], "thumbprint": certificate(directory, name)}
        save()
    certificate(directory, "wrong-client")
    print("partners: 2 managed identities, 3 client certificates")

    if "private" in options.variants and "packageStorage" not in state:
        # deploy.sh --package-storage: identity only, and the signed-in operator may write packages to it.
        name = "bwpkg" + uuid.uuid4().hex[:12]
        account_id = az(options.subscription, "storage", "account", "create", "-g", groups["identity"], "-n", name, "-l", LOCATION, "--sku", "Standard_LRS",
                        "--allow-shared-key-access", "false", "--allow-blob-public-access", "false", "--min-tls-version", "TLS1_2", "--tags", *tags)["id"]
        az(options.subscription, "role", "assignment", "create", "--assignee-object-id", graph.call("GET", "/me?$select=id")["id"], "--assignee-principal-type", "User",
           "--role", "Storage Blob Data Contributor", "--scope", account_id)
        state["packageStorage"] = name
        save()
    if options.alert_email and "actionGroups" not in state:
        state["actionGroups"] = [az(options.subscription, "monitor", "action-group", "create", "-g", groups["identity"], "-n", "ag-bower-lab", "--short-name", "bowerlab",
                                    "--action", "email", "operator", options.alert_email, "--tags", *tags)["id"]]
        save()

    for variant in options.variants:
        target = parameter_file(options.run_id, variant)
        ignored = subprocess.run(["git", "check-ignore", "-q", str(target)], cwd=REPO, check=False).returncode == 0
        if not ignored:
            raise SystemExit(f"{target.name} is not git-ignored; refusing to write tenant identifiers into the repository.")
        target.write_text(parameters(variant, state, options.publisher_email), encoding="utf-8")
        print(f"parameters: {target.name} -> {groups[variant]}")


if __name__ == "__main__":
    sys.exit(main())
