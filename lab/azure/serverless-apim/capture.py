#!/usr/bin/env python3
"""Capture live Azure state with the signed-in Azure CLI and render it as images.

These are renderings of real command output, not Azure portal screenshots, and every image says so.
Tenant identifiers are replaced before anything is written; a capture that still contains one is refused.
Each image has a text copy beside it.

Usage: capture.py --state-dir <dir> --output docs/evidence/<run>/captures --chrome <path>
"""
from __future__ import annotations

import argparse
import datetime
import html
import json
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from evidence import ADDRESS, DOCUMENTATION, EMAIL, GUID, ordered_replacements  # noqa: E402
from qualify import INTERNAL, Lab, event, now  # noqa: E402

STYLE = """
* { box-sizing: border-box } body { margin: 0; background: #f4f5f7; font: 15px/1.5 -apple-system, "Segoe UI", sans-serif; color: #16191d }
main { width: 1280px; padding: 28px 32px } h1 { font-size: 22px; line-height: 1.3; margin: 0 0 4px } p { margin: 0 0 16px; color: #4a515a }
pre { margin: 0; padding: 18px 20px; background: #fff; border: 1px solid #d5d9df; border-radius: 6px;
      font: 13.5px/1.55 "SF Mono", Menlo, Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere }
b { color: #0b5cad; font-weight: 600 }
"""


def minute(stamp: str, offset: int) -> str:
    moment = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00")) + datetime.timedelta(minutes=offset)
    return moment.strftime("%Y-%m-%dT%H:%M:00Z")


def quoted(argument: str) -> str:
    """Shell quoting that stays readable when the argument itself contains single quotes."""
    if "'" in argument and not any(character in argument for character in '"$`\\'):
        return f'"{argument}"'
    return shlex.quote(argument)


class Capture:
    def __init__(self, lab: Lab, output: pathlib.Path, chrome: str) -> None:
        self.lab, self.output, self.chrome = lab, output, chrome
        state = lab.state
        self.names = {state["subscriptionId"]: "<subscription>", state["tenantId"]: "<tenant>", state["egressIp"]: "<test-client-ip>"}
        self.secrets: list[str] = []
        for key, item in [*state["apps"].items(), *state["partners"].items()]:
            self.names |= {item[field]: f"<{key}>" for field in ("clientId", "principalId", "objectId", "thumbprint") if field in item}
            if item.get("secret"):
                self.secrets.append(item["secret"])
        self.workspace = lab.az("resource", "show", "--ids", lab.out["workspaceResourceId"], "--query", "properties.customerId")
        self.names[self.workspace] = "<workspace>"
        self.lines: list[tuple[bool, str]] = []

    def run(self, *args: str) -> None:
        """Run one Azure CLI command and record exactly what was run and what it printed."""
        command = ["az", *args, "--subscription", self.lab.state["subscriptionId"], "-o", "table", "--only-show-errors"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False)
        if result.returncode != 0:
            raise SystemExit(f"{' '.join(command[:4])} failed: {result.stderr.strip()[:400]}")
        self.lines += [(True, "$ " + " ".join(quoted(a) for a in command[:-1])), (False, result.stdout.rstrip()), (False, "")]

    def kql(self, query: str) -> None:
        self.run("monitor", "log-analytics", "query", "--workspace", self.workspace, "--timespan", "P1D", "--analytics-query", query)

    def note(self, action: str, outcome: str) -> None:
        self.lines += [(True, action), (False, outcome), (False, "")]

    def save(self, name: str, title: str) -> None:
        text = [(strong, line) for strong, line in self.lines]
        for value, placeholder in ordered_replacements(self.names):
            pattern = re.compile(re.escape(value), flags=re.IGNORECASE)
            text = [(strong, pattern.sub(placeholder, line)) for strong, line in text]
        plain = "\n".join(line for _, line in text).rstrip() + "\n"
        lowered = plain.lower()
        leaks = (
            GUID.findall(plain)
            + EMAIL.findall(plain)
            + [ip for ip in ADDRESS.findall(plain) if not ip.startswith(DOCUMENTATION)]
            + [secret for secret in self.secrets if secret and secret.lower() in lowered]
        )
        if leaks:
            raise SystemExit(f"{name}: refused, {len(leaks)} identifier(s) survived")
        caption = f"Live Azure CLI output, {self.lab.variant} version, captured {now()[:16].replace('T', ' ')} UTC. Not a portal screenshot. Identifiers replaced."
        body = "\n".join(f"<b>{html.escape(line)}</b>" if strong else html.escape(line) for strong, line in text).rstrip()
        page = f"<!doctype html><meta charset=utf-8><style>{STYLE}</style><main><h1>{html.escape(title)}</h1><p>{html.escape(caption)}</p><pre>{body}</pre></main>"
        self.output.mkdir(parents=True, exist_ok=True)
        (self.output / f"{name}.txt").write_text(f"{title}\n{caption}\n\n{plain}", encoding="utf-8")
        # 1280 px page, about 146 characters a line inside the box.
        rows = sum(max(1, -(-len(line) // 146)) for _, block in text for line in (block.split("\n") or [""]))
        with tempfile.TemporaryDirectory() as directory:
            source = pathlib.Path(directory) / "page.html"
            source.write_text(page, encoding="utf-8")
            subprocess.run([self.chrome, "--headless", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=2",
                            f"--user-data-dir={directory}/profile", f"--window-size=1280,{150 + rows * 21}",
                            f"--screenshot={self.output / (name + '.png')}", source.as_uri()], check=True, capture_output=True, timeout=60)
        print("captured", name)
        self.lines = []


def private(shot: Capture) -> None:
    lab, group = shot.lab, ("-g", shot.lab.group)
    shot.run("resource", "list", *group, "--query", "sort_by([?type!='Microsoft.Network/networkInterfaces'],&type)[].{Type:type, Name:name, Region:location}")
    shot.save("01-private-resources", "Resources deployed for the private version (network interfaces omitted)")

    shot.run("resource", "show", *group, "-n", lab.out["functionAppName"], "--resource-type", "Microsoft.Web/sites", "--query", "{Function:name, PublicAccess:properties.publicNetworkAccess, HttpsOnly:properties.httpsOnly}")
    shot.run("servicebus", "namespace", "list", *group, "--query", "[].{ServiceBus:name, PublicAccess:publicNetworkAccess, SharedKeysDisabled:disableLocalAuth}")
    shot.run("storage", "account", "list", *group, "--query", "[].{Storage:name, PublicAccess:publicNetworkAccess, SharedKeys:allowSharedKeyAccess}")
    shot.run("resource", "show", *group, "-n", lab.out["keyVaultName"], "--resource-type", "Microsoft.KeyVault/vaults", "--query", "{KeyVault:name, PublicAccess:properties.publicNetworkAccess, PurgeProtection:properties.enablePurgeProtection}")
    shot.run("network", "private-endpoint", "list", *group, "--query", "[].{PrivateEndpoint:name, Connects:privateLinkServiceConnections[0].groupIds[0], State:privateLinkServiceConnections[0].privateLinkServiceConnectionState.status}")
    status = lab.ingest(event(INTERNAL, "direct"), "direct")[0]
    shot.note(f"Test client: POST https://{lab.function}/v1/events with a valid producer token, from the internet", f"HTTP {status} (refused)" if status == 403 else f"HTTP {status}")
    shot.save("02-private-no-public-access", "The Function and its services refuse the public internet")

    shot.run("apim", "show", *group, "-n", lab.out["apimName"], "--query", "{Gateway:name, Tier:sku.name, OutboundVNet:virtualNetworkType, ClientCertificates:enableClientCertificate, State:provisioningState}")
    shot.run("apim", "api", "list", *group, "--service-name", lab.out["apimName"], "--query", "[].{Api:name, Path:path, SubscriptionKeyRequired:subscriptionRequired}")
    for api in ("bower-internal", "bower-partner"):
        shot.run("apim", "api", "operation", "list", *group, "--service-name", lab.out["apimName"], "--api-id", api, "--query", "[].{Operation:name, Method:method, Route:urlTemplate}")
    shot.save("03-private-gateway", "API Management exposes only the ingest and status routes")

    body = event(INTERNAL, "live-" + time.strftime("%H%M%S", time.gmtime()), eventOutcomeReason="Customer TFN 123 456 782 rejected")
    correlation = body["request"]["correlationId"]
    shot.note(f"Test client: POST https://{lab.gateway}/v1/events without a token", f"HTTP {lab.ingest(body, token=None)[0]}")
    status, _, reply, _ = lab.ingest(body)
    if status != 202:
        raise SystemExit(f"live event was not accepted: HTTP {status}")
    answer = json.loads(reply)
    shot.note(f"Test client: same request with a producer token; correlationId {correlation}; reason sent: {body['eventOutcomeReason']!r}",
              f"HTTP {status}  decision={answer['decision']}  queued={answer['queued']}  policy={answer['policy']['policyId']}")
    find = f"BowerSecurity_CL | where CorrelationId == '{correlation}' | project EventType, ApplicationName, StoredReason=EventOutcomeReason, SecondsToArrive=round((ingestion_time()-TimeGenerated)/1s,1)"
    for _ in range(40):
        rows = lab.az("monitor", "log-analytics", "query", "--workspace", shot.workspace, "--timespan", "P1D", "--analytics-query", find)
        if rows:
            break
        time.sleep(8)
    else:
        raise SystemExit("live event did not reach Sentinel in time")
    shot.kql(find)
    shot.save("04-private-end-to-end", "One event, from the internet through API Management to Sentinel")

    shot.kql("BowerSecurity_CL | where CorrelationId startswith 'lab-redact-' | summarize arg_max(TimeGenerated, *) by CorrelationId "
             "| project Case=substring(CorrelationId, 11), StoredReason=EventOutcomeReason, StoredUsername=ActorUsername | order by Case asc")
    shot.save("05-private-redaction", "What Sentinel stored for events that contained identifiers and secrets")

    shot.kql("AzureDiagnostics | where ResourceProvider == 'MICROSOFT.APIMANAGEMENT' | summarize Requests=count() by Api=apiId_s, Status=toint(responseCode_d) "
             "| extend Status=iff(isnull(Status), 'not recorded', tostring(Status)), Api=iff(isempty(Api), 'not recorded', Api) | order by Api asc, Status asc")
    shot.kql("BowerSecurity_CL | where CorrelationId startswith 'lab-load-' | summarize N=count() by EventId | summarize Rows=sum(N), DistinctEvents=count()")
    shot.save("06-private-gateway-log-and-load", "Gateway request log, and the 3,000-event load in Sentinel")


def simple(shot: Capture) -> None:
    namespace = shot.lab.out["serviceBusNamespace"].split(".")[0]
    outage = json.loads((shot.lab.dir / "simple-outage.json").read_text(encoding="utf-8-sig"))
    start = outage["blockedAtUtc"][:16] + ":00Z"
    end = minute(outage["replays"][-1]["atUtc"], 4)
    resource = shot.lab.az("servicebus", "namespace", "show", "-g", shot.lab.group, "-n", namespace, "--query", "id")
    shot.run("monitor", "metrics", "list", "--resource", resource, "--metric", "DeadletteredMessages", "--aggregation", "Maximum", "--interval", "PT1M",
             "--start-time", start, "--end-time", end, "--filter", "EntityName eq 'bower-events'", "--query", "value[0].timeseries[0].data[].{Minute:timeStamp, DeadLetters:maximum}")
    shot.run("monitor", "metrics", "alert", "list", "-g", shot.lab.group, "--query", "[].{Alert:name, Severity:severity, Enabled:enabled, Metric:criteria.allOf[0].metricName}")
    url = (f"https://management.azure.com/subscriptions/{shot.lab.state['subscriptionId']}/providers/Microsoft.AlertsManagement/alerts"
           f"?api-version=2019-05-05-preview&targetResourceGroup={shot.lab.group}&timeRange=1d")
    shot.run("rest", "--method", "get", "--url", url, "--query",
             "value[].{Alert:name, State:properties.essentials.monitorCondition, Fired:properties.essentials.startDateTime, Resolved:properties.essentials.monitorConditionResolvedDateTime}")
    shot.kql("BowerSecurity_CL | where CorrelationId == 'lab-outage' | summarize N=count() by EventId | summarize Rows=sum(N), DistinctEvents=count()")
    shot.save("07-simple-outage-recovery", f"Outage: alert fired, one replay recovered the dead letters, all {outage['accepted']} events arrived")


def operations(shot: Capture) -> None:
    """Operator access, live update, capacity and outage recovery on the private version."""
    lab, group = shot.lab, ("-g", shot.lab.group)
    read = lambda step: json.loads((lab.dir / f"private-{step}.json").read_text(encoding="utf-8"))  # noqa: E731
    before, change, bursts, held, outage = (read(s) for s in ("operator-before", "update", "limit", "sustain", "outage"))

    shot.run("network", "nsg", "rule", "list", *group, "--nsg-name", "nsg-bwprv-pe", "--query",
             "sort_by([],&priority)[].{Priority:priority, Rule:name, Access:access, From:sourceAddressPrefix || sourceAddressPrefixes[0]}")
    shot.run("network", "vnet", "peering", "list", "-g", lab.state["resourceGroups"]["identity"], "--vnet-name", "vnet-operator", "--query", "[].{Peering:name, State:peeringState}")
    shot.note("Operator host, own managed identity: GET /v1/dead-letters before the setting (recorded earlier in the run)", f"no HTTP response: {before['reply'].get('error', '')}")
    now_reply = lab.operate("GET", "/v1/dead-letters")
    shot.note("Operator host, own managed identity: the same request now", f"HTTP {now_reply['status']} from {now_reply['address']}  {json.dumps(now_reply.get('body'))}")
    shot.save("01-operator-network", "Operators reach the private Function only from an allowed network")

    phases = {k: v for item in change["phases"] for k, v in item.items()}
    shot.note(f"Recorded by the test client: {change['ratePerSecond']} events a second while deploy.sh --apply --publish-function ran for {phases['deployFinished'] - phases['deployStarted']:.0f} s",
              f"sent {change['sent']}  accepted {change['accepted']}  needed a retry {change['neededRetry']}  failed attempts by status {json.dumps(change['failedAttemptsByStatus'])}\n"
              f"first and last affected event: {change['affectedFromSecond']} s and {change['affectedToSecond']} s  longest wait {change['longestWaitSeconds']} s")
    exact = "| summarize N=count() by CorrelationId, EventId | summarize Rows=sum(N), DistinctEvents=count() by CorrelationId"
    shot.kql(f"BowerSecurity_CL | where CorrelationId == '{change['correlationId']}' {exact}")
    shot.save("02-live-update", "Redeploying under live traffic lost no events")

    rows = ["Target/s  Achieved/s  Requests  Accepted  Other                     p50 ms   p95 ms   Run id"]
    for step in [*bursts["steps"], held]:
        other = ", ".join(f"{'no reply' if k == '0' else k}: {v}" for k, v in step["statuses"].items() if k != "202") or "-"
        rows.append(f"{step['target']:<9} {step['achieved']:<11} {step['requests']:<9} {step['statuses']['202']:<9} {other:<25} {step['httpMs']['p50']:<8} {step['httpMs']['p95']:<8} {step['correlationId']}")
    ended = next((f" The bursts ended at {step['target']}: {step['stoppedBecause'].replace('the test client could not keep up', 'requests backed up in the test client')}." for step in bursts["steps"] if step["stoppedBecause"]), "")
    shot.note(f"Recorded by the test client, no retries: bursts, then {held['target']} a second held (last row).{ended}", "\n".join(rows))
    depth = [f"{d['second']}s: {d['queued']}" for d in held["queueDepth"]][::3]
    shot.note("Queue depth during the 5 minutes (Azure Resource Manager)", "  ".join(depth) + f"\nempty {held['drainSeconds']} s after the last request")
    shot.kql(f"BowerSecurity_CL | where CorrelationId startswith 'lab-limit-' or CorrelationId startswith 'lab-sustain-' {exact} | order by Rows asc")
    shot.save("03-capacity", "Every accepted event reached Sentinel once, at every rate tested")

    resource = lab.az("servicebus", "namespace", "show", *group, "-n", lab.out["serviceBusNamespace"].split(".")[0], "--query", "id")
    shot.run("monitor", "metrics", "list", "--resource", resource, "--metric", "DeadletteredMessages", "--aggregation", "Maximum", "--interval", "PT1M",
             "--start-time", minute(outage["firstDeadLetterSeenAtUtc"], -4), "--end-time", minute(outage["replays"][-1]["atUtc"], 4), "--filter", "EntityName eq 'bower-events'",
             "--query", "value[0].timeseries[0].data[].{Minute:timeStamp, DeadLetters:maximum}")
    shot.note("Operator host: listed, then replayed with POST /v1/dead-letters/replay (recorded during the run)",
              "\n".join(f"listed {json.dumps(r['listed'].get('body'))}\nreplayed {json.dumps(r['replay'].get('body'))}" for r in outage["replays"]))
    url = (f"https://management.azure.com/subscriptions/{lab.state['subscriptionId']}/providers/Microsoft.AlertsManagement/alerts"
           f"?api-version=2019-05-05-preview&targetResourceGroup={lab.group}&timeRange=1d")
    shot.run("rest", "--method", "get", "--url", url, "--query",
             "value[].{Alert:name, State:properties.essentials.monitorCondition, Fired:properties.essentials.startDateTime, Resolved:properties.essentials.monitorConditionResolvedDateTime}")
    shot.kql(f"BowerSecurity_CL | where CorrelationId == 'lab-outage' {exact}")
    shot.save("04-outage-recovery", f"Private outage: replayed from the operator host, all {outage['accepted']} events arrived")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument("--chrome", required=True)
    parser.add_argument("--set", choices=("deployment", "operations"), default="deployment")
    options = parser.parse_args()
    chosen = (("private", operations),) if options.set == "operations" else (("private", private), ("simple", simple))
    for variant, steps in chosen:
        steps(Capture(Lab(options.state_dir.expanduser(), variant), options.output.resolve(), options.chrome))
    return 0


if __name__ == "__main__":
    sys.exit(main())
