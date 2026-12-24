#!/usr/bin/env python3
"""Live end-to-end checks for deploy/azure-serverless: client -> API Management -> Function ->
Service Bus -> DCR -> BowerSecurity_CL, using only synthetic events.

Steps (each writes <state-dir>/<variant>-<step>.json; nothing prints a secret or a token):
  grant       give the separate verifier identity read access to the lab workspace
  functional  gateway, identity, privacy, idempotency, bypass and rate-limit checks
  load        fixed-rate ingest through Pattern A (--rate, --seconds)
  operator    private only: a host on a separate, peered network with its own managed identity calls the operator routes
  update      re-run deploy.sh with a new package and settings while events keep arriving (--rate)
  limit       raise the request rate in steps until errors, slow replies or the test client's own limit
  sustain     hold one rate (--rate --seconds) and watch whether the queue levels off or keeps growing
  outage      block the ingestion endpoint, keep sending, restore it, replay dead letters, reconcile
  sentinel    query BowerSecurity_CL as the verifier and reconcile every accepted event

Usage: qualify.py <step> --variant simple|private --state-dir <dir> [--rate 50 --seconds 60]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import http.client
import json
import os
import pathlib
import random
import ssl
import string
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

LOG_ANALYTICS_READER = "73c42c96-874c-492b-b04d-ab87d138a893"


OPERATOR_SCRIPT = """python3 - <<'PY'
import json, socket, urllib.error, urllib.request
out = {}
try:
    ask = urllib.request.Request("http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=__AUDIENCE__", headers={"Metadata": "true"})
    token = json.load(urllib.request.urlopen(ask, timeout=20))["access_token"]
    out["address"] = socket.gethostbyname("__HOST__")
    body = '''__BODY__'''.encode() or None
    call = urllib.request.Request("https://__HOST____PATH__", data=body, method="__METHOD__", headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(call, timeout=25) as reply:
            out["status"], data = reply.status, json.load(reply)
        out["body"] = {k: data[k] for k in ("deadLetterMessages", "reasonCounts", "replayed", "skipped") if k in data}
    except urllib.error.HTTPError as error:
        out["status"] = error.code
except Exception as error:
    out.setdefault("status", 0)
    out["error"] = type(error).__name__ + ": " + str(getattr(error, "reason", error))[:120]
print("RESULT " + json.dumps(out))
PY"""


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Lab:
    def __init__(self, state_dir: pathlib.Path, variant: str) -> None:
        self.dir, self.variant = state_dir, variant
        self.state = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
        self.group = self.state["resourceGroups"][variant]
        self._tokens: dict[tuple[str, str], tuple[str, float]] = {}
        self._local = threading.local()
        outputs = self.az("deployment", "group", "list", "-g", self.group, "--query",
                          "sort_by([?starts_with(name,'bower-serverless-') && properties.provisioningState=='Succeeded'],"
                          "&properties.timestamp)[-1].properties.outputs")
        if not outputs:
            raise SystemExit(f"No successful bower-serverless deployment in {self.group}.")
        self.out = {key: value["value"] for key, value in outputs.items()}
        self.gateway = urllib.parse.urlsplit(self.out["apimGatewayUrl"]).hostname
        self.function = self.out["functionAppHostName"]

    def az(self, *args: str) -> object:
        result = subprocess.run(["az", *args, "--subscription", self.state["subscriptionId"], "-o", "json", "--only-show-errors"],
                                capture_output=True, text=True, timeout=180, check=False)
        if result.returncode != 0:
            raise SystemExit(f"az {' '.join(args[:3])} failed: {result.stderr.strip()[:500]}")
        return json.loads(result.stdout) if result.stdout.strip() else None

    def token(self, app: str, scope: str) -> str:
        cached = self._tokens.get((app, scope))
        if cached and cached[1] > time.time() + 120:
            return cached[0]
        body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.state["apps"][app]["clientId"],
                                       "client_secret": self.state["apps"][app]["secret"], "scope": scope})
        status, _, payload, _ = self.send("login.microsoftonline.com", "POST", f"/{self.state['tenantId']}/oauth2/v2.0/token",
                                          {"Content-Type": "application/x-www-form-urlencoded"}, body)
        if status != 200:
            raise SystemExit(f"token for {app} failed with HTTP {status} {json.loads(payload).get('error')}")
        parsed = json.loads(payload)
        self._tokens[(app, scope)] = (parsed["access_token"], time.time() + parsed["expires_in"])
        return parsed["access_token"]

    def producer(self) -> str:
        return self.token("producer", f"api://{self.state['apps']['ingest']['clientId']}/.default")

    def operator(self) -> str:
        return self.token("operator", f"api://{self.state['apps']['operatorApi']['clientId']}/.default")

    def send(self, host: str, method: str, path: str, headers: dict | None = None, body: str | bytes | None = None,
             cert: str | None = None, keep: bool = False) -> tuple[int, dict, bytes, float]:
        """One HTTPS request with full certificate validation. Status 0 means no HTTP response."""
        pool = self._local.__dict__.setdefault("pool", {})
        connection = pool.pop((host, cert), None) if keep else None
        started = time.monotonic()
        try:
            if connection is None:
                context = ssl.create_default_context()
                if cert:
                    context.load_cert_chain(self.dir / f"{cert}.crt", self.dir / f"{cert}.key")
                connection = http.client.HTTPSConnection(host, timeout=60, context=context)
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            payload = response.read()
            if keep:
                pool[(host, cert)] = connection
            else:
                connection.close()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, payload, (time.monotonic() - started) * 1000
        except (OSError, http.client.HTTPException) as error:
            return 0, {"error": type(error).__name__}, b"", (time.monotonic() - started) * 1000

    def ingest(self, event: dict, route: str = "internal", *, token: str | None = "", key: str | None = "",
               cert: str | None = "", keep: bool = False) -> tuple[int, dict, bytes, float]:
        headers, client = {"Content-Type": "application/json"}, None
        if route.startswith("partner"):
            path, host = "/partner/v1/events", self.gateway
            value = self.partner_key(route) if key == "" else key
            if value:
                headers["Ocp-Apim-Subscription-Key"] = value
            client = route if cert == "" else cert
        else:
            path, host = "/v1/events", self.function if route == "direct" else self.gateway
            value = self.producer() if token == "" else token
            if value:
                headers["Authorization"] = f"Bearer {value}"
        return self.send(host, "POST", path, headers, json.dumps(event, ensure_ascii=False).encode(), client, keep)

    def partner_key(self, partner: str) -> str:
        cached = self._tokens.get(("key", partner))
        if not cached:
            secret = self.az("rest", "--method", "post", "--url",
                             f"https://management.azure.com/subscriptions/{self.state['subscriptionId']}/resourceGroups/{self.group}"
                             f"/providers/Microsoft.ApiManagement/service/{self.out['apimName']}/subscriptions/sub-partner-{partner}"
                             "/listSecrets?api-version=2024-05-01")
            cached = self._tokens[("key", partner)] = (secret["primaryKey"], 0)
        return cached[0]

    def queue_counts(self) -> dict:
        """Queue depth through Resource Manager, which works when the namespace is private."""
        counts = self.az("servicebus", "queue", "show", "-g", self.group, "--namespace-name", self.out["serviceBusNamespace"].split(".")[0],
                         "-n", self.out["serviceBusQueueName"], "--query", "countDetails")
        return {"active": counts["activeMessageCount"], "deadLetter": counts["deadLetterMessageCount"], "scheduled": counts["scheduledMessageCount"]}

    def operate(self, method: str, path: str, body: dict | None = None) -> dict:
        """Call an operator route: directly when public, otherwise from the peered operator host.

        The host asks Azure for a token with its own managed identity, so no credential is sent to it."""
        if self.variant != "private":
            status, _, payload, _ = self.send(self.function, method, path, {"Authorization": f"Bearer {self.operator()}", "Content-Type": "application/json"},
                                              None if body is None else json.dumps(body))
            return {"status": status, "body": json.loads(payload) if status == 200 else {}}
        script = OPERATOR_SCRIPT.replace("__AUDIENCE__", f"api://{self.state['apps']['operatorApi']['clientId']}").replace("__HOST__", self.function) \
            .replace("__METHOD__", method).replace("__PATH__", path).replace("__BODY__", "" if body is None else json.dumps(body))
        reply = self.az("vm", "run-command", "invoke", "-g", self.state["resourceGroups"]["identity"], "-n", "vm-operator",
                        "--command-id", "RunShellScript", "--scripts", script)
        output = reply["value"][0]["message"]
        line = next((l for l in output.splitlines() if l.startswith("RESULT ")), None)
        if line is None:
            raise SystemExit("operator host gave no result: " + output[-300:])
        return json.loads(line[7:])

    def reconcile(self, correlation: str, accepted: set[str], wait: int) -> dict:
        """Compare the identity of every acknowledged event with what Sentinel stored, not just the totals.

        A request that got no clear answer may still have been stored, and could otherwise hide a lost event."""
        workspace = self.az("resource", "show", "--ids", self.out["workspaceResourceId"], "--query", "properties.customerId")
        source, deadline, status, stored = f"BowerSecurity_CL | where CorrelationId == {json.dumps(correlation)}", time.monotonic() + wait, 0, {}
        while time.monotonic() < deadline:
            status, rows = query(self, workspace, f"{source} | summarize N=count() by EventId")
            stored = {row["EventId"]: row["N"] for row in rows}
            if status == 200 and accepted <= stored.keys():
                break
            time.sleep(15)
        _, timing = query(self, workspace, f"{source} | extend S=(ingestion_time()-TimeGenerated)/1s | summarize S=min(S) by EventId "
                                           "| summarize P50=percentile(S,50), P95=percentile(S,95), P99=percentile(S,99), Max=max(S)")
        missing = sorted(accepted - stored.keys())
        return {"queryStatus": status, "accepted": len(accepted), "arrived": len(accepted & stored.keys()), "missing": len(missing), "missingIds": missing[:20],
                "duplicateRows": sum(stored.values()) - len(stored), "storedWithoutAcknowledgement": len(stored.keys() - accepted),
                "secondsToArrive": timing[0] if timing else {},
                "pass": status == 200 and bool(accepted) and not missing and sum(stored.values()) == len(stored)}

    def write(self, step: str, result: dict) -> None:
        path = self.dir / f"{self.variant}-{step}.json"
        path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")


def event(app: str, name: str, **extra: object) -> dict:
    # A bare UUID: prefixed or shortened ids can look like an identity number and be quarantined for good.
    identifier = str(uuid.uuid4())
    base = {"schemaVersion": "1.0.0", "eventId": identifier, "timeGenerated": now(), "eventCategory": "authentication",
            "eventType": "authentication_failure", "eventAction": "authentication.attempt", "eventResult": "failure",
            "eventSeverity": "low", "eventOutcomeReason": "InvalidCredentials",
            "application": {"name": app, "environment": "production"}, "actor": {"username": "lab-user"},
            "request": {"correlationId": f"lab-{name}"}}
    base.update(extra)
    return base


INTERNAL = "lab-internal-app"


def redaction_cases() -> list[tuple[str, dict, list[str]]]:
    """Synthetic identifiers and secrets with the raw strings that must never reach Sentinel."""
    # Assembled at run time so the repository holds no string shaped like a live credential.
    github = "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a"
    signature = "SflKxwRJSMeKKF2QT4fwpM" + "eJf36POk6yJV_adQssw5c"
    jwt = ".".join(("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", signature))
    odd = ".".join(("eyJ0eXAiOiJhdCtqd3QiLCJhbGciOiJSUzI1NiJ9", "eyJvaWQiOiJsYWIifQ", signature))
    text = lambda value: {"eventOutcomeReason": value}  # noqa: E731
    wide = "".join(chr(0xFF10 + int(d)) for d in "123456782")
    return [
        ("tfn", text("Customer TFN 123 456 782 rejected"), ["123 456 782", "123456782"]),
        ("medicare", text("Medicare 2103 40006 1 rejected"), ["2103 40006 1", "2103400061"]),
        ("ihi", text("IHI 8003601234500002 rejected"), ["8003601234500002"]),
        ("card", text("Card 4532 0151 1283 0366 declined"), ["4532 0151 1283 0366", "4532015112830366"]),
        ("jwt", text(f"Bearer {jwt}"), [signature]),
        ("github-token", text(f"Leaked {github}"), [github]),
        ("tfn-dots", text("TFN 123.456.782"), ["123.456.782"]),
        ("tfn-word-joiner", text("TFN 123\u2060456\u2060782"), ["123\u2060456\u2060782", "123456782"]),
        ("tfn-fullwidth", text(f"TFN {wide}"), [wide]),
        ("medicare-dots", text("Medicare 2103.40006.1"), ["2103.40006.1"]),
        ("ihi-spaced", text("IHI 8003 6012 3450 0002"), ["8003 6012 3450 0002"]),
        ("card-slashes", {"request": {"correlationId": "lab-card-url", "path": "/pay/4532/0151/1283/0366"}}, ["4532/0151/1283/0366"]),
        ("jwt-nonstandard", text(f"token={odd}"), [signature]),
        ("credential-assignment", text("password=Sup3rS3cretValue"), ["Sup3rS3cretValue"]),
        ("card-label", {"labels": {"note": "4111111111111111"}}, ["4111111111111111"]),
        ("tfn-username", {"actor": {"username": "123456782"}}, ["123456782"]),
    ]


def functional(lab: Lab, _: argparse.Namespace) -> dict:
    checks: list[dict] = []
    accepted: list[dict] = []
    private = lab.variant == "private"

    def check(name: str, expected: object, actual: object, **detail: object) -> bool:
        allowed = expected if isinstance(expected, (list, tuple, set)) else [expected]
        passed = actual in allowed
        checks.append({"check": name, "expected": expected, "actual": actual, "pass": passed, **detail})
        print(f"{'PASS' if passed else 'FAIL'}  {name}: {actual}" + ("" if passed else f" (expected {expected}) {detail}"))
        return passed

    def deliver(kind: str, body: dict, route: str, expected: int = 202, **options: object) -> tuple[int, dict]:
        status, _, payload, elapsed = lab.ingest(body, route, **options)
        if status == 202:
            accepted.append({"eventId": body["eventId"], "kind": kind, "route": route, "sentAtUtc": body["timeGenerated"], "httpMs": round(elapsed, 1)})
        try:
            return status, json.loads(payload)
        except ValueError:
            return status, {}

    refused = [0, 403]
    status, _, payload, _ = lab.send(lab.function, "GET", "/health")
    if private:
        check("function /health is unreachable from the internet", refused, status)
    else:
        check("function /health", 200, status, body=payload.decode(errors="replace")[:80])
    status, _, payload, _ = lab.send(lab.gateway, "GET", "/v1/status", {"Authorization": f"Bearer {lab.producer()}"})
    body = json.loads(payload) if status == 200 else {}
    check("gateway /v1/status through Pattern A", 200, status, delivery=body.get("delivery"), policy=body.get("policy"))
    if status != 200:
        return {"checks": checks, "accepted": accepted, "stoppedEarly": "gateway or Function is not serving"}

    for route, app in (("internal", INTERNAL), ("partner-a", "lab-partner-a-gateway")):
        codes = [deliver("canary", event(app, f"canary-{route}"), route)[0] for _ in range(8)]
        check(f"8 canaries through {route}", True, codes == [202] * 8, codes=codes)

    markers = []
    for name, extra, raw in redaction_cases():
        body = event(INTERNAL, f"redact-{name}", **extra)
        check(f"redaction case accepted: {name}", 202, deliver("redaction", body, "internal")[0])
        markers.append({"case": name, "eventId": body["eventId"], "markers": raw})

    first = event(INTERNAL, "replay")
    check("first delivery of an event", 202, deliver("idempotency", first, "internal")[0])
    status, reply = deliver("idempotency", first, "internal")
    check("identical retry is a duplicate", 200, status, duplicate=reply.get("duplicate"))
    changed = {**first, "eventOutcomeReason": "Changed"}
    check("same eventId with different content", 409, deliver("idempotency", changed, "internal")[0])
    unknown = event(INTERNAL, "unknown", eventType="application_debug_trace")
    check("event no policy allows is refused", 422, deliver("default-deny", unknown, "internal")[0])
    check("malformed event is refused", 400, lab.send(lab.gateway, "POST", "/v1/events", {
        "Authorization": f"Bearer {lab.producer()}", "Content-Type": "application/json"}, b"{not json")[0])
    large = event(INTERNAL, "large", labels={"note": "x" * 1_100_000})
    check("body over 1 MiB is refused", 413, lab.ingest(large)[0])

    for name, app, route in (("partner A as partner B", "lab-partner-b-gateway", "partner-a"), ("partner A as the internal app", INTERNAL, "partner-a"),
                             ("internal producer as partner A", "lab-partner-a-gateway", "internal"), ("internal producer as an unknown app", "lab-unknown", "internal")):
        check(f"spoofing refused: {name}", 403, deliver("spoof", event(app, "spoof"), route)[0])

    bad = "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJ4In0.AAAA"
    check("gateway without a token", 401, lab.ingest(event(INTERNAL, "bypass"), token=None)[0])
    check("gateway with a forged token", 401, lab.ingest(event(INTERNAL, "bypass"), token=bad)[0])
    check("gateway with an operator token", 401, lab.ingest(event(INTERNAL, "bypass"), token=lab.operator())[0])
    check("partner without a subscription key", 401, lab.ingest(event("lab-partner-a-gateway", "bypass"), "partner-a", key=None)[0])
    check("partner without a client certificate", 403, lab.ingest(event("lab-partner-a-gateway", "bypass"), "partner-a", cert=None)[0])
    check("partner with the wrong client certificate", 403, lab.ingest(event("lab-partner-a-gateway", "bypass"), "partner-a", cert="wrong-client")[0])
    check("partner from an address not on the allow-list", 403, lab.ingest(event("lab-partner-b-gateway", "bypass"), "partner-b")[0])
    for path in ("/v1/dead-letters", "/partner/v1/dead-letters"):
        check(f"gateway does not expose {path}", [401, 404], lab.send(lab.gateway, "GET", path, {"Authorization": f"Bearer {lab.operator()}"})[0])

    direct = "Function called directly, skipping the gateway"
    if private:
        check(f"{direct}: valid producer token", refused, lab.ingest(event(INTERNAL, "direct"), "direct")[0])
    else:
        check(f"{direct}: no token", 401, lab.ingest(event(INTERNAL, "direct"), "direct", token=None)[0])
        check(f"{direct}: forged token", 401, lab.ingest(event(INTERNAL, "direct"), "direct", token=bad)[0])
        # Recorded, not judged: this is the documented exposure of the simple topology.
        status, _ = deliver("direct", event(INTERNAL, "direct"), "direct")
        checks.append({"check": f"{direct}: valid producer token", "observed": status, "pass": None})
        print(f"NOTE  {direct}: valid producer token: {status}")
        for method, token, expected in (("GET", lab.producer(), [401, 403]), ("GET", lab.operator(), 200)):
            who = "operator" if expected == 200 else "producer"
            status, _, payload, _ = lab.send(lab.function, method, "/v1/dead-letters", {"Authorization": f"Bearer {token}"})
            check(f"dead-letter list with a {who} token", expected, status)

    # Partner A allows 30 calls a minute and earlier calls count towards it, so the limit must trip within 31 more.
    codes, retry_after = [], None
    for _ in range(31):
        probe = event("lab-partner-a-gateway", "rate")
        status, headers, _, elapsed = lab.ingest(probe, "partner-a", token=None)
        codes.append(status)
        if status == 202:
            accepted.append({"eventId": probe["eventId"], "kind": "rate-limit", "route": "partner-a", "sentAtUtc": probe["timeGenerated"], "httpMs": round(elapsed, 1)})
        if status == 429:
            retry_after = headers.get("retry-after")
            break
    check("partner rate limit returns 429 with Retry-After", True, codes[-1] == 429 and retry_after is not None, calls=len(codes), retryAfter=retry_after)
    return {"checks": checks, "accepted": accepted, "redaction": markers, "burstAccepted": codes.count(202)}


def load(lab: Lab, options: argparse.Namespace) -> dict:
    total, results = options.rate * options.seconds, []
    run = "load-" + "".join(random.choices(string.ascii_lowercase, k=8))
    lab.producer()
    start = time.monotonic() + 1

    refusals: list[dict] = []

    def one(index: int) -> tuple[int, float, str]:
        delay = start + index / options.rate - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        body = event(INTERNAL, run)
        # Producers must retry refusals with the same eventId; the result records whether that was needed.
        for attempt in range(4):
            status, headers, payload, elapsed = lab.ingest(body, keep=True)
            if status in (200, 202):
                return attempt, elapsed, body["eventId"]
            refusals.append({"second": round(time.monotonic() - start, 1), "attempt": attempt, "status": status, "retryAfter": headers.get("retry-after"),
                             "reply": payload.decode(errors="replace")[:200] or headers.get("error", "")})
            time.sleep(min(int(headers.get("retry-after", "1") or 1), 10))
        return -1, elapsed, body["eventId"]

    began = now()
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(200, options.rate * 2)) as pool:
        results = list(pool.map(one, range(total)))
    elapsed = time.monotonic() - start
    times = sorted(r[1] for r in results)
    summary = {"correlationId": f"lab-{run}", "startedAtUtc": began, "finishedAtUtc": now(), "requested": total,
               "accepted": sum(r[0] >= 0 for r in results), "acceptedAfterRetry": sum(r[0] > 0 for r in results),
               "refused": sum(r[0] < 0 for r in results), "achievedPerSecond": round(total / elapsed, 1),
               "httpMs": {p: round(times[min(len(times) - 1, int(len(times) * q))], 1) for p, q in (("p50", .5), ("p95", .95), ("p99", .99), ("max", 1))}}
    reasons: dict[str, int] = {}
    for item in refusals:
        reason = f"{item['status']} attempt={item['attempt']} retry-after={item['retryAfter']} {item['reply'][:120]}"
        reasons[reason] = reasons.get(reason, 0) + 1
    summary["refusalReasons"], summary["refusals"] = reasons, refusals[:200]
    lab.write("ids-load", {"eventIds": sorted(r[2] for r in results if r[0] >= 0)})
    print(json.dumps({k: v for k, v in summary.items() if k != "refusals"}, indent=2))
    return summary


def grant(lab: Lab, _: argparse.Namespace) -> dict:
    lab.az("role", "assignment", "create", "--assignee-object-id", lab.state["apps"]["verifier"]["principalId"],
           "--assignee-principal-type", "ServicePrincipal", "--role", LOG_ANALYTICS_READER, "--scope", lab.out["workspaceResourceId"])
    print("verifier: Log Analytics Reader on the lab workspace only")
    return {"role": "Log Analytics Reader", "scope": "workspace"}


def query(lab: Lab, workspace: str, kql: str) -> tuple[int, list[dict]]:
    status, _, payload, _ = lab.send("api.loganalytics.azure.com", "POST", f"/v1/workspaces/{workspace}/query", {
        "Authorization": f"Bearer {lab.token('verifier', 'https://api.loganalytics.io/.default')}", "Content-Type": "application/json",
        "Cache-Control": "no-cache"}, json.dumps({"query": kql, "timespan": "P1D"}))
    if status != 200:
        return status, []
    parsed = json.loads(payload)
    if "error" in parsed:
        return 206, []  # partial results are never treated as an answer
    table = parsed["tables"][0]
    return status, [dict(zip([c["name"] for c in table["columns"]], row)) for row in table["rows"]]


def sentinel(lab: Lab, options: argparse.Namespace) -> dict:
    workspace = lab.az("resource", "show", "--ids", lab.out["workspaceResourceId"], "--query", "properties.customerId")
    source = json.loads((lab.dir / f"{lab.variant}-functional.json").read_text(encoding="utf-8"))
    wanted = {item["eventId"] for item in source["accepted"]}
    deadline, seen, status = time.monotonic() + options.wait, set(), 0
    listing = ", ".join(json.dumps(i) for i in sorted(wanted))
    while time.monotonic() < deadline:
        status, rows = query(lab, workspace, f"BowerSecurity_CL | where EventId in ({listing}) | summarize Rows=count() by EventId")
        seen = {row["EventId"] for row in rows}
        if seen == wanted:
            break
        time.sleep(15)
    duplicates = sum(row["Rows"] - 1 for row in rows) if seen else 0
    raw = sorted({marker for case in source["redaction"] for marker in case["markers"]})
    # Every column of every row, so a leak into an unexpected field is still found.
    leaks = []
    for marker in raw:
        code, found = query(lab, workspace, f"BowerSecurity_CL | where tostring(pack_all()) contains {json.dumps(marker, ensure_ascii=False)} | count")
        leaks.append({"marker": marker, "queryStatus": code, "rows": found[0]["Count"] if found else None})
    _, alerts = query(lab, workspace, "BowerSecurity_CL | where EventType == 'sensitive_data_detected' | summarize Events=count()")
    _, latency = query(lab, workspace, f"BowerSecurity_CL | where EventId in ({listing}) | extend S=(ingestion_time()-TimeGenerated)/1s "
                                       "| summarize percentiles(S, 50, 95, 99), max(S)")
    _, callers = query(lab, workspace, f"BowerSecurity_CL | where EventId in ({listing}) | summarize Events=count() by ApplicationName")
    result = {"verifiedAtUtc": now(), "lastQueryStatus": status, "accepted": len(wanted), "arrived": len(seen), "missing": sorted(wanted - seen),
              "duplicateRows": duplicates, "rawMarkerRows": leaks, "sensitiveDataAlerts": alerts, "arrivalSeconds": latency, "byApplication": callers}
    load_file = lab.dir / f"{lab.variant}-load.json"
    if load_file.exists():
        run = json.loads(load_file.read_text(encoding="utf-8"))["correlationId"]
        sent = json.loads((lab.dir / f"{lab.variant}-ids-load.json").read_text(encoding="utf-8"))["eventIds"]
        result["load"] = lab.reconcile(run, set(sent), options.wait)
    clean = all(item["queryStatus"] == 200 and item["rows"] == 0 for item in leaks)
    result["pass"] = seen == wanted and duplicates == 0 and clean and result.get("load", {"pass": True})["pass"]
    print(json.dumps({k: v for k, v in result.items() if k != "rawMarkerRows"}, indent=2))
    print("raw markers found in Sentinel:", sum(item["rows"] or 0 for item in leaks), "| every marker query answered:", all(i["queryStatus"] == 200 for i in leaks))
    return result


def outage(lab: Lab, options: argparse.Namespace) -> dict:
    """Destination outage, recovered with only this stack's own operator routes."""
    endpoint = lab.az("resource", "list", "-g", lab.group, "--resource-type", "Microsoft.Insights/dataCollectionEndpoints", "--query", "[0].id")
    url = f"https://management.azure.com{endpoint}?api-version=2023-03-11"
    workspace = lab.az("resource", "show", "--ids", lab.out["workspaceResourceId"], "--query", "properties.customerId")

    def access(value: str) -> str:
        # Azure ignores PATCH for this property, so the whole resource is written back.
        current = lab.az("rest", "--method", "get", "--url", url)
        body = {"location": current["location"], "tags": current.get("tags", {}),
                "properties": {"description": current["properties"].get("description", ""), "networkAcls": {"publicNetworkAccess": value}}}
        lab.az("rest", "--method", "put", "--url", url, "--body", json.dumps(body))
        return now()

    def dead_letters() -> dict:
        if lab.variant == "private":
            return {"deadLetterMessages": lab.queue_counts()["deadLetter"]}
        reply = lab.operate("GET", "/v1/dead-letters")
        return reply["body"] if reply["status"] == 200 else {"deadLetterMessages": None, "status": reply["status"]}

    sent: list[str] = []
    refused: list[int] = []

    def send() -> str | None:
        body = event(INTERNAL, "outage")
        for _ in range(5):
            status, _, _, _ = lab.ingest(body)
            if status in (200, 202):
                sent.append(body["eventId"])
                return body["eventId"]
            refused.append(status)
            time.sleep(2)
        return None

    def note_first(state: dict) -> None:
        if (state.get("deadLetterMessages") or 0) > 0:
            result.setdefault("firstDeadLetterSeenAtUtc", now())

    result: dict = {}
    print(f"If this is killed, restore ingestion by setting publicNetworkAccess to Enabled on {endpoint.split('/')[-1]}", flush=True)
    try:
        # Inside the protected block: the request can take effect even when its reply is lost.
        result["blockedAtUtc"] = access("Disabled")
        print("ingestion endpoint blocked", result["blockedAtUtc"], flush=True)
        # Long enough for the block to take effect and for delivery attempts to run out.
        limit, count = time.monotonic() + 900, 0
        while time.monotonic() < limit:
            send()
            count += 1
            if count % 6 == 0:
                state = dead_letters()
                note_first(state)
                print(now(), "sent", len(sent), "dead letters", state.get("deadLetterMessages"), state.get("reasonCounts"), flush=True)
                if (state.get("deadLetterMessages") or 0) >= 10:
                    result["deadLettersDuringOutage"] = {k: state.get(k) for k in ("deadLetterMessages", "reasonCounts")}
                    break
            time.sleep(5)
    finally:
        result["restoredAtUtc"] = access("Enabled")
        print("ingestion endpoint restored", result["restoredAtUtc"], flush=True)
    listing = ", ".join(json.dumps(i) for i in sent)
    limit, replays, arrived, rows, canaries = time.monotonic() + 1800, [], 0, 0, []
    while time.monotonic() < limit:
        time.sleep(45)
        # Prove the path is open with an event sent after the restore, so a replay is not spent on a closed endpoint.
        # An older queued event that arrives late proves nothing about it.
        canaries.append(send())
        listing = ", ".join(json.dumps(i) for i in sent)
        state = dead_letters()
        note_first(state)
        _, answer = query(lab, workspace, f"BowerSecurity_CL | where EventId in ({listing}) | summarize N=count() by EventId | summarize Rows=sum(N), Distinct=count()")
        arrived, rows = (answer[0]["Distinct"], answer[0]["Rows"]) if answer else (0, 0)
        recent = ", ".join(json.dumps(i) for i in canaries if i) or "''"
        _, fresh = query(lab, workspace, f"BowerSecurity_CL | where EventId in ({recent}) | count")
        print(now(), "sent", len(sent), "arrived", arrived, "dead letters", state.get("deadLetterMessages"), flush=True)
        if fresh and fresh[0]["Count"] > 0 and (state.get("deadLetterMessages") or 0) > 0:
            listed = lab.operate("GET", "/v1/dead-letters")
            reply = lab.operate("POST", "/v1/dead-letters/replay", {"maxCount": 50})
            replays.append({"atUtc": now(), "listed": listed, "replay": reply})
            print("listed", listed, "replay", reply, flush=True)
        if arrived == len(sent) and state.get("deadLetterMessages") == 0:
            break
    result.update({"accepted": len(sent), "refusedAttempts": refused, "arrived": arrived, "rows": rows, "duplicateRows": rows - arrived,
                   "replays": replays, "finalDeadLetters": dead_letters().get("deadLetterMessages")})
    # The operator route itself must have replayed events; an empty queue alone does not show who emptied it.
    result["replayedByOperatorRoute"] = sum(r["replay"].get("body", {}).get("replayed", 0) for r in replays if r["replay"]["status"] == 200)
    result["pass"] = arrived == len(sent) == rows and result["replayedByOperatorRoute"] > 0 and result["finalDeadLetters"] == 0
    print(json.dumps({k: v for k, v in result.items() if k != "replays"}, indent=2))
    return result


def operator(lab: Lab, _: argparse.Namespace) -> dict:
    """The operator host sits in its own network, as a hub, VPN or jump-host network would."""
    group, state = lab.state["resourceGroups"]["identity"], lab.state
    tags = ["Project=bower-lab", f"RunId={state['runId']}"]
    if "operatorHost" not in state:
        key = lab.dir / "operator-host"
        if not key.exists():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, timeout=30)
        network = lab.az("network", "vnet", "create", "-g", group, "-n", "vnet-operator", "-l", "australiaeast", "--address-prefixes", "10.66.0.0/24",
                         "--subnet-name", "snet-operator", "--subnet-prefixes", "10.66.0.0/25", "--tags", *tags)["newVNet"]["id"]
        for name, owner, vnet, remote in (("to-stack", group, "vnet-operator", lab.out["vnetId"]), ("to-operator", lab.group, lab.out["vnetId"].split("/")[-1], network)):
            lab.az("network", "vnet", "peering", "create", "-g", owner, "-n", name, "--vnet-name", vnet, "--remote-vnet", remote, "--allow-vnet-access")
        lab.az("network", "private-dns", "link", "vnet", "create", "-g", lab.group, "-n", "link-operator", "-z", "privatelink.azurewebsites.net", "-v", network, "-e", "false")
        for size in ("Standard_B2ats_v2", "Standard_B1s", "Standard_B2s", "Standard_B2als_v2", "Standard_D2as_v5", "Standard_D2s_v5"):
            result = subprocess.run(["az", "vm", "create", "--subscription", state["subscriptionId"], "-g", group, "-n", "vm-operator", "-l", "australiaeast", "--image", "Ubuntu2404",
                                     "--size", size, "--vnet-name", "vnet-operator", "--subnet", "snet-operator", "--public-ip-address", "", "--nsg", "", "--assign-identity", "[system]",
                                     "--admin-username", "lab", "--ssh-key-values", str(key) + ".pub", "--tags", *tags, "-o", "json", "--only-show-errors"],
                                    capture_output=True, text=True, timeout=600, check=False)
            if result.returncode == 0:
                break
            print("size", size, "unavailable:", result.stderr.strip().splitlines()[-1][:160] if result.stderr.strip() else "")
        else:
            raise SystemExit("no small VM size is available")
        principal = lab.az("vm", "show", "-g", group, "-n", "vm-operator", "--query", "identity.principalId")
        from prepare import Graph
        # Before the first token request: Azure caches an identity's token, and its roles, for up to a day.
        Graph(state["subscriptionId"], state["tenantId"]).assign(principal, state["apps"]["operatorApi"], state["operatorRoleId"])
        state["operatorHost"] = principal
        (lab.dir / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
        time.sleep(45)
    allowed = bool(state.get("operatorPrefixes"))
    reply = lab.operate("GET", "/v1/dead-letters")
    print("operator network", "allowed" if allowed else "not allowed", "->", reply)
    # Refused counts only when the host got its token and resolved the private address, so a broken host is not a pass.
    result = {"operatorNetworkAllowed": allowed, "reply": reply, "pass": reply["status"] == 200 if allowed else reply["status"] == 0 and "address" in reply}
    if not allowed:
        # Kept apart: the same step runs again after the network is allowed.
        lab.write("operator-before", {"runId": state["runId"], "variant": lab.variant, "step": "operator-before", "finishedAtUtc": now(), **result})
    return result


def update(lab: Lab, options: argparse.Namespace) -> dict:
    """Producers keep sending at a steady rate while the stack is redeployed with new settings and a new package."""
    from prepare import parameter_file, parameters
    state = lab.state
    state.update(operatorPrefixes=["10.66.0.0/24"], internalRateLimitCalls=600000)
    (lab.dir / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
    target = parameter_file(state["runId"], lab.variant)
    target.write_text(parameters(lab.variant, state, "security-ops@example.com"), encoding="utf-8")
    script = target.parent / "deploy.sh"
    command = [str(script), "-g", lab.group, "-p", str(target), "--subscription", state["subscriptionId"], "--apply", "--publish-function"]
    if lab.variant == "private":
        command += ["--package-storage", state["packageStorage"]]
    run, stop, start = "update-" + "".join(random.choices(string.ascii_lowercase, k=8)), threading.Event(), time.monotonic()
    futures: list[concurrent.futures.Future] = []
    phases, abandon = [], threading.Event()

    def one(index: int) -> dict:
        delay = start + index / options.rate - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        body, tries, began = event(INTERNAL, run), [], time.monotonic()
        status = 0
        while time.monotonic() - began < 300 and not abandon.is_set():
            status, _, _, _ = lab.ingest(body, keep=True)
            if status in (200, 202):
                break
            tries.append(status)
            time.sleep(2)
        return {"eventId": body["eventId"], "second": round(began - start, 1), "failures": tries, "accepted": status in (200, 202), "waited": round(time.monotonic() - began, 1)}

    def traffic() -> None:
        with concurrent.futures.ThreadPoolExecutor(max_workers=200) as pool:
            index = 0
            while not stop.is_set():
                futures.append(pool.submit(one, index))
                index += 1
                time.sleep(max(0, start + index / options.rate - time.monotonic()))

    sender = threading.Thread(target=traffic)
    sender.start()
    try:
        time.sleep(20)
        with (lab.dir / "deploy-update.log").open("w", encoding="utf-8") as log:
            phases.append({"deployStarted": round(time.monotonic() - start, 1)})
            code = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=3000, check=False).returncode
            phases.append({"deployFinished": round(time.monotonic() - start, 1), "exitCode": code})
        time.sleep(60)
    except BaseException:
        abandon.set()
        raise
    finally:
        # Never leave traffic running after a failed or interrupted deployment.
        stop.set()
        sender.join()
    # result() re-raises anything a worker raised, so no submitted event can drop out of the count.
    events = [future.result() for future in futures]
    statuses: dict[str, int] = {}
    for item in events:
        for status in item["failures"]:
            statuses[str(status)] = statuses.get(str(status), 0) + 1
    affected = sorted((e for e in events if e["failures"]), key=lambda e: e["second"])
    # The guide tells producers to retry 429, 5xx and connection failures. Any other refusal would be dropped by them.
    dropped = [e for e in affected if any(400 <= f < 500 and f != 429 for f in e["failures"])]
    accepted = sum(e["accepted"] for e in events)
    result = {"correlationId": f"lab-{run}", "ratePerSecond": options.rate, "sent": len(events), "accepted": accepted, "neededRetry": len(affected), "failedAttemptsByStatus": statuses,
              "lostByProducersThatRetryOnlyAsDocumented": len(dropped), "longestWaitSeconds": max((e["waited"] for e in affected), default=0),
              "affectedFromSecond": affected[0]["second"] if affected else None, "affectedToSecond": affected[-1]["second"] if affected else None,
              "phases": phases, "affected": affected[:300],
              "sentinel": lab.reconcile(f"lab-{run}", {e["eventId"] for e in events if e["accepted"]}, 600)}
    result["pass"] = code == 0 and accepted == len(events) and result["sentinel"]["pass"] and not dropped
    print(json.dumps({k: v for k, v in result.items() if k != "affected"}, indent=2))
    return result


def limit_worker(host: str, token: str, correlation: str, rate: int, total: int, worker: int, workers: int, begin: float) -> list[tuple[int, float, float, str]]:
    """One process of the load client, sending every WORKERS-th of TOTAL requests. No retries: this measures what the
    service does at a given rate."""
    local, context = threading.local(), ssl.create_default_context()

    def one(index: int) -> tuple[int, float, float, str]:
        due = begin + index / rate
        if due > time.time():
            time.sleep(due - time.time())
        body = {**event(INTERNAL, "limit"), "request": {"correlationId": correlation}}
        lag, payload, started = time.time() - due, json.dumps(body), time.monotonic()
        try:
            if getattr(local, "connection", None) is None:
                local.connection = http.client.HTTPSConnection(host, timeout=60, context=context)
            local.connection.request("POST", "/v1/events", payload, {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
            response = local.connection.getresponse()
            response.read()
            return response.status, (time.monotonic() - started) * 1000, lag, body["eventId"]
        except (OSError, http.client.HTTPException):
            local.connection = None
            return 0, (time.monotonic() - started) * 1000, lag, body["eventId"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=128) as pool:
        return list(pool.map(one, range(worker, total, workers)))


def sustain(lab: Lab, options: argparse.Namespace) -> dict:
    correlation, workers = "lab-sustain-" + "".join(random.choices(string.ascii_lowercase, k=8)), 5
    token, begin, depths = lab.producer(), time.time() + 3, []
    with concurrent.futures.ProcessPoolExecutor(workers) as pool:
        futures = [pool.submit(limit_worker, lab.gateway, token, correlation, options.rate, options.rate * options.seconds, n, workers, begin) for n in range(workers)]
        while not all(f.done() for f in futures):
            depths.append({"second": round(time.time() - begin), "queued": lab.queue_counts()["active"]})
            print(depths[-1], flush=True)
            time.sleep(12)
        results = [r for f in futures for r in f.result()]
    took, times, lags = time.time() - begin, sorted(r[1] for r in results), sorted(r[2] for r in results)
    at = lambda values, q: round(values[min(len(values) - 1, int(len(values) * q))], 2)  # noqa: E731
    statuses: dict[str, int] = {}
    for status, _, _, _ in results:
        statuses[str(status)] = statuses.get(str(status), 0) + 1
    ended, counts = time.time(), lab.queue_counts()
    while counts["active"] > 0 and time.time() - ended < 900:
        time.sleep(5)
        counts = lab.queue_counts()
    result = {"correlationId": correlation, "target": options.rate, "achieved": round(len(results) / took, 1), "requests": len(results), "statuses": statuses,
              "httpMs": {"p50": at(times, .5), "p95": at(times, .95), "p99": at(times, .99)}, "clientLagSecondsP95": at(lags, .95), "queueDepth": depths,
              "drainSeconds": round(time.time() - ended, 1), "deadLetters": counts["deadLetter"],
              "sentinel": lab.reconcile(correlation, {r[3] for r in results if r[0] in (200, 202)}, 900)}
    result["pass"] = result["sentinel"]["pass"] and counts["deadLetter"] == 0
    print(json.dumps({k: v for k, v in result.items() if k != "queueDepth"}, indent=2))
    return result


def limit(lab: Lab, options: argparse.Namespace) -> dict:
    steps, workers, acknowledged = [], 5, {}
    for rate in (100, 200, 400, 800, 1200):
        correlation = "lab-limit-" + "".join(random.choices(string.ascii_lowercase, k=8))
        token, begin = lab.producer(), time.time() + 3
        with concurrent.futures.ProcessPoolExecutor(workers) as pool:
            futures = [pool.submit(limit_worker, lab.gateway, token, correlation, rate, rate * options.seconds, n, workers, begin) for n in range(workers)]
            results = [r for f in futures for r in f.result()]
        took, times, lags = time.time() - begin, sorted(r[1] for r in results), sorted(r[2] for r in results)
        at = lambda values, q: round(values[min(len(values) - 1, int(len(values) * q))], 2)  # noqa: E731
        statuses: dict[str, int] = {}
        for status, _, _, _ in results:
            statuses[str(status)] = statuses.get(str(status), 0) + 1
        depth, drain = lab.queue_counts()["active"], time.monotonic()
        while lab.queue_counts()["active"] > 0 and time.monotonic() - drain < 240:
            time.sleep(3)
        step = {"target": rate, "achieved": round(len(results) / took, 1), "requests": len(results), "statuses": statuses, "correlationId": correlation,
                "httpMs": {"p50": at(times, .5), "p95": at(times, .95), "p99": at(times, .99)}, "clientLagSecondsP95": at(lags, .95),
                "queuedAtEnd": depth, "drainSeconds": round(time.monotonic() - drain, 1)}
        errors = 1 - statuses.get("202", 0) / len(results)
        step["stoppedBecause"] = "requests backed up in the test client" if step["clientLagSecondsP95"] > 1 else \
            "more than 1% of requests failed" if errors > .01 else "replies slower than 3 s at p95" if step["httpMs"]["p95"] > 3000 else None
        steps.append(step)
        acknowledged[correlation] = {r[3] for r in results if r[0] in (200, 202)}
        print(json.dumps(step), flush=True)
        if step["stoppedBecause"]:
            break
    for step in steps:
        step["sentinel"] = lab.reconcile(step["correlationId"], acknowledged[step["correlationId"]], 600)
        print(step["target"], step["sentinel"], flush=True)
    return {"steps": steps, "pass": all(s["sentinel"]["pass"] for s in steps)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    steps = {"grant": grant, "functional": functional, "load": load, "operator": operator, "update": update, "limit": limit, "sustain": sustain, "outage": outage, "sentinel": sentinel}
    parser.add_argument("step", choices=steps)
    parser.add_argument("--variant", required=True, choices=("simple", "private"))
    parser.add_argument("--state-dir", required=True, type=pathlib.Path)
    parser.add_argument("--rate", type=int, default=50)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--wait", type=int, default=420, help="seconds to wait for Sentinel to show every accepted event")
    options = parser.parse_args()
    if options.rate < 1 or options.seconds < 1:
        parser.error("--rate and --seconds must be at least 1")
    os.umask(0o077)
    lab = Lab(options.state_dir.expanduser(), options.variant)
    result = steps[options.step](lab, options)
    lab.write(options.step, {"runId": lab.state["runId"], "variant": options.variant, "step": options.step, "finishedAtUtc": now(), **result})
    failed = [c for c in result.get("checks", []) if c["pass"] is False]
    if "checks" in result:
        print(f"\n{sum(c['pass'] is True for c in result['checks'])} passed, {len(failed)} failed")
    return 1 if failed or result.get("pass") is False or result.get("refused") else 0


if __name__ == "__main__":
    sys.exit(main())
