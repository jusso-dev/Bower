# Live qualification of the serverless stack

Deploys both versions of `deploy/azure-serverless`, tests them from outside through API Management, and reconciles every
accepted event in Sentinel. Synthetic events only. **This creates billable Azure resources and Entra applications.**

You need: Owner on a test subscription; an Entra role that can register applications and grant their app roles, such as
Cloud Application Administrator; Azure CLI, .NET SDK, Python 3 and
openssl. Connect directly to the internet: a TLS-inspecting proxy removes the partner client certificate.

```bash
RUN=20261224-1
STATE=~/.local/state/bower-lab/$RUN          # client secrets live here, owner-only, outside the repository
SUB=<subscription-id>
LAB=lab/azure/serverless-apim

python3 -I $LAB/prepare.py --run-id $RUN --subscription $SUB --state-dir $STATE

for V in simple private; do
  EXTRA=""; [ $V = private ] && EXTRA="--package-storage <storage-account>"
  ./deploy/azure-serverless/deploy.sh -g rg-bower-lab-$V-$RUN --subscription $SUB \
    -p deploy/azure-serverless/parameters.lab-$V-$RUN.local.bicepparam --apply --publish-function $EXTRA
  python3 -I $LAB/qualify.py grant      --variant $V --state-dir $STATE
  python3 -I $LAB/qualify.py functional --variant $V --state-dir $STATE
  python3 -I $LAB/qualify.py load       --variant $V --state-dir $STATE
  python3 -I $LAB/qualify.py sentinel   --variant $V --state-dir $STATE
done
python3 -I $LAB/qualify.py outage --variant simple --state-dir $STATE   # 15 to 45 minutes

# Private version: operator network, live update, capacity, then the outage through the operator host
python3 -I $LAB/qualify.py operator --variant private --state-dir $STATE              # refused before the setting
python3 -I $LAB/qualify.py update   --variant private --state-dir $STATE --rate 10    # adds the setting, under traffic
python3 -I $LAB/qualify.py operator --variant private --state-dir $STATE              # allowed after it
python3 -I $LAB/qualify.py limit    --variant private --state-dir $STATE --seconds 40
python3 -I $LAB/qualify.py sustain  --variant private --state-dir $STATE --rate 400 --seconds 300
python3 -I $LAB/qualify.py outage   --variant private --state-dir $STATE

python3 -I $LAB/evidence.py --state-dir $STATE --output docs/evidence/serverless-apim-<date>
python3 $LAB/capture.py --state-dir $STATE --output docs/evidence/serverless-apim-<date>/captures --chrome <chrome>
python3 $LAB/cleanup.py --state-dir $STATE --confirm --wait
# Keep the state until the check is clean: it is the inventory another clean-up attempt needs.
python3 $LAB/cleanup.py --state-dir $STATE --check && rm -r $STATE
```

- `prepare.py` can be re-run after a failure; it continues from its state file.
- `cleanup.py` deletes only what the state file records, and only groups that carry the run's tag.
- Key Vault purge protection is part of the stack, so deleted vaults remain in a soft-deleted state for 90 days.
- `evidence.py` keeps nothing if an identifier, address or secret survives in any output file.
