"""Build a scorecard from downloaded metadata-only reports; never ingest seed manifests."""
import argparse
from datetime import datetime,timezone
import hashlib
import json
import math
from pathlib import Path


def _finite_non_negative(value):
    return isinstance(value,(int,float)) and not isinstance(value,bool) and math.isfinite(value) and value>=0


def _exact_non_negative_int(value):
    return isinstance(value,int) and not isinstance(value,bool) and value>=0


def _reject_constant(token):
    raise ValueError(f'non-finite JSON constant: {token}')


def _read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'),parse_constant=_reject_constant)


def build(root,state,manifest,thresholds):
    read=lambda path:_read_json(root/path)
    final=read('verification/final-drained-verification.json')
    baseline=read('verification/baseline-drained-verification.json')
    timed=read('verification/final-verification.json')
    p0=read('P0/fleet.json')
    metadata=read('ssm-metadata.json')
    windows={}
    windows_ledgers={}
    for command in metadata:
        for entry in command['metadata']:
            if entry.get('phase')=='post-reboot' and entry.get('health')=='healthy' and entry.get('host') in ('Wec','Windows1','Windows2'):windows[entry['host']]=entry
            if entry.get('phase')=='ledger':windows_ledgers[entry['host']]=entry
    claims=[]
    def claim(name,value,limit,passed,scope):
        claims.append({'claim':name,'measured':value,'threshold':limit,'status':'passed' if passed else 'failed','scope':scope})
    receipts=final.get('receipts') if isinstance(final.get('receipts'),list) else []
    missing_values=[r.get('missing') for r in receipts if isinstance(r,dict)]
    valid_missing=bool(receipts) and len(missing_values)==len(receipts) and all(_exact_non_negative_int(v) for v in missing_values)
    missing=sum(missing_values) if valid_missing else None
    claim('Acknowledged/source-event loss after eventual drain',missing,0,valid_missing and missing==0,'HTTP acknowledgements and native Windows correlations in this run')
    duplicate_output=final.get('duplicateOutputEvents')
    valid_duplicates=_exact_non_negative_int(duplicate_output)
    claim('Duplicate output event IDs',duplicate_output if valid_duplicates else None,0,valid_duplicates and duplicate_output==0,'All local AMA spool rows, including derived privacy alerts')
    denied_values=[r.get('deniedInOutput') for r in receipts if isinstance(r,dict)]
    valid_denied=bool(receipts) and len(denied_values)==len(receipts) and all(_exact_non_negative_int(v) for v in denied_values)
    denied=sum(denied_values) if valid_denied else None
    claim('Denied events in output',denied,0,valid_denied and denied==0,'Unapproved HTTP source events listed in producer receipts')
    leak_dicts=[final.get(key) for key in ('rawSeedHits','persistedRawSeedHits','serviceLogRawSeedHits')]
    valid_leaks=all(isinstance(d,dict) and all(_exact_non_negative_int(v) for v in d.values()) for d in leak_dicts)
    leaks=sum(sum(d.values()) for d in leak_dicts) if valid_leaks else None
    claim('Raw synthetic seed leaks',leaks,0,valid_leaks and leaks==0,'Central ready spool, non-spool persisted state and service journal only; original source logs and seed manifest excluded')
    ledgers={host:read('hosts/'+host+'/ledger.json') for host in ('Collector','Linux1','Linux2')}
    ledgers.update(windows_ledgers)
    intact=sum(r.get('intact') is True for r in ledgers.values())
    claim('Queue ledgers intact',intact,6,intact==6,'All six collectors after faults/reboots')
    claim('Remote administration and invalid assertion denied',p0['negativeAuth'],{'anonymous-admin':401,'invalid-assertion':401,'remote-dashboard':403},p0['status']=='passed','Ephemeral TLS proxy; isolated development administration, not production Entra login')
    latency=baseline.get('outputLatencyP95Seconds')
    valid_latency=_finite_non_negative(latency)
    claim('Load output p95 latency seconds',latency if valid_latency else None,thresholds['normalOutputP95LatencySeconds'],valid_latency and latency<=thresholds['normalOutputP95LatencySeconds'],'Event timestamp to local spool file publication; not Sentinel ingestion')
    outage=read('hosts/Collector/outage-recovery.json')
    outage_seconds=outage.get('recoverySeconds')
    valid_outage=_finite_non_negative(outage_seconds)
    claim('Relay outage drain seconds',outage_seconds if valid_outage else None,thresholds['recoveryDeadlineSeconds'],outage.get('status')=='passed' and valid_outage and outage_seconds<=thresholds['recoveryDeadlineSeconds'],'Accepted source events buffered by two Linux edges during the relay stop')
    crash={host:read('hosts/'+host+'/crash-recovery.json') for host in ('Collector','Linux1','Linux2')}
    crash_timings=[r.get('recoverySeconds') for r in crash.values()]
    valid_crash=len(crash_timings)==3 and all(_finite_non_negative(t) for t in crash_timings)
    health=max(crash_timings) if valid_crash else None
    claim('SIGKILL process health recovery seconds',health,thresholds['recoveryDeadlineSeconds'],all(r.get('healthy') is True for r in crash.values()) and valid_crash and health<=thresholds['recoveryDeadlineSeconds'],'Three Linux collectors under HTTP load; transport errors during downtime are recorded separately')
    timed_receipts=timed.get('receipts') if isinstance(timed.get('receipts'),list) else []
    delayed_rows=[r for r in timed_receipts if isinstance(r,dict) and r.get('phase')=='crash.acks.json']
    valid_delayed=all(_exact_non_negative_int(r.get('missing')) for r in delayed_rows)
    delayed=sum(r['missing'] for r in delayed_rows) if valid_delayed else None
    claim('Acknowledged events still pending after crash drain deadline',delayed,0,valid_delayed and delayed==0,f'{delayed} acknowledged events pending or late in the saved deadline check; eventual delivery is scored separately')
    timings=[r.get('bootToProcessSeconds') for r in windows.values()]
    valid_timings=len(timings)==3 and all(_finite_non_negative(t) for t in timings)
    win=max(timings) if valid_timings else None
    claim('Windows boot-to-process seconds',win,thresholds['recoveryDeadlineSeconds'],valid_timings and win<=thresholds['recoveryDeadlineSeconds'],'Delayed automatic startup; health was verified after startup, so this is a lower bound on recovery')
    disk=read('hosts/Collector/disk.json')
    claim('Disk-full returns back-pressure',disk['httpStatuses'],'503 with no unexpected errors',disk['status']=='passed','Only the isolated 4GiB queue volume; fill removed in finally and by an independent timer')
    replay=read('hosts/Collector/replay.json')
    claim('Replay semantics',[replay['first'],replay['identical'],replay['conflicting']],[202,200,409],replay['status']=='passed','One byte-identical replay and one conflicting identity')
    load=[]
    for phase,target in [('load1k',1000),('load5k',5000)]:
        sources=[read('hosts/'+host+'/'+phase+'.json') for host in ('Linux1','Linux2')]
        valid_eps=all(_finite_non_negative(s.get('acknowledgedEps')) for s in sources)
        total_eps=sum(s['acknowledgedEps'] for s in sources) if valid_eps else None
        load.append({'phase':phase,'aggregateTargetEps':target,'accepted':sum(s['acknowledged'] for s in sources),'sumPerSourceAcceptedEps':total_eps,'sourceReports':sources,'status':'exploratory-target-met' if valid_eps and total_eps>=target else 'exploratory-below-target','note':'Compare achieved rate with the requested target. Bounded generator concurrency may limit offered rate; this does not isolate collector-only capacity.'})
    resource=[]
    for host in ('Collector','Linux1','Linux2'):
        samples=read('hosts/'+host+'/resources.json')
        mem_values=[s['memoryUsedPercent'] for s in samples if _finite_non_negative(s.get('memoryUsedPercent'))]
        load_values=[s['loadAverage'][0] for s in samples if isinstance(s.get('loadAverage'),list) and s['loadAverage'] and _finite_non_negative(s['loadAverage'][0])]
        disk_values=[s['diskAvailableBytes'] for s in samples if _finite_non_negative(s.get('diskAvailableBytes'))]
        resource.append({'host':host,'sampleCount':len(samples),'peakMemoryUsedPercent':max(mem_values,default=None),'peakOneMinuteLoad':max(load_values,default=None),'minimumDiskAvailableBytes':min(disk_values,default=None)})
    findings=[]
    if not valid_latency or latency>thresholds['normalOutputP95LatencySeconds'] or any(step['status']=='exploratory-below-target' for step in load):
        findings.append('https://github.com/jusso-dev/Bower/issues/153')
    if not valid_delayed or delayed or not valid_timings or win>thresholds['recoveryDeadlineSeconds']:
        findings.append('https://github.com/jusso-dev/Bower/issues/154')
    cleanup=read('cleanup.json') if (root/'cleanup.json').exists() else {'status':'pending'}
    return {'schemaVersion':'1.0','runId':state['runId'],'generatedAt':datetime.now(timezone.utc).isoformat(),'status':'failed' if any(c['status']=='failed' for c in claims) or cleanup['status']=='failed' else ('passed' if cleanup['status']=='passed' else 'incomplete'),
        'scope':'Short AWS multi-node validation to local AMA spool; incomplete issue 136 suite','sentinel':'deferred-by-user','azureResourcesCreated':False,
        'version':manifest['version'],'sourceCommit':manifest['sourceCommit'],'artifactCommit':manifest['artifactCommit'],'artifactRun':manifest['artifactRun'],'artifactHashes':manifest['files'],
        'region':state['region'],'linuxCollectors':3,'windowsCollectors':3,'controlHosts':1,'linuxType':'t3.micro','windowsFallback':state['windowsFallback'],'cpuCredits':state['cpuCredits'],
        'expectedSourceEvents':sum(r['expected'] for r in final['receipts']),'outputRowsIncludingPrivacyAlerts':final['outputRows'],'uniqueOutputEvents':final['uniqueEvents'],
        'unacknowledgedSourceEventsAlsoObserved':final['positiveControls']-sum(r['expected'] for r in final['receipts'] if r['phase'].endswith('.acks.json')),
        'claims':claims,'load':load,'resources':resource,'processCrash':crash,'windowsReboot':windows,'receiptSummary':final['receipts'],'detectedLabels':final['detectedLabels'],
        'dashboard':read('dashboard-browser.json'),'cleanup':cleanup,'reports':'s3://'+state['outputs']['Bucket']+'/runs/'+state['runId']+'/',
        'findings':findings,
        'limits':['Sentinel destination/query verification deferred; no Azure resources touched','Wec is a role name: local Windows Application subscriptions tested, not real WEF/WEC or original Computer preservation','Linux inputs were semantic HTTP events, not native journald/auditd/syslog','Only four synthetic detector families and one benign control; no complete adversarial privacy corpus','Central persisted-state/log scan only; edge state/log redaction scans not performed','60-second load steps; no 30-minute steps, burst campaign or long soak','Development loopback administration tested, not production Entra interactive authentication','Artifact hashes and commits identify the packages; package-signing status is not verified by this scorer','No upgrade, uninstall, full power-loss, tamper, packet-loss, credential-rotation or bad-policy-push campaign','No AWS Budget alarm; independent expiry guard and explicit audited teardown used']}


def summary(report):
    failed=[claim['claim'] for claim in report['claims'] if claim['status']=='failed']
    parts=['Overall: **'+report['status'].upper()+'**.']
    parts.append('Failed checks: '+', '.join(failed)+'.' if failed else 'All measured claims passed.')
    if report['cleanup']['status']!='passed':
        parts.append('Cleanup is '+report['cleanup']['status']+'.')
    return ' '.join(parts)


def markdown_lines(report):
    lines=['# AWS lab '+report['runId'],'',summary(report),'',
        'Sentinel verification was deferred. This is a short local-output AWS run, not completion of #136.','',
        '| Check | Result | Measured | Threshold |','| --- | --- | --- | --- |']
    for c in report['claims']:lines.append('| '+c['claim']+' | '+c['status']+' | '+json.dumps(c['measured'])+' | '+json.dumps(c['threshold'])+' |')
    lines.extend(['','## Coverage limits','']+['- '+line for line in report['limits']])
    lines.extend(['','## Artifacts','',report['reports'],'','Findings: '+', '.join(report['findings']), '', 'Cleanup: '+report['cleanup']['status']+'.'])
    return lines

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--input',type=Path,required=True);p.add_argument('--state',type=Path,required=True);p.add_argument('--manifest',type=Path,required=True);p.add_argument('--thresholds',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    report=build(a.input,_read_json(a.state),_read_json(a.manifest),_read_json(a.thresholds))
    report['thresholdsSha256']=hashlib.sha256(a.thresholds.read_bytes()).hexdigest()
    a.output.mkdir(parents=True,exist_ok=True);target=a.output/'report.json';target.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    lines=markdown_lines(report)
    (a.output/'report.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    (a.output/'SHA256SUMS').write_text(''.join(hashlib.sha256((a.output/name).read_bytes()).hexdigest()+'  '+name+'\n' for name in ('report.json','report.md')),encoding='utf-8')
    print(json.dumps({'status':report['status'],'expectedSourceEvents':report['expectedSourceEvents'],'failedClaims':[c['claim'] for c in report['claims'] if c['status']=='failed'],'cleanup':report['cleanup']['status']}))

if __name__=='__main__':main()
