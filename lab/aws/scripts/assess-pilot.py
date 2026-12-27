#!/usr/bin/env python3
"""Assess metadata-only native pilot reports; an upload acknowledgement is not proof."""
import argparse
import datetime as dt
import json
import math
import re
from pathlib import Path


PHASES = [
    ('steady', 10, 600), ('burst', 100, 60), ('outage-burst', 100, 60),
    ('outage-steady', 10, 3540), ('drain-with-live-traffic', 10, 600),
]
EXPECTED = sum(rate * seconds for _, rate, seconds in PHASES)
LINUX_CHECKS = ['completed', 'generatedAtTargetRate', 'nativePacketCount', 'noSourceLoss',
                'outageAtLeastOneHour', 'backlogRetained', 'backlogDrainedWithinTenMinutes',
                'noDeadLetters', 'allAcceptedAcknowledged', 'sqliteIntegrity', 'samplingSucceeded']
WINDOWS_CHECKS = ['completed', 'outageAtLeastOneHour', 'backlogRetained',
                  'backlogDrainedWithinTenMinutes', 'noDeadLetters', 'noPendingAtEnd']


def _finite_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _exact_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def phase_checks(phases, windows=False):
    if not isinstance(phases, list) or len(phases) != len(PHASES):
        return False
    for phase, (name, rate, seconds) in zip(phases, PHASES):
        if not isinstance(phase, dict):
            return False
        count = phase.get('completed' if windows else 'sent')
        declared_rate = phase.get('targetRate' if windows else 'rate')
        duration = phase.get('seconds', 0)
        actual_rate = phase.get('actualRate', 0)
        if (phase.get('name') != name or not _exact_int(count) or count != rate * seconds
                or not _exact_int(declared_rate) or declared_rate != rate
                or not _finite_number(duration) or duration < seconds
                or not _finite_number(actual_rate) or not rate * .99 <= actual_rate <= rate * 1.01):
            return False
        if windows and (phase.get('allCallsCompleted') is not True
                        or not _exact_int(phase.get('attempted')) or phase.get('attempted') != count
                        or not _exact_int(phase.get('unexpectedSuccessfulLogons'))
                        or phase.get('unexpectedSuccessfulLogons') != 0
                        or phase.get('ldapResultCodes') != {'49': count}):
            return False
    return True


def _valid_sha256_hex(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def destination_matches(group, count, digest):
    return (isinstance(group, dict) and _exact_int(count) and count > 0 and _valid_sha256_hex(digest)
            and _exact_int(group.get('distinctIds')) and group.get('distinctIds') == count
            and _exact_int(group.get('rows')) and group.get('rows') == count
            and group.get('identitySetSha256') == digest
            and _exact_int(group.get('duplicateRows')) and group.get('duplicateRows') == 0
            and _exact_int(group.get('rawPrivacyMatches')) and group.get('rawPrivacyMatches') == 0)


def distinct_destination_matches(group, count, digest):
    """Supplemental at-least-once proof; never overrides the strict verdict."""
    if not isinstance(group, dict):
        return False
    rows = group.get('rows')
    duplicates = group.get('duplicateRows')
    return (_exact_int(count) and count > 0 and _valid_sha256_hex(digest)
            and _exact_int(group.get('distinctIds')) and group.get('distinctIds') == count
            and group.get('identitySetSha256') == digest
            and _exact_int(rows) and _exact_int(duplicates)
            and rows >= count and duplicates == rows - count
            and _exact_int(group.get('rawPrivacyMatches')) and group.get('rawPrivacyMatches') == 0)


def same_window(*values):
    try:
        times = [dt.datetime.fromisoformat(re.sub(r'\.(\d+)(?=[Z+-])',
                 lambda match: '.' + (match.group(1) + '000000')[:6], value).replace('Z', '+00:00'))
                 for value in values]
        return all(value.tzinfo is not None for value in times) and len(set(times)) == 1
    except (TypeError, ValueError, AttributeError):
        return False


def host_checks(report, required, drain_seconds):
    outage_seconds = report.get('outageSeconds', 0)
    backlog = report.get('backlogAtRestore', 0)
    return (all(report.get('checks', {}).get(key) is True for key in required)
            and report.get('passed') is True and report.get('failureType') is None
            and _finite_number(outage_seconds) and outage_seconds >= 3600
            and _finite_number(backlog) and backlog >= 41400
            and _finite_number(drain_seconds) and 0 <= drain_seconds <= 600)


def policy_hashes_match(expected, *observed):
    """Compare every observed policy set with an independently pinned signed profile."""
    def valid(values):
        return (isinstance(values, list) and bool(values)
                and all(isinstance(value, str) and re.fullmatch(r'sha256:[0-9a-f]{64}', value)
                        for value in values)
                and len(set(values)) == len(values))
    return (valid(expected) and bool(observed)
            and all(valid(values) and set(values) == set(expected) for values in observed))


def assess(linux, generator, monitor, source, wec, destination, policies):
    """Require the whole declared envelope and independent destination identities."""
    linux_total = linux.get('finalAccepted', 0)
    linux_initial = linux.get('initialAccepted', 0)
    windows_group = destination.get('windowsCampaign', {})
    linux_group = destination.get('groups', {}).get('network_connection_denied', {})
    linux_campaign = destination.get('linuxCampaign', {})
    checks = {
        'linuxPhases': phase_checks(linux.get('phases', [])),
        'linuxNativePopulation': _exact_int(linux.get('generated')) and _exact_int(linux.get('nativePackets'))
            and linux.get('generated') == EXPECTED == linux.get('nativePackets')
            and _exact_int(linux_total) and _exact_int(linux_initial)
            and linux_total - linux_initial == EXPECTED,
        'linuxHostChecks': host_checks(linux, LINUX_CHECKS,
            (linux.get('drain') or {}).get('secondsAfterRestore'))
            and _exact_int(linux_total) and _exact_int(linux.get('finalDelivered'))
            and linux.get('finalDelivered') == linux_total,
        'linuxDestination': destination_matches(linux_group, linux_total, linux.get('identitySetSha256')),
        'linuxPolicyProvenance': policy_hashes_match(policies.get('linux'),
            linux_group.get('policyHashes'), linux_campaign.get('policyHashes')),
        'linuxCampaignWindow': same_window(destination.get('linuxSince'), linux.get('startedAt'))
            and _exact_int(linux_campaign.get('rows')) and linux_campaign.get('rows') == EXPECTED
            and _exact_int(linux_campaign.get('distinctIds')) and linux_campaign.get('distinctIds') == EXPECTED
            and _exact_int(linux_campaign.get('rawPrivacyMatches')) and linux_campaign.get('rawPrivacyMatches') == 0,
        'windowsPhases': phase_checks(generator.get('phases', []), windows=True),
        'windowsHostChecks': host_checks(monitor, WINDOWS_CHECKS, monitor.get('drainSeconds')),
        'windowsNativePopulation': _exact_int(source.get('selectedNativeRecords')) and source.get('selectedNativeRecords') == EXPECTED
            and _exact_int(wec.get('selectedNativeRecords')) and wec.get('selectedNativeRecords') == EXPECTED
            and _exact_int(source.get('distinctNativeIds')) and source.get('distinctNativeIds') == EXPECTED
            and _exact_int(wec.get('distinctNativeIds')) and wec.get('distinctNativeIds') == EXPECTED,
        'windowsSourceToWec': _valid_sha256_hex(source.get('rawNativeIdentitySetSha256'))
            and source.get('rawNativeIdentitySetSha256') == wec.get('rawNativeIdentitySetSha256')
            and _valid_sha256_hex(source.get('nativeIdentitySetSha256'))
            and source.get('nativeIdentitySetSha256') == wec.get('nativeIdentitySetSha256')
            and source.get('noIdentityCollisions') is True and wec.get('noIdentityCollisions') is True,
        'windowsQueue': wec.get('nativeAndQueueMatch') is True
            and _exact_int(wec.get('queueRows')) and _exact_int(wec.get('deliveredRows'))
            and wec.get('queueRows') == EXPECTED == wec.get('deliveredRows')
            and wec.get('sqliteIntegrity') is True,
        'windowsPrivacy': all(wec.get(key) is True for key in
            ['noRawUsername', 'usernamePseudonymized', 'databaseAndWalExcludeUsername']),
        'windowsDestination': destination_matches(windows_group, EXPECTED, wec.get('queueIdentitySetSha256')),
        'windowsPolicyProvenance': policy_hashes_match(policies.get('windows'),
            wec.get('policyHashes'), windows_group.get('policyHashes')),
        'independentQuery': _exact_int(destination.get('queryStatus')) and destination.get('queryStatus') == 200
            and destination.get('queryRole') == 'verifier'
            and destination.get('partialError') is False,
        'sameWindowsWindow': same_window(source.get('since'), wec.get('since'),
            destination.get('windowsSince'), generator.get('startedAt'), monitor.get('startedAt')),
        'sameRun': isinstance(generator.get('runId'), str) and bool(generator.get('runId'))
            and generator.get('runId') == monitor.get('runId') == linux.get('runId'),
        'resourceMeasurements': all(
            isinstance(report.get('samples'), list) and bool(report.get('samples'))
            and _finite_number(report.get('peakCollectorResidentBytes'))
            and report['peakCollectorResidentBytes'] > 0
            and _finite_number(report.get('minimumFreeDiskBytes'))
            and report['minimumFreeDiskBytes'] >= 512 * 1024 * 1024
            and _finite_number(report.get('maximumDbWalBytes'))
            and report['maximumDbWalBytes'] > 0 for report in [linux, monitor]),
    }
    return {'profile': 'wec-firewall-sentinel-pilot-v1', 'expectedEventsPerCollector': EXPECTED,
            'checks': checks, 'passed': all(checks.values()),
            'destinationObservations': {
                'linuxDistinctIdentitiesMatch': distinct_destination_matches(
                    linux_group, linux_total, linux.get('identitySetSha256')),
                'windowsDistinctIdentitiesMatch': distinct_destination_matches(
                    windows_group, EXPECTED, wec.get('queueIdentitySetSha256')),
                'linuxDuplicateRows': linux_group.get('duplicateRows'),
                'windowsDuplicateRows': windows_group.get('duplicateRows'),
                'semantics': 'At-least-once delivery can replay ambiguous acknowledgements. '
                    'These observations do not override the strict zero-duplicate checks.'},
            'scope': 'Measured native pilot envelope only; not a signed production-release approval.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['linux', 'generator', 'monitor', 'source', 'wec', 'destination', 'policies']:
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    report = assess(**{name: json.loads(path.read_text(encoding='utf-8-sig')) for name, path in vars(args).items()})
    print(json.dumps(report, indent=2))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
