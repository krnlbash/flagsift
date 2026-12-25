"""Reproduce clean, missing and altered evidence copies without running collectors.

Usage: python examples/make_verify_demo.py --out NEW_DIRECTORY
Uses the harmless committed crypto report as historical source data.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from flagsift import __version__
from flagsift.report import private_write
from flagsift.reuse import load_report, parse_report
from flagsift.verify import verify_evidence


def make_demo(output: Path) -> dict:
    source = Path(__file__).with_name('crypto-report') / 'report.json'
    raw = source.read_bytes()
    document = parse_report(raw)
    changed_id = next(r['id'] for r in document['evidence'] if r['kind'] == 'command')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    cases = []
    for name in ('clean', 'missing', 'changed'):
        directory = output / name
        directory.mkdir(mode=0o700)
        evidence = directory / 'evidence'
        evidence.mkdir(mode=0o700)
        private_write(directory / 'report.json', raw.decode('utf-8'))
        for record in document['evidence']:
            if name == 'missing' and record['id'] == changed_id:
                continue
            copy = dict(record)
            if name == 'changed' and record['id'] == changed_id:
                copy['stdout'] = 'Changed after collection for the verification demo.'
            private_write(evidence / (record['id'] + '.json'), json.dumps(copy, indent=2) + '\n')
        load_report(directory / 'report.json')
        result = verify_evidence(directory / 'report.json', evidence)
        cases.append({'case': name, 'report_validation_status': 'valid', 'verification': result})
    summary = {'flagsift': __version__, 'source': 'examples/crypto-report/report.json',
               'modified_evidence_id': changed_id, 'cases': cases,
               'scope': 'Constructed copy-consistency cases, not forensic authenticity or real-CTF performance evidence.',
               'manual_kali_acceptance': 'pending'}
    private_write(output / 'evaluation.json', json.dumps(summary, indent=2) + '\n')
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True, help='New directory; never overwritten')
    args = parser.parse_args()
    result = make_demo(args.out)
    for row in result['cases']:
        print(f"{row['case']}: validate={row['report_validation_status']}; verify={row['verification']['status']}")
