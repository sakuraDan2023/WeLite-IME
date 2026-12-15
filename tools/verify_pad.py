"""Fixed, offline TSF exercises. No system registration or elevation."""
import argparse
import datetime
import json
import re
import subprocess

from verify_side import DIST, require, verify
from verify_typing import check_files

APP = DIST / 'WeLitePad.exe'
COMPONENTS = {
    APP.name: '6cd01e3430b22b16470ee54b27a652e12f5b0e6cc1c34c7ad09eced20a5afe7a',
    'WeLiteTrialTip.dll': '08736db128f0b688e232373a6169525aa99cd44c7a2cba80d5c06cecfa441f7b',
}


def verify_inputs():
    for name, digest in COMPONENTS.items():
        verify(DIST / name, digest)
    return check_files()


def validate(mode, out):
    require(out.count('Disposable profile removed') == 1, 'profile cleanup')
    for line in ('pad fixed sequence events=10 commits=2 readback=1',
                 'pad workers service=0 renderer=0 client=0', 'pad restored layout=1'):
        require(out.splitlines().count(line) == 1, line)
    calls = re.findall(r'^pad sink visits=(\d+)$', out, re.M)
    if mode == 'transport':
        require(calls == ['0'], 'unexpected text service')
    else:
        require(calls == ['20'], 'expected ten key tests and ten key events')
        require('pad profile hr=00000000' in out, 'failed process profile activation')
        require('pad service=1 sink=1 keyboard=0 focus=1' in out, 'unverified local service')
        require(re.search(r'^pad-active get=00000000 enum=3 ', out, re.M), 'coexistence')
    if mode == 'focus':
        require('pad foreground confirmed external_selection=0' in out and
                'pad start foreground=1 focus=1' in out, 'foreground focus')
    return {'fixed_keys': 10, 'commits': 2, 'readback': True, 'sink_calls': int(calls[0]),
            'thread_layout_restored': True, 'temporary_container_removed': True}


def run(mode):
    print('Running offline ' + mode, flush=True)
    trial = subprocess.run([str(APP), '--' + mode], cwd=DIST, text=True, capture_output=True,
                           timeout=150)
    print(trial.stdout, end='', flush=True)
    require(not trial.stderr and trial.returncode == 0, f'{mode} failed ({trial.returncode})')
    return validate(mode, trial.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--check-only', action='store_true')
    action.add_argument('--focus', action='store_true', help='Wait up to 90 seconds for the trial window')
    args = parser.parse_args()
    files = verify_inputs()
    print(f'Offline kit verified ({files} files) and trial components verified.', flush=True)
    if args.check_only:
        return
    cases = ['focus'] if args.focus else ['transport', 'sink']
    report = DIST / ('Pad-Focus.json' if args.focus else 'Pad-Offline.json')
    result = {'time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'files_verified': files, 'sha256': COMPONENTS, 'passed': False, 'cases': {},
              'system_switch': 'not tested', 'phone_sync': 'not tested'}
    try:
        for mode in cases:
            result['cases'][mode] = run(mode)
        result['passed'] = True
    finally:
        report.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print('Passed. System keyboard switching was not tested.')


if __name__ == '__main__':
    main()
