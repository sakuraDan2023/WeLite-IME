"""Offline acceptance checks, or an explicitly requested temporary phone trial."""
import argparse
import json
import re
import subprocess
import zipfile

from verify_side import DIST, SOURCE, check_kit, require, verify
from verify_typing import check_files, check_dictionary_paths

APP = DIST / 'WeLiteValidation.exe'
HASH = '8a978ca535a9aadccf02bbd18b380999c16123100f81fd4979ddc9e4741a7d64'
CLASSES = {
    'Pair32.exe': '997bca8d8ef3f38690cb650d7803ab1b243d8cda6a9fd31e5d6329ab42fd1d6d',
    'Pair64.exe': '7a2fc25a1b9716c9f81c951c92f2b33776ebdb4f86a5320116dc2af1d6834297',
    'slim-source/3.0.3.11/wetype_tip_x64.dll': 'f41dab0ecc53ab3484978c6aed918acd87544b406ed2c9f5f75431f79ca97798',
    'slim-source/3.0.3.11/wetype_tip_x86.dll': '9db5cdb4422674cbf43acfbc1359dc1c5981c8904c42906405994ee8d3786857',
}


def verify_inputs():
    verify(APP, HASH)
    count = check_files()
    for name, digest in CLASSES.items():
        verify(DIST/name, digest)
    with zipfile.ZipFile(SOURCE) as archive:
        files = check_kit('side2-local-trial-config', archive, files_only=True)
    require(files == count == 649, 'unexpected file count')
    return files


def test(option, profiles):
    run = subprocess.run([str(APP), option], cwd=DIST, capture_output=True,
                         text=True, timeout=160)
    require(run.returncode == 0 and not run.stderr, option)
    require(run.stdout.count('Disposable profile removed') == profiles, 'profile cleanup')
    return run.stdout


def offline():
    com = test('--pairs', 1)
    profiles = re.findall(r'^profiles registered=(\d+) enabled=(\d+)$', com, re.M)
    require(len(profiles) == 2 and profiles[0] == profiles[1] and
            int(profiles[0][0]) == 1, 'host profiles')
    pairs = ['pair32', 'pair32-reverse', 'pair64', 'pair64-reverse']
    for name in pairs:
        require(f'com {name} 00000000' in com, name)
    transfer = test('--transfer', 2)
    require(re.findall(r'transfer fixture-(\w+) phase=3000 status=00000000', transfer)
            == ['a', 'b', 'back', 'merge', 'restart', 'restart'], 'fixture phases')
    expected = {
        'a': ['10 0 0', '15 1 0', '16 1 0', '18 1 0'],
        'b': ['10 0 0', '12 1 0', '13 1 0', '15 1 0', '16 1 1', '18 1 0'],
        'back': ['10 0 0', '12 1 0', '13 1 1'],
        'merge': ['10 1 0', '12 1 0', '13 1 1', '12 1 0', '17 1 1'],
        'restart': ['10 1 1', '10 1 1']
    }
    for name, rows in expected.items():
        require(re.findall(rf'^metrics fixture-{name} (.+)$', transfer, re.M) == rows, name)
    sizes = [int(x) for x in re.findall(r'temporary handoff bytes=(\d+)', transfer)]
    require(len(sizes) == 2 and all(sizes), 'empty exports')
    dry = test('--sample-dry', 1)
    require('test words action=1 result=0' in dry, 'offline word learning')
    require(re.findall(r'^sample (\d+ \d+ \d+)$', dry, re.M) ==
            ['60 0 0', '60 1 0', '60 2 0', '60 3 0',
             '61 0 1', '61 1 1', '61 2 1', '63 1 1'], 'fixed word baselines')
    require('test words action=2 result=0' in dry and 'test words action=3 result=219' in dry,
            'expanded lookup and rejection of incorrect first candidate')
    require('page 76 3 1 1' in dry and not re.search(r'^page (72|79) ', dry, re.M),
            'offline samples must remain separate')
    for i in range(3):
        require(f'page 78 {i} 96 0' in dry, 'expanded candidate count')
    return dict(com_classes=pairs, host_profiles_unchanged=True, export_sizes=sizes,
                dictionary_merge_and_restart=True, native_local_learning=True,
                windows_switch='not tested', phone_sync='not tested in offline checks')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    controls = ('lookup', 'learn-pc-sample', 'pages', 'commit-phone-sample', 'end-phone')
    for option in ('check-only', 'phone', *controls):
        mode.add_argument('--'+option, action='store_const', const='--'+option, dest='action')
    action = parser.parse_args().action
    if action in ['--'+option for option in controls]:
        verify(APP, HASH)
        return subprocess.call([str(APP), action], cwd=DIST)
    count = verify_inputs()
    print(f'Verified {count} files in each trial', flush=True)
    if action == '--check-only':
        return 0
    if action == '--phone':
        print('Only pair manually. Unlink the temporary PC before ending the session.', flush=True)
        return subprocess.call([str(APP), action], cwd=DIST)
    checks = check_dictionary_paths('side2-local-trial-config')
    print('Compared', sum(checks.values()), 'dictionary references', flush=True)
    results = offline()
    results['config_dictionary_checks'] = checks
    results['files_per_kit'] = count
    report = json.dumps(results, indent=2) + '\n'
    (DIST/'Acceptance-Results.json').write_text(report, encoding='utf-8')
    print(report)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
