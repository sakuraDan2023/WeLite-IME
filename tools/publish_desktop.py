"""Verify the standalone installer, then publish only that MSI and its digest."""
import json
import os
from pathlib import Path
import shutil
import tempfile

from build_desktop import MSI
from desktop_payload import digest
from project_paths import DIST, LATEST
from verify_desktop import validate


def publish():
    validate()
    report = json.loads((DIST / 'Desktop-Verified.json').read_text('utf-8'))
    if report['package'] != MSI.name or report['sha256'] != digest(MSI):
        raise ValueError('package changed since validation')
    LATEST.mkdir(parents=True, exist_ok=True)
    if LATEST.resolve() != LATEST or any(p.name != MSI.name for p in LATEST.glob('*.msi')):
        raise ValueError('review existing release folder before publishing')
    with tempfile.TemporaryDirectory(dir=LATEST) as work:
        candidate = Path(work) / MSI.name
        shutil.copyfile(MSI, candidate)
        checksum = digest(candidate)
        if checksum != report['sha256']:
            raise ValueError('release copy failed verification')
        output = Path(work) / 'SHA256SUMS.txt'
        output.write_text(f'{checksum}  {MSI.name}\n', encoding='ascii')
        os.replace(candidate, LATEST / MSI.name)
        os.replace(output, LATEST / output.name)
    print('Published', LATEST / MSI.name)


if __name__ == '__main__':
    publish()
