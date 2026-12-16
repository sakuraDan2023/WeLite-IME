"""Restore typing features in the desktop edition using the frozen preview ledger."""
import csv
import hashlib
import io
import struct
import zipfile

import pefile

from side_build import SRC, VERSION
from slim_build import OPTIONS, need

SERVER = VERSION + '/welite_server.exe'
RENDERER = VERSION + '/welite_renderer.exe'
BASE = {
    SERVER: '8a7527b9c7ac98f5b35ee30665624c1d9be666e015cf78e17144b7ebecbaa687',
    RENDERER: '038b49cadce91988775da1ff553490cb50df5bf9c5ecf9fa27c12f2e1b7cce2a',
}
RESULT = {
    SERVER: '4905dfe9f63da68fd2cb86c3612a08633249cdbf21419277077f5a2c18c30b22',
    RENDERER: 'cea8a7d138fb033c8e9cb4e1b973734ee89a27a156266fba6669ec2cc85f25d4',
}
LEDGER = '32dcfe9daf58d27c6858fe2bb50aa4ca8e47547de08e807c952262476c7539c3'
# Each original preference has a reader and two writers. Restore all three.
SITES = {
    SERVER: ('S', {0xD0970} | {rva for _, *sites in OPTIONS for rva in sites}),
    RENDERER: ('R', {0x12717A}),
}


def restore(name, data):
    """Retain the vendor's preference values. Never enable cloud access by force."""
    need(name in BASE and hashlib.sha256(data).hexdigest() == BASE[name],
         'unexpected typing module')
    with zipfile.ZipFile(SRC) as archive:
        ledger = archive.read('Changes.csv')
    need(hashlib.sha256(ledger).hexdigest() == LEDGER, 'unexpected preview ledger')
    module, allowed = SITES[name]
    seen = set()
    buf = bytearray(data)
    with pefile.PE(data=data, fast_load=True) as image:
        for row in csv.DictReader(io.StringIO(ledger.decode('utf-8-sig'))):
            rva = int(row['RVA'], 16)
            if row['Module'] != module or rva not in allowed:
                continue
            start = image.get_offset_from_rva(rva)
            stock, prior = bytes.fromhex(row['Before']), bytes.fromhex(row['After'])
            span = slice(start, start + len(stock))
            need(rva not in seen and len(stock) == len(prior) and buf[span] == prior,
                 f'unexpected typing site {rva:#x}')
            buf[span] = stock
            seen.add(rva)
        need(seen == allowed, 'incomplete typing features')
    with pefile.PE(data=bytes(buf), fast_load=True) as image:
        offset = image.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
        struct.pack_into('<I', buf, offset, image.generate_checksum())
    need(hashlib.sha256(buf).hexdigest() == RESULT[name], 'unexpected typing result')
    return bytes(buf)
