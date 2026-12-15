"""Reduce only Flutter's settings UI in the 3.0.3.11 desktop payload.

Offsets are ELF file offsets, never process addresses. The pinned app.so is the
original AOT snapshot. Dart arrays have a separate logical (Smi) length. Keep
the original allocation sizes and all original item IDs for the retained rows.
"""
import hashlib
import struct

MODULE = '3.0.3.11/flutter_datas/business_data/app.so'
BASE = 'b814c4aa2f79a6db0254074404fddf5f5797624d2afd801d20fbe8bbc3f96bd8'
RESULT = '997481b1b8dd5da598b060b1b4a8b28a06a8140f1e3dc38c7413eb4082a7b563'


def trim(data):
    if hashlib.sha256(data).hexdigest() != BASE:
        raise ValueError('unexpected settings module')
    buf = bytearray(data)

    def jump(start, target):
        if not (0x8c4000 < start < target < 0xb68000 and target-start < 0x400):
            raise ValueError('outside settings builder')
        buf[start:start+5] = b'\xe9' + struct.pack('<i', target-start-5)

    def num(at, value):
        buf[at] = value

    # Sidebar. Keep leading spacer, input, phrasebook, appearance, shortcuts, sync.
    struct.pack_into('<I',buf,0xa0b3b9,0xe3c7)
    for i in range(4):
        num(0xa0b5a7+i*8,0xe0-i*8)
    num(0xa0b5f3,12)
    jump(0xa0b5f7,0xa0b8e2)
    # Devices. Dictionary and phrases.
    num(0xb5f441,0xb0)
    num(0xb5f44d,0xa8)
    num(0xb5f479,4)
    jump(0xb5f47d,0xb5f6e2)
    # Keep phrase title and editor, omit clipboard selector and pager.
    jump(0x9ffe89,0xa00048)
    buf[0xa000a3:0xa000a7]=bytes.fromhex('488945c0')
    jump(0xa000a7,0xa00140)
    # Empty device list should not show a download ad.
    jump(0xa01a3e,0xa01b2b)
    # Shortcut groups
    num(0xb676f0,8)
    jump(0xb676f4,0xb6779e)
    # Spelling stays. Drop the recommendations row and its nested settings.
    num(0xb56f62,2)
    jump(0xb56fbc,0xb57000)
    # Let the optional slider images load independently. Awaiting both
    # before getInputSettings blocks the entire form in the offline test.
    jump(0x8d017d,0x8d018e)
    # Omit upgrade badges and the removed sections' state initializers.
    jump(0x8d4d35,0x8d4d71)
    jump(0x8c4b1a,0x8c4ce1)

    if len(buf) != len(data) or hashlib.sha256(buf).hexdigest() != RESULT:
        raise ValueError('settings output mismatch')
    return bytes(buf)
