"""WeLite 3.0.318 menu changes over the verified 3.0.316 desktop modules.

Only edit the pinned installation payload on disk. Keep the two TIPs' normal
key processing, page switching, inline candidates and the server's ordinary
cloud search. The equal-pattern timer and dedicated AI command are separate.
"""
import hashlib
import struct

import pefile
from desktop_settings import HOST, OUTPUT
from typing_features import SERVER, RENDERER, RESULT as TYPING

TIP64 = 'WeliteCore_3.0.3.11/x64/welite_tip_core.dll'
TIP32 = 'WeliteCore_3.0.3.11/x86/welite_tip_core.dll'
BASE = {
    HOST: OUTPUT, **TYPING,
    TIP64: '31c479641429424a2d61f19146b4fd93d054fea31d227fdf1f322cf2098bc702',
    TIP32: 'e76a21fa06d7577bd801c09c2ff17f155efe99e791d0320cd86569047e64987c',
}
RESULT = {
    HOST: '6f75e345b26313227be6e7707fb2034c32160d941c85f366f9edd5cafc5b6c88',
    SERVER: '6df1684eb34a800dd88b7e1cc4db29af85fd0ab35eb49666f36544b30af6e074',
    RENDERER: 'b4b4e512ec75234ae43764e4beffef7e14fee117b6c0aafcba51c10658d3a8d2',
    TIP64: '804f853c95ef25d01befee5c11cd7cb03d3cc940ed571c478b912b665a8f3475',
    TIP32: 'aa556deb095a5817c3f8494999617c382d241cbda042d60f058c65fab7e061d5',
}
# Native IDs, independent of the displayed shortcuts 1..4.
ITEMS = (0, 2, 5, 8)  # calculator, phrases, symbols, settings
ORDER = 0x555900
ORDER_ENDS = {0xd33c0: '488d05', 0xd3564: '488d05', 0x10e011: '488d35',
              0x110369: '4c8d25', 0x1144d7: '4c8d15'}


def jump(at, dest):
    return b'\xe9' + struct.pack('<i', dest-at-5)


def changes(name):
    """Yield RVA, preimage and replacement. No insertions or code caves."""
    if name in (TIP64, TIP32):
        # Both TSF key handlers test ASCII '=' *after* normal key processing.
        # Take the non-trigger arm (cancel the timer) even after a text run.
        # If a delayed notification exists, release the acquired COM reference
        # on the original cleanup path before looking up any preceding text.
        if name == TIP64:
            branches = [(0xd115f, '0f855e010000', 0xd12c3),
                        (0xd3dc3, '0f853d010000', 0xd3f06),
                        (0x10f1c8, '0f842a030000', 0x10f4f8)]
            gate, hotkey, action = 0x13d316, 0x392e88, 0xd541c
            gate_old, action_old = '751d', '747f'
        else:
            branches = [(0xb6d53, '0f85c0000000', 0xb6e19),
                        (0xb9355, '0f8557ffffff', 0xb92b2),
                        (0xecc08, '0f843a020000', 0xece48)]
            gate, hotkey, action = 0x10f5de, 0x3207f0, 0xba9b4
            gate_old, action_old = '7517', '7472'
        for at, before, dest in branches:
            yield at, bytes.fromhex(before), jump(at, dest)
        # TipAiSearchHandler availability and the preserved Ctrl+Alt+I key.
        # A zero feature mask keeps this one registration disabled. Leave
        # language, full-width and punctuation registrations untouched.
        yield gate, bytes.fromhex(gate_old), bytes.fromhex('eb'+gate_old[2:])
        yield hotkey, struct.pack('<Q', 0x10000), bytes(8)
        yield action, bytes.fromhex(action_old), bytes.fromhex('eb'+action_old[2:])
    elif name == HOST:
        # SHOW_UTIL_WINDOW (AI), SHOW_CLIPBORAD_WINDOW and SHOW_TRANSLATE_WINDOW
        # use separate cases. Keep settings (1) and hot words (4) unchanged.
        for mode, dest in [(3, 0x885bc0), (5, 0x885aa4), (6, 0x885b13)]:
            yield 0x885c10 + 4*(mode-1), struct.pack('<I', dest), struct.pack('<I', 0x885bda)
        # The second dispatcher also has a direct util creation case (#24).
        yield 0x887932, b'\x01', b'\x0c'
    elif name == SERVER:
        # Dedicated WximeImpl::AiSearch, before it queues the LLM work item.
        # The function returns void. Its original epilogue checks the cookie.
        yield 0x1aa99c, bytes.fromhex('488b89d0050000'), jump(0x1aa99c, 0x1aaa15)
    elif name == RENDERER:
        # Older applications can keep a 3.0.316 TIP mapped across upgrades.
        # Clear only CandidateMode::EqualPattern (12) in the native controller.
        # Rejected modes already hide the old view and release both references.
        yield 0xd7b12, bytes.fromhex('b803590000'), bytes.fromhex('b803490000')
        # Even a pending click for the retired mode must destroy the copied
        # candidate without launching a utility or changing the active panel.
        yield 0xd50a6, bytes.fromhex('8b8de4100000'), jump(0xd50a6, 0xd6657)
        # The native V panel and the candidate grid share an ordered ID list.
        # Each loop uses its own end pointer. Do not edit the adjacent string.
        yield ORDER, struct.pack('<4I', 0, 1, 2, 3), struct.pack('<4I', *ITEMS)
        for at, prefix in ORDER_ENDS.items():
            def end(n):
                return bytes.fromhex(prefix) + struct.pack('<i', ORDER + 4*n - (at+7))
            yield at, end(9), end(len(ITEMS))
        # Digit limit, last index for arrow navigation, two rows, four cells.
        yield 0x10c1be, bytes.fromhex('33c9388b660300000f95c183c108'), bytes.fromhex('b904000000')
        yield 0x10dfc6, bytes.fromhex('4584db410f95c64183c607'), bytes.fromhex('41be03000000')
        yield 0x11030c, bytes.fromhex('8bde4138b6660300000f95c383c304'), bytes.fromhex('bb02000000')
        yield 0x110562, bytes.fromhex('8bc64138b6660300000f95c083c008'), bytes.fromhex('b804000000')
        # All three paths already bound the ID to 0..8. Reject stale actions
        # before mutating state, and reset a hidden selection to calculator.
        mask = struct.pack('<I', sum(1 << item for item in ITEMS))
        yield 0x10c427, bytes.fromhex('4183f904750c488b0380b86603000000742f'), (
            b'\xb8' + mask + bytes.fromhex('0fa3f87337'))  # bt eax,edi; jnc 10c468
        yield 0x111ba0, bytes.fromhex('83f804750d4180be66030000007503'), (
            b'\xb9' + mask + bytes.fromhex('0fa3c17208'))  # bt ecx,eax; jc 111bb2
        yield 0x113dbf, bytes.fromhex('83fb04751680b966030000000f8490060000'), (
            b'\xb8' + mask + bytes.fromhex('0fa3d87211') + jump(0x113dc9, 0x114461))
    else:
        raise ValueError('unknown menu module')


def customize(name, data):
    if name not in BASE or hashlib.sha256(data).hexdigest() != BASE[name]:
        raise ValueError('unexpected menu module')
    buf = bytearray(data)
    with pefile.PE(data=data, fast_load=True) as image:
        if image.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size:
            raise ValueError('unexpected signed input')
        for at, expected, replacement in changes(name):
            pos = image.get_offset_from_rva(at)
            if buf[pos:pos+len(expected)] != expected or len(replacement) > len(expected):
                raise ValueError(f'wrong menu site {name} {at:#x}')
            buf[pos:pos+len(expected)] = replacement.ljust(len(expected), b'\x90')
        offset = image.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    with pefile.PE(data=bytes(buf), fast_load=True) as image:
        struct.pack_into('<I', buf, offset, image.generate_checksum())
    output = bytes(buf)
    if hashlib.sha256(output).hexdigest() != RESULT[name]:
        raise ValueError('unexpected menu result')
    return output
