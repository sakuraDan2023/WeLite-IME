"""Desktop-only status bar and update preferences for the pinned WeLite host."""
import hashlib
import struct
import zlib
import pefile
from functools import lru_cache

HOST = '3.0.3.11/welite_update.exe'
INPUT = '72edd9ab68b466e792402dbd883342c1aeff596e28c87a56e3c41ccb78b62e86'
OUTPUT = '50e579ad8999627be894979d7e69d98f299d2c5f233de6fc7f836a50508e00af'


@lru_cache(maxsize=2)
def icon_alpha(phrases):
    """Render the two menu symbols on the 72 px source grid."""
    if phrases:
        paths = [
            [(19, 13), (53, 13), (58, 15), (61, 20), (61, 45),
             (59, 50), (54, 52), (35, 52), (22, 61), (22, 52),
             (18, 52), (13, 50), (11, 45), (11, 20), (14, 15), (19, 13)],
            [(24, 27), (48, 27)], [(24, 38), (39, 38)],
        ]
    else:
        paths = [
            [(12, 24), (58, 24)], [(47, 13), (58, 24), (47, 35)],
            [(60, 48), (14, 48)], [(25, 37), (14, 48), (25, 59)],
        ]
    scale = 4
    coverage = bytearray((72 * scale)**2)
    for path in paths:
        for (x0, y0), (x1, y1) in zip(path, path[1:]):
            dx, dy = x1 - x0, y1 - y0
            for j in range((min(y0, y1)-3)*scale, (max(y0, y1)+3)*scale):
                for i in range((min(x0, x1)-3)*scale, (max(x0, x1)+3)*scale):
                    x = (i + 0.5) / scale - x0
                    y = (j + 0.5) / scale - y0
                    t = min(1, max(0, (x * dx + y * dy) / (dx*dx + dy*dy)))
                    if (x - t*dx)**2 + (y - t*dy)**2 <= 2.45**2:
                        coverage[j * 72 * scale + i] = 1
    return bytes(
        round(255 * sum(coverage[(j*scale+y)*72*scale+i*scale+x]
                        for y in range(scale) for x in range(scale)) / scale**2)
        for j in range(72) for i in range(72)
    )


def menu_png(phrases, ink, size):
    # Keep the WXZ directory and all resource boundaries intact.
    def chunk(tag, payload=b''):
        return (struct.pack('>I', len(payload)) + tag + payload
                + struct.pack('>I', zlib.crc32(tag + payload)))

    alpha = icon_alpha(phrases)
    pixels = b''.join(b'\0' + b''.join(bytes((ink, ink, ink, a))
                       for a in alpha[y:y+72]) for y in range(0, len(alpha), 72))
    png = (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 72, 72, 8, 6, 0, 0, 0))
           + chunk(b'IDAT', zlib.compress(pixels, 9)))
    return png + chunk(b'wlIT', bytes(size - len(png) - 24)) + chunk(b'IEND')


def customize(data):
    if hashlib.sha256(data).hexdigest() != INPUT:
        raise ValueError('unexpected settings host')
    buf = bytearray(data)

    def transfer(src, dest, kind=0xe9):
        return bytes([kind]) + struct.pack('<i', dest-src-5)

    with pefile.PE(data=data, fast_load=True) as pe:
        def edit(at, before, after):
            old = bytes.fromhex(before)
            offset = pe.get_offset_from_rva(at)
            if data[offset:offset+len(old)] != old or len(after) > len(old):
                raise ValueError(hex(at))
            buf[offset:offset+len(old)] = after.ljust(len(old), b'\x90')

        # The toolbar always starts with its logo. Retain the conditional
        # language, punctuation and full-width controls before the other groups.
        edit(0x701d12, '40f6c708742a', transfer(0x701d12, 0x701e0b))
        # Unrecognized clicks after these four take normal string cleanup.
        edit(0x6ffe9a, '488d1507079300', transfer(0x6ffe9a, 0x70056a))

        # Always follow the status bar's existing hide path, including
        # activation, focus, config change and display-change events.
        edit(0x70214f, '0f857c010000', transfer(0x70214f, 0x7022d1))

        # Keep the original validated tray menu dispatch. Use the existing
        # settings, about and feedback rows for Settings, Phrases and Devices.
        # All three window-size paths use the same height (3 * 40 + 24).
        edit(0x73dbe0, 'b8e0000000', bytes.fromhex('b890000000'))
        edit(0x73dc02, 'bfe0000000', bytes.fromhex('bf90000000'))
        edit(0x73dc10, 'b8b8000000', bytes.fromhex('b890000000'))
        # Use 160 logical pixels for both creation and repositioning. Keep
        # the original monitor DPI scaling path and shared 254.0 constant.
        if struct.unpack('<f', pe.get_data(0x111cf20, 4))[0] != 160.0:
            raise ValueError('menu width')
        edit(0x73f09f, 'f30f5905a1028f00',
             bytes.fromhex('f30f5905') + struct.pack('<i', 0x111cf20 - 0x73f0a7))
        edit(0x73f232, 'bafe000000', bytes.fromhex('baa0000000'))
        # Hide both toolbar controls via the menu's existing SetVisible method.
        edit(0x73eb8e, '80f301', bytes.fromhex('30db'))
        setter = bytes.fromhex('488b0131d2ff9048020000')
        at = 0x73eba9
        # Transfer the native top inset to the first *visible* row, Settings.
        # The existing call at 0x73ebe1 applies {0, 12, 0, 0} in logical units.
        first = bytes.fromhex('488b8eb0080000')
        inset = bytes.fromhex('660f6f05') + struct.pack('<i', 0x1043ee0 - (at + len(setter + first) + 8))
        edit(at, '488d94249000000084db74050f57c0eb08660f6f051e539000'
             'f30f7f842490000000488b010f10020f29842490000000',
             setter + first + inset + bytes.fromhex('f30f7f842490000000488b01'))
        # Replace the obsolete info and help images in both themes.
        archive = pe.get_offset_from_rva(0x153b268)
        if data[archive:archive+8] != b'zxiw1000':
            raise ValueError('menu archive')
        for offset, size, phrases, ink in [
                (43861, 1360, True, 221), (48240, 1536, False, 221),
                (82298, 1420, True, 34), (86761, 1657, False, 34)]:
            start = archive + offset
            original = data[start:start+size]
            if not original.startswith(b'\x89PNG') or original[-8:-4] != b'IEND':
                raise ValueError('menu icon')
            buf[start:start+size] = menu_png(phrases, ink, size)
        # The removed sections have no badges, including in offline mode.
        edit(0x73ec06, '0fb615a31dd200', bytes.fromhex('31d2'))
        edit(0x73ef49, '7505', bytes.fromhex('eb05'))
        edit(0x73ef72, '400fb6d7', bytes.fromhex('31d2'))
        edit(0x73ec9a, 'e891d13900', transfer(0x73ec9a, 0x73ecd8))
        for site, old, title in [(0x1592b3a, '更新至最新版本', '常用语'),
                                 (0x1592a88, '帮助与反馈', '跨设备')]:
            before = old.encode('utf-16le')
            edit(site, before.hex(), title.encode('utf-16le').ljust(len(before), b'\0'))
        # Original Flutter tab_id values are 1 for phrases and 4 for devices.
        # The feedback row reuses the already present tab-opening command.
        edit(0x73ddf3, 'e878c8faff', transfer(0x73ddf3, 0x73de26))
        edit(0x73de9b, '06000000', struct.pack('<I', 1))
        edit(0x73e306, '488d8e0b080000', transfer(0x73e306, 0x73e1e5))
        edit(0x73e24a, '07000000', struct.pack('<I', 4))
        edit(0x73dfad, '488d8e0e080000', transfer(0x73dfad, 0x73dfe4))
        edit(0x73e161, '488d8e0e080000', transfer(0x73e161, 0x73e196))

        # The dedicated update observer stays off even if the default is on.
        # Ignore patch announcements before copying them into the update manager.
        edit(0xa9d3a2, '40b601', bytes.fromhex('40b600'))
        edit(0xa9d45d, '4180b80001000000', transfer(0xa9d45d, 0xa9d489))
        # Keep worker cleanup instead of scheduling a cached installer.
        edit(0xa963ad, '0f84e3010000', transfer(0xa963ad, 0xa96596))
        # Use the existing "need_show_upgrade_window is false" path.
        edit(0xad610f, '754e', b'\x90\x90')
        # NotificationManager::OnFeatureUpdate handles status/config badges,
        # forced reminders, and upgrade/patch-success prompts. Return through
        # its epilogue before requesting any of those notifications.
        edit(0xad82e4, '488b5908488d05195b6d00', transfer(0xad82e4, 0xad8414))
        # The periodic handler can replay both ordinary and forced reminders
        # from a previous build. Leave unrelated timer work in place.
        edit(0x6ee300, 'e81b8e3e00', transfer(0x6ee300, 0x6ee32c))
        # Event 63 is SimpleNotification, distinct from the user-initiated
        # settings dialog. Leave dismissal and the other event types alone.
        edit(0xad85f5, '75f5', bytes.fromhex('ebf5'))
        # Consume queued upgrade and simple-popup events at Flutter dispatch.
        # Both routes already jump to common event cleanup after the call.
        edit(0x8875ce, 'e85deeffff', transfer(0x8875ce, 0x8878a6))
        edit(0x8875db, 'e830ecffff', transfer(0x8875db, 0x8878a6))
        # Debug patch, debug upgrade and voice-summary guide can also open
        # the same window directly. Exit before building any window props.
        edit(0x884297, 'e894210000', transfer(0x884297, 0x884634))
        edit(0x88468e, 'e89d1d0000', transfer(0x88468e, 0x8849cc))
        edit(0x884a31, '0f842a010000', transfer(0x884a31, 0x884b61))
        # Download scheduling was already disabled in the slim preview.
        if pe.get_data(0xa99d14, 5) != transfer(0xa99d14, 0xa9a40b):
            raise ValueError('unexpected downloader path')

        c = pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
        struct.pack_into('<I', buf, c, 0)
        checksum = sum(memoryview(buf).cast('H'))
        while checksum >> 16:
            checksum = (checksum & 65535) + (checksum >> 16)
        struct.pack_into('<I', buf, c, checksum+len(buf))
    with pefile.PE(data=bytes(buf), fast_load=True) as check:
        if not check.verify_checksum():
            raise ValueError('PE checksum')
    if hashlib.sha256(buf).hexdigest() != OUTPUT:
        raise ValueError('review host digest ' + hashlib.sha256(buf).hexdigest())
    return bytes(buf)


def icondata(path):
    """Rebuild the shortcut ICO from the host's group and image resources."""
    with pefile.PE(str(path), fast_load=True) as pe:
        pe.parse_data_directories(directories=[2])

        def content(entry):
            desc = entry.directory.entries[0].data.struct
            return pe.get_data(desc.OffsetToData, desc.Size)

        tables = {
            entry.id: {item.id: content(item) for item in entry.directory.entries}
            for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries if entry.id in (3, 14)
        }
        group = tables[14][102]
        count = int.from_bytes(group[4:6], 'little')
        header, data = bytearray(group[:6]), bytearray()
        for index in range(count):
            offset = 6 + 14 * index
            resource = struct.unpack_from('<H', group, offset+12)[0]
            header += group[offset:offset+12]
            header += struct.pack('<I', 6 + 16 * count + len(data))
            data += tables[3][resource]
        return bytes(header + data)


if __name__ == '__main__':
    from desktop_payload import APP, STAGE
    src = APP / HOST
    if hashlib.sha256(src.read_bytes()).hexdigest() != INPUT:
        raise ValueError('icon source')
    (STAGE / 'WeLite.ico').write_bytes(icondata(src))
    (STAGE / 'WeLiteProfile.rc').write_text('102 ICON "WeLite.ico"\n', encoding='ascii')
