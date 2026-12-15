"""Regression checks for the native desktop menu and update paths."""
import hashlib
import struct
import unittest
import zlib

import pefile
from desktop_payload import APP, STAGE, VERSION, audit, check_sync_dispatch, source_modules
from desktop_settings import HOST, OUTPUT, customize, icondata


@unittest.skipUnless((APP / HOST).is_file(), 'requires the locally staged desktop payload')
class DesktopSettings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = (APP / HOST).read_bytes()
        cls.host = customize(cls.base)
        cls.image = pefile.PE(data=cls.host, fast_load=True)
        cls.addClassCleanup(cls.image.close)

    def test_pinned_host(self):
        self.assertEqual(len(self.host), len(self.base))
        self.assertEqual(hashlib.sha256(self.host).hexdigest(), OUTPUT)
        self.assertEqual((STAGE / 'Trimmed' / 'welite_update.exe').read_bytes(), self.host)
        self.assertTrue(self.image.verify_checksum())
        with self.assertRaises(ValueError):
            customize(self.host)

    def test_menu_and_updates(self):
        for start, destination in [
            (0x70214f, 0x7022d1), (0x73ddf3, 0x73de26), (0x73e306, 0x73e1e5),
            (0xa9d45d, 0xa9d489), (0xa963ad, 0xa96596), (0xa99d14, 0xa9a40b),
        ]:
            with self.subTest(start=hex(start)):
                op, relative = struct.unpack('<Bi', self.image.get_data(start, 5))
                self.assertEqual(op, 0xe9)
                self.assertEqual(start + 5 + relative, destination)
        self.assertEqual(self.image.get_data(0xa9d3a2, 3), b'\x40\xb6\x00')
        self.assertEqual(self.image.get_data(0xad610f, 2), b'\x90\x90')
        for address, tab in [(0x73de9b, 1), (0x73e24a, 4)]:
            self.assertEqual(self.image.get_dword_at_rva(address), tab)
        for address, label in [(0x1592b3a, '常用语'), (0x1592a88, '跨设备')]:
            expected = (label + '\0').encode('utf-16le')
            self.assertEqual(self.image.get_data(address, len(expected)), expected)

    def test_shortcut_icon(self):
        data = icondata(APP / HOST)
        self.assertEqual((STAGE / 'WeLite.ico').read_bytes(), data)
        reserved, kind, count = struct.unpack_from('<HHH', data)
        self.assertEqual((reserved, kind), (0, 1))
        self.assertGreater(count, 0)
        end = 6 + 16 * count
        for index in range(count):
            size, offset = struct.unpack_from('<II', data, 6 + 16 * index + 8)
            self.assertEqual(offset, end)
            self.assertGreater(size, 0)
            end += size
        self.assertEqual(end, len(data))

    def test_native_menu_layout(self):
        scale_op, offset = struct.unpack('<4si', self.image.get_data(0x73f09f, 8))
        self.assertEqual(scale_op, b'\xf3\x0f\x59\x05')
        self.assertEqual(struct.unpack('<f', self.image.get_data(0x73f0a7 + offset, 4))[0], 160)
        self.assertEqual(self.image.get_dword_at_rva(0x73f233), 160)
        for rva in (0x73dbe1, 0x73dc03, 0x73dc11):
            self.assertEqual(self.image.get_dword_at_rva(rva), 144)
        self.assertEqual(self.image.get_dword_at_rva(0x73ebb7), 0x8b0)
        rel = struct.unpack('<i', self.image.get_data(0x73ebbf, 4))[0]
        self.assertEqual(struct.unpack('<4i', self.image.get_data(0x73ebc3 + rel, 16)),
                         (0, 12, 0, 0))

    def test_dictionary_dispatch(self):
        with source_modules():
            pinned = audit.Image('L')
        lib = bytearray((APP / VERSION / 'libwxhld.dll').read_bytes())
        check_sync_dispatch(pinned, lib)
        for rva in (0x1f7a38, 0x282d6a, 0x282824, 0x282855, 0x282889, 0x4bfc6e):
            with self.subTest(rva=hex(rva)):
                offset = pinned.off(rva)
                lib[offset] ^= 1
                with self.assertRaisesRegex(ValueError, 'sync (guard|dispatch)'):
                    check_sync_dispatch(pinned, lib)
                lib[offset] ^= 1

    def test_notification_routes_and_cleanup(self):
        # All patched paths terminate at an existing epilogue, event cleanup,
        # or the next unrelated timer operation. Guards on the clean base
        # also catch accidental jumps into the middle of an instruction.
        from iced_x86 import Decoder, Mnemonic
        with source_modules():
            pinned = audit.Image('U')
        branches = [
            (0xad82e4, 0xad8414), (0x6ee300, 0x6ee32c), (0xad85f5, 0xad85ec),
            (0x8875ce, 0x8878a6), (0x8875db, 0x8878a6),
            (0x884297, 0x884634), (0x88468e, 0x8849cc), (0x884a31, 0x884b61),
        ]
        for rva, target in branches:
            with self.subTest(rva=hex(rva)):
                ins = Decoder(64, self.image.get_data(rva, 15), ip=rva).decode()
                self.assertEqual(ins.mnemonic, Mnemonic.JMP)
                self.assertEqual(ins.near_branch_target, target)
                self.assertIn(target, {i.ip for i in pinned.decode(pinned.scope(rva))})
                p = pinned.off(target)
                self.assertEqual(self.image.get_data(target, 5), pinned.b[p:p+5])
        for start, end in [(0xad4280, 0xad43e5), (0x6ee32c, 0x6ee360),
                           (0x8875e5, 0x887602), (0x6ec83d, 0x6ec846)]:
            p = pinned.off(start)
            self.assertEqual(self.image.get_data(start, end-start), pinned.b[p:p+end-start])

    def test_native_menu_icons(self):
        coverage = []
        for offset, size, ink in [(43861, 1360, 221), (48240, 1536, 221),
                                  (82298, 1420, 34), (86761, 1657, 34)]:
            data = self.image.get_data(0x153b268 + offset, size)
            self.assertEqual(data[:8], b'\x89PNG\r\n\x1a\n')
            cursor = 8
            chunks = {}
            while cursor < len(data):
                length, kind = struct.unpack_from('>I4s', data, cursor)
                end = cursor + length + 8
                self.assertEqual(zlib.crc32(data[cursor+4:end]),
                                 struct.unpack_from('>I', data, end)[0])
                chunks[kind] = data[cursor+8:end]
                cursor = end + 4
            self.assertEqual(cursor, size)
            self.assertEqual(chunks[b'IEND'], b'')
            pixels = zlib.decompress(chunks[b'IDAT'])
            self.assertEqual(len(pixels), 72 * 289)
            self.assertEqual(pixels[1:4], bytes([ink]*3))
            coverage.append(b''.join(pixels[i+4:i+289:4] for i in range(0, len(pixels), 289)))
        self.assertNotEqual(coverage[0], coverage[1])
        self.assertEqual(coverage[:2], coverage[2:])


if __name__ == '__main__':
    unittest.main()
