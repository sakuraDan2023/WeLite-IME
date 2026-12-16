"""Offline regression checks for the Windows 3.0.3.11 settings build."""
import hashlib
import json
import struct
import unittest
from urllib.parse import unquote

from desktop_payload import APP, STAGE
from settings_ui import MODULE, RESULT, trim


@unittest.skipUnless((APP / MODULE).is_file(), 'requires the locally staged settings module')
class SettingsUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = (APP / MODULE).read_bytes()
        cls.ui = trim(cls.base)

    def test_digest_and_size(self):
        self.assertEqual(len(self.ui), len(self.base))
        self.assertEqual(hashlib.sha256(self.ui).hexdigest(), RESULT)
        self.assertEqual((STAGE / 'Trimmed' / 'app.so').read_bytes(), self.ui)
        with self.assertRaises(ValueError):
            trim(self.ui)

    def test_control_flow(self):
        for start, target in [
            (0x8c4b1a, 0x8c4ce1), (0x8d017d, 0x8d018e), (0x8d4d35, 0x8d4d71),
            (0x9ffe89, 0xa00048), (0xa000a7, 0xa00140), (0xa01a3e, 0xa01b2b),
            (0xa0b5f7, 0xa0b8e2),
            (0xb5f47d, 0xb5f6e2), (0xb676f4, 0xb6779e),
        ]:
            self.assertEqual(self.ui[start], 0xe9)
            self.assertEqual(start+5+struct.unpack_from('<i', self.ui, start+1)[0], target)
            self.assertEqual(self.ui[target:target+5], self.base[target:target+5])

    def test_five_pages_and_two_sync_rows(self):
        # The leading spacer has no route. The remaining entries hold their
        # original map objects with IDs for input, phrases, theme, keys, sync.
        self.assertEqual(self.ui[0xa0b5f3] // 2, 6)
        self.assertEqual(self.ui[0xa0b593], 0xf8)
        self.assertEqual(list(self.ui[0xa0b59f:0xa0b5d3:8]),
                         [0xf0, 0xe0, 0xd8, 0xd0, 0xc8, 0xc8, 0xc0])
        self.assertEqual(self.ui[0xb5f479] // 2, 2)
        self.assertEqual((self.ui[0xb5f441], self.ui[0xb5f44d]), (0xb0, 0xa8))
        self.assertEqual(self.ui[0xb56f62] // 2, 2)
        self.assertEqual(self.ui[0xb56dc4:0xb57040], self.base[0xb56dc4:0xb57040])
        self.assertEqual(self.ui[0xb676f0] // 2, 4)

    def test_data_loading_unchanged(self):
        # Keep the optional asset loader, input readiness and both config
        # calls. Do not ship the experimental forced-visible control.
        for start, end in [(0x8c4904, 0x8c4b1a), (0x8cde9c, 0x8d0044),
                           (0x8d01a4, 0x8d2058), (0xb55aa8, 0xb56dc4),
                           (0xb5f240, 0xb5f430)]:
            self.assertEqual(self.base[start:end], self.ui[start:end])

    def test_flutter_assets_and_key_labels(self):
        assets = (APP / MODULE).parent / 'flutter_assets'
        manifest = json.loads((assets / 'AssetManifest.json').read_text('utf-8'))
        variants = {entry for group in manifest.values() for entry in group}
        # Flutter encodes e.g. brackets and non-ASCII key names in filenames.
        actual = {unquote(p.relative_to(assets).as_posix()): p
                  for p in assets.rglob('*') if p.is_file()}
        self.assertEqual(len(variants), 579)
        self.assertEqual(variants - actual.keys(), set())
        settings = {n for n in variants if n.startswith('assets/modules/setting/')}
        self.assertEqual(len(settings), 205)
        for name in ('icon_tips_shift_windows', 'icon_tips_ctrl_windows',
                     'icon_setup_sidebar_keyboard', 'icon_setup_sidebar_keys'):
            rel = 'assets/modules/setting/icons/' + name + '.svg'
            self.assertIn(rel, settings)
            self.assertIn(b'<svg', actual[rel].read_bytes())
        for kind in ('emoji', 'kaomoji'):
            for state in ('choose', 'close'):
                for theme in ('', '_dark'):
                    rel = f'assets/modules/setting/images/icon_candidate_{kind}_{state}{theme}.png'
                    self.assertIn(rel, settings)
                    self.assertEqual(actual[rel].read_bytes()[:8], b'\x89PNG\r\n\x1a\n')


if __name__ == '__main__':
    unittest.main()
