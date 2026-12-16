"""Verify the typing features against the vendor code and the pinned preview."""
import csv
import hashlib
import io
import unittest
import zipfile

import pefile
from desktop_payload import APP, STAGE
from side_build import SRC
from slim_build import FILES, SOURCE
import typing_features as typing


class TypingFeatures(unittest.TestCase):
    def test_bad_input_rejected(self):
        for name in (typing.SERVER, typing.RENDERER, 'other.exe'):
            with self.assertRaisesRegex(ValueError, 'unexpected typing module'):
                typing.restore(name, b'unreviewed')

    @unittest.skipUnless(SRC.is_file() and SOURCE.is_dir() and APP.is_dir(),
                         'requires the reviewed preview, vendor files and desktop stage')
    def test_only_typing_sites_restored(self):
        with zipfile.ZipFile(SRC) as archive:
            rows = list(csv.DictReader(io.StringIO(archive.read('Changes.csv').decode('utf-8-sig'))))
        for name, module, count in [(typing.SERVER, 'S', 16), (typing.RENDERER, 'R', 1)]:
            prior = (APP / name).read_bytes()
            final = typing.restore(name, prior)
            self.assertEqual((STAGE / 'Trimmed' / name.split('/')[-1]).read_bytes(), final)
            self.assertEqual(hashlib.sha256(final).hexdigest(), typing.RESULT[name])
            stock = (SOURCE / FILES[module]).read_bytes()
            expected = bytearray(prior)
            restored = 0
            with pefile.PE(data=final, fast_load=True) as image:
                self.assertTrue(image.verify_checksum())
                self.assertEqual(image.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size, 0)
                offset = image.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
                expected[offset:offset+4] = final[offset:offset+4]
                for row in rows:
                    if row['Module'] != module:
                        continue
                    start = image.get_offset_from_rva(int(row['RVA'], 16))
                    span = slice(start, start + len(bytes.fromhex(row['Before'])))
                    label = row['Change']
                    if label.startswith(('候选表情选项', '候选推荐选项', '云纠错选项',
                                         '按输入云搜索选项', '云联想选项',
                                         '推荐表情资源下载', '向微信投递推荐表情')):
                        self.assertEqual(prior[span], bytes.fromhex(row['After']))
                        self.assertNotEqual(prior[span], stock[span])
                        expected[span] = stock[span]
                        restored += 1
                    else:
                        self.assertEqual(final[span], prior[span], label)
            self.assertEqual(restored, count)
            self.assertEqual(final, bytes(expected))
