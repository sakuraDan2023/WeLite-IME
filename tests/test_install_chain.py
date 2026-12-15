"""Static installer checks, including negative tests against in-memory fixtures."""
import io
import unittest

import verify_install_chain as chain


class InstallEvidence(unittest.TestCase):
    def test_refuse_other_sources(self):
        with self.assertRaisesRegex(ValueError, 'unexpected setup hash'):
            chain.package(io.BytesIO(b'not an installer'))

    @unittest.skipUnless(chain.SETUP.is_file(), 'vendor package is not distributed with the repository')
    def test_registration_evidence(self):
        with chain.SETUP.open('rb') as f:
            plugin, images = chain.package(f)
        chain.check_plugin(plugin)
        chain.check_tips(images)
        chain.check_uninstaller(images['uninstall'])
        # Test that a per-process-only value cannot pass the original activation check.
        offset = chain.ReadPE(plugin, 32).pe.get_offset_from_rva(0x5b171a)
        wrong = bytearray(plugin)
        wrong[offset + 4] = 0x10
        with self.assertRaisesRegex(ValueError, '0x5b171a'):
            chain.check_plugin(bytes(wrong))
        # Confirm that replacing the keyboard category also fails.
        original = images['tip64']
        offset = chain.ReadPE(original, 64).pe.get_offset_from_rva(0x21a740)
        wrong = bytearray(original)
        wrong[offset] ^= 1
        with self.assertRaisesRegex(ValueError, chain.CATEGORIES['KEYBOARD']):
            chain.check_tips(dict(images, tip64=bytes(wrong)))


if __name__ == '__main__':
    unittest.main()
