"""The fixtures contain only fabricated strings."""
import tempfile,unittest,zipfile,hashlib
from pathlib import Path
from package_review import verify_zip,approved,NAMES

class PrivacyCheck(unittest.TestCase):
    def test_lists(self):
        for mode in NAMES:
            rules=approved(mode)
            self.assertTrue(all(len(h)==64 for h in rules.values()))
            self.assertTrue(all(not x.lower().endswith(('.db','.pb','.log','.mmkv','.dmp')) for x in rules))
        self.assertFalse(any(n.endswith(('.dll','.exe')) for n in NAMES['audit']))

    def test_unexpected_content(self):
        rules={'readme.md':hashlib.sha256(b'public').hexdigest()}
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'sample.zip'
            for added,changed in [(False,False),(True,False),(False,True)]:
                with zipfile.ZipFile(path,'w') as z:
                    z.writestr('readme.md', b'fake-login-state' if changed else b'public')
                    if added:z.writestr('settings/WeTypeSharedData.pb',b'synthetic-test-only')
                if added or changed:
                    with self.assertRaises(ValueError): verify_zip(path,rules)
                else:verify_zip(path,rules)

if __name__=='__main__':unittest.main()
