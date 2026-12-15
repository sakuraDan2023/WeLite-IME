"""Checks that also run on a source-only checkout."""
import hashlib
import json
import re
import unittest

from package_review import NAMES, SETUP, approved, source
from project_paths import DOCS, MANIFESTS, ROOT, SCRIPTS


class RepositoryTests(unittest.TestCase):
    def test_pinned_source_files(self):
        checked = set()
        for mode in NAMES:
            for name, digest in approved(mode).items():
                if name == SETUP or name.startswith('payload/'):
                    continue
                path = source(name)
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, name)
                checked.add(path)
        rules = json.loads((MANIFESTS / 'slim-approved.json').read_text('utf-8'))
        for path in (DOCS / 'SLIM.md', SCRIPTS / 'New-PreviewSandbox.ps1',
                     SCRIPTS / 'Install-Preview.ps1'):
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), rules[path.name])
            checked.add(path)
        self.assertEqual(len(checked), 25)

    def test_front_page_links(self):
        readme = (ROOT / 'README.md').read_text('utf-8')
        for link in re.findall(r'\]\(([^)]+)\)', readme):
            if link.startswith(('https://', '#')):
                continue
            path = (ROOT / link.split('#')[0]).resolve()
            self.assertTrue(path.is_relative_to(ROOT) and path.exists(), link)
