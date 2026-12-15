"""Paths shared by the Windows build and validation tools."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / 'dist'
AUDIT = ROOT / 'audit'
DOCS = ROOT / 'docs'
MANIFESTS = ROOT / 'manifests'
NATIVE = ROOT / 'native'
SCRIPTS = ROOT / 'scripts'
LATEST = ROOT / 'release' / 'latest'

# The pinned audit kit is also distributed standalone. Keep its absolute imports
# working without changing the historical files or the approved package hashes.
if str(AUDIT) not in sys.path:
    sys.path.insert(0, str(AUDIT))
