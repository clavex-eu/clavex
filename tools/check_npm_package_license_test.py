import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from check_npm_package_license import inspect


class LicensePackageTests(unittest.TestCase):
    def package(self, root, spdx='Apache-2.0', text=b'approved text'):
        path = Path(root) / 'component.tgz'
        entries = {'package/package.json': json.dumps({'name': '@clavex/react', 'version': '1.1.0', 'license': spdx}).encode()}
        if text is not None:
            entries['package/LICENSE'] = text
        with tarfile.open(path, 'w:gz') as archive:
            for name, body in entries.items():
                info = tarfile.TarInfo(name)
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
        return path

    def test_exact_approved_text(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(inspect(self.package(root), 'Apache-2.0', b'approved text')['status'], 'PASS')

    def test_missing_workspace_license(self):
        with tempfile.TemporaryDirectory() as root, self.assertRaisesRegex(ValueError, 'missing'):
            inspect(self.package(root, text=None), 'Apache-2.0', b'approved text')

    def test_wrong_terms_are_not_rewritten(self):
        with tempfile.TemporaryDirectory() as root, self.assertRaisesRegex(ValueError, 'SPDX'):
            inspect(self.package(root, spdx='MIT'), 'Apache-2.0', b'approved text')

    def test_wrong_text(self):
        with tempfile.TemporaryDirectory() as root, self.assertRaisesRegex(ValueError, 'differs'):
            inspect(self.package(root, text=b'other license'), 'Apache-2.0', b'approved text')
