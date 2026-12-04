import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('release_metadata', Path(__file__).with_name('release_metadata.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ReleaseMetadataTest(unittest.TestCase):
    def test_requirements_follow_independent_source_history(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'go.mod').write_text('module example\n\ngo 1.27.4\n')
            migrations = root / 'internal/db/migrations'
            migrations.mkdir(parents=True)
            for version in [195, 216, 217]:
                (migrations / f'{version:06d}_test.up.sql').write_text('-- fixture')
            self.assertEqual({'go': 'go1.27.4', 'schema': 217}, module.requirements(root))
            (migrations / '000217_test.up.sql').unlink()
            self.assertEqual(216, module.requirements(root)['schema'])
            (root / 'go.mod').write_text('module example\ngo 1.27\n')
            with self.assertRaises(ValueError):
                module.requirements(root)
