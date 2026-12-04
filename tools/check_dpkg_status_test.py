import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('check_dpkg_status', Path(__file__).with_name('check_dpkg_status.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class DpkgStatusTest(unittest.TestCase):
    def test_control_records_cannot_be_replaced_by_checksum_data(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ('ca-certificates', 'tzdata'):
                (root / name).write_text(f'Package: {name}\nStatus: install ok installed\nVersion: 1\n\n')
                (root / (name + '.md5sums')).write_text('0' * 32 + '  file\n')
            self.assertEqual({'ca-certificates': '1', 'tzdata': '1'}, module.inspect(root))
            # Distroless also carries package-control records without a Status field.
            (root / 'base-files').write_text('Package: base-files\nVersion: 12\n\n')
            self.assertEqual('12', module.inspect(root)['base-files'])
            (root / 'ca-certificates').write_text('0' * 32 + '  usr/sbin/update-ca-certificates\n')
            with self.assertRaises(ValueError):
                module.inspect(root)
