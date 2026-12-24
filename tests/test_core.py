import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src'))
import importlib.util
_spec=importlib.util.spec_from_file_location('core', Path(__file__).resolve().parents[1]/'src'/'cvss31_vector_score_calculator'/'core.py')
core=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(core)
sys.modules['core']=core
from core import analyze, base_score, severity
import unittest
class T(unittest.TestCase):
    def test_known_critical(self): self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),9.8)
    def test_known_xss_scope_changed(self): self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),6.1)
    def test_none_impact(self): self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),0.0)
    def test_severity_bands(self):
        self.assertEqual(severity(9.8),"Critical"); self.assertEqual(severity(7.5),"High")
        self.assertEqual(severity(5.0),"Medium"); self.assertEqual(severity(2.0),"Low"); self.assertEqual(severity(0),"None")
    def test_bad_prefix(self):
        with self.assertRaises(ValueError): base_score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    def test_missing_metric(self):
        with self.assertRaises(ValueError): base_score("CVSS:3.1/AV:N/AC:L")
    def test_invalid_value(self):
        with self.assertRaises(ValueError): base_score("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    def test_sorted_and_counts(self):
        r=analyze([{"id":"a","vector":"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"},{"id":"b","vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}])
        self.assertEqual(r["findings"][0]["id"],"b"); self.assertEqual(r["counts"]["Critical"],1)
    def test_physical_lower(self):
        self.assertLess(base_score("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),9.8)
    def test_empty(self): self.assertEqual(analyze([])["total"],0)

if __name__=='__main__': unittest.main()
