import json
import unittest
from build_dashboard import embed_json


class DashboardSafetyTests(unittest.TestCase):
    def test_untrusted_report_cannot_close_script_element(self):
        text = {'report': '</script><script>alert(1)</script>&<img src=x>'}
        encoded = embed_json(text)
        self.assertNotIn('<', encoded)
        self.assertNotIn('&', encoded)
        self.assertEqual(json.loads(encoded), text)
