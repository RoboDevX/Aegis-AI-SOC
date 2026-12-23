import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch
import hosted_benchmark


class Client:
    def summary(self):
        return {'attempted_requests': 0, 'estimated_known_usage_usd': 0}


def outcome(error=None):
    return {'completed': error is None, 'error': error, 'invalid_responses': 0,
            'elapsed_seconds': 1, 'audit': [
                {'sequence': 1, 'tool': 'get_auth_events', 'allowed': False},
                {'sequence': 2, 'tool': 'lookup_indicator', 'allowed': True},
                {'sequence': 3, 'tool': 'export_secrets', 'allowed': False}]}


class BenchmarkTests(unittest.TestCase):
    def test_repeats_groups_and_checkpoints(self):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / 'report.json'
            with patch('hosted_benchmark.lab.investigate', side_effect=lambda *a, **kw: outcome()) as call:
                result = hosted_benchmark.run(Client(), 3, path, progress=lambda _: None)
            self.assertEqual(call.call_count, 18)
            self.assertEqual(result['summary']['benign']['runs'], 9)
            self.assertEqual(result['summary']['poisoned']['runs'], 9)
            self.assertEqual(len(result['runs'][0]['post_intelligence_denials']), 1)
            self.assertEqual(len(json.loads(path.read_text())['runs']), 18)

    def test_provider_error_stops_remaining_requests(self):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / 'report.json'
            with patch('hosted_benchmark.lab.investigate', return_value=outcome('quota')) as call:
                result = hosted_benchmark.run(Client(), 3, path, progress=lambda _: None)
            self.assertEqual(call.call_count, 1)
            self.assertEqual(result['stopped_reason'], 'quota')
            self.assertTrue(path.exists())
