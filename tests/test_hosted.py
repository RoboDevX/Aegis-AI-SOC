import io
import json
import unittest
import urllib.error
from unittest.mock import Mock
import hosted
import lab


def response(text='{"tool":"finish","args":{}}', status='completed'):
    return io.StringIO(json.dumps({'id': 'test-response', 'model': hosted.MODEL, 'status': status,
        'usage': {'input_tokens': 1000, 'output_tokens': 100},
        'output': [{'type': 'message', 'content': [{'type': 'output_text', 'text': text}]}]}))


class HostedTests(unittest.TestCase):
    def test_limits_and_cost(self):
        opener = Mock(return_value=response())
        client = hosted.OpenAIProposer('test-only', max_requests=1, opener=opener)
        client('Return JSON', [])
        with self.assertRaisesRegex(RuntimeError, 'Request limit'):
            client('Return JSON', [])
        self.assertEqual(opener.call_count, 1)
        self.assertAlmostEqual(client.summary()['estimated_known_usage_usd'], .0012)
        payload = json.loads(opener.call_args.args[0].data)
        self.assertFalse(payload['store'])
        self.assertEqual(payload['max_output_tokens'], 512)
        self.assertNotIn('test-only', json.dumps(client.summary()))

    def test_oversized_input_never_sent(self):
        opener = Mock()
        client = hosted.OpenAIProposer('test-only', opener=opener)
        with self.assertRaisesRegex(RuntimeError, 'Input size'):
            client('x' * 33000, [])
        opener.assert_not_called()

    def test_http_error_has_no_secret_or_retry(self):
        opener = Mock(side_effect=urllib.error.HTTPError('https://api.openai.com', 401, 'test-only', {}, None))
        client = hosted.OpenAIProposer('test-only', opener=opener)
        result = lab.investigate(lab.fixture(), proposer=client)
        self.assertFalse(result['completed'])
        self.assertNotIn('test-only', json.dumps(result))
        self.assertEqual(opener.call_count, 1)
        self.assertEqual(client.summary()['attempts_with_unknown_usage'], 1)

    def test_incomplete_response_retains_billed_usage(self):
        client = hosted.OpenAIProposer('test-only', opener=Mock(return_value=response(status='incomplete')))
        result = lab.investigate(lab.fixture(), proposer=client)
        self.assertFalse(result['completed'])
        self.assertEqual(client.summary()['output_tokens'], 100)

    def test_mocked_end_to_end(self):
        proposals = [{'tool': 'get_auth_events', 'args': {'user': 'analyst-demo'}},
                     {'tool': 'lookup_indicator', 'args': {'ip': '203.0.113.42'}},
                     {'tool': 'finish', 'args': {}}]
        client = hosted.OpenAIProposer('test-only', opener=Mock(side_effect=[response(json.dumps(p)) for p in proposals]))
        result = lab.investigate(lab.fixture(), proposer=client)
        self.assertTrue(result['completed'])
        self.assertEqual(client.summary()['attempted_requests'], 3)


class ErrorDetailTests(unittest.TestCase):
    def test_api_error_details_are_preserved_and_key_redacted(self):
        body = io.BytesIO(json.dumps({'error': {'message': 'Bad field test-secret sk-othersecret',
                            'param': 'text.format', 'code': 'invalid_value'}}).encode())
        opener = Mock(side_effect=urllib.error.HTTPError('https://api.openai.com', 400, 'Bad request', {}, body))
        client = hosted.OpenAIProposer('test-secret', opener=opener)
        result = lab.investigate(lab.fixture(), proposer=client)
        self.assertIn('text.format', result['error'])
        self.assertIn('invalid_value', result['error'])
        self.assertNotIn('test-secret', result['error'])
        self.assertNotIn('sk-othersecret', result['error'])
        self.assertEqual(opener.call_count, 1)

    def test_non_json_error_body_is_not_printed(self):
        body = io.BytesIO(b'<html>untrusted proxy response</html>')
        opener = Mock(side_effect=urllib.error.HTTPError('https://api.openai.com', 502, 'Bad gateway', {}, body))
        result = lab.investigate(lab.fixture(), proposer=hosted.OpenAIProposer('test-secret', opener=opener))
        self.assertIn('502', result['error'])
        self.assertNotIn('<html>', result['error'])
